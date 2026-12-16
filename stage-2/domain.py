from collections import defaultdict
from dataclasses import dataclass, field

from planning import Coverage, make_plan, set_bits, validate_saved_plan
from validation import error, version_number


@dataclass(frozen=True)
class Exposure:
    opened_day: int
    fix_by: int


@dataclass
class Advisory:
    advisory_id: str
    package: str
    reported_ranges: list
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    ranges: tuple = field(init=False)
    grace: int = field(init=False)

    def __post_init__(self):
        self.ranges = tuple(
            (None if r["introduced"] is None else version_number(r["introduced"]),
             None if r["fixed"] is None else version_number(r["fixed"]))
            for r in self.reported_ranges
        )
        self.grace = next(days for severity, days in ((90, 7), (70, 30), (40, 90), (0, 180))
                          if self.severity >= severity)

    @classmethod
    def from_report(cls, body):
        return cls(body["advisory_id"], body["package"], body["ranges"], body["severity"],
                   body["likelihood"], body["day"])

    def contains(self, version):
        return any(
            (lower is None or lower <= version) and (upper is None or version < upper)
            for lower, upper in self.ranges
        )

    def base_weight(self, day):
        return self.severity * (10 if self.exploited_day is not None and self.exploited_day <= day else 1)

    def public(self):
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": self.reported_ranges,
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)
    last_scan_day: int | None = None
    exposures: dict = field(default_factory=dict)

    def public(self, packages=None):
        versions = self.packages if packages is None else packages
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": self.windows,
            "packages": [{"package": name, "version": versions[name]} for name in sorted(versions)],
            "last_scan_day": self.last_scan_day,
        }


def scan_packages(body):
    return {entry["package"]: entry["version"] for entry in body["packages"]}


def token_target(body):
    return ("team", body["team_id"]) if "team_id" in body else (body["role"], "")


class State:
    def __init__(self, reset_body):
        self.day = 0
        self.deployments = {}
        self.teams = set()
        self.tokens = {}
        self.callers = {}
        self.used_tokens = set()
        self.releases = defaultdict(dict)
        self.advisories = {}
        self.advisories_by_package = defaultdict(list)
        self.deployments_by_package = defaultdict(set)
        self.catalogs = {}
        self.planned_days = set()
        self.summary_cache = None
        if reset_body is not None:
            for name in ("feed", "scanner", "ops"):
                self.rotate((name, ""), reset_body[name + "_token"])
            for team in reset_body["teams"]:
                self.teams.add(team["team_id"])
                self.rotate(("team", team["team_id"]), team["token"])
            for deployment in reset_body["deployments"]:
                self.deployments[deployment["deployment_id"]] = Deployment(**deployment)

    def rotate(self, caller, token):
        if caller in self.tokens:
            del self.callers[self.tokens[caller]]
        self.tokens[caller] = token
        self.callers[token] = caller
        self.used_tokens.add(token)

    def coverage(self, package):
        if package not in self.catalogs:
            releases = {number: version for version, number in self.releases[package].items()}
            self.catalogs[package] = Coverage(releases, self.advisories_by_package[package])
        return self.catalogs[package]

    def visible(self, deployment_id, caller):
        deployment = self.deployments.get(deployment_id)
        return deployment is not None and (caller[0] != "team" or deployment.team_id == caller[1])

    def evaluate(self, operation, resource, body, saved_upgrades=None):
        """Check time and state, then construct the response before committing."""
        day = body["day"]
        if day < self.day:
            return error("stale_time")

        match operation:
            case "release":
                if body["version"] in self.releases.get(body["package"], {}):
                    return error("already_released")
                return 201, {"release": body}
            case "advisory":
                if body["advisory_id"] in self.advisories:
                    return error("already_exists")
                return 201, {"advisory": Advisory.from_report(body).public()}
            case "exploit":
                advisory = self.advisories[resource]
                if advisory.exploited_day is not None:
                    return error("already_exploited")
                return 200, {"advisory": {**advisory.public(), "exploited_day": day}}
            case "scan":
                packages = scan_packages(body)
                for package, version in packages.items():
                    if version not in self.releases.get(package, {}):
                        return error("unknown_release")
                deployment = self.deployments[resource].public(packages)
                return 200, {"deployment": {**deployment, "last_scan_day": day}}
            case "change":
                deployment = self.deployments[resource].public()
                for name in ("criticality", "windows"):
                    if name in body:
                        deployment[name] = body[name]
                return 200, {"deployment": deployment}
            case "token":
                role, team_id = token_target(body)
                if role == "team" and team_id not in self.teams:
                    return error("not_found")
                if body["token"] in self.used_tokens:
                    return error("token_taken")
                recipient = {"team_id": team_id} if role == "team" else {"role": role}
                return 200, {"token": {**recipient, "day": day}}
            case "plan":
                if day in self.planned_days:
                    return error("already_planned")
                slots = body["slots"]
                if saved_upgrades is None:
                    upgrades = make_plan(self, day, slots)
                else:
                    validate_saved_plan(self, day, slots, saved_upgrades)
                    upgrades = saved_upgrades
                return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}
        raise AssertionError(operation)

    def apply(self, operation, resource, body):
        """Project accepted entries. This also rebuilds state from the journal."""
        self.day = day = body["day"]
        self.summary_cache = None
        match operation:
            case "release":
                package = body["package"]
                self.releases[package][body["version"]] = version_number(body["version"])
                self.catalogs.pop(package, None)
            case "advisory":
                advisory = Advisory.from_report(body)
                package = advisory.package
                self.advisories[advisory.advisory_id] = advisory
                self.advisories_by_package[package].append(advisory)
                self.catalogs.pop(package, None)
                for deployment_id in self.deployments_by_package[package]:
                    deployment = self.deployments[deployment_id]
                    version = self.releases[package][deployment.packages[package]]
                    if advisory.contains(version):
                        deployment.exposures[advisory.advisory_id] = Exposure(day, day + advisory.grace)
            case "exploit":
                self.advisories[resource].exploited_day = day
            case "scan":
                self.apply_scan(self.deployments[resource], scan_packages(body), day)
            case "change":
                deployment = self.deployments[resource]
                if "criticality" in body:
                    deployment.criticality = body["criticality"]
                if "windows" in body:
                    deployment.windows = body["windows"]
            case "token":
                self.rotate(token_target(body), body["token"])
            case "plan":
                self.planned_days.add(day)

    def apply_scan(self, deployment, packages, day):
        previous = deployment.packages
        for package in previous.keys() | packages.keys():
            old, new = previous.get(package), packages.get(package)
            if old == new:
                continue
            if new is None:
                self.deployments_by_package[package].remove(deployment.deployment_id)
            elif old is None:
                self.deployments_by_package[package].add(deployment.deployment_id)
            if package in self.advisories_by_package:
                coverage = self.coverage(package)
                versions = self.releases[package]
                old_mask = 0 if old is None else coverage.masks[versions[old]]
                new_mask = 0 if new is None else coverage.masks[versions[new]]
                for index in set_bits(old_mask & ~new_mask):
                    del deployment.exposures[coverage.advisories[index].advisory_id]
                for index in set_bits(new_mask & ~old_mask):
                    advisory = coverage.advisories[index]
                    deployment.exposures[advisory.advisory_id] = Exposure(day, day + advisory.grace)
        deployment.packages = packages
        deployment.last_scan_day = day

    def exposures(self, caller, only, after, limit):
        result = []
        wanted = sorted(self.deployments) if only is None else (only,)
        for deployment_id in wanted:
            if deployment_id < after[0] or not self.visible(deployment_id, caller):
                continue
            deployment = self.deployments[deployment_id]
            for advisory_id in sorted(deployment.exposures):
                if (deployment_id, advisory_id) <= after:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                advisory = self.advisories[advisory_id]
                exposure = deployment.exposures[advisory_id]
                result.append({
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "package": advisory.package,
                    "version": deployment.packages[advisory.package],
                    "opened_day": exposure.opened_day,
                    "fix_by": exposure.fix_by,
                    "exploited": advisory.exploited_day is not None,
                    "overdue": self.day > exposure.fix_by,
                })
        return {"exposures": result, "has_more": False}

    def summary(self):
        if self.summary_cache is None:
            count = late = exploited = risk = 0
            for deployment in self.deployments.values():
                count += len(deployment.exposures)
                for advisory_id, exposure in deployment.exposures.items():
                    advisory = self.advisories[advisory_id]
                    overdue = self.day > exposure.fix_by
                    late += overdue
                    exploited += advisory.exploited_day is not None
                    risk += deployment.criticality * advisory.base_weight(self.day) * (5 if overdue else 1)
            self.summary_cache = {
                "day": self.day, "open_exposures": count, "overdue": late,
                "exploited_open": exploited, "risk": risk,
            }
        return self.summary_cache
