from collections import OrderedDict, defaultdict
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field

from dependencies import Requirement, in_range, range_bounds, top_level_paths
from ecosystems import package_fields, package_key, version_key
from planning import Coverage, make_plan, set_bits, validate_saved_plan
from validation import error


@dataclass(frozen=True)
class Exposure:
    opened_day: int
    fix_by: int


def record(timeline, day, value):
    if timeline and timeline[-1][0] == day:
        timeline[-1] = (day, value)
    else:
        timeline.append((day, value))


def value_at(timeline, day):
    index = bisect_right(timeline, day, key=lambda event: event[0]) - 1
    return timeline[index][1] if index >= 0 else None


def exposure_event_day(event):
    return event if event >= 0 else ~event


def opened_at(timeline, day):
    index = bisect_right(timeline, day, key=exposure_event_day) - 1
    return timeline[index] if index >= 0 and timeline[index] >= 0 else None


@dataclass
class Advisory:
    advisory_id: str
    package: tuple
    reported_ranges: list
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    ranges: tuple = field(init=False)
    grace: int = field(init=False)

    def __post_init__(self):
        self.ranges = tuple(
            range_bounds(self.package[0], r)
            for r in self.reported_ranges
        )
        self.grace = next(days for severity, days in ((90, 7), (70, 30), (40, 90), (0, 180))
                          if self.severity >= severity)

    @classmethod
    def from_report(cls, body):
        return cls(body["advisory_id"], package_key(body), body["ranges"], body["severity"],
                   body["likelihood"], body["day"])

    def contains(self, version):
        return any(in_range(version, bounds) for bounds in self.ranges)

    def base_weight(self, day):
        return self.severity * (10 if self.exploited_day is not None and self.exploited_day <= day else 1)

    def public(self):
        return {
            "advisory_id": self.advisory_id,
            **package_fields(self.package),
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
    freezes: list = field(default_factory=list)
    snapshots: list = field(default_factory=list)
    exposure_history: dict = field(default_factory=dict)

    def __post_init__(self):
        self.record_snapshot(0)

    def record_snapshot(self, day):
        record(self.snapshots, day, (self.criticality, self.windows, self.packages, self.last_scan_day))

    def snapshot(self, day):
        return value_at(self.snapshots, day)

    def set_exposure(self, advisory_id, exposure, event):
        if exposure is None:
            del self.exposures[advisory_id]
        else:
            self.exposures[advisory_id] = exposure
        # A nonnegative event opens an exposure. Its bitwise complement closes
        # one. Keeping one day value per event bounds memory during scan churn.
        timeline = self.exposure_history.setdefault(advisory_id, [])
        if timeline and exposure_event_day(timeline[-1]) == exposure_event_day(event):
            timeline[-1] = event
        else:
            timeline.append(event)

    def frozen(self, day):
        index = bisect_right(self.freezes, day, key=lambda period: period[0]) - 1
        return index >= 0 and day <= self.freezes[index][1]

    def add_freeze(self, start, end):
        first = bisect_left(self.freezes, start, key=lambda period: period[0])
        if first and self.freezes[first - 1][1] + 1 >= start:
            first -= 1
            start = self.freezes[first][0]
        stop = first
        while stop < len(self.freezes) and self.freezes[stop][0] <= end + 1:
            end = max(end, self.freezes[stop][1])
            stop += 1
        self.freezes[first:stop] = [(start, end)]

    def public(self, packages=None, as_of=None):
        if as_of is None:
            criticality, windows, versions, last_scan_day = (
                self.criticality, self.windows, self.packages if packages is None else packages, self.last_scan_day
            )
        else:
            criticality, windows, versions, last_scan_day = self.snapshot(as_of)
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": criticality,
            "windows": windows,
            "packages": [{**package_fields(package), "version": versions[package]} for package in sorted(versions)],
            "last_scan_day": last_scan_day,
        }


def scan_packages(body):
    return {package_key(entry): entry["version"] for entry in body["packages"]}


def token_target(body):
    return ("team", body["team_id"]) if "team_id" in body else (body["role"], "")


class State:
    def __init__(self, reset_body):
        self.day = 0
        self.history_floor = 0
        self.deployments = {}
        self.teams = set()
        self.tokens = {}
        self.callers = {}
        self.used_tokens = set()
        self.releases = defaultdict(dict)
        self.requirements = {}
        self.related_packages = set()
        self.yanked = defaultdict(set)
        self.advisories = {}
        self.advisories_by_package = defaultdict(list)
        self.deployments_by_package = defaultdict(set)
        self.catalogs = {}
        self.planned_days = set()
        self.summary_cache = None
        self.historical_summaries = OrderedDict()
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
            self.catalogs[package] = Coverage(self.releases[package], self.advisories_by_package[package],
                                              self.yanked.get(package, ()))
        return self.catalogs[package]

    def visible(self, deployment_id, caller):
        deployment = self.deployments.get(deployment_id)
        return deployment is not None and (caller[0] != "team" or deployment.team_id == caller[1])

    def evaluate(self, operation, resource, body, saved_upgrades=None, caller=None):
        """Check time and state, then construct the response before committing."""
        day = body["day"]
        if day < self.day:
            return error("stale_time")

        match operation:
            case "release":
                package = package_key(body)
                if version_key(package[0], body["version"]) in self.releases.get(package, {}):
                    return error("already_released")
                return 201, {"release": {**body, **package_fields(package), "requires": body.get("requires", [])}}
            case "yank":
                package = package_key(body)
                key = version_key(package[0], body["version"])
                released = self.releases.get(package, {}).get(key)
                if released is None:
                    return error("unknown_release")
                if key in self.yanked.get(package, ()):
                    return error("already_yanked")
                return 200, {"yank": {**package_fields(package), "version": released, "day": day}}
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
                    if version_key(package[0], version) not in self.releases.get(package, {}):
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
            case "freeze":
                if not self.visible(body["deployment_id"], caller):
                    return error("not_found")
                return 201, {"freeze": body}
        raise AssertionError(operation)

    def apply(self, operation, resource, body):
        """Project accepted entries. This also rebuilds state from the journal."""
        self.day = day = body["day"]
        self.summary_cache = None
        match operation:
            case "release":
                package = package_key(body)
                ecosystem = package[0]
                key = version_key(ecosystem, body["version"])
                self.releases[package][key] = body["version"]
                if body.get("requires"):
                    requirements = tuple(Requirement((ecosystem, row["package"]), range_bounds(ecosystem, row["range"]))
                                         for row in body["requires"])
                    self.requirements[package, key] = requirements
                    self.related_packages.add(package)
                    self.related_packages.update(rule.package for rule in requirements)
                self.catalogs.pop(package, None)
            case "yank":
                package = package_key(body)
                self.yanked[package].add(version_key(package[0], body["version"]))
                self.catalogs.pop(package, None)
            case "advisory":
                advisory = Advisory.from_report(body)
                package = advisory.package
                self.advisories[advisory.advisory_id] = advisory
                self.advisories_by_package[package].append(advisory)
                self.catalogs.pop(package, None)
                for deployment_id in self.deployments_by_package[package]:
                    deployment = self.deployments[deployment_id]
                    version = version_key(package[0], deployment.packages[package])
                    if advisory.contains(version):
                        deployment.set_exposure(advisory.advisory_id, Exposure(day, day + advisory.grace), day)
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
                deployment.record_snapshot(day)
            case "token":
                self.rotate(token_target(body), body["token"])
            case "plan":
                self.planned_days.add(day)
            case "freeze":
                self.deployments[body["deployment_id"]].add_freeze(body["from"], body["until"])

    def apply_scan(self, deployment, packages, day):
        previous = deployment.packages
        closed = ~day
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
                old_mask = 0 if old is None else coverage.masks[version_key(package[0], old)]
                new_mask = 0 if new is None else coverage.masks[version_key(package[0], new)]
                for index in set_bits(old_mask & ~new_mask):
                    deployment.set_exposure(coverage.advisories[index].advisory_id, None, closed)
                for index in set_bits(new_mask & ~old_mask):
                    advisory = coverage.advisories[index]
                    deployment.set_exposure(advisory.advisory_id, Exposure(day, day + advisory.grace), day)
        deployment.packages = packages
        deployment.last_scan_day = day
        deployment.record_snapshot(day)

    def exposures(self, caller, only, after, limit, ecosystem, day):
        result = []
        historical = day < self.day
        wanted = sorted(self.deployments) if only is None else (only,)
        for deployment_id in wanted:
            if deployment_id < after[0] or not self.visible(deployment_id, caller):
                continue
            deployment = self.deployments[deployment_id]
            packages = deployment.snapshot(day)[2] if historical else deployment.packages
            index = deployment.exposure_history if historical else deployment.exposures
            paths = None
            for advisory_id in sorted(index):
                if (deployment_id, advisory_id) <= after:
                    continue
                advisory = self.advisories[advisory_id]
                if ecosystem is not None and advisory.package[0] != ecosystem:
                    continue
                if historical:
                    opened = opened_at(index[advisory_id], day)
                    if opened is None:
                        continue
                    fix_by = opened + advisory.grace
                else:
                    exposure = index[advisory_id]
                    opened, fix_by = exposure.opened_day, exposure.fix_by
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                if paths is None:
                    paths = top_level_paths(packages, self.requirements)
                result.append({
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    **package_fields(advisory.package),
                    "version": packages[advisory.package],
                    "via": paths.get(advisory.package, []),
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "exploited": advisory.exploited_day is not None and advisory.exploited_day <= day,
                    "overdue": day > fix_by,
                })
        return {"exposures": result, "has_more": False}

    def compute_summary(self, day):
        historical = day < self.day
        count = late = exploited = risk = 0
        for deployment in self.deployments.values():
            if historical:
                criticality = deployment.snapshot(day)[0]
                exposures = ((advisory_id, opened_at(timeline, day))
                             for advisory_id, timeline in deployment.exposure_history.items())
            else:
                criticality = deployment.criticality
                exposures = ((advisory_id, exposure.opened_day) for advisory_id, exposure in deployment.exposures.items())
            for advisory_id, opened in exposures:
                if opened is None:
                    continue
                advisory = self.advisories[advisory_id]
                overdue = day > opened + advisory.grace
                count += 1
                late += overdue
                exploited += advisory.exploited_day is not None and advisory.exploited_day <= day
                risk += criticality * advisory.base_weight(day) * (5 if overdue else 1)
        return {"day": day, "open_exposures": count, "overdue": late,
                "exploited_open": exploited, "risk": risk}

    def summary(self, day):
        if day == self.day:
            if self.summary_cache is None:
                self.summary_cache = self.compute_summary(day)
            return self.summary_cache
        cached = self.historical_summaries.get(day)
        if cached is None:
            cached = self.compute_summary(day)
            self.historical_summaries[day] = cached
            if len(self.historical_summaries) > 32:
                self.historical_summaries.popitem(last=False)
        else:
            self.historical_summaries.move_to_end(day)
        return cached
