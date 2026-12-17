from collections import OrderedDict, defaultdict
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from heapq import merge

from dependencies import Requirement, in_range, range_bounds, top_level_paths
from ecosystems import package_fields, package_key, version_key
from historical_summary import CoverageHistory, summarize_package
from planning import Coverage, make_plan, set_bits, validate_saved_plan
from validation import error


@dataclass(frozen=True)
class Exposure:
    opened_day: int
    fix_by: int


@dataclass
class SummaryGroup:
    size: int = 0
    criticality: int = 0
    accepted_counts: dict = field(default_factory=dict)
    accepted_criticality: dict = field(default_factory=dict)

    def add(self, criticality, accepted):
        self.size += 1
        self.criticality += criticality
        for advisory_id in accepted:
            self.accepted_counts[advisory_id] = self.accepted_counts.get(advisory_id, 0) + 1
            self.accepted_criticality[advisory_id] = self.accepted_criticality.get(advisory_id, 0) + criticality


def grace_period(severity):
    return next(days for threshold, days in ((90, 7), (70, 30), (40, 90), (0, 180))
                if severity >= threshold)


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
    exploit_sequence: int = 0
    amended_day: int | None = None
    withdrawn_day: int | None = None
    revisions: list = field(default_factory=list)
    ranges: tuple = field(init=False)
    grace: int = field(init=False)

    def __post_init__(self):
        self.ranges = tuple(
            range_bounds(self.package[0], r)
            for r in self.reported_ranges
        )
        self.grace = grace_period(self.severity)

    @classmethod
    def from_report(cls, body):
        return cls(body["advisory_id"], package_key(body), body["ranges"], body["severity"],
                   body["likelihood"], body["day"])

    def contains(self, version):
        return any(in_range(version, bounds) for bounds in self.ranges)

    def record_revision(self, day, sequence):
        self.revisions.append(((day, sequence), self.ranges, self.severity, self.grace))

    def terms_at(self, day):
        index = bisect_right(self.revisions, day, key=lambda revision: revision[0][0]) - 1
        return self.revisions[index][2:]

    def exploited_at(self, day, cutoff=None):
        return (self.exploited_day is not None and self.exploited_day <= day
                and (cutoff is None or self.exploit_sequence < cutoff))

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
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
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
    scans: list = field(default_factory=list)
    late_scans: list = field(default_factory=list)
    exposure_history: dict = field(default_factory=dict)
    acceptances: dict = field(default_factory=dict)

    def __post_init__(self):
        self.record_snapshot(0)

    def record_snapshot(self, day):
        record(self.snapshots, day, (self.criticality, self.windows))

    def inventory_at(self, day, cutoff=None):
        index = bisect_right(self.scans, day, key=lambda scan: scan[0][0]) - 1
        while index >= 0:
            (scan_day, sequence), packages = self.scans[index]
            if cutoff is None or sequence < cutoff:
                return packages, scan_day
            index -= 1
        return {}, None

    def accepted_until(self, advisory_id, day):
        until = value_at(self.acceptances.get(advisory_id, ()), day)
        return until if until is not None and until >= day else None

    def active_acceptances(self, day):
        return (advisory_id for advisory_id in self.acceptances
                if self.accepted_until(advisory_id, day) is not None)

    def accept(self, advisory_id, day, until):
        timeline = self.acceptances.setdefault(advisory_id, [])
        if timeline:
            until = max(until, timeline[-1][1])
        record(timeline, day, until)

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
            criticality, windows = value_at(self.snapshots, as_of)
            versions, last_scan_day = self.inventory_at(as_of)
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
        self.migration_floor = 0
        self.sequence = 0
        self.day_advances = []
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
        self.advisory_moments_by_day = defaultdict(list)
        self.historical_boundaries = defaultdict(set)
        self.summary_coverage = OrderedDict()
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

    def evaluate(self, operation, resource, body, saved_upgrades=None, caller=None, allow_late=True):
        """Check time and state, then construct the response before committing."""
        day = body["day"]
        earliest = max(self.day - 14, self.migration_floor) if operation == "scan" and allow_late else self.day
        if day < earliest:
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
            case "exploit" | "amendment" | "withdrawal":
                advisory = self.advisories[resource]
                if advisory.withdrawn_day is not None:
                    return error("withdrawn")
                response = advisory.public()
                if operation == "exploit":
                    if advisory.exploited_day is not None:
                        return error("already_exploited")
                    since = body.get("since", day)
                    if since < advisory.published_day:
                        return error("before_publication")
                    response["exploited_day"] = since
                elif operation == "amendment":
                    response.update((name, body[name]) for name in ("ranges", "severity") if name in body)
                    response["amended_day"] = day
                else:
                    response["withdrawn_day"] = day
                return 200, {"advisory": response}
            case "scan":
                packages = scan_packages(body)
                for package, version in packages.items():
                    if version_key(package[0], version) not in self.releases.get(package, {}):
                        return error("unknown_release")
                deployment = self.deployments[resource]
                if deployment.last_scan_day is not None and day < deployment.last_scan_day:
                    return 200, {"deployment": deployment.public()}
                return 200, {"deployment": {**deployment.public(packages), "last_scan_day": day}}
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
            case "acceptance":
                deployment_id = body["deployment_id"]
                advisory_id = body["advisory_id"]
                if not self.visible(deployment_id, caller):
                    return error("not_found")
                if advisory_id not in self.deployments[deployment_id].exposures:
                    return error("not_exposed")
                return 201, {"acceptance": {"deployment_id": deployment_id, "advisory_id": advisory_id,
                                            "from": day, "until": body["until"]}}
        raise AssertionError(operation)

    def apply(self, operation, resource, body):
        """Project accepted entries. This also rebuilds state from the journal."""
        day = body["day"]
        was_late = day < self.day
        self.sequence += 1
        if day > self.day:
            self.day = day
            self.day_advances.append((day, self.sequence))
        self.summary_cache = None
        if was_late or operation == "exploit":
            self.historical_summaries.clear()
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
                self.record_advisory_revision(advisory, day)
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
                advisory = self.advisories[resource]
                advisory.exploited_day = body.get("since", day)
                advisory.exploit_sequence = self.sequence
            case "amendment" | "withdrawal":
                self.revise_advisory(self.advisories[resource], operation, body)
            case "scan":
                deployment, packages = self.deployments[resource], scan_packages(body)
                if was_late:
                    self.apply_late_scan(deployment, packages, day)
                else:
                    deployment.scans.append(((day, self.sequence), packages))
                    self.apply_scan(deployment, packages, day)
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
            case "acceptance":
                self.deployments[body["deployment_id"]].accept(body["advisory_id"], day, body["until"])

    def knowledge_cutoff(self, known):
        index = bisect_right(self.day_advances, known, key=lambda advance: advance[0])
        return self.day_advances[index][1] if index < len(self.day_advances) else None

    def record_advisory_revision(self, advisory, day):
        advisory.record_revision(day, self.sequence)
        self.advisory_moments_by_day[advisory.package, day].append(self.sequence)
        self.summary_coverage.clear()
        self.historical_boundaries[advisory.package].update(
            bound for interval in advisory.ranges for bound in interval if bound is not None
        )

    def revise_advisory(self, advisory, operation, body):
        day = body["day"]
        package, advisory_id = advisory.package, advisory.advisory_id
        if operation == "withdrawal":
            advisory.withdrawn_day = day
            advisory.ranges = ()
        else:
            advisory.amended_day = day
            if "ranges" in body:
                advisory.reported_ranges = body["ranges"]
                advisory.ranges = tuple(range_bounds(package[0], row) for row in body["ranges"])
            if "severity" in body:
                advisory.severity = body["severity"]
                advisory.grace = grace_period(advisory.severity)
        self.record_advisory_revision(advisory, day)
        self.catalogs.pop(package, None)
        for deployment_id in self.deployments_by_package[package]:
            deployment = self.deployments[deployment_id]
            old = deployment.exposures.get(advisory_id)
            version = version_key(package[0], deployment.packages[package])
            if advisory.contains(version):
                if old is None:
                    deployment.set_exposure(advisory_id, Exposure(day, day + advisory.grace), day)
                else:
                    deployment.exposures[advisory_id] = Exposure(old.opened_day, old.opened_day + advisory.grace)
            elif old is not None:
                deployment.set_exposure(advisory_id, None, ~day)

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

    def apply_late_scan(self, deployment, packages, day):
        scans = deployment.scans
        moment = (day, self.sequence)
        index = bisect_right(scans, moment, key=lambda scan: scan[0])
        previous = scans[index - 1][1] if index else {}
        changed = frozenset(package for package in previous.keys() | packages.keys()
                            if previous.get(package) != packages.get(package))
        deployment.late_scans.append((moment, changed))
        scans.insert(index, (moment, packages))
        if index == len(scans) - 1:
            for package in deployment.packages.keys() - packages.keys():
                self.deployments_by_package[package].remove(deployment.deployment_id)
            for package in packages.keys() - deployment.packages.keys():
                self.deployments_by_package[package].add(deployment.deployment_id)
            deployment.packages = packages
            deployment.last_scan_day = day
        for package in changed:
            for advisory in self.advisories_by_package.get(package, ()):
                advisory_id = advisory.advisory_id
                timeline = exposure_timeline(deployment, advisory, day, self.day)
                if timeline:
                    deployment.exposure_history[advisory_id] = timeline
                else:
                    deployment.exposure_history.pop(advisory_id, None)
                opened = opened_at(timeline, self.day)
                if opened is None:
                    deployment.exposures.pop(advisory_id, None)
                else:
                    deployment.exposures[advisory_id] = Exposure(opened, opened + advisory.grace)

    def corrected_packages(self, deployment, day, cutoff):
        # Only reports received out of day order can be missing from the
        # knowledge prefix while still affecting the requested effective day.
        if cutoff is None:
            return {}
        packages = {}
        for (scan_day, sequence), changed in reversed(deployment.late_scans):
            if sequence < cutoff:
                break
            if scan_day <= day:
                for package in changed:
                    packages[package] = min(scan_day, packages.get(package, scan_day))
        return packages

    def corrected_advisories(self, deployment, day, cutoff):
        return {advisory.advisory_id: start
                for package, start in self.corrected_packages(deployment, day, cutoff).items()
                for advisory in self.advisories_by_package.get(package, ()) if advisory.published_day <= day}

    def exposures(self, caller, only, after, limit, ecosystem, day, cutoff=None):
        result = []
        historical = day < self.day
        wanted = sorted(self.deployments) if only is None else (only,)
        for deployment_id in wanted:
            if deployment_id < after[0] or not self.visible(deployment_id, caller):
                continue
            deployment = self.deployments[deployment_id]
            packages = deployment.inventory_at(day, cutoff)[0] if historical else deployment.packages
            index = deployment.exposure_history if historical else deployment.exposures
            corrected = self.corrected_advisories(deployment, day, cutoff)
            windows, openings = {}, {}
            paths = None
            for advisory_id in sorted(index.keys() | corrected.keys() if corrected else index):
                if (deployment_id, advisory_id) <= after:
                    continue
                advisory = self.advisories[advisory_id]
                if ecosystem is not None and advisory.package[0] != ecosystem:
                    continue
                if historical:
                    if advisory_id in corrected:
                        opened = corrected_opening(deployment, advisory, corrected[advisory_id], day, cutoff,
                                                   windows, openings)
                    else:
                        opened = opened_at(index[advisory_id], day)
                    if opened is None:
                        continue
                    fix_by = opened + advisory.terms_at(day)[1]
                else:
                    exposure = index[advisory_id]
                    opened, fix_by = exposure.opened_day, exposure.fix_by
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                if paths is None:
                    paths = top_level_paths(packages, self.requirements)
                accepted = deployment.accepted_until(advisory_id, day) if deployment.acceptances else None
                result.append({
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    **package_fields(advisory.package),
                    "version": packages[advisory.package],
                    "via": paths.get(advisory.package, []),
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "exploited": advisory.exploited_at(day, cutoff),
                    "overdue": accepted is None and day > fix_by,
                    "accepted_until": accepted,
                })
        return {"exposures": result, "has_more": False}

    def installed_package_histories(self, deployment, day, cutoff, boundaries, version_buckets):
        scans = deployment.scans
        index = bisect_right(scans, day, key=lambda scan: scan[0][0]) - 1
        while index >= 0 and cutoff is not None and scans[index][0][1] >= cutoff:
            index -= 1
        if index < 0:
            return {}

        # A missing package closes all of its exposures. Only the installed
        # stretch matters, and another package's scans cannot change its risk.
        inventories = {package: [] for package in scans[index][1] if package in boundaries}
        active = inventories.copy()
        while index >= 0 and active:
            (scan_day, sequence), packages = scans[index]
            index -= 1
            if cutoff is not None and sequence >= cutoff:
                continue
            for package in active.keys() - packages.keys():
                del active[package]
            for package, history in active.items():
                text = packages[package]
                key = (package, text)
                if key not in version_buckets:
                    # Every historical range agrees on versions between the same boundaries.
                    version_buckets[key] = bisect_right(boundaries[package], version_key(package[0], text))
                bucket = version_buckets[key]
                # Preserve the order relative to any same-day revision for this package.
                position = bisect_right(self.advisory_moments_by_day.get((package, scan_day), ()), sequence)
                observation = (scan_day, position, bucket)
                if history and history[-1][2] == bucket:
                    history[-1] = observation
                else:
                    history.append(observation)
        return inventories

    def summary_groups(self, day, cutoff, boundaries):
        version_buckets = {}
        groups = defaultdict(dict)
        for deployment in self.deployments.values():
            histories = self.installed_package_histories(deployment, day, cutoff, boundaries, version_buckets)
            accepted = defaultdict(list)
            for advisory_id in deployment.active_acceptances(day):
                accepted[self.advisories[advisory_id].package].append(advisory_id)
            criticality = value_at(deployment.snapshots, day)[0]
            for package, history in histories.items():
                signature = tuple(history)
                package_groups = groups[package]
                if signature not in package_groups:
                    package_groups[signature] = SummaryGroup()
                package_groups[signature].add(criticality, accepted.get(package, ()))
        return groups

    def package_coverage_history(self, package, advisories, boundaries, groups):
        phases = defaultdict(set)
        buckets = set()
        for history in groups:
            for day, phase, bucket in history:
                buckets.add(bucket)
                if 0 < phase < len(self.advisory_moments_by_day.get((package, day), ())):
                    phases[day].add(phase)
        ordered_buckets = tuple(sorted(buckets))
        ordered_phases = {day: tuple(sorted(values)) for day, values in sorted(phases.items())}
        key = package, ordered_buckets, tuple(ordered_phases.items())
        cached = self.summary_coverage.get(key)
        if cached is not None:
            self.summary_coverage.move_to_end(key)
            return cached
        coverage = CoverageHistory(advisories, boundaries, ordered_buckets, ordered_phases)
        if coverage.frame_count <= 20000:
            self.summary_coverage[key] = coverage
            if len(self.summary_coverage) > 16:
                self.summary_coverage.popitem(last=False)
        return coverage

    def compute_summary(self, day, cutoff=None):
        if day < self.day:
            boundaries = {package: sorted(bounds) for package, bounds in self.historical_boundaries.items()}
            count = late = exploited = risk = 0
            for package, groups in self.summary_groups(day, cutoff, boundaries).items():
                advisories = self.advisories_by_package[package]
                coverage = self.package_coverage_history(package, advisories, boundaries[package], groups)
                opened, overdue, flagged, weight = summarize_package(advisories, coverage, groups.items(), day, cutoff)
                count += opened
                late += overdue
                exploited += flagged
                risk += weight
            return {"day": day, "open_exposures": count, "overdue": late,
                    "exploited_open": exploited, "risk": risk}

        count = late = exploited = risk = 0
        terms = {}
        for deployment in self.deployments.values():
            for advisory_id, exposure in deployment.exposures.items():
                if advisory_id not in terms:
                    advisory = self.advisories[advisory_id]
                    terms[advisory_id] = advisory.base_weight(day), advisory.exploited_at(day)
                base_weight, is_exploited = terms[advisory_id]
                count += 1
                exploited += is_exploited
                if deployment.acceptances and deployment.accepted_until(advisory_id, day) is not None:
                    continue
                overdue = day > exposure.fix_by
                late += overdue
                risk += deployment.criticality * base_weight * (5 if overdue else 1)
        return {"day": day, "open_exposures": count, "overdue": late,
                "exploited_open": exploited, "risk": risk}

    def summary(self, day, cutoff=None):
        if day == self.day:
            if self.summary_cache is None:
                self.summary_cache = self.compute_summary(day)
            return self.summary_cache
        key = (day, cutoff)
        cached = self.historical_summaries.get(key)
        if cached is None:
            cached = self.compute_summary(day, cutoff)
            self.historical_summaries[key] = cached
            if len(self.historical_summaries) > 32:
                self.historical_summaries.popitem(last=False)
        else:
            self.historical_summaries.move_to_end(key)
        return cached


def exposure_timeline(deployment, advisory, start, day, cutoff=None):
    """Keep the unaffected prefix and replay the corrected effective days."""
    scans, revisions = deployment.scans, advisory.revisions
    scan_start = bisect_left(scans, start, key=lambda scan: scan[0][0])
    revision_start = bisect_left(revisions, start, key=lambda revision: revision[0][0])
    inventory = ((moment, 0, packages.get(advisory.package)) for moment, packages in scans[scan_start:])
    amendments = ((moment, 1, ranges) for moment, ranges, _, _ in revisions[revision_start:])
    ranges = revisions[revision_start - 1][1] if revision_start else ()
    packages, _ = deployment.inventory_at(start - 1, cutoff)
    reported_version = packages.get(advisory.package)
    ecosystem = advisory.package[0]
    version = None if reported_version is None else version_key(ecosystem, reported_version)
    history = deployment.exposure_history.get(advisory.advisory_id, ())
    boundary = bisect_left(history, start, key=exposure_event_day)
    timeline = list(history[:boundary])
    was_open = bool(timeline and timeline[-1] >= 0)
    for (event_day, sequence), event, value in merge(inventory, amendments):
        if event_day > day:
            break
        if cutoff is not None and sequence >= cutoff:
            continue
        if event == 0:
            version = None if value is None else version_key(ecosystem, value)
        else:
            ranges = value
        is_open = version is not None and any(in_range(version, bounds) for bounds in ranges)
        if is_open != was_open:
            transition = event_day if is_open else ~event_day
            if timeline and exposure_event_day(timeline[-1]) == event_day:
                timeline[-1] = transition
            else:
                timeline.append(transition)
            was_open = is_open
    return timeline


def corrected_opening(deployment, advisory, start, day, cutoff, windows, openings):
    revisions = advisory.revisions
    revision = len(revisions) - 1
    if revisions[revision][0][0] > day:
        revision = bisect_right(revisions, day, key=lambda row: row[0][0]) - 1
    package = advisory.package
    window_key = package, start
    if window_key not in windows:
        scans = deployment.scans
        first = bisect_left(scans, start, key=lambda scan: scan[0][0])
        end = bisect_right(scans, day, key=lambda scan: scan[0][0])
        before, _ = deployment.inventory_at(start - 1, cutoff)
        observations = [((-1, 0), before.get(package))]
        observations.extend((moment, packages.get(package)) for moment, packages
                            in scans[first:end] if moment[1] < cutoff)
        windows[window_key] = [(moment, None if version is None else version_key(package[0], version))
                               for moment, version in observations]
    observations = windows[window_key]
    # Constant ranges share the same scan walk. An opening that survives from
    # before the correction still uses the original pair's history.
    if revisions[revision][0][0] < start:
        key = window_key, revisions[revision][1]
        if key not in openings:
            openings[key] = last_opening(observations, revisions, revision, start)
        opened = openings[key]
    else:
        opened = last_opening(observations, revisions, revision, start)
    return (opened_at(deployment.exposure_history.get(advisory.advisory_id, ()), start - 1)
            if opened == -1 else opened)


def last_opening(observations, revisions, revision, start):
    """Walk only the final uninterrupted exposure in the corrected window."""
    scan = len(observations) - 1
    opened = None
    while revision >= 0:
        scan_moment, version = observations[scan]
        revision_moment, ranges, _, _ = revisions[revision]
        if version is None or not any(in_range(version, bounds) for bounds in ranges):
            break
        if scan_moment > revision_moment:
            opened = scan_moment[0]
            scan -= 1
        elif revision_moment[0] >= start:
            opened = revision_moment[0]
            revision -= 1
        else:
            return -1
    return opened
