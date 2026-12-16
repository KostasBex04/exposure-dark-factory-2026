from bisect import bisect_left, bisect_right
from collections import defaultdict
from heapq import nsmallest

from validation import fields, require, version_number


def set_bits(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


class Coverage:
    """Track where a released version enters or leaves each advisory's ranges."""

    def __init__(self, releases, advisories):
        self.advisories = tuple(advisories)
        versions = sorted(releases)
        boundaries = defaultdict(list)
        for index, advisory in enumerate(advisories):
            for lower, upper in advisory.ranges:
                start = 0 if lower is None else bisect_left(versions, lower)
                stop = len(versions) if upper is None else bisect_left(versions, upper)
                if start < stop:
                    boundaries[start].append((index, 1))
                    boundaries[stop].append((index, -1))

        self.masks = {}
        self.transition_versions = []
        self.transitions = []
        self.additions = [[] for _ in advisories]
        self.removals = [[] for _ in advisories]
        active = [0] * len(advisories)
        mask = 0
        for position, number in enumerate(versions):
            previous = mask
            for index, delta in boundaries.get(position, ()):
                active[index] += delta
                bit = 1 << index
                if active[index]:
                    mask |= bit
                else:
                    mask &= ~bit
            self.masks[number] = mask
            if mask != previous:
                added = tuple(set_bits(mask & ~previous))
                removed = tuple(set_bits(previous & ~mask))
                transition = len(self.transitions)
                for index in added:
                    self.additions[index].append(transition)
                for index in removed:
                    self.removals[index].append(transition)
                self.transition_versions.append(number)
                self.transitions.append((releases[number], mask, added, removed))

    def closes(self, current, target):
        return bool(self.masks[current] & ~self.masks[target])

    def has_target(self, current):
        initial = self.masks[current]
        if not initial:
            return False
        start = bisect_right(self.transition_versions, current)
        return any(initial & ~self.transitions[index][1] for index in range(start, len(self.transitions)))


class PlanScoring:
    def __init__(self, coverage, day):
        self.coverage = coverage
        self.base_weights = [advisory.base_weight(day) for advisory in coverage.advisories]
        self.base_costs = []
        self.window_costs = {}
        cost = 0
        for _, _, added, removed in coverage.transitions:
            for index in added:
                cost += self.base_weights[index]
            for index in removed:
                cost -= self.base_weights[index]
            self.base_costs.append(cost)

    def best_target(self, current, horizon, overdue_days):
        coverage = self.coverage
        initial = coverage.masks[current]
        start = bisect_right(coverage.transition_versions, current)
        if horizon not in self.window_costs:
            self.window_costs[horizon] = [cost * horizon for cost in self.base_costs]
        base_costs = self.window_costs[horizon]

        # Nominal risk at each target is shared by the fleet. Only the overdue
        # premiums depend on a deployment's exposure deadlines.
        penalty_changes = [0] * len(coverage.transitions)
        total_penalty = 0
        for index, days in overdue_days.items():
            penalty = self.base_weights[index] * 4 * days
            if penalty:
                total_penalty += penalty
                for transition in coverage.additions[index]:
                    penalty_changes[transition] += penalty
                for transition in coverage.removals[index]:
                    penalty_changes[transition] -= penalty

        initial_cost = base_costs[start - 1] + total_penalty
        best_cost = best_version = None
        penalty = total_penalty
        for index in range(start, len(coverage.transitions)):
            penalty += penalty_changes[index]
            remaining = base_costs[index] + penalty
            if best_cost is None or remaining < best_cost:
                version, mask, _, _ = coverage.transitions[index]
                if initial & ~mask:
                    best_cost, best_version = remaining, version
        if best_cost is not None:
            return initial_cost - best_cost, best_version
        return None


def eligible_packages(state, day):
    for deployment_id, deployment in state.deployments.items():
        windows = deployment.windows
        if day % 7 not in windows or not deployment.exposures:
            continue
        horizon = min((window - day) % 7 or 7 for window in windows)
        for package, version in deployment.packages.items():
            if package in state.advisories_by_package:
                yield deployment_id, deployment, horizon, package, version_number(version)


def make_plan(state, day, slots):
    if slots == 0:
        return []

    choices = []
    scores = {}
    scoring = {}
    for deployment_id, deployment, horizon, package, current in eligible_packages(state, day):
        coverage = state.coverage(package)
        mask = coverage.masks[current]
        if not mask or current >= coverage.transition_versions[-1]:
            continue
        overdue_days = {}
        horizon_end = day + horizon - 1
        for index in set_bits(mask):
            advisory_id = coverage.advisories[index].advisory_id
            late_days = horizon_end - deployment.exposures[advisory_id].fix_by
            if late_days > 0:
                overdue_days[index] = min(horizon, late_days)
        signature = (package, current, horizon, tuple(overdue_days.items()))
        if signature not in scores:
            if package not in scoring:
                scoring[package] = PlanScoring(coverage, day)
            scores[signature] = scoring[package].best_target(current, horizon, overdue_days)
        best = scores[signature]
        if best is not None:
            score, target = best
            choices.append((-score * deployment.criticality, deployment_id, package, target))

    return [
        {"deployment_id": deployment_id, "package": package, "version": version}
        for _, deployment_id, package, version in nsmallest(slots, choices)
    ]


def validate_saved_plan(state, day, slots, upgrades):
    require(type(upgrades) is list and len(upgrades) <= slots)
    selected = set()
    for upgrade in upgrades:
        fields(upgrade, ("deployment_id", "package", "version"))
        deployment_id, package = upgrade["deployment_id"], upgrade["package"]
        require(type(deployment_id) is str and type(package) is str)
        deployment = state.deployments.get(deployment_id)
        require(deployment is not None and day % 7 in deployment.windows)
        require((deployment_id, package) not in selected and package in deployment.packages)
        target = upgrade["version"]
        require(type(target) is str and target in state.releases[package])
        target_number = state.releases[package][target]
        current = version_number(deployment.packages[package])
        require(target_number > current and state.coverage(package).closes(current, target_number))
        selected.add((deployment_id, package))

    if len(upgrades) < slots:
        for deployment_id, _, _, package, current in eligible_packages(state, day):
            if (deployment_id, package) not in selected:
                require(not state.coverage(package).has_target(current))
