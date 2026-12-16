from bisect import bisect_left, bisect_right
from collections import defaultdict
from heapq import nsmallest

from dependencies import InstalledRequirements, in_range
from ecosystems import package_fields, package_key, version_key
from validation import fields, require, version


def set_bits(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


class Coverage:
    """Track where a released version enters or leaves each advisory's ranges."""

    def __init__(self, releases, advisories, yanked):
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
        self.targets = []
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
                self.transitions.append((mask, added, removed))
                self.targets.append(None)
            if self.targets and self.targets[-1] is None and number not in yanked:
                self.targets[-1] = releases[number]

    def unaccepted_mask(self, current, deployment, day):
        mask = self.masks[current]
        if deployment.acceptances:
            for index in set_bits(mask):
                if deployment.accepted_until(self.advisories[index].advisory_id, day) is not None:
                    mask &= ~(1 << index)
        return mask

    def has_target(self, current, initial):
        if not initial:
            return False
        start = bisect_right(self.transition_versions, current)
        return any(self.targets[index] is not None and initial & ~self.transitions[index][0]
                   for index in range(start, len(self.transitions)))


class PlanScoring:
    def __init__(self, coverage, day):
        self.coverage = coverage
        self.base_weights = [advisory.base_weight(day) for advisory in coverage.advisories]
        self.base_costs = []
        self.window_costs = {}
        cost = 0
        for _, added, removed in coverage.transitions:
            for index in added:
                cost += self.base_weights[index]
            for index in removed:
                cost -= self.base_weights[index]
            self.base_costs.append(cost)

    def best_target(self, current, initial, horizon, overdue_days):
        coverage = self.coverage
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
        for index in set_bits(coverage.masks[current] & ~initial):
            exempted = self.base_weights[index] * horizon
            total_penalty -= exempted
            for transition in coverage.additions[index]:
                penalty_changes[transition] -= exempted
            for transition in coverage.removals[index]:
                penalty_changes[transition] += exempted

        initial_cost = base_costs[start - 1] + total_penalty
        best_cost = best_version = None
        penalty = total_penalty
        for index in range(start, len(coverage.transitions)):
            penalty += penalty_changes[index]
            remaining = base_costs[index] + penalty
            target = coverage.targets[index]
            if target is not None and (best_cost is None or remaining < best_cost):
                mask, _, _ = coverage.transitions[index]
                if initial & ~mask:
                    best_cost, best_version = remaining, target
        if best_cost is not None:
            return initial_cost - best_cost, best_version
        return None


def eligible_packages(state, day):
    for deployment_id, deployment in state.deployments.items():
        windows = deployment.windows
        if day % 7 not in windows or not deployment.exposures or deployment.frozen(day):
            continue
        horizon = min((window - day) % 7 or 7 for window in windows)
        for package, version in deployment.packages.items():
            if package in state.advisories_by_package:
                yield deployment_id, deployment, horizon, package, version_key(package[0], version)


def slot_key(deployment_id, package, target):
    return package, target, deployment_id if package[0] == "plain" else ""


def upgrade(deployment_id, package, version):
    return {"deployment_id": deployment_id, **package_fields(package), "version": version}


def independent_plan(state, day, slots, related_packages=()):
    if slots == 0:
        return []

    choices = defaultdict(list)
    eligible = defaultdict(list)
    scores = {}
    scoring = {}
    for deployment_id, deployment, horizon, package, current in eligible_packages(state, day):
        if package in related_packages:
            continue
        coverage = state.coverage(package)
        mask = coverage.unaccepted_mask(current, deployment, day)
        if not mask or current >= coverage.transition_versions[-1]:
            continue
        eligible[package].append((deployment_id, current, mask))
        overdue_days = {}
        horizon_end = day + horizon - 1
        for index in set_bits(mask):
            advisory_id = coverage.advisories[index].advisory_id
            late_days = horizon_end - deployment.exposures[advisory_id].fix_by
            if late_days > 0:
                overdue_days[index] = min(horizon, late_days)
        signature = (package, current, mask, horizon, tuple(overdue_days.items()))
        if signature not in scores:
            if package not in scoring:
                scoring[package] = PlanScoring(coverage, day)
            scores[signature] = scoring[package].best_target(current, mask, horizon, overdue_days)
        best = scores[signature]
        if best is not None:
            score, target = best
            key = slot_key(deployment_id, package, target)
            choices[key].append((deployment_id, score * deployment.criticality))

    def rank(key):
        members = choices[key]
        package, target, _ = key
        return -sum(score for _, score in members), min(item[0] for item in members), package, version_key(package[0], target)

    slots_to_use = nsmallest(slots, choices, key=rank)
    assigned = {(deployment_id, key[0]) for key in slots_to_use for deployment_id, _ in choices[key]}
    upgrades = []
    for key in slots_to_use:
        package, target, _ = key
        members = [deployment_id for deployment_id, _ in choices[key]]
        if package[0] != "plain":
            target_version = version_key(package[0], target)
            coverage = state.coverage(package)
            for deployment_id, current, mask in eligible[package]:
                pair = deployment_id, package
                if pair not in assigned and current < target_version and mask & ~coverage.masks[target_version]:
                    members.append(deployment_id)
                    assigned.add(pair)
        upgrades.extend(upgrade(deployment_id, package, target) for deployment_id in sorted(members))
    return upgrades


class DependencySearch:
    """Find a feasible extension of one deployment's fixed upgrades."""

    def __init__(self, state, deployment, ecosystem):
        self.installed = InstalledRequirements(state, deployment, ecosystem)
        self.targets = {
            package: tuple(version for version in sorted(state.releases[package])
                           if version > current and version not in state.yanked.get(package, ()))
            for package, current in self.installed.installed.items()
        }

    def accepts(self, selected, proposal):
        if any(target not in self.targets.get(package, ()) for package, target in proposal.items()):
            return False
        return next(self.installed.violations(selected | proposal), None) is None

    def solve(self, deployment_id, selected, needed, used_slots, budget):
        pending = dict(selected)
        additional = set()

        def slot(package, target):
            return slot_key(deployment_id, package, target)

        def room(package, target):
            return slot(package, target) in used_slots or len(additional) < budget

        def repair_options(source, rule):
            target = rule.package
            options = []
            if target not in pending:
                options.extend((target, candidate) for candidate in self.targets.get(target, ())
                               if in_range(candidate, rule.bounds) and room(target, candidate))
            if source not in pending:
                current = pending[target]
                for candidate in self.targets[source]:
                    if not room(source, candidate):
                        continue
                    requirements = self.installed.requirements.get((source, candidate), ())
                    if all(edge.package != target or in_range(current, edge.bounds)
                           for edge in requirements):
                        options.append((source, candidate))
            return options

        failed = set()

        def visit():
            signature = frozenset(pending.items())
            if signature in failed:
                return None
            choices = None
            for source, rule in self.installed.violations(pending):
                options = repair_options(source, rule)
                if not options:
                    failed.add(signature)
                    return None
                if choices is None or len(options) < len(choices):
                    choices = options
            if choices is None:
                return {package: target for package, target in pending.items() if package not in selected}

            choices.sort(key=lambda pair: (slot(*pair) not in used_slots, pair))
            for package, target in choices:
                result = extend(package, target)
                if result is not None:
                    return result
            failed.add(signature)
            return None

        def extend(package, target):
            key = slot(package, target)
            new_slot = key not in used_slots
            if new_slot:
                additional.add(key)
            pending[package] = target
            result = visit()
            del pending[package]
            if new_slot:
                additional.remove(key)
            return result

        package, targets = needed
        for target in targets:
            if room(package, target):
                result = extend(package, target)
                if result is not None:
                    return result
        return None


def plan_choices(state, day, slots, upgrades, stop_after_first=False):
    """Extend fixed upgrades by bundles that close a currently open exposure."""
    by_deployment = defaultdict(dict)
    used_slots = set()
    for row in upgrades:
        deployment_id, package = row["deployment_id"], package_key(row)
        key = version_key(package[0], row["version"])
        by_deployment[deployment_id][package] = key
        used_slots.add(slot_key(deployment_id, package, key))

    weights = {}
    for deployment_id, deployment in state.deployments.items():
        if day % 7 not in deployment.windows or deployment.frozen(day):
            continue
        for advisory_id, exposure in deployment.exposures.items():
            if deployment.acceptances and deployment.accepted_until(advisory_id, day) is not None:
                continue
            advisory = state.advisories[advisory_id]
            if advisory.package in by_deployment[deployment_id]:
                continue
            if len(used_slots) == slots and advisory.package[0] == "plain":
                continue
            weight = deployment.criticality * advisory.base_weight(day) * (5 if day > exposure.fix_by else 1)
            pair = deployment_id, advisory.package
            weights[pair] = max(weight, weights.get(pair, 0))
    ranks = sorted(weights, key=lambda pair: (-weights[pair], pair))
    if not ranks:
        return []

    searches = {}
    cohorts = {}
    solutions = {}
    recent_bundles = {}
    failed_budget = {}
    found = []
    again = True
    while again:
        again = False
        for deployment_id, package in ranks:
            selected = by_deployment[deployment_id]
            budget = slots - len(used_slots)
            if package in selected or (budget == 0 and package[0] == "plain"):
                continue
            deployment = state.deployments[deployment_id]
            search_key = deployment_id, package[0]
            if search_key not in searches:
                ecosystem = package[0]
                inventory = tuple(sorted(
                    (name, version_key(ecosystem, version))
                    for name, version in deployment.packages.items()
                    if name[0] == ecosystem
                ))
                cohort = ecosystem, inventory
                if cohort not in cohorts:
                    cohorts[cohort] = DependencySearch(state, deployment, ecosystem)
                searches[search_key] = cohorts[cohort]
            search = searches[search_key]
            fixed = {name: target for name, target in selected.items() if name[0] == package[0]}
            bundle_key = package, frozenset(fixed.items())
            coverage = state.coverage(package)
            current = search.installed.installed[package]
            mask = coverage.unaccepted_mask(current, deployment, day)
            query = search, bundle_key, mask

            def fits(bundle):
                return bundle is not None and sum(slot_key(deployment_id, name, target) not in used_slots
                                                  for name, target in bundle.items()) <= budget

            proposal = solutions.get(query)
            if not fits(proposal):
                # Slots are only added, so the set of prepaid shared targets
                # cannot change while the remaining budget stays the same.
                if failed_budget.get(query) == budget:
                    continue
                proposal = recent_bundles.get(bundle_key)
                # Another inventory's bundle is only a candidate. Check the
                # exposure, concrete target domains, requirements and slot cost
                # on this deployment before using it.
                if not (fits(proposal) and mask & ~coverage.masks[proposal[package]]
                        and search.accepts(fixed, proposal)):
                    targets = (target for target in search.targets[package] if mask & ~coverage.masks[target])
                    proposal = search.solve(deployment_id, fixed, (package, targets), used_slots, budget)
                if proposal is not None:
                    solutions[query] = proposal
                    recent_bundles[bundle_key] = proposal
            if proposal is None:
                failed_budget[query] = budget
                continue
            for target_package, target in sorted(proposal.items()):
                found.append(upgrade(deployment_id, target_package, state.releases[target_package][target]))
                used_slots.add(slot_key(deployment_id, target_package, target))
            selected.update(proposal)
            if stop_after_first:
                return found
            again = True
    return found


def make_plan(state, day, slots):
    if not slots or not state.requirements:
        return independent_plan(state, day, slots)
    upgrades = independent_plan(state, day, slots, state.related_packages)
    return upgrades + plan_choices(state, day, slots, upgrades)


def validate_saved_plan(state, day, slots, upgrades):
    require(type(upgrades) is list)
    selected = set()
    used_slots = set()
    groups = defaultdict(dict)
    for upgrade in upgrades:
        fields(upgrade, ("deployment_id", "ecosystem", "package", "version"))
        deployment_id = upgrade["deployment_id"]
        require(type(deployment_id) is str and type(upgrade["package"]) is str
                and type(upgrade["ecosystem"]) is str)
        package = package_key(upgrade)
        deployment = state.deployments.get(deployment_id)
        require(deployment is not None and day % 7 in deployment.windows and not deployment.frozen(day))
        require((deployment_id, package) not in selected and package in deployment.packages)
        target = upgrade["version"]
        target_number = version(package[0], target)
        require(state.releases[package].get(target_number) == target and target_number not in state.yanked.get(package, ()))
        current = version_key(package[0], deployment.packages[package])
        require(target_number > current)
        if not state.requirements:
            coverage = state.coverage(package)
            require(coverage.unaccepted_mask(current, deployment, day) & ~coverage.masks[target_number])
        selected.add((deployment_id, package))
        used_slots.add(slot_key(deployment_id, package, target_number))
        groups[deployment_id, package[0]][package] = target_number

    require(len(used_slots) <= slots)
    if state.requirements:
        for (deployment_id, ecosystem), targets in groups.items():
            installed = InstalledRequirements(state, state.deployments[deployment_id], ecosystem)
            require(next(installed.violations(targets), None) is None)
        if len(used_slots) < slots:
            require(not plan_choices(state, day, slots, upgrades, stop_after_first=True))
        return
    if len(used_slots) < slots:
        for deployment_id, deployment, _, package, current in eligible_packages(state, day):
            if (deployment_id, package) not in selected:
                coverage = state.coverage(package)
                mask = coverage.unaccepted_mask(current, deployment, day)
                require(not coverage.has_target(current, mask))
