from collections import defaultdict
from dataclasses import dataclass

from ecosystems import version_key


def range_bounds(ecosystem, interval):
    return tuple(None if interval[name] is None else version_key(ecosystem, interval[name])
                 for name in ("introduced", "fixed"))


def in_range(version, bounds):
    lower, upper = bounds
    return version is not None and (lower is None or lower <= version) and (upper is None or version < upper)


@dataclass(frozen=True)
class Requirement:
    package: tuple
    bounds: tuple


def top_level_paths(packages, releases):
    edges = {}
    incoming = set()
    for package, version in packages.items():
        installed = releases.get((package, version_key(package[0], version)), ())
        edges[package] = [rule.package for rule in installed if rule.package in packages]
        incoming.update(edges[package])

    paths = defaultdict(list)
    for root in sorted(packages.keys() - incoming):
        pending = [root]
        visited = set()
        while pending:
            package = pending.pop()
            if package in visited:
                continue
            visited.add(package)
            paths[package].append(root[1])
            pending.extend(edges[package])
    return paths


class InstalledRequirements:
    def __init__(self, state, deployment, ecosystem):
        self.requirements = state.requirements
        self.installed = {package: version_key(ecosystem, version)
                          for package, version in deployment.packages.items() if package[0] == ecosystem}
        self.incoming = defaultdict(set)
        for package, version in self.installed.items():
            for requirement in self.requirements.get((package, version), ()):
                self.incoming[requirement.package].add(package)

    def violations(self, upgrades):
        # A requirement of an unchanged release matters only when its target
        # changes. Previously broken edges between unchanged packages are fine.
        check = set(upgrades)
        for package in upgrades:
            check.update(self.incoming.get(package, ()))
        for source in sorted(check):
            source_version = upgrades.get(source, self.installed[source])
            for rule in self.requirements.get((source, source_version), ()):
                if source in upgrades or rule.package in upgrades:
                    final_version = upgrades.get(rule.package, self.installed.get(rule.package))
                    if not in_range(final_version, rule.bounds):
                        yield source, rule
