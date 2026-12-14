"""Search for simultaneous upgrades required to make one proposed move legal."""
from collections import defaultdict

from contract import version


def holds(key, bounds, ecosystem):
    lo, hi = bounds["introduced"], bounds["fixed"]
    return (lo is None or key >= version(lo, ecosystem)) and (
        hi is None or key < version(hi, ecosystem))


def components(requirements):
    """Partition packages by possible interactions across all release versions."""
    graph = defaultdict(set)
    for (client, _), edges in requirements.items():
        for dependency in edges:
            graph[client].add(dependency)
            graph[dependency].add(client)
    groups = {}
    for package in graph:
        if package in groups:
            continue
        pending, group = [package], set()
        while pending:
            node = pending.pop()
            if node not in group:
                group.add(node)
                pending.extend(graph[node])
        names = tuple(sorted(group))
        groups.update(dict.fromkeys(names, names))
    return groups


class Deployment:
    """Version domains and the original incoming edges of one deployment."""

    def __init__(self, fleet, did):
        self.fleet = fleet
        self.did = did
        self.current = {p: version(v, p[0]) for p, v in fleet.installed[did].items()}
        self.incoming = defaultdict(dict)
        for package, key in self.current.items():
            for dependency, bounds in fleet.requirements.get((package, key), {}).items():
                self.incoming[dependency][package] = bounds
        self.domains = {}
        self.planned = {}

    def targets(self, package):
        if package not in self.domains:
            newer = (key for key in self.fleet.releases[package]
                     if key > self.current[package] and key not in self.fleet.yanked.get(package, ()))
            self.domains[package] = sorted(newer, reverse=True)
        return self.domains[package]

    def forced(self, fixed):
        """Return packages that must change, or None for a contradiction.

        Only inspect edges touching a changed package. Once a dependent is
        upgraded, its old restrictions are replaced by the new release's.
        """
        needed = set()
        for package, key in fixed.items():
            eco = package[0]
            for dep, bounds in self.fleet.requirements.get((package, key), {}).items():
                if dep not in self.current:
                    return None
                if not holds(fixed.get(dep, self.current[dep]), bounds, eco):
                    if dep in fixed:
                        return None
                    needed.add(dep)
            for client, bounds in self.incoming.get(package, {}).items():
                if client not in fixed and not holds(key, bounds, eco):
                    needed.add(client)
        return needed

    def solve(self, package, target, funded, remaining):
        """Pin the seed and existing moves, branching only on forced changes.

        Every extension needs a newer release for each forced package. Trying
        all such releases recursively is complete, including cycles. Different
        packages in one deployment cannot share slots with one another.
        """
        if package in self.planned:
            return None
        budget = remaining - ((package, target) not in funded)
        if budget < 0:
            return None
        fixed = self.planned | {package: target}

        def search(left):
            needed = self.forced(fixed)
            if needed is None or (not funded and len(needed) > left):
                return None
            if not needed:
                return {p: key for p, key in fixed.items() if p not in self.planned}

            # A funded release can be reused without spending another slot.
            minimum_cost = 0
            next_package = None
            candidates = None
            for dep in sorted(needed):
                free, paid = [], []
                for key in self.targets(dep):
                    shared = (dep, key) in funded
                    if not shared and left == 0:
                        continue
                    fixed[dep] = key
                    if self.forced(fixed) is not None:
                        (free if shared else paid).append(key)
                    del fixed[dep]
                if not free and not paid:
                    return None
                minimum_cost += not free
                if minimum_cost > left:
                    return None
                if candidates is None or len(free) + len(paid) < len(candidates):
                    next_package, candidates = dep, free + paid

            for key in candidates:
                fixed[next_package] = key
                result = search(left - ((next_package, key) not in funded))
                del fixed[next_package]
                if result is not None:
                    return result
            return None

        return search(budget)
