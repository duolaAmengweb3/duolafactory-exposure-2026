"""Search for simultaneous upgrades required to make one proposed move legal."""
from bisect import bisect_left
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
        self.constraints = None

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
        """Check a direct move first, then search only if it needs support."""
        if package in self.planned or (remaining == 0 and (package, target) not in funded):
            return None
        fixed = self.planned | {package: target}
        needed = self.forced(fixed)
        if needed is None:
            return None
        if not needed:
            return {package: target}
        if self.constraints is None:
            self.constraints = Constraints(self)
        return self.constraints.extend(fixed, self.planned, funded, remaining)


def interval_mask(keys, bounds, ecosystem):
    """Bit i represents keys[i]. A half-open release range is contiguous."""
    lo, hi = bounds["introduced"], bounds["fixed"]
    first = 0 if lo is None else bisect_left(keys, version(lo, ecosystem))
    end = len(keys) if hi is None else bisect_left(keys, version(hi, ecosystem))
    return (1 << end) - (1 << first)


class Constraints:
    """Reusable version domains for one installed inventory during one plan.

    The low bit always represents staying on the installed version, even if it
    was yanked. Higher bits stand for strictly newer, unyanked releases.
    """

    def __init__(self, deployment):
        self.keys = {p: [key, *reversed(deployment.targets(p))]
                     for p, key in deployment.current.items()}
        self.base = {p: (1 << len(keys)) - 1 for p, keys in self.keys.items()}
        relations = {}
        for client, keys in self.keys.items():
            for i, key in enumerate(keys):
                edges = deployment.fleet.requirements.get((client, key), {})
                for dep, bounds in edges.items():
                    if dep not in self.keys:
                        if i:
                            self.base[client] &= ~(1 << i)
                        continue
                    pair = client, dep
                    if pair not in relations:
                        # Versions with no edge allow any installed or upgraded target.
                        relations[pair] = [(1 << len(self.keys[dep])) - 1] * len(keys)
                    mask = interval_mask(self.keys[dep], bounds, dep[0])
                    # An existing violation is allowed only if both endpoints stay put.
                    relations[pair][i] = mask | (1 if i == 0 else 0)
        self.relations = [(client, dep, masks) for (client, dep), masks in relations.items()]
        # A dead end at the tail eliminates impossible upstream alternatives
        # once, across all seed versions. Unchanged inventory is always possible.
        self.propagate(self.base)

    def propagate(self, domains):
        """Remove unsupported values from both ends of each declared edge."""
        changed = True
        while changed:
            changed = False
            for client, dep, masks in self.relations:
                sources, targets = domains[client], domains[dep]
                supported = 0
                remaining = sources
                while remaining:
                    bit = remaining & -remaining
                    remaining ^= bit
                    matches = masks[bit.bit_length() - 1] & targets
                    if matches:
                        supported |= matches
                    else:
                        sources ^= bit
                if not sources or not supported:
                    return False
                if sources != domains[client] or supported != targets:
                    domains[client], domains[dep] = sources, supported
                    changed = True
        return True

    def extend(self, fixed, planned, funded, budget):
        domains = self.base.copy()
        for p, key in fixed.items():
            domains[p] &= 1 << bisect_left(self.keys[p], key)
            if not domains[p]:
                return None

        # Already planned changes were charged in a previous call. Other
        # changes each require a slot unless their target is already funded.
        free = dict.fromkeys(domains, 1)
        for p in planned:
            free[p] = domains[p]
        if funded:
            for p, keys in self.keys.items():
                for i, key in enumerate(keys):
                    if (p, key) in funded:
                        free[p] |= 1 << i

        failed = set()

        def search(options):
            while self.propagate(options):
                required = sum(not (mask & free[p]) for p, mask in options.items())
                if required > budget:
                    return None
                if required < budget:
                    break
                # Every remaining slot is mandatory. Remove optional paid moves.
                reduced = False
                for p, mask in options.items():
                    available = mask & free[p]
                    if available and available != mask:
                        options[p] = available
                        reduced = True
                if not reduced:
                    break
            else:
                return None

            # If staying put is possible, prefer it. Once all forced variables
            # are singletons, every other pair may remain unchanged together.
            branch = min((p for p, mask in options.items() if not mask & 1 and mask.bit_count() > 1),
                         key=lambda p: (options[p].bit_count(), p), default=None)
            if branch is None:
                return {p: self.keys[p][mask.bit_length() - 1] for p, mask in options.items()
                        if not mask & 1 and p not in planned}

            # A pinned version affects its neighbors only through the propagated
            # domains and its slot cost. Equivalent failed branches share a key.
            state = required, tuple(mask if mask.bit_count() > 1 else 0 for mask in options.values())
            if state in failed:
                return None
            choices = options[branch]
            for candidates in (choices & free[branch], choices & ~free[branch]):
                while candidates:
                    bit = 1 << (candidates.bit_length() - 1)
                    candidates ^= bit
                    result = search(options | {branch: bit})
                    if result is not None:
                        return result
            failed.add(state)
            return None

        return search(domains)