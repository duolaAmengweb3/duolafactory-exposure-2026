"""Choose one move per eligible installation by net loss avoided today."""
from bisect import bisect_left
from collections import defaultdict

from contract import package, version


def spans(ranges, versions, ecosystem):
    """Union of half-open intervals in the sorted list of available releases."""
    intervals = []
    for item in ranges:
        lo, hi = item["introduced"], item["fixed"]
        start = 0 if lo is None else bisect_left(versions, version(lo, ecosystem))
        end = len(versions) if hi is None else bisect_left(versions, version(hi, ecosystem))
        if start < end:
            intervals.append((start, end))
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(end, merged[-1][1])
        else:
            merged.append((start, end))
    return merged


class Choices:
    """Share release ordering and the cost of new exposures across deployments."""

    def __init__(self, fleet, identity):
        releases = fleet.releases[identity]
        self.ecosystem = identity[0]
        versions = sorted(releases)
        self.index = {key: i for i, key in enumerate(versions)}
        self.names = [releases[key] for key in versions]
        self.yanked = {self.index[key] for key in fleet.yanked.get(identity, ())}
        self.base = [0] * (len(versions) + 1)
        self.intervals = {}
        self.weight = {}
        self.cache = {}
        for aid, advisory in fleet.by_package[identity].items():
            cost = advisory["severity"] * (10 if advisory["exploited_day"] is not None else 1)
            self.weight[aid] = cost
            self.intervals[aid] = spans(advisory["ranges"], versions, self.ecosystem)
            for start, end in self.intervals[aid]:
                self.base[start] += cost
                self.base[end] -= cost

    def choose(self, current, opened, allowed=None):
        current = self.index[version(current, self.ecosystem)]
        if allowed is not None:
            return self.best(current, opened, allowed)
        key = current, tuple(opened)
        if key not in self.cache:
            self.cache[key] = self.best(current, opened)
        return self.cache[key]

    def best(self, current, opened, allowed=None):
        # Difference arrays count how many original exposures survive at each
        # release, and retain overdue penalties only for continuing exposures.
        delta = self.base.copy()
        remaining = [0] * len(delta)
        before = 0
        for aid, overdue in opened:
            weight = self.weight[aid]
            penalty = weight * 4 if overdue else 0
            before += weight + penalty
            for start, end in self.intervals[aid]:
                remaining[start] += 1
                remaining[end] -= 1
                delta[start] += penalty
                delta[end] -= penalty

        best = None
        cost = kept = 0
        for i in range(len(self.names)):
            cost += delta[i]
            kept += remaining[i]
            if (i > current and kept < len(opened) and i not in self.yanked
                    and (allowed is None or self.names[i] in allowed)):
                # Prefer more closures and then the newest release on equal loss.
                candidate = (before - cost, len(opened) - kept, i)
                if best is None or candidate > best:
                    best = candidate
        if best is not None:
            gain, count, i = best
            return gain, count, self.names[i]


def upgrades(fleet, day, slots):
    if not slots:
        return []
    choices = {}
    bundles = defaultdict(list)
    for did, dep in fleet.deployments.items():
        if not fleet.eligible(did, day):
            continue
        groups = defaultdict(list)
        for aid, (_, deadline) in fleet.open[did].items():
            identity = package(fleet.advisories[aid])
            groups[identity].append((aid, day > deadline))
        for identity, opened in groups.items():
            if identity not in choices:
                choices[identity] = Choices(fleet, identity)
            result = choices[identity].choose(fleet.installed[did][identity], opened)
            if result is not None:
                gain, count, target = result
                # Each release key has exactly one published spelling.
                slot = identity, target, did if identity[0] == "plain" else ""
                bundles[slot].append((gain * dep["criticality"], count, did, opened))

    def priority(slot):
        group = bundles[slot]
        return -sum(m[0] for m in group), -sum(m[1] for m in group), slot

    ranked = sorted(bundles, key=priority)
    selected = defaultdict(set)
    moves = []
    for identity, target, owner in ranked[:slots]:
        if not owner:
            selected[identity].add(target)
        for _, _, did, _ in bundles[identity, target, owner]:
            moves.append(dict(deployment_id=did, ecosystem=identity[0],
                              package=identity[1], version=target))

    # A deployment whose preferred release missed the cut may still benefit
    # from a different target already funded by another deployment.
    for identity, target, owner in ranked[slots:]:
        if identity not in selected:
            continue
        for _, _, did, opened in bundles[identity, target, owner]:
            result = choices[identity].choose(fleet.installed[did][identity], opened,
                                              selected[identity])
            if result and result[0] >= 0:
                moves.append(dict(deployment_id=did, ecosystem=identity[0],
                                  package=identity[1], version=result[2]))
    return moves
