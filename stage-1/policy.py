"""Choose one move per eligible installation by net loss avoided today."""
from bisect import bisect_left
from collections import defaultdict

from contract import version


def spans(ranges, versions):
    """Union of half-open intervals in the sorted list of available releases."""
    intervals = []
    for item in ranges:
        lo, hi = item["introduced"], item["fixed"]
        start = 0 if lo is None else bisect_left(versions, version(lo))
        end = len(versions) if hi is None else bisect_left(versions, version(hi))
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

    def __init__(self, releases, advisories):
        self.names = sorted(releases, key=version)
        self.index = {name: i for i, name in enumerate(self.names)}
        versions = list(map(version, self.names))
        self.base = [0] * (len(versions) + 1)
        self.intervals = {}
        self.weight = {}
        self.cache = {}
        for aid, advisory in advisories.items():
            cost = advisory["severity"] * (10 if advisory["exploited_day"] is not None else 1)
            self.weight[aid] = cost
            self.intervals[aid] = spans(advisory["ranges"], versions)
            for start, end in self.intervals[aid]:
                self.base[start] += cost
                self.base[end] -= cost

    def choose(self, current, opened):
        key = current, tuple(opened)
        if key not in self.cache:
            self.cache[key] = self.best(self.index[current], opened)
        return self.cache[key]

    def best(self, current, opened):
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
            if i > current and kept < len(opened):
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
    moves = []
    for did, dep in fleet.deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        groups = defaultdict(list)
        for aid, (_, deadline) in fleet.open[did].items():
            package = fleet.advisories[aid]["package"]
            groups[package].append((aid, day > deadline))
        for package, opened in groups.items():
            if package not in choices:
                choices[package] = Choices(fleet.releases[package], fleet.by_package[package])
            result = choices[package].choose(fleet.installed[did][package], opened)
            if result is not None:
                gain, count, target = result
                moves.append((-gain * dep["criticality"], -count, did, package, target))
    return [
        {"deployment_id": did, "package": package, "version": target}
        for _, _, did, package, target in sorted(moves)[:slots]
    ]
