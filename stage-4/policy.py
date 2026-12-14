"""Choose one move per eligible installation by net loss avoided today."""
from bisect import bisect_left
from collections import defaultdict

from contract import package, version
from dependencies import Deployment, components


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

    def choose(self, current, opened, accepted):
        current = self.index[version(current, self.ecosystem)]
        key = current, tuple(opened), accepted
        if key not in self.cache:
            self.cache[key] = max(self.options(current, opened, accepted), default=None)
        return self.cache[key]

    def options(self, current, opened, accepted):
        # Difference arrays count how many original exposures survive at each
        # release, and retain overdue penalties only for continuing exposures.
        delta = self.base.copy()
        # A covered pair costs zero even if a target would reopen it.
        for aid in accepted:
            for start, end in self.intervals[aid]:
                delta[start] -= self.weight[aid]
                delta[end] += self.weight[aid]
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

        cost = kept = 0
        for i in range(len(self.names)):
            cost += delta[i]
            kept += remaining[i]
            if i > current and kept < len(opened) and i not in self.yanked:
                # Prefer more closures and then the newest release on equal loss.
                yield before - cost, len(opened) - kept, i

    def alternatives(self, current, opened, accepted, preferred):
        yield preferred
        index = self.index[version(current, self.ecosystem)]
        for gain, count, i in sorted(self.options(index, opened, accepted), reverse=True):
            if i != preferred:
                yield i


def upgrades(fleet, day, slots):
    if not slots:
        return []
    choices = {}
    bundles = defaultdict(list)
    for did, dep in fleet.deployments.items():
        if not fleet.eligible(did, day):
            continue
        groups = defaultdict(list)
        accepted = defaultdict(set)
        for aid in fleet.acceptances.get(did, ()):
            adv = fleet.advisories[aid]
            if adv["withdrawn_day"] is None and fleet.accepted_until(did, aid, day) is not None:
                accepted[package(adv)].add(aid)
        for aid, (_, deadline) in fleet.open[did].items():
            identity = package(fleet.advisories[aid])
            if aid not in accepted[identity]:
                groups[identity].append((aid, day > deadline))
        for identity, opened in groups.items():
            if identity not in choices:
                choices[identity] = Choices(fleet, identity)
            waived = frozenset(accepted[identity])
            result = choices[identity].choose(fleet.installed[did][identity], opened, waived)
            if result is not None:
                gain, count, target = result
                # Each release key has exactly one published spelling.
                slot = identity, target, did if identity[0] == "plain" else ""
                bundles[slot].append((gain * dep["criticality"], count, did, opened, waived))

    def priority(slot):
        group = bundles[slot]
        return -sum(m[0] for m in group), -sum(m[1] for m in group), slot

    ranked = sorted(bundles, key=priority)
    deployments = {}
    groups = components(fleet.requirements)
    blocked = set()
    funded = set()
    shared_packages = set()
    remaining = slots
    moves = []
    for identity, preferred, owner in ranked:
        if not remaining and identity not in shared_packages:
            continue
        catalogue = choices[identity]
        for _, _, did, opened, waived in bundles[identity, preferred, owner]:
            if did not in deployments:
                deployments[did] = Deployment(fleet, did)
            deployment = deployments[did]
            if identity in deployment.planned:
                continue
            # Reuse failed searches for identical installed dependency components.
            # Clear on every new slot decision so the budget and funding agree.
            signature = None
            if identity in groups:
                signature = (identity, waived, tuple((deployment.current.get(p), deployment.planned.get(p))
                                                     for p in groups[identity]))
                if signature in blocked:
                    continue
            current = fleet.installed[did][identity]
            for index in catalogue.alternatives(current, opened, waived, preferred):
                target = version(catalogue.names[index], identity[0])
                extra = deployment.solve(identity, target, funded, remaining)
                if not extra:
                    continue
                deployment.planned.update(extra)
                for dep, key in extra.items():
                    if (dep, key) not in funded:
                        blocked.clear()
                        remaining -= 1
                        if dep[0] != "plain":
                            funded.add((dep, key))
                            shared_packages.add(dep)
                    moves.append(dict(deployment_id=did, ecosystem=dep[0],
                                      package=dep[1], version=fleet.releases[dep][key]))
                break
            else:
                if signature is not None:
                    blocked.add(signature)
    # A skipped seed cannot become feasible later. Any extra targets newly
    # shared by another deployment cost at least the slots they now save.
    # Additional moves on this deployment were already available to solve().
    return moves
