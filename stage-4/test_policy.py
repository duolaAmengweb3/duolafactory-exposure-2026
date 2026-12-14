"""Small exhaustive and seeded synthetic checks for the patch policy."""
from collections import defaultdict
from copy import deepcopy
from itertools import product
from random import Random
from time import perf_counter
import unittest

from contract import ECOSYSTEMS, package, version
from dependencies import Deployment
from fleet import Fleet, applies
from policy import upgrades


def make_fleet(rng, mixed=True):
    """Use the same name across all four ecosystems on every deployment."""
    fleet = Fleet(dict(teams=[dict(team_id="team", token="t")], feed_token="f",
                       ops_token="o", scanner_token="s", deployments=[
                           dict(team_id="team", deployment_id=str(i),
                                windows=rng.sample(range(7), rng.randint(1, 7)),
                                criticality=rng.randint(1, 5))
                           for i in range(8)]))
    for p, eco in enumerate(ECOSYSTEMS if mixed else ["plain"] * 3):
        name = "lib" if mixed else f"lib{p}"
        identity = eco, name
        for i in range(12):
            text = f"1.{i}.0" + {"plain": "", "wren": "+test", "heron": ".0", "crane": "-0"}[eco]
            fleet.releases[identity][version(text, eco)] = text
        fleet.yanked[identity].add(version("1.10.0", eco))
        for j in range(8):
            ranges = []
            for _ in range(rng.randint(1, 3)):
                lo, hi = sorted(rng.sample(range(13), 2))
                ranges.append(dict(introduced=f"1.{lo}.0" if lo else None,
                                   fixed=f"1.{hi}.0" if hi < 12 else None))
            aid = f"{p}.{j}"
            fleet.publish(dict(advisory_id=aid, day=0, ecosystem=eco, package=name, severity=rng.choice(
                [0, 10, 40, 70, 90, 100]), likelihood=0, ranges=ranges))
            if rng.randrange(4) == 0:
                fleet.advisories[aid]["exploited_day"] = 0
    for did in fleet.deployments:
        fleet.scan(did, dict(day=0, packages=[
            dict(ecosystem=eco, package=name, version=f"1.{rng.randrange(10)}.0")
            for eco, name in fleet.releases]))
        if rng.randrange(3) == 0:
            fleet.freezes[did].append((0, rng.randrange(7)))
    if mixed:
        # Upgrading a library past the old client's upper bound also needs
        # a compatible client. Some new clients require an upgraded library.
        for eco in ECOSYSTEMS:
            app, lib = (eco, "client"), (eco, "lib")
            for v, lo, hi in [("1.0.0", None, "1.10.0"), ("2.0.0", "1.6.0", None)]:
                key = version(v, eco)
                fleet.releases[app][key] = v
                fleet.requirements[app, key] = {lib: dict(introduced=lo, fixed=hi)}
            fleet.requirements[lib, version("1.11.0", eco)] = {
                app: dict(introduced="2.0.0", fixed=None)}
        for did, dep in fleet.deployments.items():
            clients = [dict(ecosystem=eco, package="client", version="1.0.0") for eco in ECOSYSTEMS]
            fleet.scan(did, dict(day=0, packages=dep["packages"] + clients))
    for did in fleet.deployments:
        for aid in sorted(fleet.open[did]):
            if rng.randrange(6) == 0:
                fleet.change("acceptances", None, dict(deployment_id=did, advisory_id=aid,
                                                       day=0, until=rng.randrange(45)))
    return fleet


def loss(fleet, did, name, text, day):
    score, ids = 0, set()
    for aid, adv in fleet.by_package[name].items():
        if not applies(adv, text) or fleet.accepted_until(did, aid, day) is not None:
            continue
        ids.add(aid)
        cost = adv["severity"] * fleet.deployments[did]["criticality"]
        if adv["exploited_day"] is not None:
            cost *= 10
        if aid in fleet.open[did] and day > fleet.open[did][aid][1]:
            cost *= 5
        score += cost
    return score, ids


def enumerate_moves(fleet, day):
    moves = {}
    for did, dep in fleet.deployments.items():
        if not fleet.eligible(did, day):
            continue
        for name, old in fleet.installed[did].items():
            before, opened = loss(fleet, did, name, old, day)
            for key, target in fleet.releases[name].items():
                if key in fleet.yanked[name] or key <= version(old, name[0]):
                    continue
                after, remaining = loss(fleet, did, name, target, day)
                if opened - remaining:
                    moves[did, name, target] = before - after
    return moves


def slot(did, identity, key):
    return identity, key, did if identity[0] == "plain" else None


def legal(fleet, did, chosen):
    """Check all final edges directly, independently of the production solver."""
    final = {p: version(v, p[0]) for p, v in fleet.installed[did].items()} | chosen
    for p, key in final.items():
        for dep, bounds in fleet.requirements.get((p, key), {}).items():
            if p not in chosen and dep not in chosen:
                continue
            lo, hi = bounds["introduced"], bounds["fixed"]
            if dep not in final or (lo and final[dep] < version(lo, p[0])):
                return False
            if hi and final[dep] >= version(hi, p[0]):
                return False
    return True


def extensions(fleet, did, chosen, used, slots, eco):
    """Exhaustive oracle for small fixtures. Dependencies never cross ecosystems."""
    names, domains = [], []
    for p, text in fleet.installed[did].items():
        if p[0] != eco or p in chosen:
            continue
        names.append(p)
        domains.append([None] + [key for key in sorted(fleet.releases[p])
                                 if key > version(text, eco) and key not in fleet.yanked[p]
                                 and (len(used) < slots or slot(did, p, key) in used)])
    for keys in product(*domains):
        extra = {p: k for p, k in zip(names, keys) if k is not None}
        if not extra:
            continue
        cost = sum(slot(did, p, k) not in used for p, k in extra.items())
        if len(used) + cost <= slots and legal(fleet, did, chosen | extra):
            yield extra


def baseline(fleet, day, slots):
    """Repeated oldest-legal walks, then a minimum-cardinality simultaneous move."""
    choices = []
    for did, dep in fleet.deployments.items():
        if not fleet.eligible(did, day):
            continue
        for aid, (_, deadline) in fleet.open[did].items():
            if fleet.accepted_until(did, aid, day) is not None:
                continue
            adv = fleet.advisories[aid]
            cost = adv["severity"] * dep["criticality"] * (5 if day > deadline else 1)
            if adv["exploited_day"] is not None:
                cost *= 10
            choices.append((-cost, did, aid, package(adv)))
    choices.sort()
    chosen, used = defaultdict(dict), set()

    def add(did, extra):
        chosen[did].update(extra)
        used.update(slot(did, p, k) for p, k in extra.items())

    while True:
        changed = False
        for _, did, aid, p in choices:
            if p in chosen[did]:
                continue
            current = version(fleet.installed[did][p], p[0])
            for k, target in sorted(fleet.releases[p].items()):
                if len(used) >= slots and slot(did, p, k) not in used:
                    continue
                if k <= current or k in fleet.yanked[p] or applies(fleet.advisories[aid], target):
                    continue
                if legal(fleet, did, chosen[did] | {p: k}):
                    add(did, {p: k})
                    changed = True
                    break
        if changed:
            continue
        options = {}
        for _, did, aid, p in choices:
            if p in chosen[did]:
                continue
            if (did, p[0]) not in options:
                options[did, p[0]] = list(extensions(fleet, did, chosen[did], used, slots, p[0]))
            possible = [extra for extra in options[did, p[0]] if p in extra and
                        not applies(fleet.advisories[aid], fleet.releases[p][extra[p]])]
            if possible:
                add(did, min(possible, key=len))
                break
        else:
            break
    return [dict(deployment_id=did, ecosystem=p[0], package=p[1], version=fleet.releases[p][key])
            for did, changes in chosen.items() for p, key in changes.items()]


def audit(fleet, moves, day, slots):
    used = set()
    picked = defaultdict(dict)
    for move in moves:
        did, identity = move["deployment_id"], package(move)
        eco, _ = identity
        assert fleet.eligible(did, day)
        assert identity not in picked[did]
        key = version(move["version"], eco)
        picked[did][identity] = key
        assert key > version(fleet.installed[did][identity], eco)
        assert key not in fleet.yanked[identity]
        assert fleet.releases[identity][key] == move["version"]
        used.add(slot(did, identity, key))
    assert len(used) <= slots
    for did, changes in picked.items():
        assert legal(fleet, did, changes)
    if len(used) < slots:
        for did in fleet.deployments:
            if not fleet.eligible(did, day):
                continue
            for eco in {fleet.advisories[a]["ecosystem"] for a in fleet.open[did]}:
                for extra in extensions(fleet, did, picked[did], used, slots, eco):
                    for aid in fleet.open[did]:
                        if fleet.accepted_until(did, aid, day) is not None:
                            continue
                        adv = fleet.advisories[aid]
                        p = package(adv)
                        if p in extra:
                            assert applies(adv, fleet.releases[p][extra[p]]), (did, aid, extra)


def quarter(initial, choose, timings=None):
    fleet = deepcopy(initial)
    total = 0
    for day in range(90):
        updates = defaultdict(dict)
        start = perf_counter()
        moves = choose(fleet, day, 2)
        if timings is not None:
            timings.append(perf_counter() - start)
        audit(fleet, moves, day, 2)
        for move in moves:
            updates[move["deployment_id"]][package(move)] = move["version"]
        for did, replacements in updates.items():
            # Failure depends on deployment and day only, independent of policy.
            if (int(did) * 7 + day * 11) % 17 < 3:
                continue
            inventory = fleet.installed[did] | replacements
            fleet.scan(did, dict(day=day, packages=[
                dict(ecosystem=eco, package=name, version=v)
                for (eco, name), v in inventory.items()]))
        fleet.day = day
        fleet.cached_summary = None
        total += fleet.summary()["risk"]
    return total


class Policy(unittest.TestCase):
    def test_solver_against_enumeration(self):
        for seed in range(80):
            rng = Random(seed)
            fleet = Fleet(dict(teams=[dict(team_id="t",token="reader")], feed_token="f",
                               ops_token="o",scanner_token="s",deployments=[
                                   dict(team_id="t",deployment_id="d",criticality=1,windows=[0])]))
            names = [("heron", f"p{i}") for i in range(5)]
            for name in names:
                for v in ("1","2","3"):
                    key = version(v,"heron")
                    fleet.releases[name][key] = v
                    if v != "1" and rng.random() < 0.1:
                        fleet.yanked[name].add(key)
                    for dep in names + [("heron","absent")]:
                        if name != dep and rng.random() < 0.22:
                            lo, hi = rng.choice([(None,"2"),("2",None),("2","3"),("3",None)])
                            fleet.requirements.setdefault((name,key),{})[dep] = dict(introduced=lo,fixed=hi)
            fleet.scan("d",dict(day=0,packages=[dict(ecosystem=p[0],package=p[1],version="1")
                                                for p in names]))
            solver = Deployment(fleet, "d")
            funded = {(p,k) for p in names for k in solver.targets(p) if rng.random() < 0.2}
            used = {slot("d",p,k) for p,k in funded}
            if seed % 2:
                prior = list(extensions(fleet, "d", {}, used, len(used)+2, "heron"))
                if prior:
                    solver.planned.update(rng.choice(prior))
            for budget in (0,1,2,4):
                possible = list(extensions(fleet, "d", solver.planned, used, len(used)+budget, "heron"))
                for p in names:
                    for k in solver.targets(p):
                        result = solver.solve(p, k, funded, budget)
                        expected = [extra for extra in possible if extra.get(p) == k]
                        if expected:
                            self.assertIn(result, expected, (seed, p, k, budget))
                        else:
                            self.assertIsNone(result, (seed, p, k, budget))

    def test_exact_gain_and_completeness(self):
        for seed in range(40):
            rng = Random(seed)
            fleet = make_fleet(rng, mixed=False)
            day = rng.randrange(181)
            candidates = enumerate_moves(fleet, day)
            best = {}
            for (did, name, _), gain in candidates.items():
                pair = did, name
                best[pair] = max(gain, best.get(pair, gain))
            for slots in [0, 1, 5, 1000]:
                moves = upgrades(fleet, day, slots)
                keys = [(m["deployment_id"], package(m), m["version"]) for m in moves]
                self.assertEqual(len(keys), len({k[:2] for k in keys}))
                self.assertEqual([candidates[k] for k in keys],
                                 sorted(best.values(), reverse=True)[:slots])
                self.assertTrue(all(candidates[k] == best[k[:2]] for k in keys))

    def test_synthetic_quarters(self):
        for seeds in [range(10), range(4400, 4410)]:
            fixtures = [make_fleet(Random(seed)) for seed in seeds]
            reference = sum(quarter(fleet, baseline) for fleet in fixtures)
            proposed = sum(quarter(fleet, upgrades) for fleet in fixtures)
            self.assertLess(proposed, reference)


if __name__ == "__main__":
    for seeds in [range(10), range(4400, 4410)]:
        fixtures = [make_fleet(Random(seed)) for seed in seeds]
        for policy in (baseline, upgrades):
            timings = []
            loss_total = sum(quarter(fleet, policy, timings) for fleet in fixtures)
            print(seeds, policy.__name__, "loss", loss_total, "audited plans", len(timings),
                  "max ms", round(max(timings) * 1000, 3))
