"""Small exhaustive and seeded synthetic checks for the patch policy."""
from collections import defaultdict
from copy import deepcopy
from random import Random
from time import perf_counter
import unittest

from contract import ECOSYSTEMS, package, version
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
    return fleet


def loss(fleet, did, name, text, day):
    score, ids = 0, set()
    for aid, adv in fleet.by_package[name].items():
        if not applies(adv, text):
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


def baseline(fleet, day, slots):
    """Section 14, applied to the same synthetic reports as our policy."""
    choices = []
    for did, dep in fleet.deployments.items():
        if not fleet.eligible(did, day):
            continue
        for aid, (_, deadline) in fleet.open[did].items():
            adv = fleet.advisories[aid]
            identity = package(adv)
            cost = adv["severity"] * dep["criticality"] * (5 if day > deadline else 1)
            if adv["exploited_day"] is not None:
                cost *= 10
            choices.append((-cost, did, aid, identity))
    chosen, used = {}, set()
    for _, did, aid, identity in sorted(choices):
        if (did, identity) in chosen:
            continue
        eco, name = identity
        current = version(fleet.installed[did][identity], eco)
        for key, target in sorted(fleet.releases[identity].items()):
            slot = (identity, key, did if eco == "plain" else None)
            if len(used) >= slots and slot not in used:
                continue
            if (key > current and key not in fleet.yanked[identity]
                    and not applies(fleet.advisories[aid], target)):
                chosen[did, identity] = dict(deployment_id=did, ecosystem=eco, package=name, version=target)
                used.add(slot)
                break
    return list(chosen.values())


def audit(fleet, moves, day, slots):
    used = set()
    picked = set()
    for move in moves:
        did, identity = move["deployment_id"], package(move)
        eco, _ = identity
        assert fleet.eligible(did, day)
        assert (did, identity) not in picked
        picked.add((did, identity))
        key = version(move["version"], eco)
        assert key > version(fleet.installed[did][identity], eco)
        assert key not in fleet.yanked[identity]
        assert fleet.releases[identity][key] == move["version"]
        used.add((identity, key, did if eco == "plain" else None))
    assert len(used) <= slots
    if len(used) < slots:
        for did, dep in fleet.deployments.items():
            if not fleet.eligible(did, day):
                continue
            for aid in fleet.open[did]:
                adv = fleet.advisories[aid]
                identity = package(adv)
                if (did, identity) in picked:
                    continue
                current = version(fleet.installed[did][identity], identity[0])
                for key, target in fleet.releases[identity].items():
                    if key > current and key not in fleet.yanked[identity]:
                        assert applies(adv, target), (did, aid, target)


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
            inventory = fleet.installed[did] | replacements
            fleet.scan(did, dict(day=day, packages=[
                dict(ecosystem=eco, package=name, version=v)
                for (eco, name), v in inventory.items()]))
        fleet.day = day
        fleet.cached_summary = None
        total += fleet.summary()["risk"]
    return total


class Policy(unittest.TestCase):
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
        for seeds in [range(10), range(2200, 2210)]:
            fixtures = [make_fleet(Random(seed)) for seed in seeds]
            reference = sum(quarter(fleet, baseline) for fleet in fixtures)
            proposed = sum(quarter(fleet, upgrades) for fleet in fixtures)
            self.assertLess(proposed, reference)


if __name__ == "__main__":
    for seeds in [range(10), range(2200, 2210)]:
        fixtures = [make_fleet(Random(seed)) for seed in seeds]
        for policy in (baseline, upgrades):
            timings = []
            loss_total = sum(quarter(fleet, policy, timings) for fleet in fixtures)
            print(seeds, policy.__name__, "loss", loss_total, "audited plans", len(timings),
                  "max ms", round(max(timings) * 1000, 3))
