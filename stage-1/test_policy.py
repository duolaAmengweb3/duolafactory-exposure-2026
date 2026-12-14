"""Small exhaustive and seeded synthetic checks for the patch policy."""
from collections import defaultdict
from copy import deepcopy
from random import Random
import unittest

from contract import version
from fleet import Fleet, applies
from policy import upgrades


def make_fleet(rng, packages=3):
    fleet = Fleet(dict(teams=[dict(team_id="team", token="t")], feed_token="f",
                       ops_token="o", scanner_token="s", deployments=[
                           dict(team_id="team", deployment_id=str(i),
                                windows=rng.sample(range(7), rng.randint(1, 7)),
                                criticality=rng.randint(1, 5))
                           for i in range(8)]))
    for p in range(packages):
        name = f"lib{p}"
        for i in range(12):
            fleet.releases[name][f"1.{i}.0"] = 0
        for j in range(8):
            ranges = []
            for _ in range(rng.randint(1, 3)):
                lo, hi = sorted(rng.sample(range(13), 2))
                ranges.append(dict(introduced=f"1.{lo}.0" if lo else None,
                                   fixed=f"1.{hi}.0" if hi < 12 else None))
            aid = f"{p}.{j}"
            fleet.publish(dict(advisory_id=aid, day=0, package=name, severity=rng.choice(
                [0, 10, 40, 70, 90, 100]), likelihood=0, ranges=ranges))
            if rng.randrange(4) == 0:
                fleet.advisories[aid]["exploited_day"] = 0
    for did in fleet.deployments:
        fleet.scan(did, dict(day=0, packages=[
            dict(package=name, version=f"1.{rng.randrange(10)}.0") for name in fleet.releases]))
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
        if day % 7 not in dep["windows"]:
            continue
        for name, old in fleet.installed[did].items():
            before, opened = loss(fleet, did, name, old, day)
            for target in fleet.releases[name]:
                if version(target) <= version(old):
                    continue
                after, remaining = loss(fleet, did, name, target, day)
                if opened - remaining:
                    moves[did, name, target] = before - after
    return moves


def baseline(fleet, day, slots):
    """Section 14, applied to the same synthetic reports as our policy."""
    choices = []
    for did, dep in fleet.deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        for aid, (_, deadline) in fleet.open[did].items():
            adv = fleet.advisories[aid]
            name = adv["package"]
            current = version(fleet.installed[did][name])
            cost = adv["severity"] * dep["criticality"] * (5 if day > deadline else 1)
            if adv["exploited_day"] is not None:
                cost *= 10
            for target in sorted(fleet.releases[name], key=version):
                if version(target) > current and not applies(adv, target):
                    choices.append((-cost, did, aid, name, target))
                    break
    chosen = {}
    for _, did, _, name, target in sorted(choices):
        if len(chosen) == slots:
            break
        chosen.setdefault((did, name), dict(deployment_id=did, package=name, version=target))
    return list(chosen.values())


def quarter(initial, choose):
    fleet = deepcopy(initial)
    total = 0
    for day in range(90):
        updates = defaultdict(dict)
        for move in choose(fleet, day, 2):
            updates[move["deployment_id"]][move["package"]] = move["version"]
        for did, replacements in updates.items():
            inventory = fleet.installed[did] | replacements
            fleet.scan(did, dict(day=day, packages=[dict(package=k, version=v)
                                                    for k, v in inventory.items()]))
        fleet.day = day
        fleet.cached_summary = None
        total += fleet.summary()["risk"]
    return total


class Policy(unittest.TestCase):
    def test_exact_gain_and_completeness(self):
        for seed in range(40):
            rng = Random(seed)
            fleet = make_fleet(rng)
            day = rng.randrange(181)
            candidates = enumerate_moves(fleet, day)
            best = {}
            for (did, name, _), gain in candidates.items():
                pair = did, name
                best[pair] = max(gain, best.get(pair, gain))
            for slots in [0, 1, 5, 1000]:
                moves = upgrades(fleet, day, slots)
                keys = [(m["deployment_id"], m["package"], m["version"]) for m in moves]
                self.assertEqual(len(keys), len({k[:2] for k in keys}))
                self.assertEqual([candidates[k] for k in keys],
                                 sorted(best.values(), reverse=True)[:slots])
                self.assertTrue(all(candidates[k] == best[k[:2]] for k in keys))

    def test_synthetic_quarters(self):
        for seeds in [range(10), range(1000, 1010)]:
            fixtures = [make_fleet(Random(seed)) for seed in seeds]
            reference = sum(quarter(fleet, baseline) for fleet in fixtures)
            proposed = sum(quarter(fleet, upgrades) for fleet in fixtures)
            self.assertLess(proposed, reference)


if __name__ == "__main__":
    for seeds in [range(10), range(1000, 1010)]:
        fixtures = [make_fleet(Random(seed)) for seed in seeds]
        print(seeds, "baseline", sum(quarter(f, baseline) for f in fixtures),
              "candidate", sum(quarter(f, upgrades) for f in fixtures))
