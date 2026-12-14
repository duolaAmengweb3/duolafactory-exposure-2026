"""Alternate releases must not cause repeated exploration of the same chain."""
from time import perf_counter

from test_service import HttpCase, RESET, SCAN, advisory, package


class Chains(HttpCase):
    def chain(self, length, reverse=False):
        dep = dict(deployment_id="d1", team_id="red", criticality=5, windows=list(range(7)))
        self.post("/_test/reset", dict(RESET, deployments=[dep]), None, 204)
        inventory = []
        for i in range(length):
            name = f"s{i}"
            inventory.append(package(name=name))
            # In reverse mode each old client pins the previous package.
            requires = []
            if reverse and i:
                requires.append(dict(package=f"s{i-1}", range=dict(introduced=None, fixed="2.0.0")))
            self.post("/releases", dict(package(name=name), day=0, requires=requires), "feed", 201)
            if i == length - 1:
                break
            requires = [] if reverse else [
                dict(package=f"s{i+1}", range=dict(introduced="2.0.0", fixed=None))]
            for j in range(4):
                body = dict(package(f"2.{j}.0", name), day=0, requires=requires)
                self.post("/releases", body, "feed", 201)
        self.post("/advisories", dict(advisory("ADV-s0", severity=95),
                                      package="s0", likelihood=800), "feed", 201)
        self.post(SCAN, dict(day=0, packages=inventory), "scanner")

    def timed_plan(self, day, slots):
        start = perf_counter()
        plan = self.post("/plans", dict(day=day, slots=slots), "ops", 201)["plan"]
        elapsed = perf_counter() - start
        self.assertLess(elapsed, 1.0, (slots, elapsed))
        self.assertEqual((plan["day"], plan["slots"]), (day, slots))
        return plan["upgrades"], elapsed

    def test_ten_package_dead_end(self):
        self.chain(10)
        self.assertEqual(self.timed_plan(1, 10)[0], [])

    def test_installed_yank_can_still_support_a_chain(self):
        self.chain(12)
        # A lower alternative for the penultimate package can keep the
        # installed terminal. It remains usable after a yank.
        self.post("/yanks", dict(package(name="s11"), day=0), "feed")
        requirement = dict(package="s11", range=dict(introduced="1.0.0", fixed="2.0.0"))
        self.post("/releases", dict(package("2.0.1", "s10"), day=0, requires=[requirement]),
                  "feed", 201)
        moves, _ = self.timed_plan(1, 11)
        self.assertEqual(len(moves), 11)
        chosen = {m["package"]: m["version"] for m in moves}
        self.assertEqual(chosen["s10"], "2.0.1")
        self.assertNotIn("s11", chosen)

    def test_long_chains(self):
        for length, reverse in [(12, False), (30, False), (30, True)]:
            with self.subTest(length=length, reverse=reverse):
                self.chain(length, reverse)
                self.assertEqual(self.timed_plan(1, length)[0], [])
                terminal = dict(package("2.0.0", f"s{length-1}"), day=1)
                self.post("/releases", terminal, "feed", 201)
                self.assertEqual(self.timed_plan(2, length-1)[0], [])
                moves, _ = self.timed_plan(3, length)
                self.assertCountEqual([m["package"] for m in moves], [f"s{i}" for i in range(length)])
                self.assertTrue(all(m["version"].startswith("2.") for m in moves))
                self.post("/yanks", dict(terminal, day=3), "feed")
                self.assertEqual(self.timed_plan(4, length)[0], [])
