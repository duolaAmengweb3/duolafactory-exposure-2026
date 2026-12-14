"""Historical API and simultaneous upgrade behavior over real HTTP."""
import json
from pathlib import Path

from test_service import HttpCase, RESET, SCAN, CHANGE, advisory


def edge(name, low=None, high=None):
    return {"package": name, "range": {"introduced": low, "fixed": high}}


def item(name, version="1", eco="heron"):
    return {"ecosystem": eco, "package": name, "version": version}


class Dependencies(HttpCase):
    def release(self, name, version="1", *requires, eco="heron", day=0):
        record = dict(item(name, version, eco), day=day, requires=list(requires))
        self.assertEqual(self.post("/releases", record, "feed", 201), {"release": record})

    def scan(self, *items, day=0, did="d1"):
        return self.post(f"/deployments/{did}/scans", dict(packages=list(items), day=day), "scanner")

    def advisory(self, name, aid="A", eco="heron", day=0, fixed="2"):
        body = dict(advisory(aid, day=day, fixed=fixed), ecosystem=eco, package=name)
        self.post("/advisories", body, "feed", 201)

    def plan(self, day, slots):
        return self.post("/plans", dict(day=day, slots=slots), "ops", 201)["plan"]["upgrades"]

    def test_requirements_schema(self):
        for bad in [None, 1, {}, "a", [None], [edge("app")], [edge("a"), edge("a")],
                    [edge(str(n)) for n in range(11)], [edge("A")], [edge("a", "1.00")],
                    [edge("a", "2", "1")], [edge("a", "1", "0!1.0")],
                    [{"package":"a"}], [{"range":None}], [dict(edge("a"), ecosystem="heron")],
                    [dict(edge("a"), range={"fixed":"1"})],
                    [dict(edge("a"), range=dict(introduced=None, fixed="1", extra=1))]]:
            self.post("/releases", dict(item("app"), day=0, requires=bad),
                      "feed", 422, "validation_failed")
        self.release("app", "1", *(edge(str(n)) for n in range(10)))
        self.post("/yanks", dict(item("app"), day=0, requires=[]), "feed", 422, "validation_failed")
        self.scan(item("app"))
        self.advisory("app")
        self.assertEqual(self.get("/exposures")["exposures"][0]["via"], ["app"])

    def test_via_roots_cycles_and_ecosystems(self):
        self.release("api", "1", edge("middle", "9"), edge("lib"))
        self.release("worker", "1", edge("middle"))
        self.release("middle", "1", edge("lib"))
        self.release("lib", "1", edge("middle"))
        self.release("lib", "1.0.0+w", eco="wren")
        self.advisory("lib")
        self.advisory("api", "B")
        self.advisory("lib", "C", "wren", fixed="2.0.0")
        cycle = [item("middle"), item("lib", "0!1.0")]
        self.scan(*cycle, item("api"), item("worker"), item("lib","1.0.0","wren"))
        self.scan(*cycle, day=1)
        self.scan(*cycle, item("worker"), day=3)
        self.assertEqual(self.get("/exposures")["exposures"][0]["via"], ["worker"])
        self.assertEqual(self.get("/exposures?as_of=2")["exposures"][0]["via"], [])
        rows = self.get("/exposures?as_of=0")["exposures"]
        self.assertEqual([x["via"] for x in rows], [["api","worker"], ["api"], ["lib"]])
        self.assertEqual(rows[0]["version"], "0!1.0")
        self.assertEqual(rows[-1]["ecosystem"], "wren")
        self.assertEqual(self.get("/exposures")["exposures"][0]["opened_day"], 0)

    def test_two_and_three_slot_client_upgrade(self):
        self.release("api", "1", edge("libz", None, "1.1"))
        self.release("worker", "1", edge("libz", None, "1.1"))
        self.release("libz")
        self.release("api", "2", edge("libz", "1.1"))
        self.release("worker", "2", edge("libz", "1.1", "2"))
        self.release("libz", "1.1.0")
        self.release("libz", "2.0")
        self.advisory("libz", fixed="1.1")
        self.scan(item("libz"), item("api"), item("worker"))
        self.assertEqual(self.plan(0, 2), [])
        self.stop()
        self.start()
        self.assertCountEqual(self.plan(1, 3), [dict(item(p, v), deployment_id="d1")
                              for p, v in [("api","2"),("worker","2"),("libz","1.1.0")]])
        self.assertEqual(self.get("/exposures")["exposures"][0]["version"], "1")

    def test_cycle_and_shared_support_after_budget(self):
        for name in ("app", "lib", "other"):
            self.release(name)
        self.release("app", "2", edge("lib", "2"))
        self.release("lib", "2", edge("app", "2"))
        self.release("lib", "3", edge("missing"))
        self.release("other", "2", edge("lib", "2"))
        self.advisory("app")
        self.advisory("other", "B")
        self.scan(item("app"), item("lib"))
        self.scan(item("app"), item("lib"), item("other"), did="d2")
        self.assertEqual(self.plan(0, 1), [])
        result = self.plan(1, 3)
        self.assertCountEqual([(m["deployment_id"],m["package"],m["version"]) for m in result],
                             [("d1","app","2"), ("d1","lib","2"), ("d2","app","2"),
                              ("d2","lib","2"), ("d2","other","2")])

    def test_missing_and_unrelated_violations(self):
        self.release("broken", "1", edge("missing"))
        self.release("blocked")
        self.release("blocked", "2", edge("missing"))
        self.release("good")
        self.release("good", "2")
        self.release("good", "3", edge("missing"))
        self.advisory("blocked")
        self.advisory("good","B")
        self.scan(item("broken"), item("good"), item("blocked"))
        self.assertEqual(self.plan(0, 10), [dict(item("good","2"), deployment_id="d1")])
        self.post("/yanks",dict(item("good","2"),day=0),"feed")
        self.assertEqual(self.plan(1, 10), [])

    def test_same_day_lifetimes_and_history(self):
        self.release("lib")
        self.release("lib", "2")
        self.release("app", "1", edge("lib"))
        self.scan(item("lib"), item("app"), day=1)
        self.advisory("lib", day=2)
        self.advisory("app", "B", day=2)
        self.scan(item("lib","0!1.0"), item("app"), day=3)
        self.post(CHANGE, dict(day=4,criticality=3,windows=[1,4]))
        self.post(CHANGE, dict(day=4,criticality=4))
        self.post("/advisories/A/exploited", dict(day=5), "feed", key="flag")
        self.scan(item("lib", "2"), day=11)
        self.scan(item("lib"), day=11)
        self.post("/plans", dict(day=30,slots=0), status=201)
        self.post("/advisories/A/exploited", dict(day=5), "feed", key="flag")
        self.post("/advisories/A/exploited", dict(day=99), "feed",409,"already_exploited")
        archive = self.get("/_test/export")
        for _ in range(2):
            self.assertEqual(self.get("/summary")["day"], 30)
            self.assertIsNone(self.get("/deployments/d1?as_of=0","red")["deployment"]["last_scan_day"])
            self.assertEqual(self.get("/summary?as_of=1")["open_exposures"],0)
            dep = self.get("/deployments/d1?as_of=3")["deployment"]
            self.assertEqual((dep["criticality"], dep["windows"], dep["last_scan_day"]), (2,[0,1],3))
            self.assertEqual(dep["packages"][1]["version"], "0!1.0")
            self.assertEqual(self.get("/deployments/d1?as_of=8")["deployment"]["windows"], [1,4])
            for day, count, overdue, flagged, risk in [(2,2,0,0,360), (4,2,0,0,720),
                    (5,2,0,1,3960), (9,2,0,1,3960), (10,2,2,1,19800),
                    (11,1,0,1,3600), (18,1,0,1,3600), (19,1,1,1,18000)]:
                self.assertEqual(self.get(f"/summary?as_of={day}"),dict(day=day,open_exposures=count,
                                 overdue=overdue,exploited_open=flagged,risk=risk))
            path = "/exposures?as_of=4&deployment_id=d1&limit=1&ecosystem=heron"
            page = self.get(path, "red")
            self.assertTrue(page["has_more"])
            self.assertEqual(page["exposures"][0], dict(item("lib","0!1.0"),deployment_id="d1",
                             advisory_id="A",via=["app"],accepted_until=None,opened_day=2,fix_by=9,overdue=False,exploited=False))
            self.assertEqual(self.get(path+"&after=d1/A","red")["exposures"][0]["advisory_id"], "B")
            self.assertEqual(self.get("/exposures?as_of=11")["exposures"][0]["opened_day"],11)
            self.assertEqual(self.get("/_test/export"), archive)
            self.post("/_test/reset",RESET,None,204)
            self.post("/_test/import",archive,None,204)
            self.stop()
            self.start()

    def test_as_of_precedence(self):
        for path in ["/summary", "/exposures", "/deployments/d1"]:
            for bad in ["","-1","1","1.0","0x0","true","%200","0&as_of=0"]:
                self.get(path+"?as_of="+bad,"ops",422,"validation_failed")
        self.get("/deployments/d2?as_of=no","red",404,"not_found")
        self.get("/summary?as_of=bad","red",403,"forbidden")
        self.get("/exposures?deployment_id=d2&as_of=bad","red",404,"not_found")
        self.get("/summary?as_of=-1",None,401,"unauthenticated")

    def test_stage_two_import_floor_and_exact_replay(self):
        fixture = json.loads(Path(__file__).with_name("legacy2.json").read_text())
        self.post("/_test/import", fixture["archive"], None, 204)
        self.post("/plans",dict(day=15,slots=0),status=201)
        for _ in range(2):
            for token, path, body, key, status, reply in fixture["requests"]:
                caller = "new" if token == "feed" else token
                self.assertEqual(self.request("POST",path,caller,key,body), (status,reply))
            for path in ["/summary","/deployments/d1","/exposures"]:
                self.get(path+"?as_of=7","ops",422,"validation_failed")
                self.get(path+"?as_of=8")
                self.get(path+"?as_of=14")
            self.assertEqual(self.get("/summary?as_of=8")["risk"],18000)
            self.assertEqual(self.get("/exposures?as_of=8")["exposures"][0]["via"],["p"])
            self.post("/yanks",dict(item("p","2"),day=15),"new",409,"already_yanked")
            archive = self.get("/_test/export")
            self.post("/_test/import",dict(archive,sha256="bad"),None,422,"validation_failed")
            self.assertEqual(self.get("/_test/export"),archive)
            self.post("/_test/reset",RESET,None,204)
            self.get("/summary?as_of=0")
            self.post("/_test/import",archive,None,204)
            self.stop()
            self.start()
