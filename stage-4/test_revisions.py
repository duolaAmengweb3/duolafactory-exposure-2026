"""End-to-end tests for effective dates, observation cutoffs and accepted risk."""
from pathlib import Path
import json

from test_service import HttpCase, RESET, CHANGE, SCAN, FLAG, advisory, package

AMEND = "/advisories/A/amendments"
WITHDRAW = "/advisories/A/withdrawal"
ACCEPT = "/acceptances"


def acceptance(day, until, did="d1", aid="A"):
    return dict(day=day, until=until, advisory_id=aid, deployment_id=did)


class Revisions(HttpCase):
    def seed(self):
        self.release("1.0.0", "1.1.0", "2.0.0")
        self.scan(0, "1.0.0")
        record = self.post("/advisories", advisory(day=1), "feed", 201)["advisory"]
        self.assertIsNone(record["amended_day"])
        self.assertIsNone(record["withdrawn_day"])

    def scan(self, day, value):
        return self.post(SCAN, dict(day=day, packages=[package(value)] if value else []),
                         "scanner")["deployment"]

    def rows(self, day, known=None):
        suffix = "" if known is None else f"&known={known}"
        return self.get(f"/exposures?as_of={day}{suffix}", getattr(self, "reader", "red"))["exposures"]

    def test_strict_writes_and_queries(self):
        self.seed()
        for path, body in [(WITHDRAW, dict(day=1)), (AMEND, dict(day=1, severity=0)),
                           (FLAG, dict(day=1, since=1)), (ACCEPT, acceptance(1,1))]:
            role = "red" if path == ACCEPT else "feed"
            self.post(path, body, None, 401, "unauthenticated")
            self.post(path, body, "scanner", 403, "forbidden")
            self.post(path, body, role, 422, "validation_failed", None)
            self.post(path, dict(body, extra=0), role, 422, "validation_failed")
            if path != ACCEPT:
                self.post(path.replace("/A/", "/X/"), {}, role, 404, "not_found")
        for extra in [{}, dict(ranges=[]), dict(severity=True), dict(severity=101),
                      dict(ranges=[dict(fixed="1.0.0", introduced="1.0.0")]),
                      dict(ranges=[dict(fixed="1", introduced=None)]),
                      dict(ranges=advisory()["ranges"]*11)]:
            self.post(AMEND, dict(extra, day=1), "feed", 422, "validation_failed")
        self.post("/advisories", dict(advisory("H", day=1), ecosystem="heron"), "feed", 201)
        for fixed, status in [("2",200), ("0!1.0",422), ("1.0.0+x",422)]:
            interval = dict(introduced="1", fixed=fixed)
            self.post("/advisories/H/amendments", dict(day=1, ranges=[interval]), "feed", status)
        for since in [None, -1, 3, 1.0, False, "1"]:
            self.post(FLAG, dict(day=2, since=since), "feed", 422, "validation_failed")
        self.post(FLAG, dict(day=2, since=0), "feed", 409, "before_publication")
        for until in [None, 0, False, 2.0, "1"]:
            self.post(ACCEPT, acceptance(1, until), "red", 422, "validation_failed")
        for did in ["d2", "missing"]:
            self.post(ACCEPT, acceptance(1,1,did), "red", 404, "not_found")
        self.post(ACCEPT, acceptance(1,1,"d2"), "ops", 409, "not_exposed")
        self.post(ACCEPT, acceptance(1,1,aid="X"), "red", 409, "not_exposed")
        for path in ["/summary", "/exposures"]:
            for args in ["known=1","as_of=0&known=2","as_of=1&known=0","as_of=0&known=",
                         "as_of=0&known=-1","as_of=0&known=0.0","as_of=0&known=0&known=0"]:
                self.get(path+"?"+args, "ops", 422, "validation_failed")
        self.get("/deployments/d1?as_of=0&known=0", "ops", 422, "validation_failed")
        self.assertEqual(self.get("/summary")["day"], 1)

    def test_revision_and_retroactive_flag(self):
        self.seed()
        self.scan(4, "1.1.0")
        self.post(AMEND, dict(day=9, severity=30), "feed")
        self.post(AMEND, dict(day=11, severity=100), "feed")
        self.assertEqual(self.get("/summary?as_of=8")["risk"],180)
        self.post(FLAG, dict(day=15, since=8), "feed")
        self.assertEqual(self.get("/summary?as_of=8")["risk"],1800)
        self.assertEqual(self.get("/summary?as_of=8&known=14")["risk"],180)
        for day, deadline, risk in [(7,8,180),(8,8,1800),(9,181,600),(11,8,10000)]:
            row, = self.rows(day,15)
            self.assertEqual((row["opened_day"], row["fix_by"], row["overdue"]), (1,deadline,day>deadline))
            self.assertEqual(self.get(f"/summary?as_of={day}")["risk"],risk)
        self.post(AMEND, dict(day=15, ranges=advisory(fixed="1.1.0")["ranges"]), "feed")
        self.assertEqual(self.rows(15), [])
        revised = self.post(AMEND, dict(day=15, ranges=advisory()["ranges"]), "feed")["advisory"]
        self.assertEqual((revised["severity"],revised["amended_day"]), (100,15))
        self.assertEqual(self.rows(15)[0]["opened_day"], 15)
        self.assertEqual(self.post(WITHDRAW, dict(day=16), "feed")["advisory"]["withdrawn_day"],16)
        for path, body in [(FLAG,{}),(WITHDRAW,{}),(AMEND,dict(severity=10))]:
            self.post(path, dict(body,day=17), "feed", 409, "withdrawn")
        self.assertEqual((len(self.rows(15)),len(self.rows(16))), (1,0))
        self.scan(17, "1.0.0")
        self.assertEqual(self.rows(17), [])

    def test_late_scans_correct_only_their_interval(self):
        self.seed()
        self.scan(7,"1.1.0")
        self.post(CHANGE, dict(day=9,criticality=4))
        self.post(AMEND, dict(day=12,severity=40), "feed")
        self.post(CHANGE, dict(day=16,windows=[0]))
        self.post(SCAN,dict(day=1,packages=[]),"scanner",409,"stale_time")
        response = self.scan(2,None)
        self.assertEqual((response["last_scan_day"],response["packages"][0]["version"]), (7,"1.1.0"))
        self.assertEqual(self.rows(6), [])
        self.assertEqual(self.rows(6,15)[0]["version"],"1.0.0")
        self.assertEqual(self.rows(8,15)[0]["opened_day"],1)
        self.assertEqual(self.rows(8,16)[0]["opened_day"],7)
        self.assertEqual(self.rows(16)[0]["fix_by"],97)
        self.post(FLAG,dict(day=17,since=3),"feed")
        self.scan(5,"1.0.0")
        self.assertEqual(self.rows(6,16), [])
        self.assertTrue(self.rows(6,17)[0]["exploited"])
        self.assertEqual(self.rows(17)[0]["opened_day"],5)
        self.assertEqual(self.get("/summary?as_of=13")["risk"],1600)
        self.assertEqual(self.get("/summary?as_of=13&known=16")["risk"],160)
        self.assertEqual(self.get("/deployments/d1?as_of=3")["deployment"]["packages"],[])
        self.assertEqual(self.get("/deployments/d1?as_of=9")["deployment"]["windows"],[0,1])
        self.assertEqual(self.get("/summary")["day"],17)
        self.assertEqual(self.get("/deployments/d1")["deployment"]["windows"],[0])

    def test_late_replay_includes_same_day_moments_and_graph(self):
        self.seed()
        client = dict(package(name="app"), day=1, requires=[
            dict(package="p",range=dict(introduced="2.0.0",fixed=None))])
        self.post("/releases", client, "feed", 201)
        self.scan(2,None)
        self.post(AMEND,dict(day=5,ranges=advisory(fixed="1.0.0")["ranges"]),"feed")
        self.post(AMEND,dict(day=5,ranges=advisory()["ranges"]),"feed")
        self.scan(6,None)
        self.scan(6,"1.1.0")
        self.post(CHANGE,dict(day=10,criticality=3))
        self.post(SCAN,dict(day=3,packages=[package(name="app"),package()]),"scanner")
        self.assertEqual(self.rows(4,9),[])
        for day, start, via in [(4,3,["app"]),(5,5,["app"]),(6,6,["p"])]:
            row, = self.rows(day)
            self.assertEqual((row["opened_day"],row["via"]), (start,via))
        self.scan(3,None)
        self.assertEqual(self.rows(5),[])
        self.assertEqual(self.rows(6)[0]["opened_day"],6)

    def test_acceptance_reopening_expiration_and_failure(self):
        self.seed()
        self.post(FLAG,dict(day=1),"feed")
        for day, until in [(8,8),(9,14),(10,11),(12,15)]:
            response = self.post(ACCEPT,acceptance(day,until),"red",201)
            self.assertEqual(response,{"acceptance":{"from":day,"until":until,
                                                    "deployment_id":"d1","advisory_id":"A"}})
        self.scan(12, None)
        self.scan(12, "1.1.0")
        self.assertEqual(self.rows(12)[0]["opened_day"],12)
        for day in [14,15]:
            plan = self.post("/plans",dict(day=day,slots=1),status=201)
            self.assertEqual(plan["plan"]["upgrades"],[])
        for day, until in [(7,None),(8,8),(9,14),(10,14),(12,15),(15,15)]:
            row, = self.rows(day,day)
            self.assertEqual(row["accepted_until"],until)
            self.assertFalse(row["overdue"])
            self.assertEqual(self.get(f"/summary?as_of={day}"),dict(day=day,open_exposures=1,
                             exploited_open=1,overdue=0,risk=0 if until else 1800))
        for day in [21,22]:
            plan = self.post("/plans",dict(day=day,slots=1),status=201)
            self.assertEqual([x["version"] for x in plan["plan"]["upgrades"]],["2.0.0"])
            self.assertEqual(self.get("/summary")["risk"],9000)
        self.scan(22,"2.0.0")
        self.assertEqual(self.get("/summary")["risk"],0)

    def test_partial_execution_and_one_day_acceptance(self):
        self.seed()
        for value in ("1.0.0", "2.0.0"):
            self.post("/releases", dict(package(value,"q"),day=1), "feed", 201)
        self.post("/advisories", dict(advisory("Q",day=1,severity=40),package="q"), "feed", 201)
        self.post(SCAN,dict(day=1,packages=[package(),package(name="q")]),"scanner")
        self.post(AMEND,dict(day=1,severity=10),"feed")
        plan = dict(day=1,slots=1)
        first = self.post("/plans",plan,status=201,key="first")
        self.assertEqual([x["package"] for x in first["plan"]["upgrades"]],["q"])
        self.post(AMEND,dict(day=7,severity=100),"feed")
        self.post(ACCEPT,acceptance(7,7),"red",201)
        self.assertEqual(self.get("/summary")["risk"],80)
        self.assertEqual(self.post("/plans",dict(day=7,slots=2),status=201)["plan"]["upgrades"],
                         first["plan"]["upgrades"])
        moves = self.post("/plans",dict(day=8,slots=2),status=201)["plan"]["upgrades"]
        self.assertEqual([x["package"] for x in moves],["p","q"])
        self.post(SCAN,dict(day=8,packages=[package(),package("2.0.0","q")]),"scanner")
        moves = self.post("/plans",dict(day=14,slots=2),status=201)["plan"]["upgrades"]
        self.assertEqual([x["package"] for x in moves],["p"])
        self.assertEqual(self.post("/plans",plan,status=201,key="first"),first)
        self.assertEqual(self.get("/summary")["risk"],1000)

    def test_replay_rotation_and_recovery(self):
        self.seed()
        writes = []

        def remember(path, body, caller, expected):
            key = "key-" + str(len(writes))
            result = self.request("POST",path,caller,key,body)
            self.assertEqual(result[0],expected,result)
            writes.append((path,body,caller,key,result))

        remember(ACCEPT,acceptance(1,8,aid="absent"),"red",409)
        remember(ACCEPT,acceptance(1,8),"red",201)
        remember(AMEND,dict(day=2,severity=60),"feed",200)
        remember(FLAG,dict(day=5,since=2),"feed",200)
        remember("/plans",dict(day=7,slots=1),"ops",201)
        remember(SCAN,dict(day=3,packages=[]),"scanner",200)
        remember(WITHDRAW,dict(day=8),"feed",200)
        remember(WITHDRAW,dict(day=8),"feed",409)
        remember(AMEND,dict(day=8,severity=100),"feed",409)
        remember(FLAG,dict(day=8,since=8),"feed",409)
        self.post("/tokens",dict(day=10,role="feed",token="f2"))
        self.post("/tokens",dict(day=10,team_id="red",token="r2"))
        self.reader = "r2"
        self.post(AMEND,dict(day=10,severity=0),"f2",409,"idempotency_key_reuse","key-2")
        for _ in range(2):
            archive = self.get("/_test/export")
            for path, body, caller, key, result in writes:
                token = {"red":"r2","feed":"f2"}.get(caller,caller)
                self.assertEqual(self.request("POST",path,token,key,body),result)
            self.assertEqual(self.rows(3),[])
            self.assertTrue(self.rows(3,6)[0]["exploited"])
            self.assertFalse(self.rows(3,4)[0]["exploited"])
            self.assertEqual(self.rows(3,4)[0]["accepted_until"],8)
            self.post("/_test/import",dict(archive,sha256="0"*64),None,422)
            self.assertEqual(self.get("/_test/export"),archive)
            self.post("/_test/reset",RESET,None,204)
            self.post("/_test/import",archive,None,204)
            self.stop()
            self.start()

    def test_stage_three_import_distinct_floors(self):
        fixture = json.loads(Path(__file__).with_name("legacy3.json").read_text())
        self.post("/_test/import",fixture["archive"],None,204)
        self.post(CHANGE,dict(day=19,windows=[0,1]))
        for _ in range(2):
            for token,path,body,key,status,reply in fixture["requests"]:
                self.assertEqual(self.request("POST",path,token,key,body),(status,reply))
            self.get("/summary?as_of=7","ops",422,"validation_failed")
            self.assertEqual(self.get("/summary?as_of=8")["risk"],18000)
            self.assertEqual(self.rows(11,18)[0]["via"],["app"])
            self.assertIsNone(self.rows(11)[0]["accepted_until"])
            adv = self.get("/advisories/B")["advisory"]
            self.assertIsNone(adv["amended_day"])
            self.assertIsNone(adv["withdrawn_day"])
            for path in ["/summary","/exposures"]:
                self.get(path+"?as_of=8&known=17","ops",422,"validation_failed")
                self.get(path+"?as_of=8&known=18")
            self.post(SCAN,dict(day=17,packages=[]),"scanner",409,"stale_time")
            self.scan(18,None)
            self.assertEqual(len(self.rows(18,18)),2)
            self.assertEqual(self.rows(18),[])
            archive = self.get("/_test/export")
            self.post("/_test/import",archive,None,204)
            self.stop()
            self.start()
        self.post("/_test/reset",RESET,None,204)
        self.scan(0,None)
        self.assertEqual(self.rows(0,0),[])
