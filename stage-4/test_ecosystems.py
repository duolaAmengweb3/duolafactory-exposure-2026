"""Stage 2 version, inventory, scheduling and cross-stage regression tests."""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import unittest

from contract import Refusal, version
from test_service import HttpCase, RESET, SCAN, advisory


class Versions(unittest.TestCase):
    def test_order(self):
        for eco, texts in {
            "plain": ["0.0.0", "1.9.9", "1.10.0", "999999999.0.0"],
            "wren": ["1.0.0--", "1.0.0-A", "1.0.0-a", "1.0.0-a.2", "1.0.0-a.10",
                     "1.0.0-rc", "1.0.0-0", "1.0.0-1", "1.0.0", "1.0.1-dev"],
            "heron": ["0.dev1", "0a1", "0b1", "0rc1", "0rc2", "0rc10", "0", "0.post1",
                      "0.post2", "0.0.0.0.1.dev0", "99", "1!0", "2!0.dev0"],
            "crane": ["1~~", "1~", "1~rc1", "1-~", "1", "1-2", "1-10", "1-A", "1-a",
                      "1A", "1a~", "1a", "1a1", "1aa", "1.", "1.2", "1.10", "1+", "1:0"],
        }.items():
            for lo, hi in zip(texts, texts[1:]):
                self.assertLess(version(lo, eco), version(hi, eco), (eco, lo, hi))

    def test_equivalence(self):
        for eco, texts in [
            ("heron", ["1.2rc3", "0!1.2.0rc3", "1.2.0.0.0rc3"]),
            ("wren", ["1.2.3-a", "1.2.3-a+007", "1.2.3-a+a.1234567890"]),
            ("crane", ["0:001.02-000", "1.2", "01.2-0"]),
            ("crane", ["1a", "1a0", "01a00-0"]),
            ("crane", ["1-1b", "1-01b00"]),
        ]:
            self.assertEqual(len({version(text, eco) for text in texts}), 1)
        version("0.0.0+" + "a"*58, "wren")
        version("000000001-000000001", "crane")

    def test_invalid(self):
        cases = {
            "plain": ["1.2", "00.1.1", "1.0.0+build"],
            "wren": ["0.0.0+" + "a"*59, "0.0.0-", "0.0.0+", "0.0.0-a.", "0.0.0-.x",
                     "0.0.0-a..b", "0.0.0-1.02", "0.0.0-1000000000", "0.0.0+_",
                     "0.0.0+a+b", "01.2.3", "1.0.0+meta..data"],
            "heron": ["1.2.3.4.5.6", "0a01", "1.dev1.post2", "1!0!", "00!0", "1.dev",
                      "1.post01", "1.rc0", "1a1b1", "1.1.01", "1.0+2", "1.2rc"],
            "crane": ["01:1", "1000000000:1", "a1", "1-2-3", "1-", "1_2", "1.1234567890",
                      "1-0000000000", "2:~rc1", ":1", "1:2:3", "1!1"],
        }
        for eco, texts in cases.items():
            for text in texts + [None, [], {}, True, 0, "0.0.0\n", "１.0.0", ""]:
                with self.subTest(eco=eco, text=text), self.assertRaises(Refusal):
                    version(text, eco)


def pair(eco, text):
    return dict(ecosystem=eco, package="p", version=text)


def freeze(did, first, last, day=0):
    return {"deployment_id": did, "day": day, "from": first, "until": last}


class EcosystemApi(HttpCase):
    def install(self, eco, start, target, scan, bound):
        for text in [start, target]:
            self.post("/releases", dict(pair(eco, text), day=0), "feed", 201)
        spec = dict(advisory(eco, fixed=bound), ecosystem=eco)
        spec["ranges"][0]["introduced"] = scan
        published = self.post("/advisories", spec, "feed", 201)["advisory"]
        self.assertEqual(published["ranges"], spec["ranges"])
        self.assertEqual(published["ecosystem"], eco)
        return pair(eco, scan)

    def test_identity_filter_and_spelling(self):
        items = [self.install(*args) for args in [
            ("wren", "1.0.0+x", "2.0.0+release", "1.0.0+scan", "2.0.0"),
            ("heron", "1.0", "2.0", "1", "0!2"),
            ("crane", "1", "2-00", "01-0", "02"),
            ("plain", "1.0.0", "2.0.0", "1.0.0", "2.0.0")]]
        for item in items:
            self.post("/releases", dict(item, day=0), "feed", 409, "already_released")
        for did in ["d1", "d2", "d10"]:
            result = self.post(f"/deployments/{did}/scans", dict(day=0, packages=items), "scanner")
            self.assertEqual(result["deployment"]["packages"], sorted(items, key=lambda x:x["ecosystem"]))
        self.assertEqual(self.get("/summary")["open_exposures"], 12)
        for item in items:
            eco = item["ecosystem"]
            path = "/exposures?ecosystem=" + eco
            records = self.get(path + "&limit=1", "red")
            self.assertTrue(records["has_more"])
            self.assertEqual(records["exposures"][0]["version"], item["version"])
            self.assertEqual(records["exposures"][0]["ecosystem"], eco)
            rest = self.get(path + "&limit=1&after=d1/" + eco, "red")
            self.assertFalse(rest["has_more"])
            self.assertEqual(rest["exposures"][0]["deployment_id"], "d10")
            self.assertEqual(len(self.get(path + "&deployment_id=d2")["exposures"]), 1)
            self.get(path + "&deployment_id=d2", "red", 404, "not_found")
        for value in ["", "Wren", "invalid", "plain&ecosystem=heron"]:
            self.get("/exposures?ecosystem=" + value, "ops", 422, "validation_failed")
        plan = self.post("/plans", dict(day=0, slots=4), status=201)["plan"]["upgrades"]
        self.assertEqual(len(plan), 10)
        self.assertEqual({(m["ecosystem"], m["version"]) for m in plan},
                         {("wren","2.0.0+release"), ("crane","2-00"), ("heron","2.0"), ("plain","2.0.0")})
        self.assertEqual(self.get("/summary")["open_exposures"], 12)
        self.assertEqual(len(self.post("/plans", dict(day=1, slots=6), status=201)["plan"]["upgrades"]), 12)

    def test_reject_bad_bounds_versions_and_ecosystems(self):
        for eco, text in [(None,"1.0.0"), ([], "1.0.0"), ("", "1.0.0"), ("Wren","1.0.0"),
                          ("plain", "2"), ("heron", "2a01"), ("crane", "1-2-3"),
                          ("wren", "1.0.0+" + "x"*59)]:
            obj = pair(eco, text)
            for path in ["/releases", "/yanks"]:
                self.post(path, dict(obj, day=0), "feed", 422, "validation_failed")
            self.post(SCAN, dict(day=0, packages=[obj]), "scanner", 422, "validation_failed")
            self.post("/advisories", dict(advisory(fixed=text), ecosystem=eco),
                      "feed", 422, "validation_failed")
        for eco, lo, hi in [("heron", "1", "0!1.0"), ("crane", "1-00", "01"),
                            ("wren", "1.2.3+one", "1.2.3+two")]:
            body = dict(advisory(fixed=hi), ecosystem=eco)
            body["ranges"][0]["introduced"] = lo
            self.post("/advisories", body, "feed", 422, "validation_failed")
        self.post(SCAN, dict(day=0, packages=[pair("heron","1"), pair("heron","2")]),
                  "scanner", 422, "validation_failed")

    def test_yank_and_freeze_durability(self):
        item = self.install("heron", "1", "2.0", "1.0", "2")
        for did in ("d1", "d2", "d10"):
            self.post(f"/deployments/{did}/scans", dict(day=0, packages=[item]), "scanner")
        yank = dict(pair("heron","3.0"), day=0)
        self.post("/yanks", yank, "feed", 422, "validation_failed", None)
        self.post("/yanks", yank, "ops", 403, "forbidden")
        self.post("/yanks", yank, "feed", 409, "unknown_release", "refused")
        self.post("/releases", dict(yank, version="3"), "feed", 201)
        self.assertEqual(self.post("/yanks", yank, "feed", key="y"),
                         {"yank": dict(yank, version="3")})
        self.post("/yanks", dict(yank, version="0!3"), "feed", 409, "already_yanked")
        self.post(SCAN, dict(day=0, packages=[pair("heron","3.0.0")]), "scanner")
        self.post(SCAN, dict(day=0, packages=[item]), "scanner")
        for did, team in [("d1","red"), ("d2","blue")]:
            body = freeze(did, 0, 0)
            self.assertEqual(self.post("/freezes", body, team, 201, key="shared"), {"freeze":body})
        self.post("/freezes", freeze("d1", 0, 3), "ops", 201)
        self.post("/freezes", freeze("d1", 2, 7), "red", 201)
        self.post("/tokens", dict(team_id="red", token="next", day=0))
        self.post("/tokens", dict(role="feed", token="new-feed", day=0))
        plan = self.post("/plans", dict(day=0, slots=1), status=201)["plan"]
        self.assertEqual(plan["upgrades"], [dict(pair("heron","2.0"), deployment_id="d10")])
        archive = self.get("/_test/export")
        self.post("/_test/reset", RESET, None, 204)
        self.post("/_test/import", archive, None, 204)
        self.stop()
        self.start()
        self.post("/freezes", freeze("d1",0,0), "next", 201, key="shared")
        self.post("/freezes", freeze("d10",0,0), "next", 409, "idempotency_key_reuse", "shared")
        self.post("/yanks", yank, "new-feed", 409, "unknown_release", "refused")
        self.post("/yanks", yank, "new-feed", key="y")
        for day, eligible in [(1, ["d10","d2"]), (7, ["d10","d2"]), (8, ["d1","d10","d2"])]:
            moves = self.post("/plans", dict(day=day, slots=1), status=201)["plan"]["upgrades"]
            self.assertEqual(sorted(m["deployment_id"] for m in moves), eligible)
            self.assertTrue(all(m["version"] == "2.0" for m in moves))

    def test_freeze_validation_and_precedence(self):
        for body in [freeze("d1",0,1,1), freeze("d1",2,1), freeze("d1",1,True),
                     freeze("d1",0.0,1), freeze("d1",0,1.0), freeze("?",0,1),
                     dict(freeze("d1",0,1), extra=1), dict(day=0)]:
            self.post("/freezes", body, "red", 422, "validation_failed")
        self.post("/freezes", freeze("d2",0,1), "red", 404, "not_found")
        self.post("/freezes", freeze("no",0,1), "ops", 404, "not_found")
        self.post("/freezes", {}, "feed", 403, "forbidden")
        self.post("/freezes", freeze("d1",1,1), "ops", 422, "validation_failed", None)
        self.post("/freezes", freeze("d1",2,2,2), "ops", 201)
        self.post("/freezes", freeze("d1",1,1), "ops", 409, "stale_time")

    def test_concurrent_equivalent_releases_and_yanks(self):
        for path, success, conflict in [("/releases",201,"already_released"), ("/yanks",200,"already_yanked")]:
            with ThreadPoolExecutor(max_workers=20) as pool:
                results = list(pool.map(lambda i: self.request("POST", path, "feed", path+str(i),
                    dict(pair("wren","1.0.0+"+str(i)),day=0)), range(30)))
            self.assertEqual(sum(status==success for status,_ in results),1)
            self.assertEqual([body["error"]["code"] for status,body in results if status==409],
                             [conflict]*29)

    def test_real_legacy_archive(self):
        fixture = json.loads(Path(__file__).with_name("legacy.json").read_text())
        self.post("/_test/import", fixture["archive"], None, 204)
        for _ in range(2):
            for token, path, body, key, status, reply in fixture["requests"]:
                caller = "new" if token == "feed" else token
                self.assertEqual(self.request("POST", path, caller, key, body), (status, reply))
            self.assertEqual(self.get("/summary"), dict(day=8, open_exposures=1, exploited_open=1,
                                                         overdue=1, risk=18000))
            self.assertEqual(self.get("/advisories/A")["advisory"]["ecosystem"], "plain")
            self.assertEqual(self.get("/exposures")["exposures"][0]["fix_by"], 7)
            self.assertEqual(self.get("/deployments/d1")["deployment"]["packages"], [pair("plain","1.0.0")])
            archive = self.get("/_test/export")
            self.post("/_test/reset", RESET, None, 204)
            self.post("/_test/import", archive, None, 204)
            self.stop()
            self.start()
        self.post("/tokens", dict(role="feed", day=8, token="feed"), "ops", 409, "token_taken")
        self.post("/yanks", dict(package="p",version="2.0.0",day=8), "new")
        self.assertEqual(self.post("/plans", dict(day=8,slots=1), status=201)["plan"]["upgrades"], [])
