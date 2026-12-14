"""Exercise the actual HTTP service and process lifecycle without third-party packages."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from http.client import HTTPConnection
from itertools import count
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from contract import encode

RESET = {
    "teams": [{"team_id": t, "token": t} for t in ["red", "blue"]],
    "deployments": [
        {"deployment_id": d, "team_id": team, "criticality": 2, "windows": [0, 1]}
        for d, team in [("d2", "blue"), ("d10", "red"), ("d1", "red")]
    ],
    "feed_token": "feed", "ops_token": "ops", "scanner_token": "scanner"
}
SCAN = "/deployments/d1/scans"
CHANGE = "/deployments/d1/changes"
FLAG = "/advisories/A/exploited"


def package(text="1.0.0", name="p"):
    return {"package": name, "version": text}


def advisory(aid="A", day=0, severity=90, fixed="2.0.0"):
    return dict(advisory_id=aid, day=day, severity=severity, likelihood=0, package="p",
                ranges=[dict(introduced=None, fixed=fixed)])


class HttpCase(unittest.TestCase):
    @classmethod
    def start(cls):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            cls.port = sock.getsockname()[1]
        cls.process = subprocess.Popen(
            [sys.executable, "-B", "server.py"], cwd=Path(__file__).parent,
            env=dict(os.environ, PORT=str(cls.port), STATE_FILE=cls.tmp.name + "/fleet.sqlite3"))
        for _ in range(500):
            try:
                if cls.request("GET", "/health") == (200, {"status": "ok"}):
                    return
            except OSError:
                time.sleep(0.01)
            if cls.process.poll() is not None:
                break
        raise AssertionError("Server did not start")

    @classmethod
    def stop(cls):
        cls.process.kill()
        cls.process.wait(timeout=5)

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.start()
        cls.addClassCleanup(cls.stop)

    @classmethod
    def request(cls, method, path, token=None, key=None, body=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        raw = body if isinstance(body, bytes) else encode(body) if body is not None else None
        connection = HTTPConnection("127.0.0.1", cls.port, timeout=3)
        try:
            connection.request(method, path, raw, headers)
            reply = connection.getresponse()
            data = reply.read()
            return reply.status, json.loads(data) if data else None
        finally:
            connection.close()

    def setUp(self):
        self.keys = count()
        self.assertEqual(self.request("POST", "/_test/reset", body=RESET), (204, None))

    def check(self, response, status, code):
        actual, body = response
        self.assertEqual(actual, status, body)
        if code:
            self.assertEqual(set(body), {"error"})
            self.assertEqual(body["error"]["code"], code)
            self.assertIsInstance(body["error"]["message"], str)
        return body

    def get(self, path, role="ops", status=200, code=None):
        return self.check(self.request("GET", path, role), status, code)

    def post(self, path, body, role="ops", status=200, code=None, key="auto"):
        if key == "auto":
            key = str(next(self.keys))
        return self.check(self.request("POST", path, role, key, body), status, code)

    def release(self, *versions, day=0):
        for text in versions:
            body = dict(package(text), day=day)
            self.assertEqual(self.post("/releases", body, "feed", 201), {"release": dict(body, ecosystem="plain", requires=[])})


class Api(HttpCase):
    def test_reset_atomicity(self):
        self.release("1.0.0", day=2)
        original = self.get("/_test/export", None)
        for field, value in [("ops_token", ""), ("scanner_token", "red"), ("feed_token", 1),
                             ("teams", RESET["teams"] * 2), ("teams", []), ("extra", None),
                             ("deployments", RESET["deployments"] * 2)]:
            self.post("/_test/reset", dict(RESET, **{field: value}), None, 422, "validation_failed")
        for field, value in [("windows", [0, 0]), ("windows", []), ("windows", [True]),
                             ("windows", [7]), ("criticality", 0), ("criticality", 6),
                             ("team_id", []), ("deployment_id", "x/y"), ("other", None)]:
            body = deepcopy(RESET)
            body["deployments"][0][field] = value
            self.post("/_test/reset", body, None, 422, "validation_failed")
        self.assertEqual(original, self.get("/_test/export", None))
        self.post("/_test/reset", RESET, None, 204)
        self.assertEqual(self.get("/summary")["day"], 0)
        self.post("/releases", dict(package(), day=0), "feed", 201, key="0")

    def test_authorization_and_precedence(self):
        for invalid in [None, "bad"]:
            self.post("/deployments/absent/scans", b"{", invalid, 401, "unauthenticated")
        self.post("/deployments/absent/scans", b"{", "ops", 403, "forbidden")
        self.post("/deployments/absent/scans", b"{", "scanner", 404, "not_found", None)
        self.post(SCAN, b"{", "scanner", 422, "validation_failed")
        self.get("/deployments/d2", "red", 404, "not_found")
        self.get("/deployments/d1", "blue", 404, "not_found")
        self.get("/advisories/absent", "red", 403, "forbidden")
        self.get("/advisories/absent", "ops", 404, "not_found")
        self.get("/summary", "scanner", 403, "forbidden")
        self.get("/exposures", "feed", 403, "forbidden")
        self.assertEqual(self.get("/deployments/d1", "red")["deployment"],
                         dict(RESET["deployments"][2], last_scan_day=None, packages=[]))
        for path, body, role in [(CHANGE, {"day": 0, "criticality": 1}, "ops"),
                                 (SCAN, {"day": 0, "packages": []}, "scanner"),
                                 ("/plans", {"day": 0, "slots": 1}, "ops"),
                                 ("/tokens", {"day": 0, "team_id": "red", "token": "r"}, "ops"),
                                 ("/releases", dict(package(), day=0), "feed"),
                                 ("/advisories", advisory(), "feed")]:
            for key in [None, "", "k" * 201]:
                self.post(path, body, role, 422, "validation_failed", key)
        self.post("/advisories", advisory(), "feed", 201, key="k" * 200)
        self.post(FLAG, {"day": 0}, "feed", 422, "validation_failed", None)

    def test_versions_and_schema(self):
        for text in ["1", "1.2", "1.2.3.4", "0.00.0", "01.2.0", "+1.2.3", "１.0.0",
                     "1.2.3\n", "1000000000.1.0", "1.0.-1", "1.2.3-rc", [], None]:
            self.post("/releases", dict(package(text), day=1), "feed", 422, "validation_failed")
        for name in ["-p", "P", "p.q", "a" * 65, "a\n", ""]:
            self.post("/releases", dict(package(name=name), day=1), "feed", 422, "validation_failed")
        for value in [None, False, 2.0, -1, "1"]:
            self.post("/releases", dict(package(), day=value), "feed", 422, "validation_failed")
        for field, value in [
            ("severity", True), ("severity", 101), ("severity", -1), ("likelihood", 1001),
            ("likelihood", -1), ("advisory_id", "a/b"), ("advisory_id", "a" * 65),
            ("ranges", []), ("ranges", advisory()["ranges"] * 11), ("ranges", [{}]),
            ("ranges", [dict(introduced=None, fixed=None, extra=True)]),
            ("ranges", [dict(introduced="1.10.0", fixed="1.9.0")]),
            ("ranges", [dict(introduced="1.0.0", fixed="1.0.0")]),
            ("ranges", [dict(introduced="0.0.0", fixed="01.0.0")]), ("other", "x")
        ]:
            self.post("/advisories", dict(advisory(), **{field: value}), "feed", 422,
                      "validation_failed")
        for body in [b"null", b"{", b'{"day":1,"day":2,"slots":0}', b"[]",
                     b'{"day":NaN,"slots":1}', b"\xff"]:
            self.post("/plans", body, "ops", 422, "validation_failed")
        for value in [-1, 1001, "2", 1.0, True]:
            self.post("/plans", dict(day=0, slots=value), "ops", 422, "validation_failed")
        for body in [dict(day=0), dict(day=0, windows=None), dict(day=0, windows=[-1]),
                     dict(day=0, criticality=1.5), dict(day=0, team_id="blue")]:
            self.post(CHANGE, body, "ops", 422, "validation_failed")
        self.release("0.0.0", "999999999.999999999.999999999")
        self.post("/advisories", dict(advisory("A.:_-", severity=100), likelihood=1000,
                                      ranges=advisory()["ranges"] * 10), "feed", 201)
        self.assertEqual(self.get("/summary")["day"], 0)

    def test_lifetimes_and_summary(self):
        self.release("1.9.0", "1.10.0", "2.0.0")
        self.post(SCAN, dict(day=1, packages=[package("1.9.0")]), "scanner")
        for i, severity in enumerate([0, 39, 40, 69, 70, 89, 90, 100]):
            spec = advisory(str(i), 2, severity)
            spec["ranges"][0]["introduced"] = "1.9.0"
            spec["ranges"] *= 2
            result = self.post("/advisories", spec, "feed", 201)
            self.assertEqual(self.get("/advisories/" + str(i)), result)
            self.assertIsNone(result["advisory"]["exploited_day"])
            self.assertEqual(result["advisory"]["published_day"], 2)
        self.post("/advisories", spec, "feed", 409, "already_exists")
        self.post(SCAN, dict(day=5, packages=[package("1.10.0")]), "scanner")
        self.post("/advisories/6/exploited", {"day": 9}, "feed")
        self.post("/advisories/6/exploited", {"day": 99}, "feed", 409, "already_exploited")
        self.assertEqual(self.get("/advisories/6")["advisory"]["exploited_day"], 9)
        self.assertEqual(self.get("/summary")["overdue"], 0)
        self.post(CHANGE, dict(day=10, criticality=5, windows=[3]))
        items = self.get("/exposures")["exposures"]
        self.assertEqual([x["fix_by"] for x in items], [182, 182, 92, 92, 32, 32, 9, 9])
        self.assertTrue(all(x["opened_day"] == 2 and x["version"] == "1.10.0" for x in items))
        self.assertEqual(self.get("/summary"), dict(day=10, open_exposures=8, overdue=2,
                         exploited_open=1, risk=5 * (39 + 40 + 69 + 70 + 89 + 5 * (900 + 100))))
        self.post(SCAN, dict(day=11, packages=[package("2.0.0")]), "scanner")
        self.assertEqual(self.get("/summary")["open_exposures"], 0)
        self.post(SCAN, dict(day=11, packages=[package("1.9.0")]), "scanner")
        self.assertEqual(self.get("/exposures")["exposures"][-1]["fix_by"], 18)
        self.post(SCAN, dict(day=12, packages=[]), "scanner")
        self.assertEqual(self.get("/exposures")["exposures"], [])

    def test_pagination_and_ordering(self):
        for i in range(52):
            self.post("/advisories", advisory("a" + str(i)), "feed", 201)
        self.release("1.0.0")
        self.post("/releases", dict(package(name="a"), day=0), "feed", 201)
        for did in ["d1", "d10", "d2"]:
            dep = self.post("/deployments/" + did + "/scans",
                            dict(day=0, packages=[package(), package(name="a")]), "scanner")
            self.assertEqual(dep["deployment"]["packages"], [dict(package(name=n), ecosystem="plain") for n in ("a", "p")])
        first = self.get("/exposures", "red")
        self.assertEqual(len(first["exposures"]), 100)
        self.assertTrue(first["has_more"])
        last = first["exposures"][-1]
        tail = self.get("/exposures?after=d10%2F" + last["advisory_id"], "red")
        self.assertEqual(len(tail["exposures"]), 4)
        self.assertFalse(tail["has_more"])
        self.assertEqual(len(self.get("/exposures?limit=500")["exposures"]), 156)
        self.assertEqual(self.get("/exposures?deployment_id=d1&limit=1&after=d1/a1")
                         ["exposures"][0]["advisory_id"], "a10")
        for query in ["limit=0", "limit=501", "limit=1.0", "limit=", "limit=1&limit=2",
                      "after=x", "after=/y", "after=x/y/z", "after=x/%20", "after=x/"]:
            self.get("/exposures?" + query, "ops", 422, "validation_failed")
        for did in ["d2", "missing"]:
            self.get("/exposures?deployment_id=" + did, "red", 404, "not_found")

    def test_plans_and_scans(self):
        self.post("/advisories", advisory(), "feed", 201)
        self.release("1.0.0", "1.1.0", "2.0.0")
        for packages in [[package(), package("1.1.0")], [dict(package(), other=1)], [None]]:
            self.post(SCAN, dict(day=0, packages=packages), "scanner", 422, "validation_failed")
        self.post(SCAN, dict(day=0, packages=[package()]), "scanner")
        self.post(SCAN, dict(day=3, packages=[package("2.0.0"), package(name="unknown")]),
                  "scanner", 409, "unknown_release")
        self.post("/plans", dict(day=0, slots=0), "ops", 201)
        self.post("/plans", dict(day=0, slots=1), "ops", 409, "already_planned")
        self.post(CHANGE, dict(day=1, windows=[2]))
        self.assertEqual(self.post("/plans", dict(day=1, slots=1), "ops", 201)
                         ["plan"]["upgrades"], [])
        plan = self.post("/plans", dict(day=2, slots=1000), "ops", 201)
        self.assertEqual(plan["plan"]["upgrades"], [dict(package("2.0.0"), ecosystem="plain", deployment_id="d1")])
        self.assertEqual(self.get("/deployments/d1")["deployment"]["packages"], [dict(package(), ecosystem="plain")])
        self.assertEqual(self.get("/summary")["open_exposures"], 1)

    def test_tokens(self):
        for extra in [dict(team_id="red", role="feed"), dict(role="ops"), dict(role="team"),
                      dict(role=[]), {}, dict(team_id="bad/team")]:
            self.post("/tokens", dict(token="new", day=0, **extra), "ops", 422, "validation_failed")
        self.post("/tokens", dict(day=0, team_id="missing", token="new"), "ops", 404, "not_found")
        for old in ["feed", "scanner", "red"]:
            target = {"role": old} if old != "red" else {"team_id": old}
            result = self.post("/tokens", dict(target, day=2, token=old + "2"))
            self.assertEqual(result, {"token": dict(target, day=2)})
            self.get("/summary", old, 401, "unauthenticated")
            for taken in [old, old + "2", "ops", "blue"]:
                self.post("/tokens", dict(target, day=99, token=taken), "ops", 409, "token_taken")
        self.get("/deployments/d1", "red2")
        self.get("/deployments/d2", "red2", 404, "not_found")
        self.post("/releases", dict(package(), day=2), "feed2", 201)
        self.post(SCAN, dict(packages=[package()], day=2), "scanner2")

    def test_failure_replay_and_order(self):
        body = dict(packages=[package()], day=1)
        failed = self.post(SCAN, body, "scanner", 409, "unknown_release", "shared")
        self.post(FLAG, dict(day=1), "feed", 404, "not_found", "missing")
        self.post("/advisories", advisory(day=1), "feed", 201)
        self.post(FLAG, dict(day=1), "feed", 404, "not_found", "missing")
        self.post("/releases", dict(package(), day=1), "feed", 201, key="shared")
        self.post("/releases", dict(package(), day=99), "feed", 409, "already_released")
        self.assertEqual(self.get("/summary")["day"], 1)
        self.post(SCAN, body, "scanner", key="scan")
        self.post("/tokens", dict(role="scanner", token="replacement", day=2), key="shared")
        self.assertEqual(self.post(SCAN, body, "replacement", 409, "unknown_release", "shared"), failed)
        self.post(SCAN, dict(body, day=0), "replacement", 409, "idempotency_key_reuse", "scan")
        self.post("/deployments/d2/scans", body, "replacement", 409, "idempotency_key_reuse", "scan")
        self.post(SCAN, dict(body, day=False), "replacement", 422, "validation_failed", "scan")
        self.post(CHANGE, dict(day=15, criticality=3))
        self.post(SCAN, dict(body, day=0), "replacement", 409, "stale_time", "stale")
        self.post(SCAN, body, "replacement", 409, "idempotency_key_reuse", "stale")
        self.post("/releases", dict(package(), day=1), "feed", 409, "stale_time")
        self.post("/plans", dict(day=10**30, slots=0), "ops", 201)
        self.assertEqual(self.get("/summary")["day"], 10**30)

    def test_restart_and_transfer(self):
        self.release("1.0.0", "2.0.0")
        original = self.post("/advisories", advisory(), "feed", 201, key="publish")
        scan = dict(day=0, packages=[package()])
        before = self.post(SCAN, scan, "scanner", key="start")
        self.post(CHANGE, dict(day=0, criticality=5, windows=[0]))
        self.post(FLAG, dict(day=1), "feed")
        self.post("/tokens", dict(day=1, role="feed", token="fresh"))
        failed = self.post("/releases", dict(package(), day=3), "fresh", 409, "already_released", "dup")
        plan = self.post("/plans", dict(day=14, slots=1), status=201, key="plan")
        self.stop()
        self.start()
        self.assertEqual(self.get("/summary"), dict(day=14, open_exposures=1, overdue=1,
                                                    exploited_open=1, risk=22500))
        self.assertEqual(self.post("/plans", dict(day=14, slots=1), status=201, key="plan"), plan)
        archive = self.get("/_test/export", None)
        for bad in [{}, None, [], dict(archive, extra=1), dict(archive, data="!!"),
                    dict(archive, sha256="0" * 64), dict(archive, data=archive["data"][:-8])]:
            self.post("/_test/import", bad, None, 422, "validation_failed")
            self.assertEqual(self.get("/_test/export", None), archive)
        self.post("/_test/reset", RESET, None, 204)
        self.post("/_test/import", archive, None, 204)
        self.stop()
        self.start()
        self.assertEqual(self.get("/_test/export", None), archive)
        self.post("/plans", dict(day=14, slots=0), "ops", 409, "already_planned")
        self.post("/tokens", dict(day=15, role="scanner", token="feed"), "ops", 409, "token_taken")
        self.post("/advisories", advisory(), "feed", 401, "unauthenticated", "publish")
        self.assertEqual(self.post("/advisories", advisory(), "fresh", 201, key="publish"), original)
        self.assertEqual(self.post("/releases", dict(package(), day=3), "fresh",
                                   409, "already_released", "dup"), failed)
        self.assertEqual(self.post(SCAN, b'{"packages":[{"version":"1.0.0","package":"p"}],"day":0}',
                                   "scanner", key="start"), before)
        self.assertEqual(self.get("/exposures")["exposures"][0]["fix_by"], 7)
        self.assertEqual(self.get("/summary")["risk"], 22500)
        self.post(SCAN, dict(day=15, packages=[package("2.0.0")]), "scanner")
        self.assertEqual(self.get("/summary")["risk"], 0)

    def test_concurrent_writes(self):
        with ThreadPoolExecutor(max_workers=50) as pool:
            same = list(pool.map(lambda i: self.request("POST", "/releases", "feed", "once",
                                                        dict(package(), day=0)), range(50)))
            self.assertEqual(same, [(201, {"release": dict(package(), day=0, ecosystem="plain", requires=[])})] * 50)
            results = list(pool.map(lambda i: self.request("POST", "/plans", "ops", str(i),
                                                           dict(day=1, slots=i)), range(50)))
            self.assertEqual([status for status, _ in results].count(201), 1)
            self.assertEqual([body["error"]["code"] for status, body in results if status != 201],
                             ["already_planned"] * 49)
            self.stop()
            self.start()
            for i, original in enumerate(results):
                self.assertEqual(self.request("POST", "/plans", "ops", str(i), dict(day=1, slots=i)),
                                 original)
