"""Optional local volume probe. Run with python3 -B volume.py."""
from time import perf_counter

from contract import encode
from fleet import Fleet
from policy import upgrades
from service import Service


def blocked_plans(reset):
    """Every candidate violates an incoming requirement on all 300 deployments."""
    fleet = Fleet(reset)
    for i in range(30):
        bounds = dict(introduced=None, fixed="1.1.0")
        requires = [dict(package=f"p{i-1}", range=bounds)] if i % 2 else []
        for v in range(30):
            fleet.change("releases", None, dict(package=f"p{i}", version=f"1.{v}.0",
                                                day=0, requires=requires))
        if not i % 2:
            fleet.publish(dict(advisory_id=str(i), day=0, package=f"p{i}", severity=60,
                               likelihood=0, ranges=[bounds]))
    report = dict(day=0, packages=[dict(package=f"p{i}", version="1.0.0") for i in range(30)])
    for did in fleet.deployments:
        fleet.scan(did, report)
    start = perf_counter()
    assert upgrades(fleet, 0, 20) == []
    print(f"blocked dependency plan {perf_counter()-start:.3f}s")


def run():
    service = Service(":memory:")

    def send(path, body, role="", key=""):
        status, response = service.request("POST", path, "Bearer " + role, key, encode(body))
        if status not in (200, 201, 204):
            raise AssertionError((status, response))

    teams = [dict(team_id=f"team{i}", token=f"reader{i}") for i in range(20)]
    deployments = [dict(deployment_id=str(i), team_id=f"team{i % 20}", criticality=2,
                        windows=list(range(7))) for i in range(300)]
    reset = dict(teams=teams, deployments=deployments,
                 feed_token="feed", scanner_token="scanner", ops_token="ops")
    blocked_plans(reset)
    send("/_test/reset", reset)
    for i in range(3000):
        send("/releases", dict(package=f"p{i // 30}", version=f"1.{i % 30}.0", day=0),
             "feed", str(i))
    for i in range(600):
        send("/advisories", dict(advisory_id=str(i), package=f"p{i % 30}", severity=90,
                                 ranges=[dict(introduced=None, fixed="1.29.0")],
                                 likelihood=0, day=0), "feed", f"a{i}")
    for day in range(180):
        packages = [dict(package=f"p{i}", version=f"1.{day % 29}.0") for i in range(30)]
        for i in range(300):
            send(f"/deployments/{i}/scans", dict(day=day, packages=packages),
                 "scanner", str(day * 300 + i))
    t0 = perf_counter()
    summary = service.request("GET", "/summary", "Bearer ops")
    assert summary == (200, encode(dict(day=179, open_exposures=180000, overdue=180000,
                                        exploited_open=0, risk=162000000)))
    t1 = perf_counter()
    send("/plans", dict(day=179, slots=1000), "ops", "final")
    assert len(service.view.fleet.plans[179]["upgrades"]) == 1000
    t2 = perf_counter()
    # Split an exposure lifetime on all deployments at the oldest allowed
    # correction date. The following scan reopens it the next day.
    peak = 0
    for i in range(300):
        begin = perf_counter()
        send(f"/deployments/{i}/scans", dict(day=165, packages=[]), "scanner", f"late-{i}")
        peak = max(peak, perf_counter() - begin)
    print(f"300 late corrections, max {peak:.4f}s")
    t_export = perf_counter()
    status, data = service.request("GET", "/_test/export")
    assert status == 200
    t3 = perf_counter()
    assert service.request("POST", "/_test/import", raw=data) == (204, b"")
    t4 = perf_counter()
    assert service.request("GET", "/summary", "Bearer ops") == summary
    assert service.request("GET", "/summary?as_of=165&known=178", "Bearer ops") == (
        200, encode(dict(day=165, open_exposures=180000, overdue=180000, exploited_open=0,
                         risk=162000000)))
    assert service.request("GET", "/summary?as_of=165", "Bearer ops") == (
        200, encode(dict(day=165, open_exposures=0, overdue=0, exploited_open=0, risk=0)))
    assert service.request("GET", "/summary?as_of=166", "Bearer ops") == (
        200, encode(dict(day=166, open_exposures=180000, overdue=0, exploited_open=0, risk=32400000)))
    assert service.request("GET", "/summary?as_of=7", "Bearer ops") == (
        200, encode(dict(day=7, open_exposures=180000, overdue=0, exploited_open=0, risk=32400000)))
    assert service.view.fleet.deployment_at("1", 7)["packages"][0]["version"] == "1.7.0"
    print(f"historical summary and inventory {perf_counter()-t4:.3f}s")
    service.db.close()
    print(f"summary {t1-t0:.3f}s, plan {t2-t1:.3f}s, export {t3-t_export:.3f}s, "
          f"import {t4-t3:.3f}s, archive {len(data)} bytes")


if __name__ == "__main__":
    run()
