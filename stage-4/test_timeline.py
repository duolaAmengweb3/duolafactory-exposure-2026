"""Compare indexed historical reads to a small independent replay model."""
from random import Random
import unittest

from fleet import Fleet
from test_service import RESET, advisory, package


def replay(events, day, known):
    prefix = []
    for order, (when, action, value) in enumerate(events):
        if when > known:
            break
        if action == "flag":
            when = value
        if when <= day:
            prefix.append((when, order, action, value))
    severity, upper, installed, opened, since, until = None, 2, None, None, None, None
    criticality = 2
    for date, _, action, value in sorted(prefix):
        if action == "scan":
            installed = value
        elif action == "revise":
            severity, upper = value
        elif action == "flag":
            since = value
        elif action == "accept":
            until = max(until or 0, value)
        elif action == "withdraw":
            severity = None
        else:
            criticality = value
        if severity is None or installed is None or installed >= upper:
            opened = None
        elif opened is None:
            opened = date
    if opened is None:
        return [], dict(day=day, open_exposures=0, exploited_open=0, overdue=0, risk=0)
    if until is not None and until < day:
        until = None
    due = opened + {25:180, 60:90, 85:30, 95:7}[severity]
    flagged = since is not None and since <= day
    late = day > due and until is None
    risk = 0 if until is not None else criticality * severity * (10 if flagged else 1) * (5 if late else 1)
    return [dict(deployment_id="d1", advisory_id="A", package="p", ecosystem="plain",
                 version=f"{installed}.0.0", via=["p"], opened_day=opened, fix_by=due,
                 accepted_until=until, exploited=flagged, overdue=late)], dict(
                     day=day, open_exposures=1, exploited_open=int(flagged), overdue=int(late), risk=risk)


class Timeline(unittest.TestCase):
    def test_all_knowledge_cuts(self):
        for seed in range(10):
            rng = Random(seed)
            fleet = Fleet(RESET)
            for i in [1,2,3]:
                fleet.change("releases",None,dict(package(f"{i}.0.0"),day=0))
            fleet.change("advisories",None,advisory(day=0,severity=95))
            events = [(0,"revise",(95,2))]
            for day in range(30):
                criticality = rng.randint(1,5)
                fleet.change("changes","d1",dict(day=day,criticality=criticality))
                events.append((day,"settings",criticality))
                if day == 22:
                    fleet.change("exploited","A",dict(day=day,since=4))
                    events.append((day,"flag",4))
                if day == 28 and seed % 2:
                    fleet.change("withdrawal","A",dict(day=day))
                    events.append((day,"withdraw",None))
                for _ in range(3):
                    if day < 28 and rng.random() < 0.3:
                        severity = rng.choice([25,60,85,95])
                        upper = rng.randrange(1,5)
                        ranges = [dict(introduced=None,fixed=f"{upper}.0.0")]
                        fleet.change("amendments","A",dict(day=day,severity=severity,ranges=ranges))
                        events.append((day,"revise",(severity,upper)))
                    else:
                        when = day if rng.random() < 0.4 else rng.randint(max(0,day-14),day)
                        value = rng.choice([None,1,1,2,3])
                        packages = [package(f"{value}.0.0")] if value else []
                        fleet.change("scans","d1",dict(day=when,packages=packages))
                        events.append((when,"scan",value))
                if rng.random() < 0.4 and replay(events,day,day)[0]:
                    until = day + rng.randrange(7)
                    fleet.change("acceptances",None,dict(deployment_id="d1",advisory_id="A",
                                                         day=day,until=until))
                    events.append((day,"accept",until))
            for known in range(30):
                for day in range(known+1):
                    expected = replay(events,day,known)
                    query = f"as_of={day}&known={known}"
                    actual = (fleet.exposures(None,query)["exposures"],fleet.summary(day,known))
                    self.assertEqual(actual,expected,(seed,day,known))
                    if known == 29:
                        self.assertEqual(fleet.summary(day),expected[1])
