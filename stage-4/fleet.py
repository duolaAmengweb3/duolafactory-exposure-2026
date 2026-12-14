"""Current inventory, release catalogue, and open exposure lifetimes."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from heapq import merge
from itertools import groupby
from operator import itemgetter
from urllib.parse import parse_qsl

from contract import ECOSYSTEMS, ID, Refusal, found, number, package, require, string, version
from policy import upgrades


@lru_cache(maxsize=4096)
def lifetime(day, duration):
    return day, day + duration


def packages(installed):
    return [dict(ecosystem=eco, package=name, version=text)
            for (eco, name), text in sorted(installed.items())]


@dataclass(frozen=True, slots=True)
class Scan:
    installed: dict
    matched: dict


@dataclass(frozen=True, slots=True)
class Snapshot:
    day: int
    criticality: int
    windows: list
    last_scan_day: int | None
    installed: dict
    opened: dict


def via(installed, requirements):
    """Reachability follows declared, installed edges even outside their ranges."""
    incoming = set()
    graph = {}
    for identity, text in installed.items():
        key = version(text, identity[0])
        edges = requirements.get((identity, key), {})
        graph[identity] = installed.keys() & edges.keys()
        incoming.update(graph[identity])
    roots = {identity: [] for identity in installed}
    for root in sorted(installed.keys() - incoming):
        stack, visited = [root], set()
        while stack:
            identity = stack.pop()
            if identity not in visited:
                visited.add(identity)
                roots[identity].append(root[1])
                stack.extend(graph[identity])
    return roots


def conflicts(condition, code):
    if condition:
        raise Refusal(409, code)


def grace(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def applies(advisory, text):
    if advisory.get("withdrawn_day") is not None:
        return False
    ecosystem = advisory["ecosystem"]
    value = version(text, ecosystem)
    return any(
        (r["introduced"] is None or value >= version(r["introduced"], ecosystem))
        and (r["fixed"] is None or value < version(r["fixed"], ecosystem))
        for r in advisory["ranges"]
    )


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.floor = 0
        self.scan_floor = 0
        self.sequence = 0
        self.scans = defaultdict(list)
        self.coverage = []
        self.revisions = defaultdict(list)
        self.reported = {}
        self.acceptances = defaultdict(dict)
        self.prior_views = defaultdict(list)
        self.history = defaultdict(list)
        self.past_summaries = {}
        self.requirements = {}
        self.callers = {}
        self.tokens = {}
        self.deployments = {}
        self.installed = {}
        self.open = {}
        self.releases = defaultdict(dict)
        self.yanked = defaultdict(set)
        self.freezes = defaultdict(list)
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.matches = defaultdict(dict)
        self.last_matches = {}
        self.plans = {}
        self.cached_summary = None
        if reset is not None:
            for role in ("feed", "ops", "scanner"):
                self.assign((role, None), reset[role + "_token"])
            for team in reset["teams"]:
                self.assign(("team", team["team_id"]), team["token"])
            for dep in reset["deployments"]:
                did = dep["deployment_id"]
                self.deployments[did] = dict(dep, packages=[], last_scan_day=None)
                self.installed[did] = {}
                self.open[did] = {}
                self.remember(did, 0)

    def remember(self, did, day):
        # Scans replace inventory and exposure maps. Publication uses copy-on-write.
        # Snapshots share any unchanged maps and replace the last entry on same-day edits.
        dep = self.deployments[did]
        snap = Snapshot(day, dep["criticality"], dep["windows"], dep["last_scan_day"],
                        self.installed[did], self.open[did])
        history = self.history[did]
        if history and history[-1].day == day:
            history[-1] = snap
        else:
            history.append(snap)

    def snapshot(self, did, day, known=None):
        history = self.history[did]
        if known is not None:
            versions = self.prior_views.get(did, ())
            index = bisect_right(versions, known, key=itemgetter(0))
            if index < len(versions):
                history = versions[index][1]
        if history[-1].day <= day:
            return history[-1]
        return history[bisect_right(history, day, key=lambda snap: snap.day) - 1]

    def as_of(self, args):
        if "as_of" not in args:
            return self.day
        raw = args["as_of"]
        require(raw.isascii() and raw.isdecimal())
        day = int(raw)
        number(day, self.floor, self.day)
        return day

    def read_day(self, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        args = dict(pairs)
        require(len(args) == len(pairs) and args.keys() <= {"as_of"})
        return self.as_of(args)

    def summary_days(self, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        args = dict(pairs)
        require(len(args) == len(pairs) and args.keys() <= {"as_of", "known"})
        return self.days(args)

    def days(self, args):
        day = self.as_of(args)
        if "known" not in args:
            return day, None
        raw = args["known"]
        require("as_of" in args and raw.isascii() and raw.isdecimal())
        known = int(raw)
        number(known, max(day, self.scan_floor), self.day)
        return day, known

    def deployment_at(self, did, day):
        dep = self.deployments[did]
        if day == self.day:
            return dep
        snap = self.snapshot(did, day)
        return dict(dep, criticality=snap.criticality, windows=snap.windows,
                    last_scan_day=snap.last_scan_day, packages=packages(snap.installed))

    def assign(self, caller, token):
        conflicts(token in self.callers, "token_taken")
        if caller in self.tokens:
            self.callers[self.tokens[caller]] = None  # retired, reserved until reset
        self.tokens[caller] = token
        self.callers[token] = caller

    def deployment(self, did, team=None):
        dep = self.deployments.get(did)
        found(dep and (team is None or dep["team_id"] == team))
        return dep

    def publish(self, body):
        aid, identity, day = body["advisory_id"], package(body), body["day"]
        conflicts(aid in self.advisories, "already_exists")
        advisory = dict(body, ecosystem=identity[0], published_day=day, exploited_day=None,
                        amended_day=None, withdrawn_day=None)
        del advisory["day"]
        self.cover(day, advisory)
        return 201, {"advisory": advisory}

    def revise(self, action, aid, body):
        day = body["day"]
        adv = self.advisories[aid]
        conflicts(adv["withdrawn_day"] is not None, "withdrawn")
        if action == "exploited":
            since = body.get("since", day)
            conflicts(since < adv["published_day"], "before_publication")
            conflicts(adv["exploited_day"] is not None, "already_exploited")
            adv["exploited_day"] = since
            self.reported[aid] = day
        else:
            if action == "withdrawal":
                adv = dict(adv, withdrawn_day=day)
            else:
                adv = dict(adv, amended_day=day, severity=body.get("severity", adv["severity"]),
                           ranges=body.get("ranges", adv["ranges"]))
            self.cover(day, adv)
        return 200, {"advisory": adv}

    def cover(self, day, advisory):
        aid, identity = advisory["advisory_id"], package(advisory)
        self.sequence += 1
        self.coverage.append((day, self.sequence, advisory))
        self.revisions[aid].append((day, advisory))
        self.advisories[aid] = advisory
        if advisory["withdrawn_day"] is None:
            self.by_package[identity][aid] = advisory
        else:
            del self.by_package[identity][aid]
        self.matches.pop(identity, None)
        for did, installed in self.installed.items():
            if identity not in installed:
                continue
            previous = self.open[did]
            updated = self.reconcile(previous, installed, advisory, day)
            if updated is not previous:
                self.open[did] = updated
                self.remember(did, day)
                self.last_matches.pop(did, None)

    @staticmethod
    def reconcile(previous, installed, advisory, day):
        aid = advisory["advisory_id"]
        text = installed.get(package(advisory))
        if text is not None and applies(advisory, text):
            start = previous[aid][0] if aid in previous else day
            dates = lifetime(start, grace(advisory["severity"]))
            if previous.get(aid) != dates:
                return previous | {aid: dates}
        elif aid in previous:
            changed = previous.copy()
            del changed[aid]
            return changed
        return previous

    def advisory_at(self, aid, day):
        versions = self.revisions[aid]
        if versions[-1][0] <= day:
            return versions[-1][1]
        index = bisect_right(versions, day, key=itemgetter(0))
        return versions[index - 1][1] if index else None

    def scan(self, did, body):
        day = body["day"]
        installed = {package(pair): pair["version"] for pair in body["packages"]}
        for name, text in installed.items():
            conflicts(version(text, name[0]) not in self.releases.get(name, {}), "unknown_release")

        self.sequence += 1
        if day < self.day:
            # At high-water H a correction is visible exactly when known >= H.
            # Save the preceding view once per H, sharing immutable snapshots.
            prior = self.prior_views[did]
            if not prior or prior[-1][0] != self.day:
                prior.append((self.day, self.history[did].copy()))
            if self.history[did][-1].day > day or (self.coverage and self.coverage[-1][0] > day):
                self.correct(did, day, installed)
                return 200, {"deployment": self.deployments[did]}

        matched = self.matching(installed)
        self.scans[did].append((day, self.sequence, Scan(installed, matched)))
        if matched != self.last_matches.get(did):
            self.open[did] = self.rematch(self.open[did], matched, day)
            self.last_matches[did] = matched
        self.installed[did] = installed
        dep = self.deployments[did]
        dep["last_scan_day"] = day
        dep["packages"] = packages(installed)
        self.remember(did, day)
        return 200, {"deployment": dep}

    def matching(self, installed):
        matched = {}
        for name, text in installed.items():
            cache = self.matches[name]
            key = version(text, name[0])
            if key not in cache:
                cache[key] = [(aid, grace(adv["severity"]))
                              for aid, adv in self.by_package[name].items() if applies(adv, text)]
            matched[name] = cache[key]
        return matched

    @staticmethod
    def rematch(previous, matched, day):
        result = {aid: previous.get(aid) or lifetime(day, duration)
                  for group in matched.values() for aid, duration in group}
        return previous if result == previous else result

    def correct(self, did, day, installed):
        """Insert at the end of day, then rebuild only this deployment's affected tail."""
        old = self.history[did]
        start = bisect_right(old, day, key=lambda snap: snap.day)
        settings = old[start - 1]
        updated = old[:start - int(settings.day == day)]
        first = bisect_right(self.coverage, day, key=itemgetter(0))
        if first == len(self.coverage):
            matched = self.matching(installed)
        else:
            matched = {identity: [] for identity in installed}
            for aid in self.advisories:
                adv = self.advisory_at(aid, day)
                if adv is not None:
                    identity = package(adv)
                    if identity in installed and applies(adv, installed[identity]):
                        matched[identity].append((aid, grace(adv["severity"])))
        scans = self.scans[did]
        pos = bisect_right(scans, day, key=itemgetter(0))
        scans.insert(pos, (day, self.sequence, Scan(installed, matched)))

        # Earlier moments on the inserted day are already in settings.opened.
        # Coverage at each later scan is immutable because only scans can be
        # backdated. Reuse its matches, recomputing only the opening dates.
        opened = settings.opened
        last_scan, prior_matches = day, None
        events = merge(scans[pos:], self.coverage[first:],
                       ((snap.day, -1, snap) for snap in old[start:]),
                       key=itemgetter(0, 1))
        for date, moments in groupby(events, key=itemgetter(0)):
            for _, _, event in moments:
                if isinstance(event, Snapshot):
                    settings = event
                elif isinstance(event, Scan):
                    last_scan, installed = date, event.installed
                    if event.matched != prior_matches:
                        opened = self.rematch(opened, event.matched, date)
                    prior_matches = event.matched
                else:
                    opened = self.reconcile(opened, installed, event, date)
                    prior_matches = None
            updated.append(Snapshot(date, settings.criticality, settings.windows,
                                    last_scan, installed, opened))
        self.history[did] = updated
        self.installed[did] = installed
        self.open[did] = opened
        self.last_matches[did] = prior_matches
        self.deployments[did].update(last_scan_day=last_scan, packages=packages(installed))

    def accepted_until(self, did, aid, day):
        intervals = self.acceptances.get(did, {}).get(aid)
        if intervals:
            index = bisect_right(intervals, day, key=itemgetter(0))
            if index and intervals[index - 1][1] >= day:
                return intervals[index - 1][1]
        return None

    def eligible(self, did, day):
        return (day % 7 in self.deployments[did]["windows"]
                and not any(start <= day <= end for start, end in self.freezes.get(did, ())))

    def change(self, action, identifier, body, saved_plan=None, team=None):
        """Check all preconditions before committing a change to this view."""
        day = body["day"]
        minimum = max(self.scan_floor, self.day - 14) if action == "scans" else self.day
        conflicts(day < minimum, "stale_time")
        if action == "tokens":
            caller = (body.get("role", "team"), body.get("team_id"))
            found(caller in self.tokens)
            self.assign(caller, body["token"])
            result = 200, {"token": {k: v for k, v in body.items() if k != "token"}}
        elif action in ("releases", "yanks"):
            identity = package(body)
            key = version(body["version"], identity[0])
            if action == "releases":
                releases = self.releases[identity]
                conflicts(key in releases, "already_released")
                releases[key] = body["version"]
                requires = body.get("requires", [])
                if requires:
                    self.requirements[identity, key] = {
                        (identity[0], row["package"]): row["range"] for row in requires}
                result = 201, {"release": dict(body, ecosystem=identity[0], requires=requires)}
            else:
                releases = self.releases.get(identity, {})
                conflicts(key not in releases, "unknown_release")
                conflicts(key in self.yanked[identity], "already_yanked")
                self.yanked[identity].add(key)
                result = 200, {"yank": dict(body, ecosystem=identity[0], version=releases[key])}
        elif action == "freezes":
            did = body["deployment_id"]
            self.deployment(did, team)
            self.freezes[did].append((body["from"], body["until"]))
            result = 201, {"freeze": body}
        elif action == "advisories":
            result = self.publish(body)
        elif action in ("exploited", "amendments", "withdrawal"):
            result = self.revise(action, identifier, body)
        elif action == "acceptances":
            did, aid, until = body["deployment_id"], body["advisory_id"], body["until"]
            self.deployment(did, team)
            conflicts(aid not in self.open[did], "not_exposed")
            intervals = self.acceptances[did].setdefault(aid, [])
            # Prefix maxima also handle nested and overlapping intervals.
            if not intervals or until > intervals[-1][1]:
                intervals.append((day, until))
            result = 201, {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                         "from": day, "until": until}}
        elif action == "scans":
            result = self.scan(identifier, body)
        elif action == "changes":
            dep = self.deployment(identifier)
            dep.update({k: v for k, v in body.items() if k != "day"})
            self.remember(identifier, day)
            result = 200, {"deployment": dep}
        else:
            assert action == "plans"
            conflicts(day in self.plans, "already_planned")
            if saved_plan is None:
                saved_plan = upgrades(self, day, body["slots"])
            plan = dict(body, upgrades=saved_plan)
            self.plans[day] = plan
            result = 201, {"plan": plan}
        self.day = max(day, self.day)
        self.cached_summary = None
        self.past_summaries.clear()
        return result

    def flagged(self, aid, day, known):
        since = self.advisories[aid]["exploited_day"]
        return (since is not None and since <= day
                and (known is None or self.reported.get(aid, since) <= known))

    def summary(self, day=None, known=None):
        if day is None:
            day = self.day
        cached = self.cached_summary if day == self.day else self.past_summaries.get((day, known))
        if cached is not None:
            return cached
        count = late = exploited = risk = 0
        weights = {}
        for aid in self.advisories:
            adv = self.advisory_at(aid, day)
            if adv is not None:
                flag = self.flagged(aid, day, known)
                weights[aid] = flag, adv["severity"] * (10 if flag else 1)
        for did in self.deployments:
            snap = self.snapshot(did, day, known)
            count += len(snap.opened)
            accepted = self.acceptances.get(did, {})
            for aid, (_, deadline) in snap.opened.items():
                flagged, weight = weights[aid]
                exploited += flagged
                if aid in accepted and self.accepted_until(did, aid, day) is not None:
                    continue
                overdue = day > deadline
                late += overdue
                risk += snap.criticality * weight * (5 if overdue else 1)
        result = dict(day=day, open_exposures=count, overdue=late,
                      exploited_open=exploited, risk=risk)
        if day == self.day:
            self.cached_summary = result
        elif len(self.past_summaries) < 256:
            self.past_summaries[day, known] = result
        return result

    def exposures(self, team, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        args = dict(pairs)
        require(len(pairs) == len(args)
                and args.keys() <= {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"})
        ecosystem = args.get("ecosystem")
        require(ecosystem is None or ecosystem in ECOSYSTEMS)
        selected = args.get("deployment_id")
        if selected is not None:
            self.deployment(selected, team)
        raw_limit = args.get("limit", "100")
        require(raw_limit.isascii() and raw_limit.isdecimal())
        digits = raw_limit.lstrip("0")
        require(1 <= len(digits) <= 3)
        limit = int(digits)
        number(limit, 1, 500)
        start = ("", "")
        if "after" in args:
            start = tuple(args["after"].split("/"))
            require(len(start) == 2)
            for part in start:
                string(part, ID)
        day, known = self.days(args)
        items = []
        for did in ([selected] if selected else sorted(self.deployments)):
            if did < start[0] or (team and team != self.deployments[did]["team_id"]):
                continue
            snap = self.snapshot(did, day, known)
            roots = None
            for aid in sorted(snap.opened):
                if (did, aid) <= start:
                    continue
                adv = self.advisories[aid]
                if ecosystem and adv["ecosystem"] != ecosystem:
                    continue
                if len(items) == limit:
                    return {"exposures": items, "has_more": True}
                if roots is None:
                    roots = via(snap.installed, self.requirements)
                opened, deadline = snap.opened[aid]
                identity = package(adv)
                until = self.accepted_until(did, aid, day)
                items.append(dict(deployment_id=did, advisory_id=aid, package=adv["package"],
                                  ecosystem=adv["ecosystem"], version=snap.installed[identity],
                                  via=roots[identity], opened_day=opened,
                                  fix_by=deadline, exploited=self.flagged(aid, day, known),
                                  accepted_until=until, overdue=until is None and day > deadline))
        return {"exposures": items, "has_more": False}
