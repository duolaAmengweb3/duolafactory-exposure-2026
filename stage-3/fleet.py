"""Current inventory, release catalogue, and open exposure lifetimes."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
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

    def snapshot(self, did, day):
        history = self.history[did]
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
        advisory = dict(body, ecosystem=identity[0], published_day=day, exploited_day=None)
        del advisory["day"]
        self.advisories[aid] = self.by_package[identity][aid] = advisory
        self.matches.pop(identity, None)
        deadline = day + grace(body["severity"])
        for did, installed in self.installed.items():
            if identity in installed and applies(advisory, installed[identity]):
                self.open[did] = self.open[did] | {aid: (day, deadline)}
                self.remember(did, day)
                self.last_matches.pop(did, None)
        return 201, {"advisory": advisory}

    def scan(self, did, body):
        day = body["day"]
        installed = {package(pair): pair["version"] for pair in body["packages"]}
        for name, text in installed.items():
            conflicts(version(text, name[0]) not in self.releases.get(name, {}), "unknown_release")

        matched = {}
        for name, text in installed.items():
            cache = self.matches[name]
            key = version(text, name[0])
            if key not in cache:
                cache[key] = [(aid, grace(adv["severity"]))
                               for aid, adv in self.by_package[name].items() if applies(adv, text)]
            matched[name] = cache[key]
        # If a new report matches exactly the same advisories, all opening
        # dates survive. This is common during long journal replays.
        if matched != self.last_matches.get(did):
            previous = self.open[did]
            self.open[did] = {aid: previous.get(aid) or lifetime(day, days)
                              for group in matched.values() for aid, days in group}
            self.last_matches[did] = matched
        self.installed[did] = installed
        dep = self.deployments[did]
        dep["last_scan_day"] = day
        dep["packages"] = packages(installed)
        self.remember(did, day)
        return 200, {"deployment": dep}

    def eligible(self, did, day):
        return (day % 7 in self.deployments[did]["windows"]
                and not any(start <= day <= end for start, end in self.freezes.get(did, ())))

    def change(self, action, identifier, body, saved_plan=None, team=None):
        """Check all preconditions before committing a change to this view."""
        day = body["day"]
        conflicts(day < self.day, "stale_time")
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
        elif action == "exploited":
            adv = self.advisories[identifier]
            conflicts(adv["exploited_day"] is not None, "already_exploited")
            adv["exploited_day"] = day
            result = 200, {"advisory": adv}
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
        self.day = day
        self.cached_summary = None
        return result

    def summary(self, day=None):
        if day is None:
            day = self.day
        cached = self.cached_summary if day == self.day else self.past_summaries.get(day)
        if cached is not None:
            return cached
        count = late = exploited = risk = 0
        for did in self.deployments:
            snap = self.snapshot(did, day)
            count += len(snap.opened)
            for aid, (_, deadline) in snap.opened.items():
                advisory = self.advisories[aid]
                flag = advisory["exploited_day"]
                flagged = flag is not None and flag <= day
                overdue = day > deadline
                late += overdue
                exploited += flagged
                risk += (snap.criticality * advisory["severity"]
                         * (10 if flagged else 1) * (5 if overdue else 1))
        result = dict(day=day, open_exposures=count, overdue=late,
                      exploited_open=exploited, risk=risk)
        if day == self.day:
            self.cached_summary = result
        elif len(self.past_summaries) < 256:
            self.past_summaries[day] = result
        return result

    def exposures(self, team, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        args = dict(pairs)
        require(len(pairs) == len(args)
                and args.keys() <= {"deployment_id", "limit", "after", "ecosystem", "as_of"})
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
        day = self.as_of(args)
        items = []
        for did in ([selected] if selected else sorted(self.deployments)):
            if did < start[0] or (team and team != self.deployments[did]["team_id"]):
                continue
            snap = self.snapshot(did, day)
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
                flag = adv["exploited_day"]
                items.append(dict(deployment_id=did, advisory_id=aid, package=adv["package"],
                                  ecosystem=adv["ecosystem"], version=snap.installed[identity],
                                  via=roots[identity], opened_day=opened,
                                  fix_by=deadline, exploited=flag is not None and flag <= day,
                                  overdue=day > deadline))
        return {"exposures": items, "has_more": False}
