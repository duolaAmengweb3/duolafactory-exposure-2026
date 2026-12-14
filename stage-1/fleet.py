"""Current inventory, release catalogue, and open exposure lifetimes."""
from collections import defaultdict
from urllib.parse import parse_qsl

from contract import ID, Refusal, found, number, require, string, version
from policy import upgrades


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
    value = version(text)
    return any(
        (r["introduced"] is None or value >= version(r["introduced"]))
        and (r["fixed"] is None or value < version(r["fixed"]))
        for r in advisory["ranges"]
    )


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.callers = {}
        self.tokens = {}
        self.deployments = {}
        self.installed = {}
        self.open = {}
        self.releases = defaultdict(dict)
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
        aid, package, day = body["advisory_id"], body["package"], body["day"]
        conflicts(aid in self.advisories, "already_exists")
        advisory = dict(body, published_day=day, exploited_day=None)
        del advisory["day"]
        self.advisories[aid] = self.by_package[package][aid] = advisory
        self.matches.pop(package, None)
        deadline = day + grace(body["severity"])
        for did, installed in self.installed.items():
            if package in installed and applies(advisory, installed[package]):
                self.open[did][aid] = (day, deadline)
                self.last_matches.pop(did, None)
        return 201, {"advisory": advisory}

    def scan(self, did, body):
        day = body["day"]
        installed = {pair["package"]: pair["version"] for pair in body["packages"]}
        for name, text in installed.items():
            conflicts(text not in self.releases.get(name, {}), "unknown_release")

        matched = {}
        for name, text in installed.items():
            cache = self.matches[name]
            if text not in cache:
                cache[text] = [(aid, grace(adv["severity"]))
                               for aid, adv in self.by_package[name].items() if applies(adv, text)]
            matched[name] = cache[text]
        # If a new report matches exactly the same advisories, all opening
        # dates survive. This is common during long journal replays.
        if matched != self.last_matches.get(did):
            previous = self.open[did]
            self.open[did] = {aid: previous.get(aid) or (day, day + days)
                              for group in matched.values() for aid, days in group}
            self.last_matches[did] = matched
        self.installed[did] = installed
        dep = self.deployments[did]
        dep["last_scan_day"] = day
        dep["packages"] = sorted(body["packages"], key=lambda pair: pair["package"])
        return 200, {"deployment": dep}

    def change(self, action, identifier, body, saved_plan=None):
        """Check all preconditions before committing a change to this view."""
        day = body["day"]
        conflicts(day < self.day, "stale_time")
        if action == "tokens":
            caller = (body.get("role", "team"), body.get("team_id"))
            found(caller in self.tokens)
            self.assign(caller, body["token"])
            result = 200, {"token": {k: v for k, v in body.items() if k != "token"}}
        elif action == "releases":
            releases = self.releases[body["package"]]
            conflicts(body["version"] in releases, "already_released")
            releases[body["version"]] = day
            result = 201, {"release": body}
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

    def summary(self):
        if self.cached_summary is None:
            count = late = exploited = risk = 0
            for did, records in self.open.items():
                criticality = self.deployments[did]["criticality"]
                count += len(records)
                for aid, (_, deadline) in records.items():
                    advisory = self.advisories[aid]
                    flagged = advisory["exploited_day"] is not None
                    overdue = self.day > deadline
                    late += overdue
                    exploited += flagged
                    risk += (criticality * advisory["severity"]
                             * (10 if flagged else 1) * (5 if overdue else 1))
            self.cached_summary = dict(day=self.day, open_exposures=count, overdue=late,
                                       exploited_open=exploited, risk=risk)
        return self.cached_summary

    def exposures(self, team, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        args = dict(pairs)
        require(len(pairs) == len(args) and args.keys() <= {"deployment_id", "limit", "after"})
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
        items = []
        for did in ([selected] if selected else sorted(self.deployments)):
            if did < start[0] or (team and team != self.deployments[did]["team_id"]):
                continue
            for aid in sorted(self.open[did]):
                if (did, aid) <= start:
                    continue
                if len(items) == limit:
                    return {"exposures": items, "has_more": True}
                opened, deadline = self.open[did][aid]
                adv = self.advisories[aid]
                name = adv["package"]
                items.append(dict(deployment_id=did, advisory_id=aid, package=name,
                                  version=self.installed[did][name], opened_day=opened,
                                  fix_by=deadline, exploited=adv["exploited_day"] is not None,
                                  overdue=self.day > deadline))
        return {"exposures": items, "has_more": False}
