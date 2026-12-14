"""Validation shared by the HTTP service and state transfer."""
import json
import re
from functools import lru_cache

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
PART = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{PART}\.{PART}\.{PART}")


class Refusal(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.body = {"error": {"code": code, "message": code.replace("_", " ")}}


def require(condition):
    if not condition:
        raise Refusal(422, "validation_failed")


def found(condition):
    if not condition:
        raise Refusal(404, "not_found")


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def unique_object(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: require(False))
    except (ValueError, RecursionError):
        raise Refusal(422, "validation_failed") from None


def fields(obj, required, optional=""):
    require(isinstance(obj, dict))
    names = set(required.split())
    require(names <= obj.keys() <= names.union(optional.split()))


def number(value, lower=0, upper=None):
    require(type(value) is int and value >= lower and (upper is None or value <= upper))


def string(value, pattern=None):
    require(isinstance(value, str) and value and (pattern is None or pattern.fullmatch(value)))
    try:
        value.encode("utf-8")
    except UnicodeError:
        require(False)


@lru_cache(maxsize=16384)
def version(text):
    return tuple(map(int, text.split(".")))


def settings(obj):
    if "criticality" in obj:
        number(obj["criticality"], 1, 5)
    if "windows" in obj:
        days = obj["windows"]
        require(isinstance(days, list) and 1 <= len(days) <= 7)
        for day in days:
            number(day, 0, 6)
        require(len(set(days)) == len(days))


def validate_reset(body):
    fields(body, "teams deployments feed_token scanner_token ops_token")
    require(isinstance(body["teams"], list) and isinstance(body["deployments"], list))
    teams, deployments, tokens = set(), set(), set()

    def register(token):
        string(token)
        require(token not in tokens)
        tokens.add(token)

    for role in ("feed", "scanner", "ops"):
        register(body[role + "_token"])
    for team in body["teams"]:
        fields(team, "team_id token")
        name = team["team_id"]
        string(name, ID)
        require(name not in teams)
        teams.add(name)
        register(team["token"])
    for dep in body["deployments"]:
        fields(dep, "deployment_id team_id criticality windows")
        name = dep["deployment_id"]
        string(name, ID)
        string(dep["team_id"], ID)
        require(name not in deployments and dep["team_id"] in teams)
        deployments.add(name)
        settings(dep)


def validate_advisory(body):
    fields(body, "day advisory_id package ranges severity likelihood")
    string(body["advisory_id"], ID)
    string(body["package"], PACKAGE)
    number(body["severity"], 0, 100)
    number(body["likelihood"], 0, 1000)
    ranges = body["ranges"]
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
    for interval in ranges:
        fields(interval, "introduced fixed")
        lo, hi = interval["introduced"], interval["fixed"]
        for bound in (lo, hi):
            if bound is not None:
                string(bound, VERSION)
        require(lo is None or hi is None or version(lo) < version(hi))


def validate(action, body):
    require(isinstance(body, dict))
    number(body.get("day"))
    if action == "tokens":
        fields(body, "token day", "role team_id")
        string(body["token"])
        require(("role" in body) != ("team_id" in body))
        if "role" in body:
            require(body["role"] in ("feed", "scanner"))
        else:
            string(body["team_id"], ID)
    elif action == "releases":
        fields(body, "day package version")
        string(body["package"], PACKAGE)
        string(body["version"], VERSION)
    elif action == "advisories":
        validate_advisory(body)
    elif action == "exploited":
        fields(body, "day")
    elif action == "scans":
        fields(body, "day packages")
        require(isinstance(body["packages"], list))
        seen = set()
        for item in body["packages"]:
            fields(item, "package version")
            string(item["package"], PACKAGE)
            string(item["version"], VERSION)
            require(item["package"] not in seen)
            seen.add(item["package"])
    elif action == "changes":
        fields(body, "day", "criticality windows")
        require(len(body) > 1)
        settings(body)
    elif action == "plans":
        fields(body, "day slots")
        number(body["slots"], 0, 1000)
    else:
        raise Refusal(404, "not_found")
