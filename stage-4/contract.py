"""Validation shared by the HTTP service and state transfer."""
import json
import re
from functools import lru_cache

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
PART = r"(?:0|[1-9][0-9]{0,8})"
PLAIN = re.compile(rf"{PART}\.{PART}\.{PART}")
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
WREN = re.compile(rf"({PLAIN.pattern})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({PART})!)?({PART}(?:\.{PART}){{0,4}})(?:(a|b|rc|\.post|\.dev)({PART}))?")
CRANE = re.compile(rf"(?:({PART}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")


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


def package(record):
    ecosystem = record.get("ecosystem", "plain")
    require(ecosystem in ECOSYSTEMS)
    return ecosystem, record["package"]


def crane_part(text):
    # Explicit end markers keep ~ below the end of a run and letters above it.
    # A missing digit run and a run of zeros both contribute zero.
    special = {"~": 0, ".": 123, "+": 124}
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        require(len(digits) <= 9)
        ranks = tuple(special.get(char, ord(char)) for char in letters) + (1,)
        runs.append((ranks, int(digits or 0)))
    return tuple(runs)


def version(text, ecosystem="plain"):
    require(isinstance(text, str) and 1 <= len(text) <= 64)
    return version_key(text, ecosystem)


@lru_cache(maxsize=16384)
def version_key(text, ecosystem):
    """Canonical sort and lookup key, separate from the spelling in a record."""
    if ecosystem == "plain":
        require(PLAIN.fullmatch(text))
        return tuple(map(int, text.split(".")))
    if ecosystem == "wren":
        match = WREN.fullmatch(text)
        require(match)
        base, pre = match.groups()
        identifiers = []
        if pre:
            for ident in pre.split("."):
                if ident.isdigit():
                    require(re.fullmatch(PART, ident))
                    identifiers.append((1, int(ident)))
                else:
                    identifiers.append((0, ident))
        return version(base), pre is None, tuple(identifiers)
    if ecosystem == "heron":
        match = HERON.fullmatch(text)
        require(match)
        epoch, release, kind, suffix = match.groups()
        components = tuple(map(int, release.split(".")))
        order = (".dev", "a", "b", "rc", None, ".post")
        padded = components + (0,) * (5 - len(components))
        return int(epoch or 0), padded, order.index(kind), int(suffix or 0)
    require(ecosystem == "crane")
    match = CRANE.fullmatch(text)
    require(match)
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")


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


def validate_range(interval, ecosystem):
    fields(interval, "introduced fixed")
    lo, hi = interval["introduced"], interval["fixed"]
    for bound in (lo, hi):
        if bound is not None:
            version(bound, ecosystem)
    require(lo is None or hi is None or version(lo, ecosystem) < version(hi, ecosystem))


def validate_advisory(body):
    fields(body, "day advisory_id package ranges severity likelihood", "ecosystem")
    ecosystem, _ = package(body)
    string(body["advisory_id"], ID)
    string(body["package"], PACKAGE)
    number(body["severity"], 0, 100)
    number(body["likelihood"], 0, 1000)
    validate_ranges(body["ranges"], ecosystem)


def validate_ranges(ranges, ecosystem):
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
    for interval in ranges:
        validate_range(interval, ecosystem)


def validate(action, body, advisory_ecosystem=None):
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
    elif action in ("releases", "yanks"):
        fields(body, "day package version", "ecosystem requires" if action == "releases" else "ecosystem")
        string(body["package"], PACKAGE)
        ecosystem, name = package(body)
        version(body["version"], ecosystem)
        dependencies = body.get("requires", [])
        require(isinstance(dependencies, list) and len(dependencies) <= 10)
        seen = {name}
        for dependency in dependencies:
            fields(dependency, "package range")
            string(dependency["package"], PACKAGE)
            require(dependency["package"] not in seen)
            seen.add(dependency["package"])
            validate_range(dependency["range"], ecosystem)
    elif action == "freezes":
        fields(body, "day deployment_id from until")
        string(body["deployment_id"], ID)
        number(body["from"], body["day"])
        number(body["until"], body["from"])
    elif action == "advisories":
        validate_advisory(body)
    elif action == "amendments":
        fields(body, "day", "ranges severity")
        require(len(body) > 1)
        if "ranges" in body:
            validate_ranges(body["ranges"], advisory_ecosystem)
        if "severity" in body:
            number(body["severity"], 0, 100)
    elif action == "exploited":
        fields(body, "day", "since")
        if "since" in body:
            number(body["since"], 0, body["day"])
    elif action == "withdrawal":
        fields(body, "day")
    elif action == "acceptances":
        fields(body, "day deployment_id advisory_id until")
        string(body["deployment_id"], ID)
        string(body["advisory_id"], ID)
        number(body["until"], body["day"])
    elif action == "scans":
        fields(body, "day packages")
        require(isinstance(body["packages"], list))
        seen = set()
        for item in body["packages"]:
            fields(item, "package version", "ecosystem")
            string(item["package"], PACKAGE)
            identity = package(item)
            version(item["version"], identity[0])
            require(identity not in seen)
            seen.add(identity)
    elif action == "changes":
        fields(body, "day", "criticality windows")
        require(len(body) > 1)
        settings(body)
    elif action == "plans":
        fields(body, "day slots")
        number(body["slots"], 0, 1000)
    else:
        raise Refusal(404, "not_found")
