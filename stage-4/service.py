"""HTTP operations and a durable, ordered record of completed writes."""
import base64
import hashlib
import json
import re
import sqlite3
import struct
import threading
import zlib
from urllib.parse import unquote

from contract import Refusal, decode, encode, fields, found, require, validate, validate_reset
from fleet import Fleet

ROUTES = [
    ("GET", r"/summary", "summary", ("ops",)),
    ("GET", r"/exposures", "exposures", ("ops", "team")),
    ("GET", r"/deployments/([^/]+)", "deployment", ("ops", "team")),
    ("GET", r"/advisories/([^/]+)", "advisory", ("ops",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",)),
    ("POST", r"/advisories/([^/]+)/amendments", "amendments", ("feed",)),
    ("POST", r"/advisories/([^/]+)/withdrawal", "withdrawal", ("feed",)),
    ("POST", r"/acceptances", "acceptances", ("team", "ops")),
    ("POST", r"/deployments/([^/]+)/scans", "scans", ("scanner",)),
    ("POST", r"/deployments/([^/]+)/changes", "changes", ("ops",)),
    ("POST", r"/advisories", "advisories", ("feed",)),
    ("POST", r"/releases", "releases", ("feed",)),
    ("POST", r"/yanks", "yanks", ("feed",)),
    ("POST", r"/freezes", "freezes", ("team", "ops")),
    ("POST", r"/tokens", "tokens", ("ops",)),
    ("POST", r"/plans", "plans", ("ops",)),
]


def route(method, path, role):
    for verb, regex, action, roles in ROUTES:
        if verb == method and (match := re.fullmatch(regex, path)):
            if role not in roles:
                raise Refusal(403, "forbidden")
            return action, match[1] if match.groups() else None
    raise Refusal(404, "not_found")


def check_path(fleet, action, identifier, team=None):
    if action in ("exploited", "advisory", "amendments", "withdrawal"):
        found(identifier in fleet.advisories)
    elif action in ("scans", "changes", "deployment"):
        fleet.deployment(identifier, team)


class View:
    def __init__(self, reset=None):
        self.fleet = Fleet(reset)
        self.replies = {}

    def write(self, caller, key, path, raw, *, record=None, saved_plan=None):
        role, team = caller
        action, identifier = route("POST", path, role)
        previous = self.replies.get((caller, key))
        try:
            check_path(self.fleet, action, identifier)
            body = decode(raw)
            ecosystem = (self.fleet.advisories[identifier]["ecosystem"]
                         if action == "amendments" else None)
            validate(action, body, ecosystem)
            require(isinstance(key, str) and 1 <= len(key) <= 200)
            # Journal entries already contain canonical JSON for valid writes.
            if record is None:
                raw = encode(body)
            if previous:
                old_path, old_raw, status, reply = previous
                if path != old_path or raw != old_raw:
                    raise Refusal(409, "idempotency_key_reuse")
                return status, reply, None
            status, response = self.fleet.change(action, identifier, body, saved_plan, team)
        except Refusal as error:
            status, response = error.status, error.body
            if previous or not isinstance(key, str) or not 1 <= len(key) <= 200:
                return status, encode(response), None
            # A missing path might exist later. Preserve a stable JSON identity
            # without changing the precedence of the original path error.
            if status == 404:
                try:
                    raw = encode(decode(raw))
                except Refusal:
                    pass
        reply = encode(response)
        self.replies[caller, key] = path, raw, status, reply
        if record is None:
            header = encode([4, role, team, key, path, status])
            record = zlib.compress(b"\n".join((header, reply, raw)), 1)
        return status, reply, record

    def read(self, action, identifier, team, query):
        check_path(self.fleet, action, identifier, team)
        if action == "deployment":
            return {"deployment": self.fleet.deployment_at(identifier, self.fleet.read_day(query))}
        if action == "advisory":
            return {"advisory": self.fleet.advisories[identifier]}
        if action == "summary":
            return self.fleet.summary(*self.fleet.summary_days(query))
        return self.fleet.exposures(team, query)


def legacy_shape(value):
    """Reconstruct Stage 1's wire format without removing ecosystem from live state."""
    if isinstance(value, dict):
        return {k: legacy_shape(v) for k, v in value.items() if k != "ecosystem"}
    if isinstance(value, list):
        return [legacy_shape(v) for v in value]
    return value


def restore(records):
    """Build a replacement off to the side. Never mutate the live view on bad input."""
    if not records:
        return View()
    reset = decode(records[0])
    validate_reset(reset)
    view = View(reset)
    for record in records[1:]:
        header, reply, raw = zlib.decompress(record).split(b"\n", 2)
        parts = decode(header)
        if len(parts) == 4:
            stage = 1
            role, key, path, status = parts
            team = None
        elif len(parts) == 5:
            stage = 2
            role, team, key, path, status = parts
        else:
            stage, role, team, key, path, status = parts
            require(stage in (3, 4))
        caller = (role, team)
        require(caller in view.fleet.tokens and (caller, key) not in view.replies)
        # Some requests rejected by the old schema are valid in this stage.
        # A recorded refusal must never turn into an applied write on import.
        if stage < 4 and status >= 400:
            require(status in (404, 409, 422) and "error" in decode(reply))
            try:
                raw = encode(decode(raw))
            except Refusal:
                pass
            view.replies[caller, key] = path, raw, status, reply
            continue
        # Reuse the actual decision, even if a future policy changes its ordering.
        plan = None
        if path == "/plans" and status == 201:
            plan = json.loads(reply)["plan"]["upgrades"]
            require(isinstance(plan, list))
            if stage == 1:
                plan = [dict(move, ecosystem="plain") for move in plan]
        actual_status, actual_reply, created = view.write(
            caller, key, path, raw, record=record, saved_plan=plan)
        if stage < 4:
            # Stage 3 retained history back to its own import floor. Only the
            # scan and knowledge cutoffs advance to the end of the Stage 3 prefix.
            view.fleet.scan_floor = view.fleet.day
            if stage < 3:
                view.fleet.floor = view.fleet.day
            if path == "/releases" and stage < 3:
                release = decode(actual_reply)["release"]
                require(release.pop("requires") == [])
                actual_reply = encode({"release": release})
            if path == "/advisories" or path.startswith("/advisories/"):
                advisory = decode(actual_reply)["advisory"]
                del advisory["amended_day"], advisory["withdrawn_day"]
                actual_reply = encode({"advisory": advisory})
            if stage == 1:
                actual_reply = encode(legacy_shape(decode(actual_reply)))
            view.replies[caller, key] = path, raw, status, reply
        require(created is not None and actual_status == status and actual_reply == reply)
    return view


FORMAT = "exposure-journal-4"


def export_state(records):
    packed = b"".join(struct.pack(">I", len(row)) + row for row in records)
    return encode({"format": FORMAT, "sha256": hashlib.sha256(FORMAT.encode() + packed).hexdigest(),
                   "data": base64.b64encode(packed).decode("ascii")})


def unpack(document):
    fields(document, "format sha256 data")
    require(document["format"] in ("exposure-journal-1", "exposure-journal-2",
                                   "exposure-journal-3", FORMAT)
            and isinstance(document["data"], str))
    packed = base64.b64decode(document["data"], validate=True)
    require(base64.b64encode(packed).decode("ascii") == document["data"])
    prefix = b"" if document["format"] == "exposure-journal-1" else document["format"].encode()
    require(hashlib.sha256(prefix + packed).hexdigest() == document["sha256"])
    offset = 0
    records = []
    while offset < len(packed):
        size, = struct.unpack_from(">I", packed, offset)
        offset += 4
        require(0 < size <= len(packed) - offset)
        records.append(packed[offset:offset + size])
        offset += size
    return records


class Service:
    def __init__(self, filename):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, entry BLOB)")
        self.view = restore(self.records())

    def records(self):
        return [entry for entry, in self.db.execute("SELECT entry FROM journal ORDER BY seq")]

    def replace(self, records, view):
        with self.db:
            self.db.execute("DELETE FROM journal")
            self.db.executemany("INSERT INTO journal(entry) VALUES (?)", ((r,) for r in records))
        self.view = view
        return 204, b""

    def request(self, method, target, auth="", key=None, raw=b""):
        path, _, query = target.partition("?")
        path = unquote(path)
        if (method, path) == ("GET", "/health"):
            return 200, b'{"status":"ok"}'
        with self.lock:
            try:
                return self.dispatch(method, path, query, auth, key, raw)
            except Refusal as error:
                return error.status, encode(error.body)

    def dispatch(self, method, path, query, auth, key, raw):
        if (method, path) == ("POST", "/_test/reset"):
            reset = decode(raw)
            validate_reset(reset)
            return self.replace([encode(reset)], View(reset))
        if (method, path) == ("GET", "/_test/export"):
            return 200, export_state(self.records())
        if (method, path) == ("POST", "/_test/import"):
            try:
                records = unpack(decode(raw))
                view = restore(records)
            except (Refusal, ValueError, UnicodeError, IndexError, KeyError, TypeError,
                    AttributeError, RecursionError, struct.error, zlib.error):
                raise Refusal(422, "validation_failed") from None
            return self.replace(records, view)

        scheme, _, token = auth.partition(" ")
        caller = self.view.fleet.callers.get(token)
        if scheme.lower() != "bearer" or not caller:
            raise Refusal(401, "unauthenticated")
        role, team = caller
        if method != "POST":
            action, identifier = route(method, path, role)
            return 200, encode(self.view.read(action, identifier, team, query))

        # No other request can observe a write before its journal commit.
        try:
            status, reply, record = self.view.write(caller, key, path, raw)
            if record is not None:
                with self.db:
                    self.db.execute("INSERT INTO journal(entry) VALUES (?)", (record,))
            return status, reply
        except Refusal:
            raise
        except Exception:
            self.view = restore(self.records())
            raise
