import hashlib
import hmac
import re
import sqlite3
from pathlib import Path

from domain import State
from routes import resource_exists, route_for
import validation as v


FORMAT = "exposure-stage4-journal-v1"
STAGE3_FORMAT = "exposure-stage3-journal-v1"
STAGE2_FORMAT = "exposure-stage2-journal-v1"
STAGE1_FORMAT = "exposure-journal-v2"
PREDECESSORS = (STAGE1_FORMAT, STAGE2_FORMAT, STAGE3_FORMAT)
STAGE1_OPERATIONS = {"release", "advisory", "exploit", "scan", "change", "token", "plan"}


class Journal:
    def __init__(self, data_directory):
        directory = Path(data_directory)
        directory.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(directory / "exposure.sqlite3", check_same_thread=False)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS baseline (id INTEGER PRIMARY KEY CHECK (id = 1), body BLOB);
            CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, entry BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY CHECK (id = 1), floor TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS migration (id INTEGER PRIMARY KEY CHECK (id = 1), floor TEXT NOT NULL);
        """)

    def baseline(self):
        row = self.db.execute("SELECT body FROM baseline WHERE id = 1").fetchone()
        return row[0] if row is not None else b"null"

    def entries(self):
        for (entry,) in self.db.execute("SELECT entry FROM events ORDER BY seq"):
            yield entry

    def history_floor(self):
        row = self.db.execute("SELECT floor FROM history WHERE id = 1").fetchone()
        return int(row[0]) if row is not None else 0

    def migration_floor(self):
        row = self.db.execute("SELECT floor FROM migration WHERE id = 1").fetchone()
        return int(row[0]) if row is not None else 0

    def append(self, entry):
        with self.db:
            self.db.execute("INSERT INTO events(entry) VALUES(?)", (v.encode(entry),))

    def replace(self, baseline, entries, history_floor, migration_floor):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.execute("INSERT OR REPLACE INTO baseline(id, body) VALUES(1, ?)", (baseline,))
            self.db.execute("INSERT OR REPLACE INTO history(id, floor) VALUES(1, ?)", (str(history_floor),))
            self.db.execute("INSERT OR REPLACE INTO migration(id, floor) VALUES(1, ?)", (str(migration_floor),))
            self.db.executemany("INSERT INTO events(entry) VALUES(?)", ((entry,) for entry in entries))


def fingerprint(body):
    return hashlib.sha256(v.encode(body)).digest()


def remember(cache, entry):
    caller, key, path, body, status, response = entry
    response_bytes = None if response is None else v.encode(response)
    cache[(tuple(caller), key)] = (path, fingerprint(body), status, response_bytes)
    return response_bytes


def historical_response(response, origin):
    """Project the historical response shape for replay verification."""
    if "release" in response and origin != STAGE3_FORMAT:
        exclude = {"requires", "ecosystem"} if origin == STAGE1_FORMAT else {"requires"}
        return {"release": {name: value for name, value in response["release"].items() if name not in exclude}}
    if "advisory" in response:
        exclude = {"amended_day", "withdrawn_day"}
        if origin == STAGE1_FORMAT:
            exclude.add("ecosystem")
        return {"advisory": {k: value for k, value in response["advisory"].items() if k not in exclude}}
    if origin != STAGE1_FORMAT:
        return response
    for kind, array in (("deployment", "packages"), ("plan", "upgrades")):
        if kind in response:
            return {kind: {**response[kind], array: [
                {k: value for k, value in record.items() if k != "ecosystem"} for record in response[kind][array]
            ]}}
    return response


def project(state, cache, entry, verify):
    if verify:
        v.require(type(entry) is list and
                  (len(entry) == 6 or len(entry) == 7 and entry[6] in PREDECESSORS))
    origin = entry[6] if len(entry) == 7 else FORMAT
    caller, key, path, body, status, response = entry[:6]
    if verify:
        v.require(type(path) is str and type(caller) is list and len(caller) == 2
                  and all(type(value) is str for value in caller))
    route = route_for("POST", path)
    if verify:
        v.require(route is not None and caller[0] in route.roles)
        v.require(tuple(caller) in state.tokens)
        v.require(resource_exists(state, route, caller))
        v.key(key)
        v.require((tuple(caller), key) not in cache)
        validate_mutation(state, route, body)
        if origin != FORMAT:
            v.require(route.operation not in ("amendment", "withdrawal", "acceptance") and "since" not in body)
        if origin in (STAGE1_FORMAT, STAGE2_FORMAT):
            v.require("requires" not in body)
        if origin == STAGE1_FORMAT:
            v.require(route.operation in STAGE1_OPERATIONS and "ecosystem" not in body)
            if route.operation == "scan":
                v.require(all("ecosystem" not in item for item in body["packages"]))

        upgrades = None
        if route.operation == "plan" and status == 201:
            v.fields(response, ("plan",))
            v.fields(response["plan"], ("day", "slots", "upgrades"))
            upgrades = response["plan"]["upgrades"]
            v.require(type(upgrades) is list)
            if origin == STAGE1_FORMAT:
                for upgrade in upgrades:
                    v.fields(upgrade, ("deployment_id", "package", "version"))
                upgrades = [{**upgrade, "ecosystem": "plain"} for upgrade in upgrades]
        expected_status, expected_body = state.evaluate(route.operation, route.resource, body, upgrades, caller,
                                                        allow_late=origin == FORMAT)
        if origin != FORMAT:
            expected_body = historical_response(expected_body, origin)
        v.require(type(status) is int and status == expected_status)
        v.require(v.encode(response) == v.encode(expected_body))
    if status in (200, 201):
        state.apply(route.operation, route.resource, body)
    remember(cache, entry[:6])


def restore(journal):
    state = State(v.decode(journal.baseline()))
    cache = {}
    for entry in journal.entries():
        project(state, cache, v.decode(entry), verify=False)
    state.history_floor = journal.history_floor()
    state.migration_floor = journal.migration_floor()
    return state, cache


def validate_mutation(state, route, body):
    ecosystem = state.advisories[route.resource].package[0] if route.operation == "amendment" else None
    v.mutation(route.operation, body, ecosystem)


def envelope_prefix(format_name):
    return f'{{"format":"{format_name}","state":'.encode("ascii")


def snapshot_tag(key, payload, format_name):
    mac = hmac.new(key, envelope_prefix(format_name), "sha256")
    mac.update(payload)
    mac.update(b"}")
    return mac.hexdigest()


def export(baseline, entries, history_floor, migration_floor, key):
    payload = (b'{"events":[' + b",".join(entries) + b'],"history_floor":'
               + v.encode(history_floor) + b',"migration_floor":' + v.encode(migration_floor)
               + b',"reset":' + baseline + b"}")
    tag = snapshot_tag(key, payload, FORMAT).encode("ascii")
    return envelope_prefix(FORMAT) + payload + b',"tag":"' + tag + b'"}'


def import_snapshot(document, key):
    v.fields(document, ("format", "state", "tag"))
    format_name = document["format"]
    v.require(format_name in (FORMAT, *PREDECESSORS))
    tag = document["tag"]
    v.require(type(tag) is str and re.fullmatch(r"[0-9a-f]{64}", tag) is not None)
    payload = document["state"]
    required = ("reset", "events")
    if format_name in (FORMAT, STAGE3_FORMAT):
        required += ("history_floor",)
    if format_name == FORMAT:
        required += ("migration_floor",)
    v.fields(payload, required)
    v.require(type(payload["events"]) is list)
    try:
        canonical = v.encode(payload)
    except RecursionError as exc:
        raise v.Invalid from exc
    v.require(hmac.compare_digest(tag, snapshot_tag(key, canonical, format_name)))
    del canonical

    baseline = payload["reset"]
    if baseline is not None:
        v.reset(baseline)
    state = State(baseline)
    if format_name == FORMAT:
        v.integer(payload["migration_floor"], 0)
        state.migration_floor = payload["migration_floor"]
    cache = {}
    entries = []
    for entry in payload["events"]:
        if format_name == STAGE1_FORMAT:
            v.require(type(entry) is list and len(entry) == 6)
            entry = [*entry, STAGE1_FORMAT]
        elif format_name == STAGE2_FORMAT:
            v.require(type(entry) is list and (len(entry) == 6 or len(entry) == 7 and entry[6] == STAGE1_FORMAT))
            if len(entry) == 6:
                entry = [*entry, STAGE2_FORMAT]
        elif format_name == STAGE3_FORMAT:
            v.require(type(entry) is list and (len(entry) == 6 or len(entry) == 7
                                              and entry[6] in (STAGE1_FORMAT, STAGE2_FORMAT)))
            if len(entry) == 6:
                entry = [*entry, STAGE3_FORMAT]
        project(state, cache, entry, verify=True)
        entries.append(v.encode(entry))
    if format_name == STAGE2_FORMAT:
        state.history_floor = state.day
    elif format_name in (FORMAT, STAGE3_FORMAT):
        v.integer(payload["history_floor"], 0, state.day)
        state.history_floor = payload["history_floor"]
        if format_name == STAGE3_FORMAT:
            state.migration_floor = state.day
        else:
            v.integer(state.migration_floor, 0, state.day)
    return state, cache, v.encode(baseline), entries
