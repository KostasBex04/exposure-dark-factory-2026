import hashlib
import hmac
import re
import sqlite3
from pathlib import Path

from domain import State
from routes import resource_exists, route_for
import validation as v


FORMAT = "exposure-journal-v2"
ENVELOPE_PREFIX = f'{{"format":"{FORMAT}","state":'.encode("ascii")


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
        """)

    def baseline(self):
        row = self.db.execute("SELECT body FROM baseline WHERE id = 1").fetchone()
        return row[0] if row is not None else b"null"

    def entries(self):
        for (entry,) in self.db.execute("SELECT entry FROM events ORDER BY seq"):
            yield entry

    def append(self, entry):
        with self.db:
            self.db.execute("INSERT INTO events(entry) VALUES(?)", (v.encode(entry),))

    def replace(self, baseline, entries=()):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.execute("INSERT OR REPLACE INTO baseline(id, body) VALUES(1, ?)", (baseline,))
            self.db.executemany("INSERT INTO events(entry) VALUES(?)", ((entry,) for entry in entries))


def fingerprint(body):
    return hashlib.sha256(v.encode(body)).digest()


def remember(cache, entry):
    caller, key, path, body, status, response = entry
    response_bytes = None if response is None else v.encode(response)
    cache[(tuple(caller), key)] = (path, fingerprint(body), status, response_bytes)
    return response_bytes


def project(state, cache, entry, verify):
    if verify:
        v.require(type(entry) is list and len(entry) == 6)
    caller, key, path, body, status, response = entry
    if verify:
        v.require(type(path) is str and type(caller) is list)
    route = route_for("POST", path)
    if verify:
        v.require(route is not None and caller == [route.roles[0], ""])
        v.require(tuple(caller) in state.tokens)
        v.require(resource_exists(state, route, caller))
        v.key(key)
        v.require((tuple(caller), key) not in cache)
        v.mutation(route.operation, body)

        upgrades = None
        if route.operation == "plan" and status == 201:
            v.fields(response, ("plan",))
            v.fields(response["plan"], ("day", "slots", "upgrades"))
            upgrades = response["plan"]["upgrades"]
            v.require(type(upgrades) is list)
        expected_status, expected_body = state.evaluate(route.operation, route.resource, body, upgrades)
        v.require(type(status) is int and status == expected_status)
        v.require(v.encode(response) == v.encode(expected_body))
    if status in (200, 201):
        state.apply(route.operation, route.resource, body)
    remember(cache, entry)


def restore(journal):
    state = State(v.decode(journal.baseline()))
    cache = {}
    for entry in journal.entries():
        project(state, cache, v.decode(entry), verify=False)
    return state, cache


def snapshot_tag(key, payload):
    mac = hmac.new(key, ENVELOPE_PREFIX, "sha256")
    mac.update(payload)
    mac.update(b"}")
    return mac.hexdigest()


def export(baseline, entries, key):
    payload = b'{"events":[' + b",".join(entries) + b'],"reset":' + baseline + b"}"
    tag = snapshot_tag(key, payload).encode("ascii")
    return ENVELOPE_PREFIX + payload + b',"tag":"' + tag + b'"}'


def import_snapshot(document, key):
    v.fields(document, ("format", "state", "tag"))
    v.require(document["format"] == FORMAT)
    tag = document["tag"]
    v.require(type(tag) is str and re.fullmatch(r"[0-9a-f]{64}", tag) is not None)
    payload = document["state"]
    v.fields(payload, ("reset", "events"))
    v.require(type(payload["events"]) is list)
    try:
        canonical = v.encode(payload)
    except RecursionError as exc:
        raise v.Invalid from exc
    v.require(hmac.compare_digest(tag, snapshot_tag(key, canonical)))
    del canonical

    baseline = payload["reset"]
    if baseline is not None:
        v.reset(baseline)
    state = State(baseline)
    cache = {}
    entries = []
    for entry in payload["events"]:
        project(state, cache, entry, verify=True)
        entries.append(v.encode(entry))
    return state, cache, v.encode(baseline), entries
