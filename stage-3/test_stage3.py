import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
from random import Random
from secrets import token_bytes
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import count, product


TEST_DIRECTORY = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("EXPOSURE_APP_ROOT", TEST_DIRECTORY / "service"))
FIXTURE = {
    "teams": [{"team_id": "alpha", "token": "team-a"}, {"team_id": "beta", "token": "team-b"}],
    "deployments": [
        {"deployment_id": "A", "team_id": "alpha", "criticality": 3, "windows": [0]},
        {"deployment_id": "a", "team_id": "beta", "criticality": 5, "windows": [0, 1, 2]},
        {"deployment_id": "b", "team_id": "alpha", "criticality": 1, "windows": [1]},
    ],
    "feed_token": "feed",
    "scanner_token": "scanner",
    "ops_token": "ops",
}


def send(port, method, path, body=None, token=None, key=None, *, raw=False):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        payload = response.read()
        return response.status, payload if raw else (json.loads(payload) if payload else None)
    finally:
        conn.close()


def wait_ready(port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if send(port, "GET", "/health") == (200, {"status": "ok"}):
                return
        except OSError:
            time.sleep(0.025)
    raise TimeoutError("Service did not become ready")


class Service:
    def __init__(self, directory, key_file, root=ROOT):
        self.directory = directory
        self.key_file = key_file
        self.root = root
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.process = None

    def start(self):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.directory,
                   EXPOSURE_SNAPSHOT_KEY_FILE=str(self.key_file))
        self.process = subprocess.Popen([sys.executable, "-B", str(self.root / "server.py")], env=env)
        wait_ready(self.port)

    def stop(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait(timeout=10)
            self.process = None


class Stage3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key_directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(key_directory.cleanup)
        cls.key_file = Path(key_directory.name, "snapshot.key")
        cls.key_file.write_bytes(token_bytes(32))

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.service = Service(self.directory.name, self.key_file)
        self.addCleanup(self.service.stop)
        self.service.start()
        self.keys = count()
        self.assertEqual(self.request("POST", "/_test/reset", FIXTURE), (204, None))

    def request(self, method, path, body=None, token=None, key=None):
        return send(self.service.port, method, path, body, token, key)

    def mutate(self, path, body, token, key=None):
        return self.request("POST", path, body, token, str(next(self.keys)) if key is None else key)

    def assert_error(self, response, status, code):
        self.assertEqual(response[0], status)
        self.assertEqual(response[1]["error"]["code"], code)
        self.assertTrue(response[1]["error"]["message"])

    def release(self, version, day=0, package="p"):
        result = self.mutate("/releases", {"package": package, "version": version, "day": day}, "feed")
        self.assertEqual(result[0], 201, result)

    def advisory(self, name, day, severity, intervals, package="p"):
        result = self.mutate("/advisories", {
            "advisory_id": name, "package": package,
            "ranges": [{"introduced": lower, "fixed": upper} for lower, upper in intervals],
            "severity": severity, "likelihood": 1000, "day": day,
        }, "feed")
        self.assertEqual(result[0], 201, result)

    def scan(self, deployment, day, *records):
        result = self.mutate(f"/deployments/{deployment}/scans", {
            "day": day, "packages": [{"package": p, "version": v} for p, v in records],
        }, "scanner")
        self.assertEqual(result[0], 200, result)
        return result[1]["deployment"]

    def exposures(self):
        return self.request("GET", "/exposures", token="ops")[1]["exposures"]

    def test_validation_order_and_refusals(self):
        path = "/deployments/missing/scans"
        self.assert_error(self.request("POST", path, b"{"), 401, "unauthenticated")
        self.assert_error(self.request("POST", path, b"{", "feed"), 403, "forbidden")
        self.assert_error(self.request("POST", path, b"{", "scanner"), 404, "not_found")
        invalid = [
            {"day": True, "package": "p", "version": "1.0.0"},
            {"day": 0, "package": "p", "version": "01.0.0"},
            {"day": 0, "package": "p", "version": "1000000000.0.0"},
            {"day": 0, "package": "p", "version": "1.0.0\n"},
            {"day": 0, "package": "p", "version": "1.0.0", "extra": 0},
            b'{"day":0,"day":1,"package":"p","version":"1.0.0"}',
        ]
        for body in invalid:
            self.assert_error(self.mutate("/releases", body, "feed"), 422, "validation_failed")
        release = {"day": 5, "package": "p", "version": "1.0.0"}
        self.assert_error(self.request("POST", "/releases", release, "feed"), 422, "validation_failed")
        self.assert_error(self.request("POST", "/releases", release, "feed", "k" * 201), 422, "validation_failed")
        missing = {"day": 7, "packages": [{"package": "p", "version": "1.0.0"}]}
        refused = self.mutate("/deployments/A/scans", missing, "scanner", "held")
        self.assert_error(refused, 409, "unknown_release")
        self.assertEqual(self.request("GET", "/summary", token="ops")[1]["day"], 0)
        accepted = self.mutate("/releases", release, "feed", "held")
        self.assertEqual(accepted[0], 201)
        self.assertEqual(self.mutate("/releases", dict(reversed(list(release.items()))), "feed", "held"), accepted)
        self.assertEqual(self.mutate("/deployments/A/scans", missing, "scanner", "held"), refused)
        self.assert_error(self.mutate("/deployments/a/scans", missing, "scanner", "held"),
                          409, "idempotency_key_reuse")
        self.assert_error(self.mutate("/releases", dict(release, day=1), "feed"), 409, "stale_time")
        self.assert_error(self.mutate("/releases", release, "feed"), 409, "already_released")
        bad_reset = copy.deepcopy(FIXTURE)
        bad_reset["deployments"][0]["windows"] = [True]
        self.assert_error(self.request("POST", "/_test/reset", bad_reset), 422, "validation_failed")
        self.assertEqual(self.request("GET", "/summary", token="ops")[1]["day"], 5)

    def test_exposure_lifecycle_access_pagination_and_exact_summary(self):
        self.advisory("a", 0, 90, [("1.0.0", "1.10.0")])
        self.release("1.0.0")
        self.release("1.9.0")
        self.release("1.10.0")
        self.scan("A", 2, ("p", "1.0.0"))
        self.scan("a", 2, ("p", "1.9.0"))
        self.advisory("A", 3, 70, [(None, "1.10.0"), ("1.9.0", "1.10.0")])
        self.scan("A", 4, ("p", "1.9.0"))
        page = self.request("GET", "/exposures?limit=1", token="ops")[1]
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in page["exposures"]], [("A", "A")])
        self.assertTrue(page["has_more"])
        page = self.request("GET", "/exposures?after=A%2FA", token="ops")[1]
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in page["exposures"]],
                         [("A", "a"), ("a", "A"), ("a", "a")])
        self.assertFalse(page["has_more"])
        self.assertEqual((page["exposures"][0]["opened_day"], page["exposures"][0]["fix_by"]), (2, 9))
        self.assertEqual(page["exposures"][0]["version"], "1.9.0")
        self.assert_error(self.request("GET", "/deployments/a", token="team-a"), 404, "not_found")
        self.assert_error(self.request("GET", "/exposures?deployment_id=a", token="team-a"), 404, "not_found")
        self.assert_error(self.request("GET", "/exposures?limit=0", token="ops"), 422, "validation_failed")
        self.assert_error(self.request("GET", "/exposures?after=a/a/a", token="ops"), 422, "validation_failed")
        self.assertEqual({x["deployment_id"] for x in self.request("GET", "/exposures", token="team-a")[1]["exposures"]},
                         {"A"})
        self.scan("A", 5, ("p", "1.10.0"))
        self.scan("A", 6, ("p", "1.9.0"))
        result = self.mutate("/advisories/a/exploited", {"day": 9}, "feed")
        self.assertEqual(result[1]["advisory"]["exploited_day"], 9)
        self.assertEqual(self.request("GET", "/advisories/a", token="ops"), result)
        self.assertEqual(self.request("GET", "/summary", token="ops")[1],
                         {"day": 9, "open_exposures": 4, "overdue": 0, "exploited_open": 2, "risk": 7760})
        day = 10 ** 120
        result = self.mutate("/deployments/A/changes", {"day": day, "criticality": 4, "windows": [6, 2]}, "ops")
        self.assertEqual(result[1]["deployment"]["windows"], [6, 2])
        self.assertEqual(self.request("GET", "/summary", token="ops")[1],
                         {"day": day, "open_exposures": 4, "overdue": 4, "exploited_open": 2, "risk": 43650})
        reopened = next(x for x in self.exposures() if (x["deployment_id"], x["advisory_id"]) == ("A", "a"))
        self.assertEqual((reopened["opened_day"], reopened["fix_by"]), (6, 13))
        self.scan("A", day)
        self.assertEqual({x["deployment_id"] for x in self.exposures()}, {"a"})

    def test_plan_windows_targets_slots_and_scanner_authority(self):
        for version in ("1.0.0", "1.9.0", "1.10.0"):
            self.release(version)
        self.release("2.0.0", package="q")
        self.release("2.0.1", package="q")
        self.advisory("one", 0, 70, [(None, "1.9.0")])
        self.advisory("two", 0, 95, [("1.9.0", "1.10.0")])
        self.advisory("zero", 0, 0, [(None, "2.0.1")], package="q")
        self.advisory("new", 0, 1, [("2.0.1", None)], package="q")
        for deployment in ("A", "a", "b"):
            public = self.scan(deployment, 0, ("q", "2.0.0"), ("p", "1.0.0"))
            self.assertEqual([x["package"] for x in public["packages"]], ["p", "q"])
        before = self.exposures()
        result = self.mutate("/plans", {"day": 0, "slots": 20}, "ops")
        self.assertEqual(result[0], 201)
        self.assertEqual(result[1]["plan"]["upgrades"], [
            {"deployment_id": "A", "ecosystem": "plain", "package": "p", "version": "1.10.0"},
            {"deployment_id": "a", "ecosystem": "plain", "package": "p", "version": "1.10.0"},
            {"deployment_id": "a", "ecosystem": "plain", "package": "q", "version": "2.0.1"},
            {"deployment_id": "A", "ecosystem": "plain", "package": "q", "version": "2.0.1"},
        ])
        self.assertEqual(self.exposures(), before)
        self.assert_error(self.mutate("/plans", {"day": 0, "slots": 0}, "ops"), 409, "already_planned")
        result = self.mutate("/plans", {"day": 1, "slots": 0}, "ops")
        self.assertEqual(result[1]["plan"]["upgrades"], [])
        self.scan("A", 1, ("p", "1.10.0"), ("q", "2.0.1"))
        self.assertEqual([(x["advisory_id"], x["opened_day"]) for x in self.exposures() if x["deployment_id"] == "A"],
                         [("new", 1)])

    def test_rotation_concurrency_and_hard_restart(self):
        payload = {"day": 2, "package": "p", "version": "1.0.0"}
        with ThreadPoolExecutor(max_workers=50) as clients:
            outcomes = list(clients.map(lambda _: self.mutate("/releases", payload, "feed", "same"), range(50)))
        self.assertEqual(len(outcomes), 50)
        self.assertTrue(all(result == outcomes[0] for result in outcomes))
        self.assertEqual(outcomes[0][0], 201)
        refused_body = dict(payload)
        refused = self.mutate("/releases", refused_body, "feed", "refused")
        self.assert_error(refused, 409, "already_released")
        self.assertEqual(self.mutate("/tokens", {"role": "feed", "token": "new-feed", "day": 3}, "ops"),
                         (200, {"token": {"role": "feed", "day": 3}}))
        self.assertEqual(self.mutate("/tokens", {"team_id": "alpha", "token": "new-team", "day": 3}, "ops"),
                         (200, {"token": {"team_id": "alpha", "day": 3}}))
        self.assert_error(self.mutate("/tokens", {"role": "scanner", "token": "feed", "day": 4}, "ops"),
                          409, "token_taken")
        self.service.stop()
        self.service.start()
        self.assert_error(self.mutate("/releases", payload, "feed", "same"), 401, "unauthenticated")
        self.assertEqual(self.mutate("/releases", payload, "new-feed", "same"), outcomes[0])
        self.assertEqual(self.mutate("/releases", refused_body, "new-feed", "refused"), refused)
        self.assertEqual(self.request("GET", "/deployments/A", token="new-team")[0], 200)
        self.assertEqual(self.request("GET", "/summary", token="ops")[1]["day"], 3)

    def test_export_import_to_separate_instance_and_invalid_import_atomicity(self):
        self.release("1.0.0")
        self.release("1.1.0")
        self.advisory("only", 0, 70, [(None, "1.1.0")])
        self.scan("A", 0, ("p", "1.0.0"))
        plan = self.mutate("/plans", {"day": 0, "slots": 2}, "ops", "plan")
        self.mutate("/tokens", {"role": "scanner", "token": "new-scanner", "day": 1}, "ops")
        missing = {"day": 2, "packages": [{"package": "p", "version": "2.0.0"}]}
        refused = self.mutate("/deployments/A/scans", missing, "new-scanner", "refused")
        self.assert_error(refused, 409, "unknown_release")
        self.mutate("/deployments/A/changes", {"day": 3, "criticality": 5}, "ops")
        snapshot = self.request("GET", "/_test/export")[1]
        self.assertEqual(set(snapshot), {"format", "state", "tag"})

        # A reset-only journal is consistent on its own, but it has no valid tag.
        altered = copy.deepcopy(snapshot)
        altered["state"]["events"].clear()
        canonical = json.dumps(altered["state"], sort_keys=True, separators=(",", ":")).encode()
        unauthenticated = dict(altered, tag=hashlib.sha256(canonical).hexdigest())
        legacy = {"format": "exposure-journal-v1", "state": altered["state"],
                  "sha256": unauthenticated["tag"]}
        missing_tag = {name: value for name, value in snapshot.items() if name != "tag"}

        with tempfile.TemporaryDirectory() as directory:
            clone = Service(directory, self.key_file)
            try:
                clone.start()
                before = send(clone.port, "GET", "/_test/export")
                self.assert_error(send(clone.port, "POST", "/_test/import", unauthenticated),
                                  422, "validation_failed")
                self.assertEqual(send(clone.port, "GET", "/_test/export"), before)
                self.assertEqual(send(clone.port, "POST", "/_test/import", snapshot), (204, None))
                for invalid in (altered, unauthenticated, legacy, missing_tag, dict(snapshot, tag="invalid")):
                    self.assert_error(send(clone.port, "POST", "/_test/import", invalid), 422, "validation_failed")
                    self.assertEqual(send(clone.port, "GET", "/_test/export")[1], snapshot)
                clone.stop()
                clone.start()
                self.assertEqual(send(clone.port, "GET", "/_test/export")[1], snapshot)
                self.assertEqual(send(clone.port, "GET", "/summary", token="ops"),
                                 (200, {"day": 3, "open_exposures": 1, "overdue": 0,
                                        "exploited_open": 0, "risk": 350}))
                for path, token in (("/deployments/A", "team-a"), ("/exposures", "ops"),
                                    ("/advisories/only", "ops")):
                    self.assertEqual(send(clone.port, "GET", path, token=token),
                                     self.request("GET", path, token=token))
                self.assertEqual(send(clone.port, "POST", "/plans", {"slots": 2, "day": 0}, "ops", "plan"), plan)
                self.assertEqual(send(clone.port, "POST", "/deployments/A/scans", missing,
                                      "new-scanner", "refused"), refused)
                self.assert_error(send(clone.port, "POST", "/deployments/A/scans", missing,
                                       "scanner", "refused"), 401, "unauthenticated")
            finally:
                clone.stop()

    def test_import_rejects_genuine_snapshot_from_different_key(self):
        self.release("1.0.0")
        snapshot = self.request("GET", "/_test/export")
        with tempfile.TemporaryDirectory() as directory:
            other_key = Path(directory, "snapshot.key")
            other_key.write_bytes(token_bytes(32))
            other = Service(directory, other_key)
            try:
                other.start()
                foreign = send(other.port, "GET", "/_test/export")
                self.assertEqual(foreign[0], 200)
                self.assert_error(self.request("POST", "/_test/import", foreign[1]), 422, "validation_failed")
                self.assertEqual(self.request("GET", "/_test/export"), snapshot)
            finally:
                other.stop()

    def test_ecosystem_order_aliases_and_reported_spelling(self):
        examples = {
            "plain": ("1.9.0", "1.9.0", "1.10.0", "1.10.0"),
            "wren": ("1.2.0-rc+first", "1.2.0-rc+other", "1.2.0-2", "1.2.0-2+metadata"),
            "heron": ("0!1.2rc1", "1.2.0rc1", "1.2.post1", "0!1.2.0.post1"),
            "crane": ("01.2~rc01", "0:1.02~rc1-00", "1.2", "01.02-0"),
        }
        reports = []
        for ecosystem, (old, old_alias, target, target_alias) in examples.items():
            package = {"ecosystem": ecosystem, "package": "same"}
            self.assertEqual(self.mutate("/releases", {**package, "version": old, "day": 0}, "feed")[0], 201)
            self.assert_error(self.mutate("/releases", {**package, "version": old_alias, "day": 0}, "feed"),
                              409, "already_released")
            self.assertEqual(self.mutate("/releases", {**package, "version": target, "day": 0}, "feed")[0], 201)
            advisory = {**package, "day": 0, "advisory_id": ecosystem, "severity": 75, "likelihood": 800}
            ranges = [{"introduced": old_alias, "fixed": target_alias}]
            self.assertEqual(self.mutate("/advisories", {**advisory, "ranges": ranges}, "feed")[1]
                             ["advisory"]["ranges"], ranges)
            self.assert_error(self.mutate("/advisories", {
                **advisory, "ranges": [{"introduced": target, "fixed": target_alias}],
            }, "feed"), 422, "validation_failed")
            reports.append({**package, "version": old_alias})
        scan = self.mutate("/deployments/A/scans", {"day": 0, "packages": reports}, "scanner")
        self.assertEqual(scan[1]["deployment"]["packages"], sorted(reports, key=lambda row: row["ecosystem"]))
        for report in reports:
            ecosystem = report["ecosystem"]
            status, page = self.request("GET", f"/exposures?ecosystem={ecosystem}&limit=1", token="ops")
            self.assertEqual((status, page["has_more"], len(page["exposures"])), (200, False, 1))
            self.assertEqual(page["exposures"][0]["version"], report["version"])
        self.assert_error(self.request("GET", "/exposures?ecosystem=", token="ops"), 422, "validation_failed")
        plan = self.mutate("/plans", {"day": 0, "slots": 4}, "ops")[1]["plan"]
        self.assertEqual({row["ecosystem"]: row["version"] for row in plan["upgrades"]},
                         {ecosystem: versions[2] for ecosystem, versions in examples.items()})

    def test_freezes_and_yanks_across_grouped_slots(self):
        for ecosystem in ("plain", "heron"):
            for value in ("1.0.0", "2.0.0", "3.0.0"):
                self.assertEqual(self.mutate("/releases", {
                    "day": 0, "package": "p", "ecosystem": ecosystem, "version": value,
                }, "feed")[0], 201)
            self.mutate("/advisories", {"advisory_id": ecosystem, "ecosystem": ecosystem, "package": "p",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "severity": 95 if ecosystem == "heron" else 60, "likelihood": 0, "day": 0}, "feed")
        packages = [{"package": "p", "version": "1.0.0"},
                    {"package": "p", "ecosystem": "heron", "version": "1"}]
        for deployment in ("A", "a", "b"):
            self.assertEqual(self.mutate(f"/deployments/{deployment}/scans",
                                         {"day": 0, "packages": packages}, "scanner")[0], 200)
        yank = {"ecosystem": "heron", "package": "p", "version": "2", "day": 0}
        result = self.mutate("/yanks", yank, "feed", "y")
        self.assertEqual(result, (200, {"yank": dict(yank, version="2.0.0")}))
        self.assertEqual(self.mutate("/yanks", yank, "feed", "y"), result)
        self.assert_error(self.mutate("/yanks", yank, "feed"), 409, "already_yanked")
        self.assert_error(self.mutate("/yanks", dict(yank, version="4"), "feed"), 409, "unknown_release")
        self.assertEqual(self.mutate("/deployments/b/scans", {"day": 0, "packages": [
            {"package": "p", "ecosystem": "heron", "version": "2"},
        ]}, "scanner")[0], 200)
        instructions = {"deployment_id": "A", "from": 7, "until": 7, "day": 0}
        self.assert_error(self.mutate("/freezes", instructions, "team-b"), 404, "not_found")
        frozen = self.mutate("/freezes", instructions, "team-a", "freeze")
        self.assertEqual(frozen, (201, {"freeze": instructions}))
        self.assertEqual(self.mutate("/freezes", instructions, "team-a", "freeze"), frozen)
        self.assertEqual(self.mutate("/freezes", dict(instructions, **{"from": 8, "until": 13}), "ops")[0], 201)
        for day in (0, 7, 14):
            plan = self.mutate("/plans", {"day": day, "slots": 1}, "ops")[1]["plan"]
            self.assertEqual(plan["upgrades"], [
                {"deployment_id": dep, "ecosystem": "heron", "package": "p", "version": "3.0.0"}
                for dep in (("a",) if day == 7 else ("A", "a"))
            ])
        self.assertTrue(all(exposure["version"] in ("1", "1.0.0") for exposure in self.exposures()))
        snapshot = self.request("GET", "/_test/export")[1]
        self.assertEqual(self.request("POST", "/_test/import", snapshot), (204, None))
        self.assertEqual(self.mutate("/freezes", instructions, "team-a", "freeze"), frozen)

    def test_accepted_stage1_export_replays_original_bytes(self):
        previous_root = Path(os.environ.get("EXPOSURE_STAGE1_ROOT", TEST_DIRECTORY.parent / "stage-1"))
        if not (previous_root / "server.py").is_file():
            self.skipTest("Stage 1 source is needed for the migration fixture")
        with tempfile.TemporaryDirectory() as directory:
            previous = Service(directory, self.key_file, previous_root)
            try:
                previous.start()
                old = previous.port
                self.assertEqual(send(old, "POST", "/_test/reset", FIXTURE), (204, None))
                release = {"day": 0, "package": "p", "version": "1.0.0"}
                calls = [
                    ("/releases", release, "feed", "old-release", 201),
                    ("/releases", release, "feed", "refused-release", 409),
                    ("/releases", dict(release, version="2.0.0"), "feed", "target", 201),
                    ("/advisories", {"day": 0, "advisory_id": "older", "package": "p",
                     "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 0},
                     "feed", "old-advisory", 201),
                    ("/deployments/A/scans", {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
                     "scanner", "old-scan", 200),
                    ("/plans", {"day": 0, "slots": 1}, "ops", "old-plan", 201),
                ]
                responses = []
                for path, body, token, key, expected_status in calls:
                    response = send(old, "POST", path, body, token, key, raw=True)
                    self.assertEqual(response[0], expected_status)
                    responses.append(response)
                self.assertEqual(send(old, "POST", "/tokens", {
                    "day": 1, "role": "feed", "token": "new-feed",
                }, "ops", "rotate")[0], 200)
                snapshot = send(old, "GET", "/_test/export")[1]
            finally:
                previous.stop()

        self.assertEqual(self.request("POST", "/_test/import", snapshot), (204, None))
        self.assertEqual(self.exposures()[0]["ecosystem"], "plain")
        self.assertEqual(self.request("GET", "/advisories/older", token="ops")[1]["advisory"]["ecosystem"], "plain")
        updated = self.mutate("/releases", {"day": 2, "package": "p", "version": "3.0.0"}, "new-feed")
        self.assertEqual(updated[1]["release"]["ecosystem"], "plain")
        migrated = self.request("GET", "/_test/export")[1]
        self.assertEqual(self.request("POST", "/_test/import", migrated), (204, None))
        self.service.stop()
        self.service.start()
        for (path, body, token, key, _), expected in zip(calls, responses):
            token = "new-feed" if token == "feed" else token
            self.assertEqual(send(self.service.port, "POST", path, body, token, key, raw=True), expected)

    def test_requirements_validation_and_via_through_cycles(self):
        dependency = lambda name: {"package": name, "range": {"introduced": "1.0", "fixed": "2.0"}}
        base = {"ecosystem": "heron", "version": "1.0", "day": 0}
        invalid = [
            [dependency("origin")], [dependency("child"), dependency("child")],
            [{"package": "child", "range": {"introduced": "1.0", "fixed": "1.0.0"}}],
            [{"package": "child", "range": {"introduced": None, "fixed": None}, "ecosystem": "plain"}],
            [dependency(f"pkg{i}") for i in range(11)],
        ]
        for value in invalid:
            self.assert_error(self.mutate("/releases", dict(base, package="origin", requires=value), "feed"),
                              422, "validation_failed")
        for name, targets in (("app", ["mid"]), ("worker", ["leaf"]), ("mid", ["leaf"]), ("leaf", ["mid"]),
                              ("alone-a", ["alone-b"]), ("alone-b", ["alone-a"]), ("solo", [])):
            body = dict(base, package=name, requires=[dependency(target) for target in targets])
            self.assertEqual(self.mutate("/releases", body, "feed"), (201, {"release": body}))
            self.mutate("/advisories", {
                "advisory_id": name, "ecosystem": "heron", "package": name,
                "ranges": [{"introduced": None, "fixed": None}], "day": 0, "severity": 40, "likelihood": 0,
            }, "feed")
        packages = [{"package": name, "ecosystem": "heron", "version": "0!1"}
                    for name in ("app", "worker", "mid", "leaf", "alone-a", "alone-b", "solo")]
        self.assertEqual(self.mutate("/deployments/A/scans", {"packages": packages, "day": 0}, "scanner")[0], 200)
        self.assertEqual({row["package"]: row["via"] for row in self.exposures()}, {
            "app": ["app"], "worker": ["worker"], "mid": ["app", "worker"], "leaf": ["app", "worker"],
            "alone-a": [], "alone-b": [], "solo": ["solo"],
        })

    def test_coordinated_repair_grouping_reverse_requirements_and_missing_package(self):
        def dependency(name, low=None, high=None):
            return {"package": name, "range": {"introduced": low, "fixed": high}}

        for package, version, requirements in (
            ("lib", "1.0", []), ("lib", "1.1", []), ("lib", "2.0", []),
            ("api", "1", [dependency("lib", high="1.1.0")]),
            ("api", "2", [dependency("lib", low="1.1"), dependency("missing")]),
            ("api", "2.1", [dependency("lib", low="1.1")]),
            ("api", "2.2", [dependency("lib", high="1.1")]),
            ("worker", "1", [dependency("lib", high="1.1")]),
            ("worker", "2", [dependency("lib", low="1.1", high="2")]),
            ("other", "1", [dependency("not-installed")]),
        ):
            result = self.mutate("/releases", {"day": 0, "ecosystem": "heron", "package": package,
                                 "version": version, "requires": requirements}, "feed")
            self.assertEqual(result[0], 201, result)
        self.mutate("/advisories", {
            "advisory_id": "unpatched", "day": 0, "ecosystem": "heron", "package": "lib",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 95, "likelihood": 0,
        }, "feed")
        self.mutate("/deployments/b/changes", {"day": 0, "windows": [0]}, "ops")
        for deployment, spelling in (("A", "1.0.0"), ("a", "0!1"), ("b", "1")):
            packages = [{"package": name, "ecosystem": "heron",
                         "version": "2.2" if deployment == "b" and name == "api" else spelling}
                        for name in ("lib", "api", "worker", "other")]
            self.assertEqual(self.mutate(f"/deployments/{deployment}/scans",
                                         {"day": 0, "packages": packages}, "scanner")[0], 200)
        two = self.mutate("/plans", {"day": 0, "slots": 2}, "ops")[1]["plan"]
        self.assertEqual(two["upgrades"], [])
        three = self.mutate("/plans", {"day": 7, "slots": 3}, "ops")[1]["plan"]
        self.assertEqual({(item["deployment_id"], item["package"], item["version"]) for item in three["upgrades"]},
                         {(deployment, package, version) for deployment in ("A", "a")
                          for package, version in (("lib", "1.1"), ("api", "2.1"), ("worker", "2"))})
        self.assertEqual(len(self.exposures()), 3)
        snapshot = self.request("GET", "/_test/export")[1]
        self.assertEqual(self.request("POST", "/_test/import", snapshot), (204, None))

    def test_history_at_end_of_day_includes_same_day_changes(self):
        for version in ("1.0.0", "1.1.0", "2.0.0"):
            self.release(version)
        requirement = {"package": "p", "range": {"introduced": None, "fixed": "1.1.0"}}
        self.mutate("/releases", {"day": 0, "package": "app", "version": "1.0.0", "requires": [requirement]}, "feed")
        self.advisory("A1", 1, 90, [(None, "2.0.0")])
        self.scan("A", 2, ("p", "1.0.0"), ("app", "1.0.0"))
        self.scan("A", 2, ("p", "1.1.0"), ("app", "1.0.0"))
        self.mutate("/deployments/A/changes", {"day": 2, "criticality": 4, "windows": [6]}, "ops")
        self.mutate("/advisories/A1/exploited", {"day": 5}, "feed")
        self.scan("A", 11, ("p", "2.0.0"))
        self.scan("A", 11, ("p", "1.0.0"))
        self.scan("A", 14)

        for value in ("15", "-1", "", "2.0"):
            self.assert_error(self.request("GET", f"/summary?as_of={value}", token="ops"), 422, "validation_failed")
        self.assert_error(self.request("GET", "/deployments/a?as_of=bad", token="team-a"), 404, "not_found")
        self.assertEqual(self.request("GET", "/deployments/A?as_of=1", token="team-a")[1]
                         ["deployment"]["last_scan_day"], None)
        historical = self.request("GET", "/deployments/A?as_of=2", token="ops")[1]["deployment"]
        self.assertEqual((historical["criticality"], historical["windows"], historical["last_scan_day"]), (4, [6], 2))
        page = self.request("GET", "/exposures?as_of=2&ecosystem=plain&limit=1&after=A/A0", token="ops")[1]
        row = page["exposures"][0]
        self.assertEqual((row["via"], row["version"], row["fix_by"], row["exploited"]),
                         (["app"], "1.1.0", 9, False))
        for day, risk, overdue, exploited in ((2, 360, 0, 0), (5, 3600, 0, 1),
                                              (9, 3600, 0, 1), (10, 18000, 1, 1), (11, 3600, 0, 1)):
            self.assertEqual(self.request("GET", f"/summary?as_of={day}", token="ops")[1], {
                "day": day, "open_exposures": 1, "overdue": overdue, "exploited_open": exploited, "risk": risk,
            })
        reopened = self.request("GET", "/exposures?as_of=11&deployment_id=A", token="team-a")[1]["exposures"][0]
        self.assertEqual((reopened["opened_day"], reopened["fix_by"], reopened["via"]), (11, 18, ["p"]))
        self.assertEqual(self.exposures(), [])
        snapshot = self.request("GET", "/_test/export")[1]
        self.assertEqual(self.request("POST", "/_test/import", snapshot), (204, None))
        self.service.stop()
        self.service.start()
        self.assertEqual(self.request("GET", "/exposures?as_of=2&ecosystem=plain&limit=1&after=A/A0",
                                      token="ops")[1], page)

    def test_bundle_reuse_rechecks_the_advisory_and_installed_reverse_requirement(self):
        def publish(package, version, requirements=()):
            result = self.mutate("/releases", {"day": 0, "ecosystem": "heron", "package": package,
                                 "version": version, "requires": list(requirements)}, "feed")
            self.assertEqual(result[0], 201)

        for version in ("1", "1.5", "2", "3"):
            publish("lib", version)
        publish("client", "1", [{"package": "lib", "range": {"introduced": None, "fixed": None}}])
        publish("client", "2", [{"package": "lib", "range": {"introduced": None, "fixed": "2"}}])
        status, _ = self.mutate("/yanks", {"day": 0, "ecosystem": "heron", "package": "lib",
                                "version": "1.5.0"}, "feed")
        self.assertEqual(status, 200)
        for name, lower, upper in (("early", None, "1.5"), ("later", "1.5", "3")):
            status, _ = self.mutate("/advisories", {"advisory_id": name, "day": 0, "ecosystem": "heron",
                                    "package": "lib", "ranges": [{"introduced": lower, "fixed": upper}],
                                    "severity": 90, "likelihood": 0}, "feed")
            self.assertEqual(status, 201)
        self.mutate("/deployments/b/changes", {"day": 0, "windows": [0]}, "ops")
        for deployment, library, client in (("a", "1", "1"), ("A", "1.5", "1"), ("b", "1", "2")):
            status, _ = self.mutate(f"/deployments/{deployment}/scans", {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "lib", "version": library},
                {"ecosystem": "heron", "package": "client", "version": client},
            ]}, "scanner")
            self.assertEqual(status, 200)

        status, body = self.mutate("/plans", {"day": 0, "slots": 2}, "ops")
        self.assertEqual(status, 201)
        self.assertEqual(body["plan"]["upgrades"], [
            {"deployment_id": "a", "ecosystem": "heron", "package": "lib", "version": "2"},
            {"deployment_id": "A", "ecosystem": "heron", "package": "lib", "version": "3"},
        ])

    def test_stage2_migration_preserves_exact_responses_and_history_floor(self):
        previous_root = Path(os.environ.get("EXPOSURE_STAGE2_ROOT", TEST_DIRECTORY.parent / "stage-2" / "service"))
        if not (previous_root / "server.py").is_file():
            self.skipTest("Stage 2 source is needed for the migration fixture")
        with tempfile.TemporaryDirectory() as directory:
            previous = Service(directory, self.key_file, previous_root)
            try:
                previous.start()
                old = previous.port
                self.assertEqual(send(old, "POST", "/_test/reset", FIXTURE), (204, None))
                release = {"day": 1, "ecosystem": "heron", "package": "p", "version": "1.0"}
                accepted = send(old, "POST", "/releases", release, "feed", "accepted", raw=True)
                refused = send(old, "POST", "/releases", release, "feed", "refused", raw=True)
                self.assertEqual((accepted[0], refused[0]), (201, 409))
                self.assertEqual(send(old, "POST", "/deployments/A/changes",
                                      {"day": 5, "criticality": 5}, "ops", "change")[0], 200)
                snapshot = send(old, "GET", "/_test/export")[1]
            finally:
                previous.stop()

        self.assertEqual(self.request("POST", "/_test/import", snapshot), (204, None))
        self.assert_error(self.request("GET", "/summary?as_of=4", token="ops"), 422, "validation_failed")
        self.assertEqual(self.request("GET", "/deployments/A?as_of=5", token="ops")[1]
                         ["deployment"]["criticality"], 5)
        promoted = self.mutate("/releases", dict(release, version="2", day=7), "feed")
        self.assertEqual(promoted[1]["release"]["requires"], [])
        native = self.request("GET", "/_test/export")[1]
        self.assertEqual(self.request("POST", "/_test/import", native), (204, None))
        self.service.stop()
        self.service.start()
        self.assert_error(self.request("GET", "/exposures?as_of=4", token="ops"), 422, "validation_failed")
        self.assertEqual(self.request("GET", "/summary?as_of=5", token="ops")[1]["day"], 5)
        for key, expected in (("accepted", accepted), ("refused", refused)):
            self.assertEqual(send(self.service.port, "POST", "/releases", release, "feed", key, raw=True), expected)


class Versions(unittest.TestCase):
    def test_comparison_edges(self):
        sys.path.insert(0, str(ROOT))
        try:
            from ecosystems import version_key
        finally:
            sys.path.pop(0)
        chains = {
            "wren": ["1.0.0-A", "1.0.0-a", "1.0.0-a.B", "1.0.0-a.1", "1.0.0-1",
                     "1.0.0-2", "1.0.0-10", "1.0.0"],
            "heron": ["1.2.dev0", "1.2a0", "1.2b0", "1.2rc0", "1.2", "1.2.post0", "1!0"],
            "crane": ["0~~", "0~", "0", "0A", "0a", "0.", "0+", "1-0~", "1", "1-1", "1-02", "1:0"],
        }
        for ecosystem, chain in chains.items():
            keys = [version_key(ecosystem, value) for value in chain]
            self.assertEqual(keys, sorted(set(keys)))
        self.assertEqual(version_key("crane", "0:01a-00"), version_key("crane", "1a0"))
        self.assertEqual(version_key("heron", "0!1.2.0"), version_key("heron", "1.2"))
        for ecosystem, examples in {
            "wren": ("1.0.0-01", "1.0.0-1000000000", "1.0.0+" + "a" * 59),
            "heron": ("1.2.3.4.5.6", "1.2.post01", "1.2rc1.post2", "01!2"),
            "crane": ("1000000000", "1-0000000000", "01:1", "1-1-2"),
        }.items():
            for invalid in examples:
                with self.assertRaises(ValueError):
                    version_key(ecosystem, invalid)


class Planner(unittest.TestCase):
    def test_dependency_search_matches_exhaustive_small_fleets(self):
        sys.path.insert(0, str(ROOT))
        try:
            from domain import State
            from ecosystems import version_key
            from planning import DependencySearch, slot_key
        finally:
            sys.path.pop(0)

        rng = Random(737)
        names = ("app", "core", "lib", "worker")
        packages = tuple(("heron", name) for name in names)
        versions = tuple(version_key("heron", str(i)) for i in range(3))
        for _ in range(80):
            state = State(FIXTURE)
            constraints = {}
            for package in names:
                for version in range(3):
                    touches = rng.sample([dep for dep in names if dep != package], rng.randrange(3))
                    rules = []
                    for target in touches:
                        minimum = rng.randrange(3)
                        maximum = rng.randint(minimum + 1, 3)
                        rules.append((target, minimum, maximum))
                    constraints[package, version] = rules
                    state.apply("release", None, {"day": 0, "ecosystem": "heron", "package": package,
                        "version": str(version), "requires": [
                            {"package": target, "range": {"introduced": str(minimum), "fixed": str(maximum)}}
                            for target, minimum, maximum in rules
                        ]})
            state.apply("scan", "A", {"day": 0, "packages": [
                {"ecosystem": "heron", "package": name, "version": "0"} for name in names
            ]})
            search = DependencySearch(state, state.deployments["A"], "heron")
            seed = rng.randrange(len(names))
            budget = rng.randrange(4)
            shared = {(package, target) for package in packages for target in versions[1:] if rng.randrange(4) == 0}
            used = {slot_key("a", package, target) for package, target in shared}
            proposal = search.solve("A", {}, (packages[seed], versions[1:]), used, budget)

            def admissible(candidate):
                if candidate[seed] == 0:
                    return False
                by_name = dict(zip(names, candidate))
                if sum(changed != 0 and (package, versions[changed]) not in shared
                       for package, changed in zip(packages, candidate)) > budget:
                    return False
                for package, version in by_name.items():
                    for target, minimum, maximum in constraints[package, version]:
                        target_version = by_name[target]
                        if (version or target_version) and not minimum <= target_version < maximum:
                            return False
                return True

            possible = any(admissible(candidate) for candidate in product(range(3), repeat=len(names)))
            self.assertEqual(proposal is not None, possible)
            if proposal is not None:
                self.assertTrue(admissible(tuple(versions.index(proposal.get(package, versions[0]))
                                                 for package in packages)))

    def test_scoring_matches_direct_risk_calculation(self):
        sys.path.insert(0, str(ROOT))
        try:
            from domain import State
            from planning import make_plan
        finally:
            sys.path.pop(0)

        rng = Random(197)
        releases = [f"1.0.{i}" for i in range(15)]
        for _ in range(30):
            state = State(FIXTURE)
            for version in releases:
                state.apply("release", None, {"day": 0, "package": "p", "version": version})
            for i in range(12):
                ranges = []
                for _ in range(3):
                    left, right = sorted(rng.sample(releases, 2), key=releases.index)
                    ranges.append({"introduced": left, "fixed": right})
                state.apply("advisory", None, {
                    "day": 0, "advisory_id": f"A{i:02}", "package": "p", "ranges": ranges,
                    "severity": rng.randrange(101), "likelihood": 0,
                })
            for i, deployment in enumerate(state.deployments.values()):
                deployment.windows = [0, i + 1]
                state.apply("scan", deployment.deployment_id, {
                    "day": i * 7, "packages": [{"package": "p", "version": rng.choice(releases)}],
                })
            for name in rng.sample(list(state.advisories), 4):
                state.apply("exploit", name, {"day": 21})
            day, slots = rng.choice((28, 91, 98, 182)), rng.randrange(4)

            expected = []
            for deployment in state.deployments.values():
                horizon = deployment.windows[1]
                current = releases.index(deployment.packages[("plain", "p")])
                advisory_sets = [
                    {a.advisory_id for a in state.advisories.values() if a.contains((1, 0, patch))}
                    for patch in range(len(releases))
                ]
                current_set = advisory_sets[current]
                self.assertEqual(current_set, set(deployment.exposures))
                candidates = []
                for target in range(current + 1, len(releases)):
                    target_set = advisory_sets[target]
                    if not current_set - target_set:
                        continue
                    score = 0
                    for offset in range(horizon):
                        for advisory_id in current_set ^ target_set:
                            advisory = state.advisories[advisory_id]
                            weight = advisory.severity * (10 if advisory.exploited_day is not None else 1)
                            if advisory_id in current_set:
                                overdue = day + offset > deployment.exposures[advisory_id].fix_by
                                score += weight * (5 if overdue else 1)
                            else:
                                score -= weight
                    candidates.append((-score * deployment.criticality, target))
                if candidates:
                    loss, target = min(candidates)
                    expected.append((loss, deployment.deployment_id, target))
            self.assertEqual(make_plan(state, day, slots), [
                {"deployment_id": deployment_id, "ecosystem": "plain", "package": "p", "version": releases[target]}
                for _, deployment_id, target in sorted(expected)[:slots]
            ])


def verify_capacity(port):
    """Exercise the stated volume and concurrency limits on a disposable instance."""
    fixture = {
        "teams": [{"team_id": f"team{i:02}", "token": f"token{i:02}"} for i in range(20)],
        "deployments": [
            {"deployment_id": f"D{i:03}", "team_id": f"team{i % 20:02}", "criticality": i % 5 + 1,
             "windows": [0] if i % 2 else [0, 3]}
            for i in range(300)
        ],
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    }
    assert send(port, "POST", "/_test/reset", fixture) == (204, None)
    keys = count()
    slowest = 0.0

    def post(path, body, token, status):
        nonlocal slowest
        start = time.monotonic()
        actual, result = send(port, "POST", path, body, token, str(next(keys)))
        slowest = max(slowest, time.monotonic() - start)
        assert actual == status, (path, actual, result)
        return result

    others = [f"pkg{i:02}" for i in range(99)]
    for package in others:
        post("/releases", {"package": package, "version": "1.0.0", "day": 0}, "feed", 201)
    for patch in range(2901):
        post("/releases", {"package": "p", "version": f"1.0.{patch}", "day": 0}, "feed", 201)
    for i in range(600):
        ranges = [{"introduced": None, "fixed": f"1.0.{i + 1}"}]
        for j in range(9):
            lower = 600 + (i * 13 + j * 253) % 2280
            ranges.append({"introduced": f"1.0.{lower}", "fixed": f"1.0.{lower + 19}"})
        post("/advisories", {"advisory_id": f"A{i:03}", "package": "p", "ranges": ranges,
                            "severity": 10 + i % 91, "likelihood": 500, "day": 0}, "feed", 201)
    for i in range(300):
        packages = [{"package": "p", "version": f"1.0.{i}"}]
        packages.extend({"package": others[(i + j) % 99], "version": "1.0.0"} for j in range(29))
        post(f"/deployments/D{i:03}/scans", {"day": i // 2, "packages": packages}, "scanner", 200)

    start = time.monotonic()
    plan = post("/plans", {"day": 175, "slots": 1000}, "ops", 201)["plan"]
    plan_time = time.monotonic() - start
    assert len(plan["upgrades"]) == 300
    for upgrade in plan["upgrades"]:
        assert upgrade["package"] == "p"
        assert int(upgrade["version"].split(".")[-1]) > int(upgrade["deployment_id"][1:])

    start = time.monotonic()
    status, summary = send(port, "GET", "/summary", token="ops")
    summary_time = time.monotonic() - start
    assert status == 200 and summary["open_exposures"] == sum(600 - i for i in range(300))
    start = time.monotonic()
    status, historical = send(port, "GET", "/summary?as_of=174", token="ops")
    history_time = time.monotonic() - start
    assert status == 200 and historical["day"] == 174 and historical["open_exposures"] == summary["open_exposures"]

    def read_page(i):
        start = time.monotonic()
        status, page = send(port, "GET", f"/exposures?after=D{i:03}/A050&limit=100", token="ops")
        assert status == 200 and len(page["exposures"]) == 100
        return time.monotonic() - start

    with ThreadPoolExecutor(max_workers=50) as clients:
        concurrent_time = max(clients.map(read_page, range(50)))
    status, snapshot = send(port, "GET", "/_test/export")
    assert status == 200
    start = time.monotonic()
    assert send(port, "POST", "/_test/import", snapshot) == (204, None)
    import_time = time.monotonic() - start
    assert send(port, "GET", "/summary", token="ops") == (200, summary)
    print(f"Capacity fixture: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, "
          f"30 packages per deployment; {summary['open_exposures']:,} open exposures.")
    print(f"Plan {plan_time:.3f}s, slowest mutation {slowest:.3f}s, summary {summary_time:.3f}s, "
          f"historical summary {history_time:.3f}s, "
          f"slowest of 50 concurrent pages {concurrent_time:.3f}s, import {import_time:.3f}s.")
    assert max(plan_time, slowest, summary_time, history_time, concurrent_time) < 1 and import_time < 10


if __name__ == "__main__":
    unittest.main()
