import os
from concurrent.futures import ThreadPoolExecutor
from itertools import count
from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

from test_stage3 import FIXTURE, Service, send


class Stage4(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.key = Path(directory.name, "snapshot.key")
        self.key.write_bytes(token_bytes(32))
        self.service = Service(str(Path(directory.name, "journal")), self.key)
        self.addCleanup(self.service.stop)
        self.service.start()
        self.keys = count()
        self.assertEqual(self.send("POST", "/_test/reset", FIXTURE), (204, None))

    def send(self, *args, **kwargs):
        return send(self.service.port, *args, **kwargs)

    def get(self, path, status=200, token="ops"):
        observed, body = self.send("GET", path, token=token)
        self.assertEqual(observed, status, body)
        return body

    def post(self, path, body, token, status, key=None, *, raw=False):
        observed, response = self.send("POST", path, body, token, key or str(next(self.keys)), raw=raw)
        self.assertEqual(observed, status, response)
        return response

    def fail(self, path, body, token, status, code, key=None):
        self.assertEqual(self.post(path, body, token, status, key)["error"]["code"], code)

    def bounds(self, fixed):
        return [{"introduced": None, "fixed": fixed}]

    def setup_package(self, ecosystem="plain"):
        for version in ("1.0.0", "2.0.0", "3.0.0"):
            self.post("/releases", {"package": "p", "version": version, "ecosystem": ecosystem, "day": 0},
                      "feed", 201)

    def advisory(self, name="adv", day=0, severity=75, fixed="2.0.0", ecosystem="plain"):
        return self.post("/advisories", {"advisory_id": name, "package": "p", "ecosystem": ecosystem,
                                         "ranges": self.bounds(fixed), "severity": severity, "likelihood": 100,
                                         "day": day}, "feed", 201)["advisory"]

    def scan(self, day, version, deployment="A", ecosystem="plain", key=None):
        inventory = [] if version is None else [{"package": "p", "version": version, "ecosystem": ecosystem}]
        return self.post(f"/deployments/{deployment}/scans", {"day": day, "packages": inventory},
                         "scanner", 200, key)["deployment"]

    def plan(self, day):
        return self.post("/plans", {"day": day, "slots": 2}, "ops", 201)["plan"]["upgrades"]

    def rows(self, query=""):
        return self.get("/exposures" + query)["exposures"]

    def test_amendment_deadlines_moment_order_and_withdrawal(self):
        self.setup_package()
        self.scan(1, "1.0.0")
        report = self.advisory(day=2, fixed="3.0.0")
        self.assertIsNone(report["amended_day"])
        self.assertIsNone(report["withdrawn_day"])
        path = "/advisories/adv/amendments"
        self.fail(path, {"day": 8}, "feed", 422, "validation_failed")
        self.fail(path, {"day": 8, "ranges": self.bounds("2.0")}, "feed", 422, "validation_failed")
        self.assertEqual(self.post(path, {"day": 8, "severity": 95}, "feed", 200)["advisory"]["amended_day"], 8)
        self.assertEqual((self.rows()[0]["opened_day"], self.rows()[0]["fix_by"]), (2, 9))
        self.assertEqual(self.rows("?as_of=7")[0]["fix_by"], 32)
        self.scan(10, "2.0.0")
        self.assertEqual(self.get("/summary")["risk"], 1425)
        self.post(path, {"day": 10, "ranges": self.bounds("2.0.0")}, "feed", 200)
        self.assertEqual(self.rows(), [])
        self.post(path, {"day": 10, "ranges": self.bounds("3.0.0"), "severity": 40}, "feed", 200)
        self.assertEqual((self.rows()[0]["opened_day"], self.rows()[0]["fix_by"]), (10, 100))
        self.assertEqual(self.get("/summary")["risk"], 120)
        closed = self.post("/advisories/adv/withdrawal", {"day": 11}, "feed", 200)["advisory"]
        self.assertEqual((closed["ranges"], closed["amended_day"], closed["withdrawn_day"]),
                         (self.bounds("3.0.0"), 10, 11))
        self.assertEqual(self.rows(), [])
        self.assertEqual(len(self.rows("?as_of=10&known=11")), 1)
        for suffix, body in (("amendments", {"day": 11, "severity": 0}),
                             ("withdrawal", {"day": 11}), ("exploited", {"day": 11})):
            self.fail(f"/advisories/adv/{suffix}", body, "feed", 409, "withdrawn")

    def test_late_scans_and_knowledge_prefix_with_backdated_exploitation(self):
        self.setup_package()
        self.advisory(day=1)
        self.scan(1, "1.0.0")
        self.scan(5, "1.0.0")
        path = "/advisories/adv/exploited"
        self.fail(path, {"day": 7, "since": 8}, "feed", 422, "validation_failed")
        self.fail(path, {"day": 7, "since": 0}, "feed", 409, "before_publication")
        self.assertEqual(self.post(path, {"day": 7, "since": 2}, "feed", 200)["advisory"]["exploited_day"], 2)
        self.assertEqual(self.rows("?as_of=2")[0]["exploited"], True)
        self.assertEqual(self.rows("?as_of=2&known=5")[0]["exploited"], False)
        self.assertEqual(self.rows("?as_of=2&known=7")[0]["exploited"], True)
        self.post("/plans", {"day": 17, "slots": 0}, "ops", 201)
        self.fail("/deployments/A/scans", {"day": 2, "packages": []}, "scanner", 409, "stale_time")
        late = self.scan(3, None)
        self.assertEqual((late["last_scan_day"], late["packages"][0]["version"]), (5, "1.0.0"))
        self.assertEqual(self.get("/deployments/A?as_of=4")["deployment"]["packages"], [])
        self.assertEqual(self.rows("?as_of=4"), [])
        self.assertEqual(self.rows("?as_of=4&known=5")[0]["opened_day"], 1)
        self.assertEqual(self.get("/summary?as_of=4&known=7")["risk"], 2250)
        self.assertEqual(self.get("/summary?as_of=4&known=17")["risk"], 0)
        self.assertEqual(self.rows()[0]["opened_day"], 5)

        # A second late report on the same effective day follows the first.
        self.scan(3, "1.0.0")
        self.assertEqual(self.rows("?as_of=4")[0]["opened_day"], 3)
        self.assertEqual(self.rows()[0]["opened_day"], 3)
        self.assertEqual(self.rows("?as_of=5&known=5")[0]["opened_day"], 1)
        for query in ("?known=17", "?as_of=4&known=3", "?as_of=4&known=18", "?as_of=4&known=17&known=17"):
            for endpoint in ("/summary", "/exposures"):
                self.assertEqual(self.get(endpoint + query, 422)["error"]["code"], "validation_failed")

        native = self.send("GET", "/_test/export")
        self.assertEqual(self.send("POST", "/_test/import", native[1]), (204, None))
        self.service.stop()
        self.service.start()
        self.assertEqual(self.send("GET", "/_test/export"), native)
        self.assertEqual(self.rows("?as_of=4&known=5")[0]["opened_day"], 1)
        self.assertEqual(self.rows("?as_of=4")[0]["opened_day"], 3)

    def test_late_scan_can_erase_a_history_row_that_remains_visible_with_known(self):
        self.setup_package()
        self.advisory(day=5)
        self.scan(4, "1.0.0")  # Accepted late, before the next advance.
        self.assertEqual(self.rows()[0]["opened_day"], 5)
        self.post("/advisories/adv/amendments", {"day": 5, "severity": 95, "ranges": self.bounds("3.0.0")},
                  "feed", 200)
        self.post("/plans", {"day": 6, "slots": 0}, "ops", 201)
        self.scan(4, None)
        self.assertEqual(self.rows("?as_of=5"), [])
        remembered = self.rows("?as_of=5&known=5")[0]
        self.assertEqual((remembered["opened_day"], remembered["fix_by"]), (5, 12))
        self.assertEqual(self.get("/summary?as_of=5&known=5")["open_exposures"], 1)

    def test_summary_shares_equivalent_histories_with_separate_risk_and_order(self):
        self.setup_package()
        self.post("/releases", {"package": "p", "version": "2.1.0", "day": 0}, "feed", 201)
        self.advisory(severity=95, fixed="3.0.0")
        for deployment in ("A", "a", "b"):
            self.scan(1, "1.0.0", deployment)
        self.scan(5, "2.0.0", "A")
        self.scan(5, "2.1.0", "b")
        self.post("/advisories/adv/amendments",
                  {"day": 5, "ranges": [{"introduced": "2.0.0", "fixed": "3.0.0"}]}, "feed", 200)
        self.scan(5, "2.0.0", "a")
        self.post("/acceptances", {"day": 5, "until": 9, "deployment_id": "b", "advisory_id": "adv"},
                  "team-a", 201)
        self.post("/plans", {"day": 11, "slots": 0}, "ops", 201)

        through_acceptance = {"day": 9, "open_exposures": 3, "overdue": 1, "exploited_open": 0,
                              "risk": (3 * 5 + 5) * 95}
        self.assertEqual(self.get("/summary?as_of=9"), through_acceptance)
        self.assertEqual(self.get("/summary?as_of=10"), {**through_acceptance, "day": 10, "overdue": 2,
                                                         "risk": (3 * 5 + 5 + 1 * 5) * 95})
        query = "/summary?as_of=9"

        def race_summary(action, expected_status):
            before = self.send("GET", query, token="ops")
            gate = Barrier(8)

            def read():
                gate.wait()
                return self.send("GET", query, token="ops")

            with ThreadPoolExecutor(max_workers=7) as clients:
                reads = [clients.submit(read) for _ in range(7)]
                gate.wait()
                action()
                after = self.send("GET", query, token="ops")
                self.assertEqual(after[0], expected_status)
                for response in reads:
                    self.assertIn(response.result(), (before, after))
            return after[1]

        corrected = {**through_acceptance, "open_exposures": 2}
        self.assertEqual(race_summary(lambda: self.scan(6, None, "b"), 200), corrected)
        self.assertEqual(self.get("/summary?as_of=9&known=10"), through_acceptance)
        snapshot = self.send("GET", "/_test/export")[1]
        race_summary(lambda: self.assertEqual(self.send("POST", "/_test/reset", FIXTURE), (204, None)), 422)
        self.assertEqual(race_summary(
            lambda: self.assertEqual(self.send("POST", "/_test/import", snapshot), (204, None)), 200
        ), corrected)
        self.service.stop()
        self.service.start()
        self.assertEqual(self.get(query), corrected)
        self.assertEqual(self.get("/summary?as_of=9&known=10"), through_acceptance)

    def test_summary_keeps_each_packages_opening_after_late_scans(self):
        self.setup_package()
        self.post("/releases", {"package": "q", "version": "1.0.0", "day": 0}, "feed", 201)
        self.advisory(severity=95)
        self.post("/advisories", {"advisory_id": "archive", "package": "q", "ranges": self.bounds(None),
                                 "severity": 90, "likelihood": 0, "day": 0}, "feed", 201)
        p = {"package": "p", "version": "1.0.0"}
        q = {"package": "q", "version": "1.0.0"}

        def scan(deployment, day, packages):
            self.post(f"/deployments/{deployment}/scans", {"day": day, "packages": packages}, "scanner", 200)

        scan("A", 1, [p, q])
        scan("a", 1, [p])
        scan("a", 3, [p, q])
        self.post("/plans", {"day": 11, "slots": 0}, "ops", 201)
        remembered = {"day": 10, "open_exposures": 4, "overdue": 3, "exploited_open": 0, "risk": 5600}
        self.assertEqual(self.get("/summary?as_of=10"), remembered)
        scan("a", 2, [q])
        self.assertEqual(self.get("/summary?as_of=10"), {**remembered, "risk": 5500})
        scan("a", 2, [])
        self.assertEqual(self.get("/summary?as_of=10"), {**remembered, "risk": 3700, "overdue": 2})
        self.assertEqual(self.get("/summary?as_of=10&known=10"), remembered)

    def test_summary_tracks_intermediate_closures_between_scans(self):
        self.setup_package()
        self.advisory(severity=95, fixed="3.0.0")
        for deployment, version in (("A", "1.0.0"), ("a", "1.0.0"), ("b", "2.0.0")):
            self.scan(0, version, deployment)
        self.scan(5, "2.0.0", "A")
        amendment = "/advisories/adv/amendments"
        self.post(amendment, {"day": 5, "ranges": [{"introduced": "2.0.0", "fixed": "3.0.0"}]}, "feed", 200)
        self.post(amendment, {"day": 5, "ranges": self.bounds("3.0.0")}, "feed", 200)
        self.post("/plans", {"day": 11, "slots": 0}, "ops", 201)
        expected = {"day": 8, "open_exposures": 3, "overdue": 2, "exploited_open": 0,
                    "risk": (3 * 5 + 5 + 1 * 5) * 95}
        self.assertEqual(self.get("/summary?as_of=8"), expected)
        self.assertEqual(self.get("/summary?as_of=8&known=10"), expected)
        self.assertEqual({row["deployment_id"]: row["opened_day"] for row in self.rows("?as_of=8")},
                         {"A": 0, "a": 5, "b": 0})

    def test_acceptance_overlap_expiry_and_rule4_for_plain_and_grouped(self):
        for ecosystem in ("plain", "wren"):
            with self.subTest(ecosystem=ecosystem):
                self.assertEqual(self.send("POST", "/_test/reset", FIXTURE), (204, None))
                self.setup_package(ecosystem)
                self.advisory(severity=95, ecosystem=ecosystem)
                self.scan(0, "1.0.0", ecosystem=ecosystem)
                body = {"deployment_id": "A", "advisory_id": "adv", "day": 8, "until": 14}
                self.fail("/acceptances", body, "team-b", 404, "not_found")
                self.fail("/acceptances", {**body, "advisory_id": "missing"}, "ops", 409, "not_exposed")
                self.fail("/acceptances", {**body, "until": 7}, "ops", 422, "validation_failed")
                before = self.post("/acceptances", body, "team-a", 201, "first", raw=True)
                self.assertEqual(self.rows()[0]["accepted_until"], 14)
                self.post("/acceptances", {**body, "day": 9, "until": 10}, "ops", 201)
                self.assertEqual(self.rows()[0]["accepted_until"], 14)
                self.post("/acceptances", {**body, "day": 10, "until": 15}, "ops", 201)
                self.post("/advisories/adv/exploited", {"day": 10}, "feed", 200)
                self.assertEqual(self.get("/summary")["exploited_open"], 1)
                self.assertEqual(self.get("/summary")["risk"], 0)
                self.assertFalse(self.rows()[0]["overdue"])
                self.assertEqual(self.plan(14), [])
                self.assertEqual(self.get("/summary?as_of=7")["risk"], 285)
                self.assertEqual(self.rows("?as_of=8&known=14")[0]["accepted_until"], 14)
                self.assertEqual(self.rows("?as_of=14")[0]["accepted_until"], 15)
                upgrades = self.plan(21)
                self.assertEqual([(row["package"], row["version"]) for row in upgrades], [("p", "2.0.0")])
                self.assertEqual(self.rows()[0]["version"], "1.0.0")
                self.assertIsNone(self.rows()[0]["accepted_until"])
                self.assertTrue(self.rows()[0]["overdue"])
                self.assertEqual(self.get("/summary")["risk"], 14250)
                self.assertEqual(self.rows("?as_of=15")[0]["accepted_until"], 15)
                self.assertEqual(self.get("/summary?as_of=15")["risk"], 0)
                self.assertEqual(self.post("/acceptances", body, "team-a", 201, "first", raw=True), before)

    def test_dependency_bundle_closes_the_unaccepted_advisory(self):
        self.setup_package("wren")
        for version, lower, upper in (("1.0.0", None, "2.0.0"), ("2.0.0", "2.0.0", None)):
            self.post("/releases", {"package": "app", "version": version, "ecosystem": "wren", "day": 0,
                                    "requires": [{"package": "p", "range": {"introduced": lower, "fixed": upper}}]},
                      "feed", 201)
        self.advisory("accepted", severity=75, ecosystem="wren")
        self.advisory("required", severity=95, fixed="3.0.0", ecosystem="wren")
        self.post("/deployments/A/changes", {"day": 0, "criticality": 5}, "ops", 200)
        packages = [{"package": name, "ecosystem": "wren", "version": "1.0.0"} for name in ("app", "p")]
        for deployment in ("A", "a"):
            self.post(f"/deployments/{deployment}/scans", {"day": 0, "packages": packages}, "scanner", 200)
        self.post("/acceptances", {"deployment_id": "A", "advisory_id": "accepted", "day": 0, "until": 7},
                  "team-a", 201)
        self.post("/acceptances", {"deployment_id": "a", "advisory_id": "required", "day": 0, "until": 7},
                  "team-b", 201)
        upgrades = self.plan(0)
        self.assertEqual({(row["deployment_id"], row["package"], row["version"]) for row in upgrades},
                         {(deployment, package, version) for deployment in ("A", "a")
                          for package, version in (("app", "2.0.0"), ("p", "3.0.0"))})
        native = self.send("GET", "/_test/export")
        self.assertEqual(self.send("POST", "/_test/import", native[1]), (204, None))

    def test_genuine_stage3_migration_and_native_restart(self):
        previous = Path(os.environ.get("EXPOSURE_STAGE3_ROOT", Path(__file__).parent.parent / "stage-3" / "service"))
        if not (previous / "server.py").is_file():
            self.skipTest("Stage 3 source is needed for the migration fixture")
        with TemporaryDirectory() as directory:
            source = Service(directory, self.key, previous)
            try:
                source.start()
                old = source.port
                self.assertEqual(send(old, "POST", "/_test/reset", FIXTURE), (204, None))
                release = {"day": 0, "package": "p", "version": "1.0.0"}
                report = {"day": 1, "advisory_id": "adv", "package": "p", "ranges": self.bounds("2.0.0"),
                          "severity": 95, "likelihood": 0}
                scan = {"day": 2, "packages": [{"package": "p", "version": "1.0.0"}]}
                self.assertEqual(send(old, "POST", "/releases", release, "feed", "release")[0], 201)
                accepted = send(old, "POST", "/advisories", report, "feed", "report", raw=True)
                self.assertEqual(accepted[0], 201)
                self.assertEqual(send(old, "POST", "/deployments/A/scans", scan, "scanner", "scan")[0], 200)
                self.assertEqual(send(old, "POST", "/plans", {"day": 5, "slots": 0}, "ops", "plan")[0], 201)
                stale = send(old, "POST", "/deployments/A/scans", scan, "scanner", "stale", raw=True)
                self.assertEqual(stale[0], 409)
                status, snapshot = send(old, "GET", "/_test/export")
                self.assertEqual((status, snapshot["format"]), (200, "exposure-stage3-journal-v1"))
            finally:
                source.stop()
        self.assertEqual(self.send("POST", "/_test/import", snapshot), (204, None))
        self.assertEqual(self.rows("?as_of=3")[0]["opened_day"], 2)
        self.get("/summary?as_of=3&known=4", 422)
        self.assertEqual(self.rows("?as_of=3&known=5")[0]["opened_day"], 2)
        self.fail("/deployments/A/scans", {"day": 4, "packages": []}, "scanner", 409, "stale_time", "floor")
        self.post("/plans", {"day": 6, "slots": 0}, "ops", 201)
        self.scan(5, None)
        self.assertEqual(self.rows("?as_of=5"), [])
        self.assertEqual(self.rows("?as_of=5&known=5")[0]["opened_day"], 2)
        native = self.send("GET", "/_test/export")
        self.assertEqual(self.send("POST", "/_test/import", native[1]), (204, None))
        self.service.stop()
        self.service.start()
        self.assertEqual(self.send("GET", "/_test/export"), native)
        self.assertEqual(self.send("POST", "/advisories", report, "feed", "report", raw=True), accepted)
        self.assertEqual(self.send("POST", "/deployments/A/scans", scan, "scanner", "stale", raw=True), stale)
        self.get("/summary?as_of=4&known=4", 422)
        self.fail("/deployments/A/scans", {"day": 4, "packages": []}, "scanner", 409, "stale_time", "new-floor")
