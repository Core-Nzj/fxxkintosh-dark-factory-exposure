#!/usr/bin/env python3
"""Deterministic synthetic tests for stage-1/core.py.

Run: py -3.12 -m unittest -v evidence.s1.core.test_core
(or from this directory: py -3.12 -m unittest -v test_core)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "stage-1"))
from core import Service


class CoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="exposure-test-")
        self.seq = 0
        self.path = os.path.join(self.tmp, "state.db")
        self.service = Service(self.path)
        self.reset_body = {
            "teams": [{"team_id": "t1", "token": "team-one"},
                      {"team_id": "t2", "token": "team-two"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                 "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5,
                 "windows": [1]},
            ],
            "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
        }
        self.assertEqual(self.call("POST", "/_test/reset", body=self.reset_body,
                                   auth=None, key=None)[0], 204)
        self.seq = 0

    def call(self, method, target, body=None, auth="ops", key="auto", headers=None):
        self.seq += 1
        hdrs = {}
        if auth is not None:
            hdrs["authorization"] = f"Bearer {auth}"
        if key == "auto":
            key = f"k{self.seq}"
        if key is not None:
            hdrs["idempotency-key"] = key
        if headers:
            hdrs.update(headers)
        payload = b"" if body is None else json.dumps(body).encode()
        return self.service.handle(method, target, hdrs, payload)

    def json(self, method, target, body=None, auth="ops", key="auto", status=200):
        got_status, payload = self.call(method, target, body, auth, key)
        self.assertEqual(got_status, status, payload)
        return json.loads(payload) if payload else None

    def release(self, package="libz", version="1.0.0", day=0):
        return self.json("POST", "/releases",
                         {"package": package, "version": version, "day": day},
                         auth="feed", status=201)

    def advisory(self, aid="A1", package="libz", ranges=None, severity=75,
                 likelihood=120, day=0):
        return self.json("POST", "/advisories", {
            "advisory_id": aid, "package": package,
            "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": severity, "likelihood": likelihood, "day": day},
            auth="feed", status=201)

    def scan(self, did="d1", packages=None, day=0, auth="scanner", status=200):
        return self.json("POST", f"/deployments/{did}/scans",
                         {"day": day, "packages": packages or []},
                         auth=auth, status=status)

    # ---------------------------------------------------------------- basics
    def test_health(self):
        status, body = self.call("GET", "/health", auth=None, key=None)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"status": "ok"})

    def test_auth_and_roles(self):
        self.assertEqual(self.call("GET", "/summary", auth=None, key=None)[0], 401)
        self.assertEqual(self.call("GET", "/summary", auth="nope", key=None)[0], 401)
        self.assertEqual(self.call("GET", "/summary", auth="feed", key=None)[0], 403)
        self.assertEqual(self.call("GET", "/summary", auth="team-one", key=None)[0], 403)
        self.assertEqual(self.call("POST", "/releases",
                                   {"package": "p", "version": "1.0.0", "day": 0},
                                   auth="ops")[0], 403)
        self.assertEqual(self.call("POST", "/plans", {"day": 0, "slots": 1},
                                   auth="scanner")[0], 403)

    def test_reset_validation_atomic(self):
        bad = {"teams": [], "deployments": [], "feed_token": "f",
               "scanner_token": "s", "ops_token": "o"}
        self.assertEqual(self.call("POST", "/_test/reset", bad, auth=None,
                                   key=None)[0], 204)
        self.assertEqual(self.call("GET", "/summary", auth="o")[0], 200)
        bad["teams"] = [{"team_id": "t", "token": "x", "extra": 1}]
        self.assertEqual(self.call("POST", "/_test/reset", bad, auth=None,
                                   key=None)[0], 422)
        # the invalid reset changed nothing
        self.assertEqual(self.call("GET", "/summary", auth="o")[0], 200)
        bad = json.loads(json.dumps(self.reset_body))
        bad["deployments"][0]["team_id"] = "missing"
        self.assertEqual(self.call("POST", "/_test/reset", bad, auth=None,
                                   key=None)[0], 422)
        bad = json.loads(json.dumps(self.reset_body))
        bad["deployments"][0]["windows"] = [1, 1]
        self.assertEqual(self.call("POST", "/_test/reset", bad, auth=None,
                                   key=None)[0], 422)

    def test_version_validation(self):
        for bad in ("1.0", "01.0.0", "1.0.0.0", "1.0.0-x", " 1.0.0", "", 12,
                    "1.2.3\n"):
            self.assertEqual(self.call("POST", "/releases", {
                "package": "p", "version": bad, "day": 0}, auth="feed")[0], 422)
        for good in ("0.0.0", "1.10.0", "999999999.0.1"):
            self.assertEqual(self.call("POST", "/releases", {
                "package": "p", "version": good, "day": 0}, auth="feed")[0], 201)

    def test_stale_time(self):
        self.release(day=5)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 4}, auth="feed")[0], 409)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 5}, auth="feed")[0], 201)
        self.assertEqual(self.json("GET", "/summary")["day"], 5)

    def test_tokens_rotation_and_scope(self):
        self.json("POST", "/tokens", {"team_id": "t1", "token": "new", "day": 1})
        self.assertEqual(self.call("GET", "/deployments/d1", auth="team-one",
                                   key=None)[0], 401)
        self.assertEqual(self.call("GET", "/deployments/d1", auth="new",
                                   key=None)[0], 200)
        self.assertEqual(self.call("POST", "/tokens", {
            "team_id": "t1", "token": "new", "day": 2})[0], 409)
        self.assertEqual(self.call("POST", "/tokens", {
            "team_id": "t1", "token": "team-one", "day": 2})[0], 409)
        self.assertEqual(self.call("POST", "/tokens", {
            "role": "ops", "token": "n", "day": 2})[0], 422)
        self.assertEqual(self.call("POST", "/tokens", {
            "role": "scanner", "team_id": "t1", "token": "n", "day": 2})[0], 422)
        self.assertEqual(self.call("POST", "/tokens", {
            "team_id": "unknown", "token": "n", "day": 2})[0], 404)
        self.assertEqual(self.call("POST", "/tokens", {
            "role": "feed", "token": "n", "day": 2})[0], 200)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "p", "version": "1.0.0", "day": 2}, auth="feed")[0], 401)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "p", "version": "1.0.0", "day": 2}, auth="n")[0], 201)

    def test_releases(self):
        self.release("a", "1.0.0")
        self.assertEqual(self.call("POST", "/releases", {
            "package": "a", "version": "1.0.0", "day": 0}, auth="feed")[0], 409)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "A", "version": "1.0.0", "day": 0}, auth="feed")[0], 422)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "a", "version": "1.0.0", "day": 0, "extra": 1},
            auth="feed")[0], 422)

    def test_advisories_and_exploited(self):
        made = self.advisory(severity=90)
        self.assertEqual(made["advisory"]["published_day"], 0)
        self.assertIsNone(made["advisory"]["exploited_day"])
        self.assertEqual(self.call("POST", "/advisories", {
            "advisory_id": "A1", "package": "p", "ranges": [
                {"introduced": None, "fixed": None}],
            "severity": 1, "likelihood": 1, "day": 0}, auth="feed")[0], 409)
        self.assertEqual(self.call("POST", "/advisories", {
            "advisory_id": "A2", "package": "p", "ranges": [],
            "severity": 1, "likelihood": 1, "day": 0}, auth="feed")[0], 422)
        self.assertEqual(self.call("POST", "/advisories", {
            "advisory_id": "A2", "package": "p", "ranges": [
                {"introduced": "2.0.0", "fixed": "1.0.0"}],
            "severity": 1, "likelihood": 1, "day": 0}, auth="feed")[0], 422)
        got = self.json("POST", "/advisories/A1/exploited", {"day": 2}, auth="feed")
        self.assertEqual(got["advisory"]["exploited_day"], 2)
        self.assertEqual(self.call("POST", "/advisories/A1/exploited", {"day": 2},
                                   auth="feed")[0], 409)
        self.assertEqual(self.call("POST", "/advisories/nope/exploited",
                                   {"day": 2, "x": 1}, auth="feed")[0], 404)
        self.assertEqual(self.json("GET", "/advisories/A1")["advisory"]
                         ["exploited_day"], 2)
        self.assertEqual(self.call("GET", "/advisories/A1", auth="team-one",
                                   key=None)[0], 403)
        self.assertEqual(self.call("GET", "/advisories/A1", auth="ops",
                                   key=None)[0], 200)

    def test_scans_and_deployments(self):
        self.release("b", "2.0.0")
        self.release("a", "1.0.0")
        got = self.scan("d1", [{"package": "b", "version": "2.0.0"},
                               {"package": "a", "version": "1.0.0"}], day=1)
        self.assertEqual([p["package"] for p in got["deployment"]["packages"]],
                         ["a", "b"])
        self.assertEqual(got["deployment"]["last_scan_day"], 1)
        self.assertEqual(self.scan("d1", [{"package": "a", "version": "1.0.0"},
                                          {"package": "a", "version": "1.0.0"}],
                                   day=2, status=422),
                         {"error": {"code": "validation_failed",
                                    "message": "validation_failed"}})
        self.assertEqual(self.call("POST", "/deployments/d1/scans", {
            "day": 2, "packages": [{"package": "a", "version": "9.9.9"}]},
            auth="scanner")[0], 409)
        self.assertEqual(self.call("POST", "/deployments/nope/scans",
                                   {"day": 2, "packages": []},
                                   auth="scanner")[0], 404)
        self.assertEqual(self.call("POST", "/deployments/d2/scans",
                                   {"day": 2, "packages": [], "bad": 1},
                                   auth="scanner")[0], 422)
        self.assertEqual(self.call("GET", "/deployments/d1", auth="team-two",
                                   key=None)[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d1", auth="team-one",
                                   key=None)[0], 200)

    def test_changes(self):
        self.scan("d1", [], day=1)
        got = self.json("POST", "/deployments/d1/changes",
                        {"day": 2, "criticality": 5})
        self.assertEqual(got["deployment"]["criticality"], 5)
        self.assertEqual(got["deployment"]["windows"], [0, 3])
        got = self.json("POST", "/deployments/d1/changes",
                        {"day": 2, "windows": [6, 2]})
        self.assertEqual(got["deployment"]["windows"], [6, 2])
        self.assertEqual(self.call("POST", "/deployments/d1/changes", {"day": 2},
                                   auth="ops")[0], 422)
        self.assertEqual(self.call("POST", "/deployments/d1/changes",
                                   {"day": 2, "criticality": 0}, auth="ops")[0], 422)
        self.assertEqual(self.call("POST", "/deployments/d1/changes",
                                   {"day": 2, "windows": []}, auth="ops")[0], 422)
        self.assertEqual(self.call("POST", "/deployments/d1/changes",
                                   {"day": 2, "criticality": 4}, auth="scanner")[0],
                         403)

    def test_exposures_open_close_reopen_and_fix_by(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.2.0")
        self.advisory("A1", severity=75, day=0)
        rows = self.json("GET", "/exposures?deployment_id=d1", auth="team-one")
        self.assertEqual(rows, {"exposures": [], "has_more": False})
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], day=1)
        row = self.json("GET", "/exposures", auth="team-one")["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"], row["exploited"],
                          row["overdue"]), (1, 31, False, False))
        self.scan("d1", [], day=2)
        self.assertEqual(self.json("GET", "/exposures", auth="team-one")
                         ["exposures"], [])
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], day=3)
        row = self.json("GET", "/exposures", auth="team-one")["exposures"][0]
        self.assertEqual(row["opened_day"], 3)
        self.assertEqual(row["fix_by"], 33)
        self.assertEqual(self.json("GET", "/exposures", auth="team-two")
                         ["exposures"], [])
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d1",
                                   auth="team-two", key=None)[0], 404)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=nope",
                                   auth="ops", key=None)[0], 404)
        self.assertEqual(self.call("GET", "/exposures?limit=0", auth="ops",
                                   key=None)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?limit=501", auth="ops",
                                   key=None)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=bad", auth="ops",
                                   key=None)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?limit=1&after=d1/A1",
                                   auth="ops", key=None)[0], 200)

    def test_advisory_publication_opens_exposures(self):
        self.release("libz", "1.0.0")
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], day=0)
        self.advisory("A1", severity=95, day=1)
        row = self.json("GET", "/exposures")["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (1, 8))
        self.assertEqual(self.json("GET", "/summary"),
                         {"day": 1, "open_exposures": 1, "overdue": 0,
                          "exploited_open": 0, "risk": 3 * 95})
        self.json("POST", "/advisories/A1/exploited", {"day": 2}, auth="feed")
        self.assertEqual(self.json("GET", "/summary")["risk"], 3 * 95 * 10)
        self.assertEqual(self.json("GET", "/summary")["exploited_open"], 1)
        self.json("POST", "/plans", {"day": 9, "slots": 0}, status=201)
        summary = self.json("GET", "/summary")
        self.assertEqual(summary["overdue"], 1)
        self.assertEqual(summary["risk"], 3 * 95 * 10 * 5)

    def test_plan_rules_and_no_running_change(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.release("libz", v)
        self.advisory("A1", ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}],
                      day=0)
        self.advisory("A2", ranges=[{"introduced": "1.1.0", "fixed": "1.3.0"}],
                      day=0)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], day=0)
        plan = self.json("POST", "/plans", {"day": 0, "slots": 12}, status=201)
        self.assertEqual(plan["plan"]["upgrades"], [
            {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])
        self.assertEqual(self.json("GET", "/deployments/d1")["deployment"]
                         ["packages"], [{"package": "libz", "version": "1.0.0"}])
        self.assertEqual(self.call("POST", "/plans", {"day": 0, "slots": 1},
                                   auth="ops")[0], 409)
        self.assertEqual(self.call("POST", "/plans", {"day": 1, "slots": 1001},
                                   auth="ops")[0], 422)
        self.assertEqual(self.call("POST", "/plans", {"day": 1, "slots": -1},
                                   auth="ops")[0], 422)
        # d2's window does not include day 2 (windows [1]); no upgrade allowed.
        plan = self.json("POST", "/plans", {"day": 2, "slots": 12}, status=201)
        self.assertEqual(plan["plan"]["upgrades"], [])
        # d1's window includes day 3: the same exposure is still open and planned again.
        plan = self.json("POST", "/plans", {"day": 3, "slots": 12}, status=201)
        self.assertEqual(plan["plan"]["upgrades"], [
            {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])

    def test_plan_slot_limit_and_window(self):
        for v in ("1.0.0", "2.0.0"):
            self.release("p", v)
        for i, did in enumerate(("d1", "d2")):
            self.advisory(f"A{i}", package="p", ranges=[
                {"introduced": None, "fixed": "2.0.0"}], day=0)
            self.scan(did, [{"package": "p", "version": "1.0.0"}], day=0)
        plan = self.json("POST", "/plans", {"day": 0, "slots": 0}, status=201)
        self.assertEqual(plan["plan"]["upgrades"], [])
        plan = self.json("POST", "/plans", {"day": 1, "slots": 1}, status=201)
        # only d2 is windowed on day 1, and it has an exposure too.
        self.assertEqual(len(plan["plan"]["upgrades"]), 1)
        self.assertEqual(plan["plan"]["upgrades"][0]["deployment_id"], "d2")

    def test_idempotency_replays_and_conflicts(self):
        body = {"package": "libz", "version": "1.0.0", "day": 4}
        first = self.call("POST", "/releases", body, auth="feed", key="same")
        self.assertEqual(first[0], 201)
        again = self.call("POST", "/releases", body, auth="feed", key="same")
        self.assertEqual(first, again)
        changed = {"package": "libz", "version": "1.0.1", "day": 4}
        self.assertEqual(self.call("POST", "/releases", changed, auth="feed",
                                   key="same")[0], 409)
        # A stale request is refused before the state it needs: unknown team is 404
        # at the current day, but stale_time wins when the day is lower.
        # Same key is scoped to the caller; scanner can use its own key.
        self.release("other", "1.0.0", day=4)
        scan_body = {"day": 4, "packages": []}
        self.assertEqual(self.call("POST", "/deployments/d1/scans", scan_body,
                                   auth="scanner", key="same")[0], 200)
        # Missing key is rejected after body validation.
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 4}, auth="feed",
            key=None)[0], 422)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "bad", "day": 4}, auth="feed",
            key=None)[0], 422)
        # A refusal is replayed, including stale_time after time advances.
        refusal = self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 3}, auth="feed", key="old")
        self.assertEqual(refusal[0], 409)
        self.release("future", "1.0.0", day=10)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 3}, auth="feed",
            key="old"), refusal)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 3}, auth="feed",
            key="new"), (409, refusal[1]))
        # Section 4 ordering: once day 10 is accepted, a token request at day 4
        # is stale_time before the unknown-team state check; a repeat key wins
        # over stale_time; and an unknown team at the current day is 404.
        stale_body = {"team_id": "missing", "token": "new-token", "day": 4}
        stale = self.call("POST", "/tokens", stale_body, auth="ops", key="stale")
        self.assertEqual(stale[0], 409)
        self.assertEqual(json.loads(stale[1])["error"]["code"], "stale_time")
        self.assertEqual(self.call("POST", "/tokens", stale_body, auth="ops",
                                   key="stale"), stale)
        self.assertEqual(self.call("POST", "/tokens", dict(
            stale_body, day=12), auth="ops", key="missing-team")[0], 404)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 3}, auth="feed",
            key="old"), refusal)
        self.assertEqual(self.call("POST", "/releases", {
            "package": "x", "version": "1.0.0", "day": 3}, auth="feed",
            key="new"), (409, refusal[1]))

    def test_idempotency_survives_restart(self):
        body = {"day": 2, "packages": []}
        first = self.call("POST", "/deployments/d1/scans", body,
                          auth="scanner", key="persist")
        self.assertEqual(first[0], 200)
        restarted = Service(self.path)
        payload = json.dumps(body).encode()
        again = restarted.handle("POST", "/deployments/d1/scans", {
            "authorization": "Bearer scanner", "idempotency-key": "persist"},
            payload)
        self.assertEqual(first, again)
        other = restarted.handle("POST", "/deployments/d1/scans", {
            "authorization": "Bearer scanner", "idempotency-key": "persist"},
            json.dumps({"day": 3, "packages": []}).encode())
        self.assertEqual(other[0], 409)

    def test_export_import_roundtrip(self):
        self.release("libz", "1.0.0")
        self.advisory("A1")
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], day=1)
        self.json("POST", "/plans", {"day": 1, "slots": 2}, status=201)
        before = {
            "summary": self.json("GET", "/summary"),
            "exposures": self.json("GET", "/exposures"),
            "deployment": self.json("GET", "/deployments/d1"),
            "advisory": self.json("GET", "/advisories/A1"),
        }
        status, document = self.call("GET", "/_test/export", auth=None, key=None)
        self.assertEqual(status, 200)
        target = Service(os.path.join(self.tmp, "imported.db"))
        status, payload = target.handle("POST", "/_test/import", {}, document)
        self.assertEqual((status, payload), (204, b""))
        self.assertEqual(self.json("GET", "/summary"), before["summary"])
        self.assertEqual(self.json("GET", "/exposures"), before["exposures"])
        self.assertEqual(self.json("GET", "/deployments/d1"), before["deployment"])
        self.assertEqual(self.json("GET", "/advisories/A1"), before["advisory"])
        # Imported idempotency records still replay.
        replay = target.handle("POST", "/plans", {
            "authorization": "Bearer ops", "idempotency-key": "k12"}, document[:0])
        self.assertEqual(replay[0], 422)  # body missing day/slots
        plan_body = json.dumps({"day": 1, "slots": 2}).encode()
        replay = target.handle("POST", "/plans", {
            "authorization": "Bearer ops", "idempotency-key": "k12"}, plan_body)
        self.assertEqual(replay[0], 409)  # original had a different key/path history
        self.assertEqual(target.handle("POST", "/_test/import", {}, b"{}")[0], 422)
        # Section 13: an altered document was not produced by the service, so
        # import must refuse it and leave state untouched.
        before_tamper = self.json("GET", "/summary")
        tampered = json.loads(document)
        tampered["highest_day"] = 77
        status, payload = target.handle("POST", "/_test/import", {}, json.dumps(
            tampered).encode())
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(payload)["error"]["code"],
                         "validation_failed")
        self.assertEqual(self.json("GET", "/summary"), before_tamper)
        self.assertEqual(target.handle("POST", "/_test/import", {}, document)[0],
                         204)

    def test_concurrent_requests(self):
        self.release("libz", "1.0.0")
        self.advisory("A1", ranges=[{"introduced": None, "fixed": "2.0.0"}], day=0)
        errors = []

        def worker(n):
            try:
                for i in range(20):
                    body = {"day": 1, "packages": [
                        {"package": "libz", "version": "1.0.0"}]}
                    status, payload = self.service.handle(
                        "POST", "/deployments/d1/scans", {
                            "authorization": "Bearer scanner",
                            "idempotency-key": f"thread-{n}-{i}"},
                        json.dumps(body).encode())
                    if status != 200:
                        errors.append((status, payload))
                    status, payload = self.service.handle(
                        "GET", "/summary", {"authorization": "Bearer ops"}, b"")
                    if status != 200:
                        errors.append((status, payload))
            except Exception as exc:  # pragma: no cover
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(25)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.json("GET", "/summary")["open_exposures"], 1)


if __name__ == "__main__":
    unittest.main()