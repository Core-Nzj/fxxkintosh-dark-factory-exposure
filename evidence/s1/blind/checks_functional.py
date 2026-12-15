"""Black-box functional, boundary, precedence, concurrency, volume, transfer, and durability checks (C01-C13)."""

from __future__ import annotations

import concurrent.futures
import json
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from http_client import ApiClient, HttpResponse
from spec_model import ShadowService, exposure_weight


@dataclass
class CheckResult:
    check_id: str
    requirement_id: str
    title: str
    status: str  # PASS, FAIL, SKIPPED, BLOCKED
    elapsed_ms: float
    details: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


class CheckFailure(AssertionError):
    """Raised when a black-box assertion fails."""


class KeySeq:
    def __init__(self, prefix: str) -> None:
        self.prefix = prefix
        self.n = 0

    def next(self) -> str:
        self.n += 1
        return f"{self.prefix}-{self.n:05d}"


def assert_true(cond: bool, msg: str = "assertion failed") -> None:
    if not cond:
        raise CheckFailure(msg)


def assert_eq(actual: Any, expected: Any, msg: str = "") -> None:
    if actual != expected or (isinstance(actual, bool) != isinstance(expected, bool)):
        prefix = f"{msg}: " if msg else ""
        raise CheckFailure(f"{prefix}expected {expected!r}, got {actual!r}")


def assert_error(resp: HttpResponse, expected_status: int, expected_code: str, ctx: str = "") -> None:
    prefix = f"[{ctx}] " if ctx else ""
    assert_eq(resp.status, expected_status, f"{prefix}HTTP status (body={resp.text[:300]})")
    assert_true(isinstance(resp.json_body, dict), f"{prefix}error response not JSON object: {resp.text[:300]}")
    err = resp.json_body.get("error")
    assert_true(
        isinstance(err, dict) and set(err.keys()) >= {"code", "message"},
        f"{prefix}invalid error envelope: {resp.json_body!r}",
    )
    assert_eq(err["code"], expected_code, f"{prefix}error.code")
    assert_true(isinstance(err["message"], str) and len(err["message"]) > 0, f"{prefix}error.message must be non-empty str")


def assert_status(resp: HttpResponse, expected_status: int, ctx: str = "") -> None:
    prefix = f"[{ctx}] " if ctx else ""
    assert_eq(resp.status, expected_status, f"{prefix}HTTP status (body={resp.text[:400]})")


def base_reset_payload() -> Dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1, 4]},
            {"deployment_id": "d10", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def do_reset(client: ApiClient, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body = base_reset_payload() if payload is None else payload
    r = client.request("POST", "/_test/reset", json_body=body, timeout=10.0)
    assert_status(r, 204, "POST /_test/reset")
    assert_true(r.elapsed_ms <= 10000.0, f"reset took {r.elapsed_ms:.1f}ms > 10000ms")
    return body


# ---------------------------------------------------------------------------
# C01: Scope and core invariants
# ---------------------------------------------------------------------------

def chk_c01_01_scan_supremacy(client: ApiClient) -> Dict[str, Any]:
    """Rule 1: What a deployment runs is what its latest scan reported. Nothing else changes it."""
    do_reset(client)
    k = KeySeq("c01-01")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.2.0", "day": 0}), 201)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                            "severity": 80, "likelihood": 100, "day": 0}), 201)
    # Initial deployment runs nothing
    d1 = client.request("GET", "/deployments/d1", token="tok-t1")
    assert_status(d1, 200)
    assert_eq(d1.json_body["deployment"]["packages"], [])
    assert_eq(d1.json_body["deployment"]["last_scan_day"], None)

    # Report scan
    r_scan = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                            json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
    assert_status(r_scan, 200)

    # Request a plan on day 0 (d1 window includes 0) -> upgrades d1/libz to 1.2.0
    r_plan = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                            json_body={"day": 0, "slots": 5})
    assert_status(r_plan, 201)
    assert_true(len(r_plan.json_body["plan"]["upgrades"]) == 1, "expected 1 upgrade in plan")

    # Verify plan did NOT change what d1 runs
    d1_after_plan = client.request("GET", "/deployments/d1", token="tok-ops")
    assert_status(d1_after_plan, 200)
    assert_eq(d1_after_plan.json_body["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])
    assert_eq(d1_after_plan.json_body["deployment"]["last_scan_day"], 0)

    # Deployment change + failed scan (unknown release) must also leave packages intact
    assert_status(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                                 json_body={"day": 1, "criticality": 4}), 200)
    r_bad_scan = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 2, "packages": [{"package": "libz", "version": "9.9.9"}]})
    assert_error(r_bad_scan, 409, "unknown_release", "failed scan")

    d1_still = client.request("GET", "/deployments/d1", token="tok-t1")
    assert_status(d1_still, 200)
    assert_eq(d1_still.json_body["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])
    assert_eq(d1_still.json_body["deployment"]["last_scan_day"], 0)
    return {"verified": "plan, change, and failed scan never mutate deployment packages"}


def chk_c01_02_exposure_equivalence_and_immutable_fix_by(client: ApiClient) -> Dict[str, Any]:
    """Rules 2 & 5: Exposure opens/closes strictly on range membership; stay-exposed preserves opened_day/fix_by; reopen resets them."""
    do_reset(client)
    k = KeySeq("c01-02")
    for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.2.0"]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": "libz", "version": v, "day": 0}), 201)
    # Scan first at 1.0.0 on day 1
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    # Publish multi-range advisory on day 3 -> opens exposure with opened_day=3, fix_by=10 (sev 95 -> +7)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [
                                                {"introduced": "1.0.0", "fixed": "1.2.0"},
                                                {"introduced": "2.0.0", "fixed": "2.2.0"},
                                            ],
                                            "severity": 95, "likelihood": 200, "day": 3}), 201)

    ex = client.request("GET", "/exposures", token="tok-ops")
    assert_status(ex, 200)
    assert_eq(len(ex.json_body["exposures"]), 1)
    e0 = ex.json_body["exposures"][0]
    assert_eq(e0["opened_day"], 3)
    assert_eq(e0["fix_by"], 10)
    assert_eq(e0["version"], "1.0.0")

    # Scan to another vulnerable version in same range (1.1.0) on day 5 -> STILL same exposure, fix_by unchanged
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]}), 200)
    e1 = client.request("GET", "/exposures", token="tok-ops").json_body["exposures"][0]
    assert_eq(e1["opened_day"], 3, "stay-exposed same range opened_day")
    assert_eq(e1["fix_by"], 10, "stay-exposed same range fix_by")
    assert_eq(e1["version"], "1.1.0")

    # Scan directly to vulnerable version in SECOND range (2.0.0) on day 6 -> exposure never stopped holding!
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 6, "packages": [{"package": "libz", "version": "2.0.0"}]}), 200)
    e2 = client.request("GET", "/exposures", token="tok-ops").json_body["exposures"][0]
    assert_eq(e2["opened_day"], 3, "stay-exposed second range opened_day")
    assert_eq(e2["fix_by"], 10, "stay-exposed second range fix_by")
    assert_eq(e2["version"], "2.0.0")

    # Criticality change + exploit flag must NOT alter fix_by
    assert_status(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                                 json_body={"day": 7, "criticality": 5}), 200)
    assert_status(client.request("POST", "/advisories/A1/exploited", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"day": 8}), 200)
    e3 = client.request("GET", "/exposures", token="tok-ops").json_body["exposures"][0]
    assert_eq(e3["opened_day"], 3)
    assert_eq(e3["fix_by"], 10)
    assert_eq(e3["exploited"], True)

    # Scan to fixed version 2.2.0 on day 9 -> closes exposure
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 9, "packages": [{"package": "libz", "version": "2.2.0"}]}), 200)
    assert_eq(client.request("GET", "/exposures", token="tok-ops").json_body["exposures"], [])

    # Scan back to 1.0.0 on day 12 -> NEW exposure with opened_day=12, fix_by=19
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 12, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    e4 = client.request("GET", "/exposures", token="tok-ops").json_body["exposures"][0]
    assert_eq(e4["opened_day"], 12, "reopened opened_day")
    assert_eq(e4["fix_by"], 19, "reopened fix_by")
    assert_eq(e4["exploited"], True)

    # Empty scan removes package -> closes exposure
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 13, "packages": []}), 200)
    assert_eq(client.request("GET", "/exposures", token="tok-ops").json_body["exposures"], [])
    return {"verified": "open/stay-exposed/close/reopen/remove lifecycle"}


def chk_c01_03_plan_legality_and_completeness(client: ApiClient) -> Dict[str, Any]:
    """Rules 3 & 4: Plan legality, slot caps, uniqueness, window enforcement, non-underfilling."""
    payload = do_reset(client)
    shadow = ShadowService()
    shadow.reset(payload)
    k = KeySeq("c01-03")

    for pkg, vers in [
        ("pkg-a", ["1.0.0", "1.1.0", "1.2.0"]),
        ("pkg-b", ["1.0.0", "2.0.0"]),
        ("pkg-unfix", ["1.0.0", "1.1.0"]),
    ]:
        for v in vers:
            assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                         json_body={"package": pkg, "version": v, "day": 0}), 201)
            shadow.add_release(pkg, v, 0)

    # d1 windows [0,3], d2 windows [1,4], d10 windows [0..6]
    scans = {
        "d1": [{"package": "pkg-a", "version": "1.0.0"}, {"package": "pkg-unfix", "version": "1.0.0"}],
        "d2": [{"package": "pkg-a", "version": "1.0.0"}],
        "d10": [{"package": "pkg-a", "version": "1.0.0"}, {"package": "pkg-b", "version": "1.0.0"}],
    }
    for dep_id, pkgs in scans.items():
        assert_status(client.request("POST", f"/deployments/{dep_id}/scans", token="tok-scanner",
                                     idempotency_key=k.next(), json_body={"day": 0, "packages": pkgs}), 200)
        shadow.apply_scan(dep_id, pkgs, 0)

    advs = [
        ("A1", "pkg-a", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80, 100),
        ("A2", "pkg-b", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 60, 100),
        ("A3", "pkg-unfix", [{"introduced": "1.0.0", "fixed": None}], 95, 500),
    ]
    for aid, pkg, ranges, sev, lik in advs:
        assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"advisory_id": aid, "package": pkg, "ranges": ranges,
                                                "severity": sev, "likelihood": lik, "day": 0}), 201)
        shadow.add_advisory(aid, pkg, ranges, sev, lik, 0)

    # Day 0: in-window deployments are d1 and d10 (NOT d2).
    # Fixable pairs on day 0: (d1, pkg-a), (d10, pkg-a), (d10, pkg-b) -> 3 fixable pairs. (d1, pkg-unfix) is unfixable!
    # Ask with slots=5 -> must return 3 upgrades (cannot include d2, cannot include pkg-unfix unless still valid; Rule 4 requires all 3 fixable pairs covered if < slots)
    r0 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 0, "slots": 5})
    assert_status(r0, 201)
    errs0 = shadow.validate_plan(0, 5, r0.json_body["plan"])
    assert_true(not errs0, f"day 0 plan invalid: {errs0}")

    # Day 1: in-window are d2 and d10 (NOT d1). Ask with slots=2 -> must fill 2 slots.
    r1 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 1, "slots": 2})
    assert_status(r1, 201)
    errs1 = shadow.validate_plan(1, 2, r1.json_body["plan"])
    assert_true(not errs1, f"day 1 plan invalid: {errs1}")
    assert_eq(len(r1.json_body["plan"]["upgrades"]), 2, "day 1 should fill both slots")
    return {"day0_upgrades": len(r0.json_body["plan"]["upgrades"]), "day1_upgrades": len(r1.json_body["plan"]["upgrades"])}


# ---------------------------------------------------------------------------
# C03: Days, versions, ranges, names
# ---------------------------------------------------------------------------

def chk_c03_01_days_and_stale_time(client: ApiClient) -> Dict[str, Any]:
    """Days monotonicity, stale_time, failed requests don't raise highest day, window mod 7."""
    do_reset(client)
    k = KeySeq("c03-01")

    # Negative, float, bool, string days -> 422
    for bad_day in [-1, 1.5, True, False, "1", None]:
        r = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                           json_body={"package": "libz", "version": "1.0.0", "day": bad_day})
        assert_error(r, 422, "validation_failed", f"bad day={bad_day!r}")

    # Accept day 5
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 5}), 201)
    # Same day 5 allowed
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.1.0", "day": 5}), 201)
    # Lower day 4 -> 409 stale_time, changes nothing
    r_stale = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                             json_body={"package": "libz", "version": "1.2.0", "day": 4})
    assert_error(r_stale, 409, "stale_time", "day 4 < 5")

    # Failed requests with higher day=50 MUST NOT raise highest_day!
    # (a) 409 already_released at day 50
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "1.0.0", "day": 50}),
                 409, "already_released", "duplicate at day 50")
    # (b) 409 unknown_release at day 60
    assert_error(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 60, "packages": [{"package": "libz", "version": "9.9.9"}]}),
                 409, "unknown_release", "unknown release at day 60")
    # (c) 404 unknown path id at day 70
    assert_error(client.request("POST", "/deployments/nope/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 70, "packages": []}),
                 404, "not_found", "unknown dep at day 70")
    # (d) 403 forbidden at day 80
    assert_error(client.request("POST", "/releases", token="tok-ops", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "2.0.0", "day": 80}),
                 403, "forbidden", "forbidden at day 80")

    # Verify highest accepted day is STILL 5 -> day 6 succeeds and summary.day == 6
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.2.0", "day": 6}), 201)
    summ = client.request("GET", "/summary", token="tok-ops")
    assert_status(summ, 200)
    assert_eq(summ.json_body["day"], 6, "highest day after failed high-day requests")

    # Window mod 7 check at large day (wall-clock independent): day 10003 (10003 % 7 == 0 -> d1 window [0,3])
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 10003, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                            "severity": 50, "likelihood": 10, "day": 10003}), 201)
    r_plan = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                            json_body={"day": 10003, "slots": 5})
    assert_status(r_plan, 201)
    assert_eq(len(r_plan.json_body["plan"]["upgrades"]), 1, "10003 % 7 == 0 in d1 windows")
    return {"verified": "day monotonicity, non-rising on failures, mod 7 at day 10003"}


def chk_c03_02_versions(client: ApiClient) -> Dict[str, Any]:
    """Version grammar, 9-digit bounds, numeric comparison (1.10.0 > 1.9.0)."""
    do_reset(client)
    k = KeySeq("c03-02")

    valid_vers = ["0.0.0", "0.0.1", "1.9.0", "1.10.0", "1.2.9", "1.2.10", "999999999.999999999.999999999"]
    for v in valid_vers:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": "vpkg", "version": v, "day": 0}), 201, f"valid {v}")

    invalid_vers = [
        "01.0.0", "1.01.0", "1.0.00", "1.2", "1.2.3.4", "v1.2.3", "1.2.3-alpha", "1.2.3+1",
        " 1.2.3", "1.2.3 ", "-1.0.0", "1000000000.0.0", "0.1000000000.0", "0.0.1000000000",
        "", "1..2", "1.a.0", 123, None,
    ]
    for v in invalid_vers:
        r = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                           json_body={"package": "vpkg", "version": v, "day": 0})
        assert_error(r, 422, "validation_failed", f"invalid version={v!r}")

    # Verify numeric comparison in ranges: [1.9.0, 1.10.0) must include 1.9.0 and NOT 1.10.0
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "AV1", "package": "vpkg",
                                            "ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}],
                                            "severity": 50, "likelihood": 10, "day": 0}), 201)
    # Reverse [1.10.0, 1.9.0) must be REJECTED (introduced > fixed numerically!)
    assert_error(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                json_body={"advisory_id": "AV-BAD", "package": "vpkg",
                                           "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}],
                                           "severity": 50, "likelihood": 10, "day": 0}),
                 422, "validation_failed", "numeric introduced > fixed")

    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "vpkg", "version": "1.9.0"}]}), 200)
    assert_eq(len(client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]), 1)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "vpkg", "version": "1.10.0"}]}), 200)
    assert_eq(len(client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]), 0)
    return {"valid_tested": len(valid_vers), "invalid_tested": len(invalid_vers)}


def chk_c03_03_ranges(client: ApiClient) -> Dict[str, Any]:
    """Range boundaries: introduced inclusive, fixed exclusive, nulls, invalid ranges."""
    do_reset(client)
    k = KeySeq("c03-03")
    for v in ["0.5.0", "1.0.0", "1.5.0", "2.0.0", "3.0.0"]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": "rpkg", "version": v, "day": 0}), 201)

    # Invalid ranges -> 422
    bad_ranges = [
        [{"introduced": "1.0.0", "fixed": "1.0.0"}],  # equal
        [{"introduced": "2.0.0", "fixed": "1.0.0"}],  # reversed
        [{"introduced": "1.0.0"}],  # missing fixed
        [{"fixed": "2.0.0"}],  # missing introduced
        [{"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1}],  # extra field
    ]
    for i, br in enumerate(bad_ranges):
        r = client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                           json_body={"advisory_id": f"RBAD-{i}", "package": "rpkg", "ranges": br,
                                      "severity": 50, "likelihood": 10, "day": 0})
        assert_error(r, 422, "validation_failed", f"bad range {i}")

    # Valid advisories covering all null combinations
    advs = [
        ("R-BOTH", [{"introduced": "1.0.0", "fixed": "2.0.0"}]),
        ("R-NO-INTRO", [{"introduced": None, "fixed": "1.0.0"}]),
        ("R-NO-FIXED", [{"introduced": "2.0.0", "fixed": None}]),
        ("R-ALL-NULL", [{"introduced": None, "fixed": None}]),
    ]
    for aid, rngs in advs:
        assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"advisory_id": aid, "package": "rpkg", "ranges": rngs,
                                                "severity": 50, "likelihood": 10, "day": 0}), 201)

    expectations = {
        "0.5.0": ["R-ALL-NULL", "R-NO-INTRO"],
        "1.0.0": ["R-ALL-NULL", "R-BOTH"],  # 1.0.0 == fixed of R-NO-INTRO (excluded!), == introduced of R-BOTH (included!)
        "1.5.0": ["R-ALL-NULL", "R-BOTH"],
        "2.0.0": ["R-ALL-NULL", "R-NO-FIXED"],  # 2.0.0 == fixed of R-BOTH (excluded!), == introduced of R-NO-FIXED (included!)
        "3.0.0": ["R-ALL-NULL", "R-NO-FIXED"],
    }
    for ver, exp_ids in expectations.items():
        assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                     json_body={"day": 0, "packages": [{"package": "rpkg", "version": ver}]}), 200)
        got = [e["advisory_id"] for e in client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]]
        assert_eq(got, exp_ids, f"exposures at version {ver}")
    return {"verified": "all range boundary and null combinations"}


def chk_c03_04_names_and_ordering(client: ApiClient) -> Dict[str, Any]:
    """Package names, ID regex bounds, and character-by-character ASCII ordering."""
    do_reset(client)
    k = KeySeq("c03-04")

    max_pkg = "a" + "b0-" * 21  # len 64
    assert len(max_pkg) == 64
    for good_pkg in ["a", "0", max_pkg]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": good_pkg, "version": "1.0.0", "day": 0}), 201, f"pkg {good_pkg}")

    for bad_pkg in ["", "-a", "Libz", "lib_z", "lib.z", "a" * 65, "a b"]:
        r = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                           json_body={"package": bad_pkg, "version": "1.0.0", "day": 0})
        assert_error(r, 422, "validation_failed", f"bad pkg {bad_pkg!r}")

    max_id = "A_0.:-" + "x" * 58  # len 64
    assert len(max_id) == 64
    for good_id in ["z", max_id, "A10", "A2"]:
        assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"advisory_id": good_id, "package": "a",
                                                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                                "severity": 50, "likelihood": 10, "day": 0}), 201)

    for bad_id in ["", "a b", "a/b", "a@b", "x" * 65]:
        r = client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                           json_body={"advisory_id": bad_id, "package": "a",
                                      "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                      "severity": 50, "likelihood": 10, "day": 0})
        assert_error(r, 422, "validation_failed", f"bad adv_id {bad_id!r}")

    # Verify ASCII ordering on deployments (d1, d10, d2) and advisories (A10 < A2 < A_0.:-... < z)
    for dep_id in ["d2", "d10", "d1"]:
        assert_status(client.request("POST", f"/deployments/{dep_id}/scans", token="tok-scanner",
                                     idempotency_key=k.next(),
                                     json_body={"day": 0, "packages": [{"package": "a", "version": "1.0.0"}]}), 200)
    exps = client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]
    pairs = [(e["deployment_id"], e["advisory_id"]) for e in exps]
    assert_eq(pairs, sorted(pairs), "ASCII order of (deployment_id, advisory_id)")
    assert_true(pairs.index(("d10", "A10")) < pairs.index(("d2", "A10")), "d10 sorts before d2")
    assert_true(pairs.index(("d1", "A10")) < pairs.index(("d1", "A2")), "A10 sorts before A2")
    return {"verified": "package/id regex bounds and ASCII sort order"}


# ---------------------------------------------------------------------------
# C04: Runtime contract, validation precedence, and reset
# ---------------------------------------------------------------------------

def chk_c04_01_envelope_and_strict_validation(client: ApiClient) -> Dict[str, Any]:
    """Health, error envelope, malformed JSON, extra fields, boolean-as-int rejection."""
    r_health = client.request("GET", "/health")
    assert_status(r_health, 200, "GET /health without auth")

    do_reset(client)
    k = KeySeq("c04-01")

    # Malformed JSON & non-object JSON
    for raw in [b"{bad", b"[]", b'"hello"', b"123", b""]:
        r = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(), raw_body=raw)
        assert_error(r, 422, "validation_failed", f"raw={raw!r}")

    # Unknown top-level field
    r_extra = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                             json_body={"package": "libz", "version": "1.0.0", "day": 0, "unexpected": 1})
    assert_error(r_extra, 422, "validation_failed", "extra top-level field")

    # Unknown nested field in scan package object
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    r_nested = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                              json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "foo": "bar"}]})
    assert_error(r_nested, 422, "validation_failed", "extra nested scan field")

    # Booleans must NOT pass integer validation (Python isinstance(True, int) trap)
    assert_error(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                json_body={"advisory_id": "AB1", "package": "libz",
                                           "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                           "severity": True, "likelihood": 10, "day": 0}),
                 422, "validation_failed", "bool severity")
    assert_error(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                json_body={"advisory_id": "AB2", "package": "libz",
                                           "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                           "severity": 50, "likelihood": False, "day": 0}),
                 422, "validation_failed", "bool likelihood")
    assert_error(client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                                json_body={"day": 0, "slots": True}),
                 422, "validation_failed", "bool slots")
    assert_error(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                                json_body={"day": 0, "criticality": True}),
                 422, "validation_failed", "bool criticality")
    assert_error(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                                json_body={"day": 0, "windows": [False]}),
                 422, "validation_failed", "bool window element")
    return {"verified": "health, error envelope, malformed JSON, extra fields, bool-as-int rejection"}


def chk_c04_02_check_precedence(client: ApiClient) -> Dict[str, Any]:
    """Exact Section 4 check order: token > role > path id > body > repeated key > stale_time > state."""
    do_reset(client)
    k = KeySeq("c04-02")

    # Seed day 10 and release libz@1.0.0 with key K_SEED
    k_seed = k.next()
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k_seed,
                                 json_body={"package": "libz", "version": "1.0.0", "day": 10}), 201)

    # 1. Token (401) beats forbidden, unknown path id, bad body, missing key
    assert_error(client.request("POST", "/deployments/NOPE/scans", token="bad-tok", raw_body=b"{bad"),
                 401, "unauthenticated", "token > all")

    # 2. Role (403) beats unknown path id, bad body, missing key
    assert_error(client.request("POST", "/deployments/NOPE/scans", token="tok-t1", raw_body=b"{bad"),
                 403, "forbidden", "role > path id + body + key")
    assert_error(client.request("POST", "/advisories/NOPE/exploited", token="tok-scanner", raw_body=b"{bad"),
                 403, "forbidden", "role > path id on exploited")

    # 3. Path ID (404) beats bad body, missing key, stale_time
    assert_error(client.request("POST", "/deployments/NOPE/scans", token="tok-scanner", raw_body=b"{bad"),
                 404, "not_found", "path id > body + key on scans")
    assert_error(client.request("POST", "/advisories/NOPE/exploited", token="tok-feed", raw_body=b"{bad"),
                 404, "not_found", "path id > body + key on exploited")
    assert_error(client.request("POST", "/deployments/NOPE/changes", token="tok-ops", raw_body=b"{bad"),
                 404, "not_found", "path id > body + key on changes")

    # 4. Body (422) beats repeated key (409 idempotency_key_reuse) and stale_time (409)
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k_seed,
                                json_body={"package": "INVALID_PKG", "version": "1.0.0", "day": 1}),
                 422, "validation_failed", "body > repeated key + stale_time")

    # Advance day to 20 so day 10 is now stale
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "2.0.0", "day": 20}), 201)

    # 5. Repeated key beats stale_time:
    # (a) same key + same body at stale day 10 -> original 201!
    r_rep = client.request("POST", "/releases", token="tok-feed", idempotency_key=k_seed,
                           json_body={"package": "libz", "version": "1.0.0", "day": 10})
    assert_status(r_rep, 201, "repeated key same body > stale_time")
    # (b) same key + different valid body at stale day 10 -> 409 idempotency_key_reuse (NOT stale_time!)
    r_reuse = client.request("POST", "/releases", token="tok-feed", idempotency_key=k_seed,
                             json_body={"package": "libz", "version": "3.0.0", "day": 10})
    assert_error(r_reuse, 409, "idempotency_key_reuse", "repeated key diff body > stale_time")

    # 6. stale_time (409) beats state errors (already_released, unknown_release, body team_id 404, already_planned)
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "1.0.0", "day": 5}),
                 409, "stale_time", "stale_time > already_released")
    assert_error(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]}),
                 409, "stale_time", "stale_time > unknown_release")
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                                json_body={"team_id": "no-such-team", "token": "new-tok-x", "day": 5}),
                 409, "stale_time", "stale_time > body team_id 404")

    return {"verified": "full 7-level Section 4 check precedence order"}


def chk_c04_03_reset_contract(client: ApiClient) -> Dict[str, Any]:
    """POST /_test/reset wipes state cleanly; invalid reset returns 422 and changes nothing."""
    do_reset(client)
    k = KeySeq("c04-03")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 7}), 201)

    bad_resets = [
        # Duplicate team_id
        {**base_reset_payload(), "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]},
        # Duplicate deployment_id
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1]},
        ]},
        # Duplicate token between feed and team
        {**base_reset_payload(), "feed_token": "tok-t1"},
        # Empty token
        {**base_reset_payload(), "ops_token": ""},
        # Unknown team_id in deployment
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "ghost", "criticality": 3, "windows": [0]}
        ]},
        # Criticality out of range
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}
        ]},
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}
        ]},
        # Windows empty / duplicate / out of range
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}
        ]},
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2, 2]}
        ]},
        {**base_reset_payload(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}
        ]},
        # Extra top-level field
        {**base_reset_payload(), "extra": 123},
        # Invalid team_id regex
        {**base_reset_payload(), "teams": [{"team_id": "bad/id", "token": "tok-t1"}], "deployments": []},
    ]
    for i, br in enumerate(bad_resets):
        r = client.request("POST", "/_test/reset", json_body=br, timeout=10.0)
        assert_error(r, 422, "validation_failed", f"bad reset #{i}")

    # Previous state (day 7, release libz@1.0.0) MUST be completely untouched!
    summ = client.request("GET", "/summary", token="tok-ops")
    assert_status(summ, 200)
    assert_eq(summ.json_body["day"], 7, "day preserved after failed resets")
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "1.0.0", "day": 7}),
                 409, "already_released", "release preserved after failed resets")

    # Valid reset clears everything back to day 0
    do_reset(client)
    summ2 = client.request("GET", "/summary", token="tok-ops")
    assert_status(summ2, 200)
    assert_eq(summ2.json_body, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    return {"invalid_resets_checked": len(bad_resets)}


# ---------------------------------------------------------------------------
# C05: Callers, authorization, and token rotation
# ---------------------------------------------------------------------------

def chk_c05_01_caller_auth_matrix(client: ApiClient) -> Dict[str, Any]:
    """Exhaustive 401/403/404 matrix across all 4 roles and all endpoints."""
    do_reset(client)
    k = KeySeq("c05-01")
    # Seed 1 release and 1 advisory so path IDs exist
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                            "severity": 50, "likelihood": 10, "day": 0}), 201)

    # 401 checks: missing header, wrong scheme, unknown token
    for hdr in [None, "Basic abc", "Bearer", "Bearer ", "Bearer unknown-tok"]:
        r = client.request("GET", "/summary", auth_header=hdr)
        assert_error(r, 401, "unauthenticated", f"auth_header={hdr!r}")

    # Role -> list of (method, path, body) that MUST return 403 forbidden
    forbidden_cases: Dict[str, List[Tuple[str, str, Optional[Dict[str, Any]]]]] = {
        "tok-feed": [
            ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
            ("GET", "/deployments/d1", None),
            ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}),
            ("GET", "/advisories/A1", None),
            ("GET", "/exposures", None),
            ("POST", "/plans", {"day": 0, "slots": 1}),
            ("GET", "/summary", None),
            ("POST", "/tokens", {"role": "scanner", "token": "t-new-1", "day": 0}),
        ],
        "tok-scanner": [
            ("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
            ("POST", "/advisories", {"advisory_id": "A2", "package": "libz",
                                     "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
            ("POST", "/advisories/A1/exploited", {"day": 0}),
            ("GET", "/advisories/A1", None),
            ("GET", "/deployments/d1", None),
            ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}),
            ("GET", "/exposures", None),
            ("POST", "/plans", {"day": 0, "slots": 1}),
            ("GET", "/summary", None),
            ("POST", "/tokens", {"role": "feed", "token": "t-new-2", "day": 0}),
        ],
        "tok-t1": [
            ("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
            ("POST", "/advisories", {"advisory_id": "A2", "package": "libz",
                                     "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
            ("POST", "/advisories/A1/exploited", {"day": 0}),
            ("GET", "/advisories/A1", None),
            ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
            ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}),
            ("POST", "/plans", {"day": 0, "slots": 1}),
            ("GET", "/summary", None),
            ("POST", "/tokens", {"team_id": "t1", "token": "t-new-3", "day": 0}),
        ],
        "tok-ops": [
            ("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
            ("POST", "/advisories", {"advisory_id": "A2", "package": "libz",
                                     "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
            ("POST", "/advisories/A1/exploited", {"day": 0}),
            ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
        ],
    }

    checks = 0
    for tok, calls in forbidden_cases.items():
        for method, path, body in calls:
            r = client.request(method, path, token=tok, idempotency_key=k.next() if method == "POST" else None, json_body=body)
            assert_error(r, 403, "forbidden", f"{tok} -> {method} {path}")
            checks += 1

    # Team isolation: t1 reading t2's deployment d10 is 404 (NOT 403)
    assert_error(client.request("GET", "/deployments/d10", token="tok-t1"), 404, "not_found", "other team dep")
    assert_error(client.request("GET", "/exposures?deployment_id=d10", token="tok-t1"), 404, "not_found", "other team exp filter")
    # Own deployment succeeds
    assert_status(client.request("GET", "/deployments/d1", token="tok-t1"), 200)
    assert_status(client.request("GET", "/deployments/d10", token="tok-t2"), 200)
    return {"forbidden_matrix_checks": checks}


def chk_c05_02_token_rotation(client: ApiClient) -> Dict[str, Any]:
    """POST /tokens rotation, token_taken (active + historical), response redaction, validation."""
    do_reset(client)
    k = KeySeq("c05-02")

    # Invalid bodies -> 422
    bad_bodies = [
        {"token": "new-x", "day": 0},  # neither role nor team_id
        {"role": "feed", "team_id": "t1", "token": "new-x", "day": 0},  # both
        {"role": "ops", "token": "new-x", "day": 0},  # invalid role
        {"role": "team", "token": "new-x", "day": 0},  # invalid role
        {"team_id": "t1", "token": "", "day": 0},  # empty token
        {"team_id": "t1", "token": "new-x", "day": 0, "extra": 1},
    ]
    for i, bb in enumerate(bad_bodies):
        assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(), json_body=bb),
                     422, "validation_failed", f"bad token body #{i}")

    # Unknown team -> 404
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                                json_body={"team_id": "t-unknown", "token": "new-u", "day": 1}),
                 404, "not_found", "unknown team_id")

    # Currently held token -> 409 token_taken
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                                json_body={"team_id": "t1", "token": "tok-ops", "day": 1}),
                 409, "token_taken", "ops token taken")
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                                json_body={"team_id": "t1", "token": "tok-t1", "day": 1}),
                 409, "token_taken", "own current token taken")

    # Rotate team t1
    r_t1 = client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                          json_body={"team_id": "t1", "token": "tok-t1-v2", "day": 2})
    assert_status(r_t1, 200)
    assert_eq(r_t1.json_body, {"token": {"team_id": "t1", "day": 2}})
    assert_true("tok-t1-v2" not in r_t1.text, "response must not echo token")

    # Old token immediately 401, new token works
    assert_error(client.request("GET", "/deployments/d1", token="tok-t1"), 401, "unauthenticated", "old t1 token")
    assert_status(client.request("GET", "/deployments/d1", token="tok-t1-v2"), 200, "new t1 token")

    # Previously held token ("tok-t1") CANNOT be reused by anyone -> 409 token_taken
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                                json_body={"role": "feed", "token": "tok-t1", "day": 3}),
                 409, "token_taken", "historical token reuse")

    # Rotate feed and scanner
    r_feed = client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                            json_body={"role": "feed", "token": "tok-feed-v2", "day": 3})
    assert_status(r_feed, 200)
    assert_eq(r_feed.json_body, {"token": {"role": "feed", "day": 3}})
    assert_true("tok-feed-v2" not in r_feed.text, "feed token must not be echoed")
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "1.0.0", "day": 3}),
                 401, "unauthenticated", "old feed token")
    assert_status(client.request("POST", "/releases", token="tok-feed-v2", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 3}), 201, "new feed token")

    r_scan = client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                            json_body={"role": "scanner", "token": "tok-scanner-v2", "day": 4})
    assert_status(r_scan, 200)
    assert_eq(r_scan.json_body, {"token": {"role": "scanner", "day": 4}})
    assert_true("tok-scanner-v2" not in r_scan.text, "scanner token must not be echoed")
    assert_error(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 4, "packages": []}),
                 401, "unauthenticated", "old scanner token")
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner-v2", idempotency_key=k.next(),
                                 json_body={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    return {"verified": "team/feed/scanner rotations, redaction, historical token_taken"}


# ---------------------------------------------------------------------------
# C06: Releases
# ---------------------------------------------------------------------------

def chk_c06_01_releases(client: ApiClient) -> Dict[str, Any]:
    do_reset(client)
    k = KeySeq("c06-01")

    r1 = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                        json_body={"package": "libz", "version": "1.2.0", "day": 2})
    assert_status(r1, 201)
    assert_eq(r1.json_body, {"release": {"package": "libz", "version": "1.2.0", "day": 2}})

    # Older version released on a later day is allowed
    r2 = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                        json_body={"package": "libz", "version": "1.0.0", "day": 3})
    assert_status(r2, 201)
    assert_eq(r2.json_body, {"release": {"package": "libz", "version": "1.0.0", "day": 3}})

    # Same version on another package is allowed
    r3 = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                        json_body={"package": "libx", "version": "1.2.0", "day": 3})
    assert_status(r3, 201)

    # Duplicate (package, version) -> 409 already_released
    r_dup = client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                           json_body={"package": "libz", "version": "1.2.0", "day": 4})
    assert_error(r_dup, 409, "already_released", "duplicate release")
    return {"verified": "create, out-of-order version, multi-pkg same version, already_released"}


# ---------------------------------------------------------------------------
# C07: Advisories and exploited
# ---------------------------------------------------------------------------

def chk_c07_01_advisories_crud_and_bounds(client: ApiClient) -> Dict[str, Any]:
    do_reset(client)
    k = KeySeq("c07-01")

    # Package need not have a release yet; boundary severity 0/100, likelihood 0/1000, 10 ranges
    ten_ranges = [{"introduced": f"{i}.0.0", "fixed": f"{i}.1.0"} for i in range(1, 11)]
    r1 = client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                        json_body={"advisory_id": "A-TEN", "package": "unreleased-pkg",
                                   "ranges": ten_ranges, "severity": 0, "likelihood": 0, "day": 3})
    assert_status(r1, 201)
    assert_eq(r1.json_body["advisory"], {
        "advisory_id": "A-TEN", "package": "unreleased-pkg", "ranges": ten_ranges,
        "severity": 0, "likelihood": 0, "published_day": 3, "exploited_day": None,
    })

    r2 = client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                        json_body={"advisory_id": "A-MAX", "package": "unreleased-pkg",
                                   "ranges": [{"introduced": None, "fixed": None}],
                                   "severity": 100, "likelihood": 1000, "day": 3})
    assert_status(r2, 201)

    # GET /advisories/{id} (ops)
    g1 = client.request("GET", "/advisories/A-TEN", token="tok-ops")
    assert_status(g1, 200)
    assert_eq(g1.json_body, r1.json_body)
    assert_error(client.request("GET", "/advisories/NO-SUCH", token="tok-ops"), 404, "not_found")

    # Duplicate advisory_id -> 409 already_exists
    assert_error(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                json_body={"advisory_id": "A-TEN", "package": "other-pkg",
                                           "ranges": [{"introduced": None, "fixed": None}],
                                           "severity": 50, "likelihood": 50, "day": 3}),
                 409, "already_exists", "duplicate advisory_id")

    # Invalid bounds: 0 ranges, 11 ranges, sev -1/101, lik -1/1001
    eleven_ranges = [{"introduced": f"{i}.0.0", "fixed": f"{i}.1.0"} for i in range(1, 12)]
    invalid_advs = [
        {"advisory_id": "B0", "package": "p", "ranges": [], "severity": 50, "likelihood": 50, "day": 3},
        {"advisory_id": "B11", "package": "p", "ranges": eleven_ranges, "severity": 50, "likelihood": 50, "day": 3},
        {"advisory_id": "BS1", "package": "p", "ranges": [{"introduced": None, "fixed": None}], "severity": -1, "likelihood": 50, "day": 3},
        {"advisory_id": "BS2", "package": "p", "ranges": [{"introduced": None, "fixed": None}], "severity": 101, "likelihood": 50, "day": 3},
        {"advisory_id": "BL1", "package": "p", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": -1, "day": 3},
        {"advisory_id": "BL2", "package": "p", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 1001, "day": 3},
    ]
    for idx, body in enumerate(invalid_advs):
        assert_error(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(), json_body=body),
                     422, "validation_failed", f"invalid advisory #{idx}")
    return {"verified": "advisory bounds, unreleased pkg, GET, already_exists"}


def chk_c07_02_advisory_exploited(client: ApiClient) -> Dict[str, Any]:
    do_reset(client)
    k = KeySeq("c07-02")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                            "severity": 75, "likelihood": 120, "day": 3}), 201)

    # Flag exploited on day 3 (same day as publication allowed)
    r_exp = client.request("POST", "/advisories/A1/exploited", token="tok-feed", idempotency_key=k.next(),
                           json_body={"day": 3})
    assert_status(r_exp, 200)
    assert_eq(r_exp.json_body["advisory"]["exploited_day"], 3)
    assert_eq(r_exp.json_body["advisory"]["published_day"], 3)

    # GET /advisories/A1 shows exploited_day=3
    g = client.request("GET", "/advisories/A1", token="tok-ops")
    assert_status(g, 200)
    assert_eq(g.json_body["advisory"]["exploited_day"], 3)

    # Second flag -> 409 already_exploited
    assert_error(client.request("POST", "/advisories/A1/exploited", token="tok-feed", idempotency_key=k.next(),
                                json_body={"day": 4}),
                 409, "already_exploited")

    # Summary reflects 10x multiplier: crit=3 * sev=75 * 10 = 2250
    summ = client.request("GET", "/summary", token="tok-ops").json_body
    assert_eq(summ["exploited_open"], 1)
    assert_eq(summ["risk"], 3 * 75 * 10)
    return {"verified": "exploited flag, already_exploited, summary 10x impact"}


# ---------------------------------------------------------------------------
# C08: Deployments, scans, and changes
# ---------------------------------------------------------------------------

def chk_c08_01_scans_and_get_deployment(client: ApiClient) -> Dict[str, Any]:
    do_reset(client)
    k = KeySeq("c08-01")
    for p in ["pkg-c", "pkg-a", "pkg-b"]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": p, "version": "1.0.0", "day": 0}), 201)

    # Duplicate package in scan -> 422
    assert_error(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 1, "packages": [
                                    {"package": "pkg-a", "version": "1.0.0"},
                                    {"package": "pkg-a", "version": "1.0.0"},
                                ]}),
                 422, "validation_failed", "duplicate pkg in scan")

    # Unreleased version -> 409 unknown_release
    assert_error(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                json_body={"day": 1, "packages": [
                                    {"package": "pkg-a", "version": "1.0.0"},
                                    {"package": "pkg-b", "version": "9.0.0"},
                                ]}),
                 409, "unknown_release", "unreleased version")

    # Unsorted submission -> returned in package order
    r_scan = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                            json_body={"day": 2, "packages": [
                                {"package": "pkg-c", "version": "1.0.0"},
                                {"package": "pkg-a", "version": "1.0.0"},
                                {"package": "pkg-b", "version": "1.0.0"},
                            ]})
    assert_status(r_scan, 200)
    expected_pkgs = [
        {"package": "pkg-a", "version": "1.0.0"},
        {"package": "pkg-b", "version": "1.0.0"},
        {"package": "pkg-c", "version": "1.0.0"},
    ]
    assert_eq(r_scan.json_body["deployment"]["packages"], expected_pkgs)
    assert_eq(r_scan.json_body["deployment"]["last_scan_day"], 2)

    # Replacement by empty list clears all packages
    r_empty = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                             json_body={"day": 3, "packages": []})
    assert_status(r_empty, 200)
    assert_eq(r_empty.json_body["deployment"]["packages"], [])
    assert_eq(r_empty.json_body["deployment"]["last_scan_day"], 3)
    return {"verified": "scan sorting, replacement, empty scan, duplicate/unknown_release rejection"}


def chk_c08_02_deployment_changes(client: ApiClient) -> Dict[str, Any]:
    do_reset(client)
    k = KeySeq("c08-02")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.1.0", "day": 0}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                                            "severity": 50, "likelihood": 10, "day": 0}), 201)

    # Neither criticality nor windows -> 422
    assert_error(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                                json_body={"day": 1}),
                 422, "validation_failed", "empty change")

    # Criticality-only change (3 -> 5); windows remain [0, 3]
    r1 = client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 1, "criticality": 5})
    assert_status(r1, 200)
    assert_eq(r1.json_body["deployment"]["criticality"], 5)
    assert_eq(sorted(r1.json_body["deployment"]["windows"]), [0, 3])
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body["risk"], 5 * 50)

    # Windows-only change on day 2 to include day 2 ([2, 5]); plan on day 2 must now include d1!
    r2 = client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 2, "windows": [2, 5]})
    assert_status(r2, 200)
    assert_eq(r2.json_body["deployment"]["criticality"], 5)
    assert_eq(sorted(r2.json_body["deployment"]["windows"]), [2, 5])

    r_plan = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                            json_body={"day": 2, "slots": 5})
    assert_status(r_plan, 201)
    assert_eq(len(r_plan.json_body["plan"]["upgrades"]), 1, "same-day window change takes effect for plan")
    assert_eq(r_plan.json_body["plan"]["upgrades"][0]["deployment_id"], "d1")
    return {"verified": "criticality-only, windows-only, immediate weight and same-day plan effect"}


# ---------------------------------------------------------------------------
# C09: Exposures and pagination
# ---------------------------------------------------------------------------

def chk_c09_01_sla_tiers_and_overdue(client: ApiClient) -> Dict[str, Any]:
    """Verify every SLA tier boundary (0,39 -> +180; 40,69 -> +90; 70,89 -> +30; 90,100 -> +7) and overdue boundary."""
    do_reset(client)
    k = KeySeq("c09-01")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)

    tiers = [
        ("S000", 0, 180),
        ("S039", 39, 180),
        ("S040", 40, 90),
        ("S069", 69, 90),
        ("S070", 70, 30),
        ("S089", 89, 30),
        ("S090", 90, 7),
        ("S100", 100, 7),
    ]
    for aid, sev, _ in tiers:
        assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"advisory_id": aid, "package": "libz",
                                                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                                "severity": sev, "likelihood": 10, "day": 10}), 201)

    exps = {e["advisory_id"]: e for e in client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]}
    for aid, _, offset in tiers:
        assert_eq(exps[aid]["opened_day"], 10)
        assert_eq(exps[aid]["fix_by"], 10 + offset, f"fix_by for {aid}")
        assert_eq(exps[aid]["overdue"], False)

    # Advance highest accepted day to 17 (== fix_by for S090/S100) -> STILL NOT overdue!
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.1", "day": 17}), 201)
    exps_17 = {e["advisory_id"]: e for e in client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]}
    assert_eq(exps_17["S090"]["overdue"], False, "day == fix_by must NOT be overdue")
    assert_eq(exps_17["S100"]["overdue"], False)

    # Advance to day 18 (fix_by + 1) -> S090 & S100 NOW overdue, S089 still NOT overdue
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.2", "day": 18}), 201)
    exps_18 = {e["advisory_id"]: e for e in client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]}
    assert_eq(exps_18["S090"]["overdue"], True, "day == fix_by + 1 must be overdue")
    assert_eq(exps_18["S100"]["overdue"], True)
    assert_eq(exps_18["S089"]["overdue"], False)
    return {"tiers_checked": len(tiers)}


def chk_c09_02_exposures_pagination_and_scoping(client: ApiClient) -> Dict[str, Any]:
    """GET /exposures sorting, default limit=100 (>100 items), limit bounds, after cursor, team scoping."""
    do_reset(client)
    k = KeySeq("c09-02")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    for dep_id in ["d1", "d2", "d10"]:
        assert_status(client.request("POST", f"/deployments/{dep_id}/scans", token="tok-scanner",
                                     idempotency_key=k.next(),
                                     json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)

    # Create 40 advisories -> 40 * 3 = 120 open exposures (80 for t1, 40 for t2)
    for i in range(40):
        assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"advisory_id": f"ADV-{i:03d}", "package": "libz",
                                                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                                "severity": 50, "likelihood": 10, "day": 0}), 201)

    # Default limit = 100 for ops
    p1 = client.request("GET", "/exposures", token="tok-ops")
    assert_status(p1, 200)
    assert_eq(len(p1.json_body["exposures"]), 100, "default limit 100")
    assert_eq(p1.json_body["has_more"], True)
    last = p1.json_body["exposures"][-1]
    cursor = urllib.parse.quote(f"{last['deployment_id']}/{last['advisory_id']}", safe="/")
    p2 = client.request("GET", f"/exposures?after={cursor}", token="tok-ops")
    assert_status(p2, 200)
    assert_eq(len(p2.json_body["exposures"]), 20)
    assert_eq(p2.json_body["has_more"], False)
    combined = p1.json_body["exposures"] + p2.json_body["exposures"]
    keys = [(e["deployment_id"], e["advisory_id"]) for e in combined]
    assert_eq(len(keys), 120)
    assert_eq(keys, sorted(set(keys)), "strictly sorted unique 120 exposures")

    # Exact multiple boundary: 40 exposures for d10 with limit=20 -> page 1 has_more=True, page 2 has_more=False
    t2_p1 = client.request("GET", "/exposures?limit=20", token="tok-t2")
    assert_status(t2_p1, 200)
    assert_eq(len(t2_p1.json_body["exposures"]), 20)
    assert_eq(t2_p1.json_body["has_more"], True)
    assert_true(all(e["deployment_id"] == "d10" for e in t2_p1.json_body["exposures"]), "team t2 sees only d10")
    c_t2 = f"d10/{t2_p1.json_body['exposures'][-1]['advisory_id']}"
    t2_p2 = client.request("GET", f"/exposures?limit=20&after={c_t2}", token="tok-t2")
    assert_status(t2_p2, 200)
    assert_eq(len(t2_p2.json_body["exposures"]), 20)
    assert_eq(t2_p2.json_body["has_more"], False, "exact multiple boundary has_more=False")

    # Team t1 sees only d1 and d2 (80 total), and deployment_id=d1 filter returns 40
    t1_all = client.request("GET", "/exposures?limit=500", token="tok-t1")
    assert_status(t1_all, 200)
    assert_eq(len(t1_all.json_body["exposures"]), 80)
    assert_eq(t1_all.json_body["has_more"], False)
    t1_d1 = client.request("GET", "/exposures?deployment_id=d1&limit=500", token="tok-t1")
    assert_status(t1_d1, 200)
    assert_eq(len(t1_d1.json_body["exposures"]), 40)

    # Cursor pointing to a non-existent/closed key still continues lexicographically
    p_mid = client.request("GET", "/exposures?deployment_id=d1&after=d1/ADV-038Z&limit=50", token="tok-t1")
    assert_status(p_mid, 200)
    assert_eq([e["advisory_id"] for e in p_mid.json_body["exposures"]], ["ADV-039"])

    # Invalid query params -> 422 / 404
    for bad_q in ["limit=0", "limit=-1", "limit=501", "limit=abc", "after=d1", "after=d1/A1/extra", "after=/A1", "after=d1/", "after=bad%20id/A1"]:
        assert_error(client.request("GET", f"/exposures?{bad_q}", token="tok-ops"), 422, "validation_failed", bad_q)
    assert_error(client.request("GET", "/exposures?deployment_id=unknown-dep", token="tok-ops"), 404, "not_found")
    assert_error(client.request("GET", "/exposures?deployment_id=d10", token="tok-t1"), 404, "not_found")
    return {"total_paginated": 120}


# ---------------------------------------------------------------------------
# C10: Plans
# ---------------------------------------------------------------------------

def chk_c10_01_plans_contract(client: ApiClient) -> Dict[str, Any]:
    """POST /plans bounds (0..1000), already_planned, empty/unfixable edge cases."""
    do_reset(client)
    k = KeySeq("c10-01")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.1.0", "day": 0}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                                            "severity": 80, "likelihood": 100, "day": 0}), 201)

    # Invalid slots
    for bad_slots in [-1, 1001, 1.5, "1", True, None]:
        assert_error(client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                                    json_body={"day": 0, "slots": bad_slots}),
                     422, "validation_failed", f"slots={bad_slots!r}")

    # slots=0 valid -> empty upgrades
    r0 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 0, "slots": 0})
    assert_status(r0, 201)
    assert_eq(r0.json_body, {"plan": {"day": 0, "slots": 0, "upgrades": []}})

    # Second plan on day 0 -> 409 already_planned
    assert_error(client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                                json_body={"day": 0, "slots": 5}),
                 409, "already_planned")

    # slots=1000 boundary on day 3 (d1 in window) -> 1 upgrade (libz 1.1.0)
    r3 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 3, "slots": 1000})
    assert_status(r3, 201)
    assert_eq(r3.json_body["plan"]["slots"], 1000)
    assert_eq(r3.json_body["plan"]["upgrades"], [{"deployment_id": "d1", "package": "libz", "version": "1.1.0"}])

    # Day 2 (no exposed in-window deployment: d1=[0,3], d2=[1,4], d10 has no packages) -> empty upgrades
    # Note: day 2 < 3 would be stale, so test day 5 (5 % 7 == 5 -> only d10 in window, d10 runs nothing)
    r5 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 5, "slots": 10})
    assert_status(r5, 201)
    assert_eq(r5.json_body["plan"]["upgrades"], [])
    return {"verified": "slots 0 and 1000 bounds, already_planned, out-of-window empty plan"}


def chk_c10_02_plan_version_and_multi_advisory_edges(client: ApiClient) -> Dict[str, Any]:
    """Plans never downgrade to an older safe version, never fabricate unreleased versions, and respect delayed fixes."""
    payload = do_reset(client)
    shadow = ShadowService()
    shadow.reset(payload)
    k = KeySeq("c10-02")

    # Release 0.9.0 (safe/older) and 1.0.0 (vulnerable) only — NO newer fix yet!
    for v in ["0.9.0", "1.0.0"]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": "libz", "version": v, "day": 0}), 201)
        shadow.add_release("libz", v, 0)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    shadow.apply_scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A-NO-DOWNGRADE", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                            "severity": 95, "likelihood": 500, "day": 0}), 201)
    shadow.add_advisory("A-NO-DOWNGRADE", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 95, 500, 0)

    # Day 0: d1 is in window, 0.9.0 is outside range, 1.2.0 is NOT released -> MUST return empty upgrades (never downgrade, never unreleased)!
    r0 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 0, "slots": 5})
    assert_status(r0, 201)
    assert_eq(r0.json_body["plan"]["upgrades"], [], "must not downgrade to 0.9.0 or fabricate 1.2.0")

    # Release 1.2.0 and 1.3.0 on day 3, plus a second advisory [1.0.0, 1.3.0)
    for v in ["1.2.0", "1.3.0"]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": "libz", "version": v, "day": 3}), 201)
        shadow.add_release("libz", v, 3)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A-SECOND", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}],
                                            "severity": 80, "likelihood": 200, "day": 3}), 201)
    shadow.add_advisory("A-SECOND", "libz", [{"introduced": "1.0.0", "fixed": "1.3.0"}], 80, 200, 3)

    # Day 3: d1 in window (3 % 7 == 3) -> must produce exactly 1 upgrade for (d1, libz) to 1.2.0 or 1.3.0
    r3 = client.request("POST", "/plans", token="tok-ops", idempotency_key=k.next(),
                        json_body={"day": 3, "slots": 5})
    assert_status(r3, 201)
    errs = shadow.validate_plan(3, 5, r3.json_body["plan"])
    assert_true(not errs, f"day 3 plan invalid: {errs}")
    assert_eq(len(r3.json_body["plan"]["upgrades"]), 1, "at most 1 upgrade per (deployment, package)")
    assert_true(r3.json_body["plan"]["upgrades"][0]["version"] in ("1.2.0", "1.3.0"), "upgrade target must be 1.2.0 or 1.3.0")
    return {"day3_chosen_version": r3.json_body["plan"]["upgrades"][0]["version"]}


# ---------------------------------------------------------------------------
# C11: Risk and summary
# ---------------------------------------------------------------------------

def chk_c11_01_risk_and_summary(client: ApiClient) -> Dict[str, Any]:
    """Exact integer weight formula across normal, zero-sev, exploited (10x), overdue (5x), both (50x), criticality change."""
    do_reset(client)
    k = KeySeq("c11-01")
    for p in ["p1", "p2"]:
        assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                     json_body={"package": p, "version": "1.0.0", "day": 0}), 201)
    # d1 crit=3, d2 crit=5
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [
                                     {"package": "p1", "version": "1.0.0"},
                                     {"package": "p2", "version": "1.0.0"},
                                 ]}), 200)
    assert_status(client.request("POST", "/deployments/d2/scans", token="tok-scanner", idempotency_key=k.next(),
                                 json_body={"day": 0, "packages": [{"package": "p1", "version": "1.0.0"}]}), 200)

    # A1 on p1 sev=95 (fix_by=7), A0 on p2 sev=0 (fix_by=180)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A1", "package": "p1",
                                            "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                            "severity": 95, "likelihood": 100, "day": 0}), 201)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"advisory_id": "A0", "package": "p2",
                                            "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                            "severity": 0, "likelihood": 100, "day": 0}), 201)

    # Day 0: d1/A1=3*95=285, d2/A1=5*95=475, d1/A0=0 -> risk=760, open=3, overdue=0, exploited=0
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body,
              {"day": 0, "open_exposures": 3, "overdue": 0, "exploited_open": 0, "risk": 760})

    # Day 7 (== fix_by for A1): flag A1 exploited -> 10x, still NOT overdue!
    assert_status(client.request("POST", "/advisories/A1/exploited", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"day": 7}), 200)
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body,
              {"day": 7, "open_exposures": 3, "overdue": 0, "exploited_open": 2, "risk": (3 + 5) * 95 * 10})

    # Day 8 (fix_by + 1): both exploited AND overdue -> 50x!
    assert_status(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key=k.next(),
                                 json_body={"day": 8, "criticality": 4}), 200)
    expected_risk = (4 + 5) * 95 * 10 * 5
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body,
              {"day": 8, "open_exposures": 3, "overdue": 2, "exploited_open": 2, "risk": expected_risk})
    return {"verified_peak_risk": expected_risk}


# ---------------------------------------------------------------------------
# C12: Retries and idempotency
# ---------------------------------------------------------------------------

def chk_c12_01_idempotency_header_bounds(client: ApiClient) -> Dict[str, Any]:
    """Idempotency-Key required on all 7 mutating endpoints; len 1 and 200 accepted; missing/0/201 -> 422."""
    do_reset(client)
    k = KeySeq("c12-01")
    # Seed release & advisory so path IDs exist for exploited/scans/changes
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="1",
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201, "len 1 key")
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key="x" * 200,
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                            "severity": 50, "likelihood": 10, "day": 0}), 201, "len 200 key")

    mutating = [
        ("POST", "/releases", "tok-feed", {"package": "libz", "version": "2.0.0", "day": 0}),
        ("POST", "/advisories", "tok-feed", {"advisory_id": "A2", "package": "libz",
                                             "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
        ("POST", "/advisories/A1/exploited", "tok-feed", {"day": 0}),
        ("POST", "/deployments/d1/scans", "tok-scanner", {"day": 0, "packages": []}),
        ("POST", "/deployments/d1/changes", "tok-ops", {"day": 0, "criticality": 2}),
        ("POST", "/tokens", "tok-ops", {"team_id": "t1", "token": "tok-new-z", "day": 0}),
        ("POST", "/plans", "tok-ops", {"day": 0, "slots": 1}),
    ]
    for method, path, tok, body in mutating:
        # Missing header
        assert_error(client.request(method, path, token=tok, json_body=body), 422, "validation_failed", f"missing key {path}")
        # Empty header
        assert_error(client.request(method, path, token=tok, idempotency_key="", json_body=body), 422, "validation_failed", f"empty key {path}")
        # Length 201
        assert_error(client.request(method, path, token=tok, idempotency_key="k" * 201, json_body=body), 422, "validation_failed", f"len 201 key {path}")

    return {"endpoints_checked": len(mutating)}


def chk_c12_02_idempotency_replay_scoping_and_refusals(client: ApiClient) -> Dict[str, Any]:
    """2xx & 4xx refusal replays, key reuse on diff body/path, cross-caller independence, token rotation persistence."""
    do_reset(client)
    # 1. Cross-caller independence: feed, scanner, ops all use the EXACT same key "shared-k"
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="shared-k",
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key="shared-k",
                                 json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/plans", token="tok-ops", idempotency_key="shared-k",
                                 json_body={"day": 0, "slots": 1}), 201)

    # 2. Same key + different JSON formatting/key order -> exact replay!
    raw_alt = b'{ "day" : 0 , "version" : "1.0.0" , "package" : "libz" }'
    r_alt = client.request("POST", "/releases", token="tok-feed", idempotency_key="shared-k", raw_body=raw_alt)
    assert_status(r_alt, 201, "canonical JSON replay")
    assert_eq(r_alt.json_body, {"release": {"package": "libz", "version": "1.0.0", "day": 0}})

    # 3. Same key + different body -> 409 idempotency_key_reuse
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key="shared-k",
                                json_body={"package": "libz", "version": "1.1.0", "day": 0}),
                 409, "idempotency_key_reuse", "diff body")

    # 4. Same key + different path -> 409 idempotency_key_reuse
    assert_error(client.request("POST", "/advisories", token="tok-feed", idempotency_key="shared-k",
                                json_body={"advisory_id": "A1", "package": "libz",
                                           "ranges": [{"introduced": None, "fixed": None}],
                                           "severity": 50, "likelihood": 10, "day": 0}),
                 409, "idempotency_key_reuse", "diff path feed")
    assert_error(client.request("POST", "/deployments/d2/scans", token="tok-scanner", idempotency_key="shared-k",
                                json_body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}),
                 409, "idempotency_key_reuse", "diff path scanner")

    # 5. Replay of a REFUSAL: scanner tries unreleased 2.0.0 -> 409 unknown_release
    r_ref1 = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key="k-refusal",
                            json_body={"day": 1, "packages": [{"package": "libz", "version": "2.0.0"}]})
    assert_error(r_ref1, 409, "unknown_release", "initial refusal")

    # Now feed releases 2.0.0 on day 2
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="k-rel-2",
                                 json_body={"package": "libz", "version": "2.0.0", "day": 2}), 201)

    # Retrying k-refusal MUST STILL return 409 unknown_release (NOT 200 and NOT stale_time) and MUST NOT mutate d1!
    r_ref2 = client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key="k-refusal",
                            json_body={"day": 1, "packages": [{"package": "libz", "version": "2.0.0"}]})
    assert_error(r_ref2, 409, "unknown_release", "replayed refusal after release added")
    assert_eq(r_ref2.json_body, r_ref1.json_body, "exact refusal body replayed")
    d1 = client.request("GET", "/deployments/d1", token="tok-ops").json_body["deployment"]
    assert_eq(d1["packages"], [{"package": "libz", "version": "1.0.0"}], "refusal replay mutated nothing")

    # 6. Keys are scoped to caller, NOT token: rotate feed token, then replay "shared-k" with new token!
    assert_status(client.request("POST", "/tokens", token="tok-ops", idempotency_key="k-rot-feed",
                                 json_body={"role": "feed", "token": "tok-feed-rotated", "day": 5}), 200)
    r_after_rot = client.request("POST", "/releases", token="tok-feed-rotated", idempotency_key="shared-k",
                                 json_body={"package": "libz", "version": "1.0.0", "day": 0})
    assert_status(r_after_rot, 201, "replay after token rotation (and stale day 0)")
    assert_error(client.request("POST", "/releases", token="tok-feed-rotated", idempotency_key="shared-k",
                                json_body={"package": "libz", "version": "3.0.0", "day": 5}),
                 409, "idempotency_key_reuse", "key reuse after token rotation")
    return {"verified": "2xx/4xx replay, cross-caller isolation, path/body reuse, token rotation retention"}


# ---------------------------------------------------------------------------
# C13: State transfer (export / import)
# ---------------------------------------------------------------------------

def chk_c13_01_export_import_roundtrip(client: ApiClient) -> Dict[str, Any]:
    """Full fidelity export -> wipe/reset -> import -> verify every piece of state & idempotency."""
    do_reset(client)
    k = KeySeq("c13-01")

    # Build rich state
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="k-r1",
                                 json_body={"package": "libz", "version": "1.0.0", "day": 1}), 201)
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="k-r2",
                                 json_body={"package": "libz", "version": "1.2.0", "day": 1}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key="k-s1",
                                 json_body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key="k-a1",
                                 json_body={"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                            "severity": 92, "likelihood": 500, "day": 3}), 201)
    assert_status(client.request("POST", "/advisories/A1/exploited", token="tok-feed", idempotency_key="k-e1",
                                 json_body={"day": 4}), 200)
    assert_status(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key="k-c1",
                                 json_body={"day": 5, "criticality": 5, "windows": [0, 5]}), 200)
    r_plan = client.request("POST", "/plans", token="tok-ops", idempotency_key="k-p1",
                            json_body={"day": 5, "slots": 2})
    assert_status(r_plan, 201)
    # Record a refusal idempotency entry
    r_ref = client.request("POST", "/deployments/d2/scans", token="tok-scanner", idempotency_key="k-ref",
                           json_body={"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]})
    assert_error(r_ref, 409, "unknown_release")
    # Rotate team t1 token
    assert_status(client.request("POST", "/tokens", token="tok-ops", idempotency_key="k-tok",
                                 json_body={"team_id": "t1", "token": "tok-t1-exp", "day": 6}), 200)

    exp_before = client.request("GET", "/exposures", token="tok-ops").json_body
    sum_before = client.request("GET", "/summary", token="tok-ops").json_body
    dep_before = client.request("GET", "/deployments/d1", token="tok-t1-exp").json_body

    # Export
    r_exp = client.request("GET", "/_test/export", timeout=10.0)
    assert_status(r_exp, 200, "GET /_test/export")
    assert_true(r_exp.json_error is None, f"export not valid JSON: {r_exp.json_error}")
    exported_bytes = r_exp.raw_body

    # Wipe completely with a different reset
    do_reset(client, {
        "teams": [{"team_id": "other", "token": "tok-other"}],
        "deployments": [{"deployment_id": "dx", "team_id": "other", "criticality": 1, "windows": [6]}],
        "feed_token": "f-wipe", "scanner_token": "s-wipe", "ops_token": "o-wipe",
    })
    assert_eq(client.request("GET", "/summary", token="o-wipe").json_body["day"], 0)

    # Import
    r_imp = client.request("POST", "/_test/import", raw_body=exported_bytes, timeout=10.0)
    assert_status(r_imp, 204, "POST /_test/import")
    assert_true(r_imp.elapsed_ms <= 10000.0, f"import took {r_imp.elapsed_ms:.1f}ms > 10000ms")

    # Verify everything matches!
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body, sum_before, "summary after import")
    assert_eq(client.request("GET", "/exposures", token="tok-ops").json_body, exp_before, "exposures after import")
    assert_eq(client.request("GET", "/deployments/d1", token="tok-t1-exp").json_body, dep_before, "dep after import")
    assert_error(client.request("GET", "/deployments/d1", token="tok-t1"), 401, "unauthenticated", "old token still invalid")
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key=k.next(),
                                json_body={"team_id": "t2", "token": "tok-t1", "day": 6}),
                 409, "token_taken", "historical token still taken after import")
    # stale_time preserved (highest_day=6)
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "1.3.0", "day": 5}),
                 409, "stale_time", "stale_time after import")
    # already_planned preserved for day 5 (Wait: day 5 < 6 so test replay of k-p1, plus plan day 6 then already_planned!)
    r_p1_rep = client.request("POST", "/plans", token="tok-ops", idempotency_key="k-p1",
                              json_body={"day": 5, "slots": 2})
    assert_status(r_p1_rep, 201, "plan idempotency replay after import")
    assert_eq(r_p1_rep.json_body, r_plan.json_body)
    # Refusal idempotency preserved
    r_ref_rep = client.request("POST", "/deployments/d2/scans", token="tok-scanner", idempotency_key="k-ref",
                               json_body={"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]})
    assert_error(r_ref_rep, 409, "unknown_release", "refusal replay after import")
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key="k-r1",
                                json_body={"package": "libz", "version": "9.0.0", "day": 6}),
                 409, "idempotency_key_reuse", "key reuse after import")
    return {"export_bytes": len(exported_bytes), "import_ms": round(r_imp.elapsed_ms, 2)}


def chk_c13_02_invalid_import_atomic(client: ApiClient) -> Dict[str, Any]:
    """Invalid import documents return 422 validation_failed and change nothing."""
    do_reset(client)
    k = KeySeq("c13-02")
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                 json_body={"package": "libz", "version": "1.0.0", "day": 4}), 201)

    bad_docs = [b"{bad", b"", b"{}", b"[]", b"null", b'{"foreign": true}', b'{"teams": [], "unknown_field": 1}']
    for idx, doc in enumerate(bad_docs):
        r = client.request("POST", "/_test/import", raw_body=doc, timeout=10.0)
        assert_error(r, 422, "validation_failed", f"bad import #{idx}")

    # Verify state unchanged
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body["day"], 4)
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key=k.next(),
                                json_body={"package": "libz", "version": "1.0.0", "day": 4}),
                 409, "already_released")
    return {"invalid_imports_tested": len(bad_docs)}


# ---------------------------------------------------------------------------
# C02: Concurrency (50 in-flight), full Section 2 volume limits, crash durability
# ---------------------------------------------------------------------------

def chk_c02_03_concurrency_50(client: ApiClient) -> Dict[str, Any]:
    """50 concurrent in-flight requests: parallel releases, scans, duplicate-key retries, plan race."""
    payload = {
        "teams": [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(1, 6)],
        "deployments": [
            {"deployment_id": f"d{i:02d}", "team_id": f"t{(i % 5) + 1}", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(1, 26)
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }
    do_reset(client, payload)

    max_ms = 0.0

    # Phase A: 50 concurrent distinct releases on day 0
    def _post_rel(idx: int) -> HttpResponse:
        return client.request("POST", "/releases", token="tok-feed", idempotency_key=f"crel-{idx}",
                              json_body={"package": f"cpkg-{idx % 10}", "version": f"1.{idx}.0", "day": 0}, timeout=1.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        resps = list(ex.map(_post_rel, range(50)))
    for i, r in enumerate(resps):
        assert_status(r, 201, f"concurrent release {i}")
        max_ms = max(max_ms, r.elapsed_ms)

    # Phase B: 50 concurrent IDENTICAL retries with the exact same Idempotency-Key (25) + 25 concurrent reads
    def _retry_or_read(idx: int) -> Tuple[str, HttpResponse]:
        if idx < 25:
            r = client.request("POST", "/advisories", token="tok-feed", idempotency_key="same-adv-key",
                               json_body={"advisory_id": "ADV-CONC", "package": "cpkg-0",
                                          "ranges": [{"introduced": "1.0.0", "fixed": "1.20.0"}],
                                          "severity": 85, "likelihood": 300, "day": 1}, timeout=1.0)
            return ("adv", r)
        r = client.request("GET", "/summary", token="tok-ops", timeout=1.0)
        return ("sum", r)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        resps_b = list(ex.map(_retry_or_read, range(50)))
    adv_bodies = []
    for kind, r in resps_b:
        max_ms = max(max_ms, r.elapsed_ms)
        if kind == "adv":
            assert_status(r, 201, "concurrent idempotent advisory retry")
            adv_bodies.append(r.json_body)
        else:
            assert_status(r, 200, "concurrent summary read")
    assert_true(all(b == adv_bodies[0] for b in adv_bodies), "all 25 concurrent idempotent replies must match")

    # Phase C: 25 concurrent scans across 25 deployments on day 2 + 25 concurrent reads
    def _scan_or_read(idx: int) -> Tuple[str, HttpResponse]:
        if idx < 25:
            dep_id = f"d{idx + 1:02d}"
            r = client.request("POST", f"/deployments/{dep_id}/scans", token="tok-scanner",
                               idempotency_key=f"cscan-{idx}",
                               json_body={"day": 2, "packages": [{"package": "cpkg-0", "version": "1.0.0"}]}, timeout=1.0)
            return ("scan", r)
        r = client.request("GET", "/exposures", token="tok-ops", timeout=1.0)
        return ("exp", r)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        resps_c = list(ex.map(_scan_or_read, range(50)))
    for kind, r in resps_c:
        max_ms = max(max_ms, r.elapsed_ms)
        assert_status(r, 200, f"concurrent {kind}")

    # Verify all 25 exposures exist
    exps = client.request("GET", "/exposures", token="tok-ops").json_body["exposures"]
    assert_eq(len(exps), 25, "all 25 concurrent scans recorded")

    # Phase D: 50 concurrent POST /plans on day 3 with DIFFERENT keys -> EXACTLY ONE 201, 49 get 409 already_planned!
    def _plan_race(idx: int) -> HttpResponse:
        return client.request("POST", "/plans", token="tok-ops", idempotency_key=f"cplan-{idx}",
                              json_body={"day": 3, "slots": 5}, timeout=1.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        resps_d = list(ex.map(_plan_race, range(50)))
    wins = [r for r in resps_d if r.status == 201]
    conflicts = [r for r in resps_d if r.status == 409]
    for r in resps_d:
        max_ms = max(max_ms, r.elapsed_ms)
    assert_eq(len(wins), 1, f"expected exactly 1 winner in 50-way plan race, got {len(wins)} (statuses={[r.status for r in resps_d]})")
    assert_eq(len(conflicts), 49, "expected 49 already_planned conflicts")
    for r in conflicts:
        assert_error(r, 409, "already_planned", "plan race loser")

    assert_true(max_ms <= 1000.0, f"slowest concurrent request {max_ms:.1f}ms > 1000ms")
    return {"max_request_ms": round(max_ms, 2), "plan_race_winners": len(wins), "plan_race_conflicts": len(conflicts)}


def chk_c02_04_full_volume_limits(client: ApiClient) -> Dict[str, Any]:
    """Full Section 2 data volume: 20 teams, 300 deployments, 100 pkgs, 3000 releases, 600 advisories, 30 pkgs/dep, day 180."""
    t_start = time.monotonic()
    teams = [{"team_id": f"vt-{i:02d}", "token": f"vtok-t{i:02d}"} for i in range(20)]
    deployments = [
        {
            "deployment_id": f"vd-{i:03d}",
            "team_id": f"vt-{i % 20:02d}",
            "criticality": (i % 5) + 1,
            "windows": sorted({i % 7, (i + 3) % 7}),
        }
        for i in range(300)
    ]
    payload = {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "vtok-feed",
        "scanner_token": "vtok-scanner",
        "ops_token": "vtok-ops",
    }
    do_reset(client, payload)

    max_std_ms = 0.0

    # 100 packages x 30 releases = 3,000 releases on day 0 (in parallel, 25 workers <= 50 limit)
    rel_jobs = [(p, v) for p in range(100) for v in range(30)]

    def _do_rel(job: Tuple[int, int]) -> float:
        p, v = job
        r = client.request("POST", "/releases", token="vtok-feed", idempotency_key=f"vr-{p}-{v}",
                           json_body={"package": f"vpkg-{p:03d}", "version": f"1.{v}.0", "day": 0}, timeout=1.0)
        assert_status(r, 201, f"vol release {p}/{v}")
        return r.elapsed_ms

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
        for ms in ex.map(_do_rel, rel_jobs):
            if ms > max_std_ms:
                max_std_ms = ms

    # 600 advisories (6 per package) on day 1
    adv_jobs = [(p, j) for p in range(100) for j in range(6)]

    def _do_adv(job: Tuple[int, int]) -> float:
        p, j = job
        r = client.request("POST", "/advisories", token="vtok-feed", idempotency_key=f"va-{p}-{j}",
                           json_body={
                               "advisory_id": f"VA-{p:03d}-{j}",
                               "package": f"vpkg-{p:03d}",
                               "ranges": [{"introduced": "1.0.0", "fixed": f"1.{10 + j * 3}.0"}],
                               "severity": 30 + (j * 12),
                               "likelihood": 100 + j * 150,
                               "day": 1,
                           }, timeout=1.0)
        assert_status(r, 201, f"vol adv {p}/{j}")
        return r.elapsed_ms

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
        for ms in ex.map(_do_adv, adv_jobs):
            if ms > max_std_ms:
                max_std_ms = ms

    # 300 deployments x 30 packages each on day 2
    def _do_scan(dep_idx: int) -> float:
        base_p = (dep_idx * 7) % 100
        pkgs = [{"package": f"vpkg-{(base_p + offset) % 100:03d}", "version": "1.0.0"} for offset in range(30)]
        r = client.request("POST", f"/deployments/vd-{dep_idx:03d}/scans", token="vtok-scanner",
                           idempotency_key=f"vs-{dep_idx}",
                           json_body={"day": 2, "packages": pkgs}, timeout=1.0)
        assert_status(r, 200, f"vol scan {dep_idx}")
        return r.elapsed_ms

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
        for ms in ex.map(_do_scan, range(300)):
            if ms > max_std_ms:
                max_std_ms = ms

    # Verify summary, paginated exposures, and plan at day 180 (full 180-day horizon!)
    r_plan = client.request("POST", "/plans", token="vtok-ops", idempotency_key="vp-180",
                            json_body={"day": 180, "slots": 100}, timeout=1.0)
    assert_status(r_plan, 201, "vol plan day 180")
    max_std_ms = max(max_std_ms, r_plan.elapsed_ms)
    plan_ms = r_plan.elapsed_ms
    assert_eq(len(r_plan.json_body["plan"]["upgrades"]), 100, "full 100 slots filled at day 180")

    r_sum = client.request("GET", "/summary", token="vtok-ops", timeout=1.0)
    assert_status(r_sum, 200, "vol summary day 180")
    max_std_ms = max(max_std_ms, r_sum.elapsed_ms)
    # 300 deps * 30 pkgs * 6 advs = 54,000 open exposures!
    assert_eq(r_sum.json_body["day"], 180)
    assert_eq(r_sum.json_body["open_exposures"], 54000, "expected 54000 open exposures at full volume")
    assert_true(r_sum.json_body["risk"] > 0, "full volume summary risk must be > 0")

    r_exp = client.request("GET", "/exposures?limit=500", token="vtok-ops", timeout=1.0)
    assert_status(r_exp, 200, "vol exposures page 1")
    max_std_ms = max(max_std_ms, r_exp.elapsed_ms)
    assert_eq(len(r_exp.json_body["exposures"]), 500)
    assert_eq(r_exp.json_body["has_more"], True)

    assert_true(max_std_ms <= 1000.0, f"slowest full-volume standard request {max_std_ms:.1f}ms > 1000ms")
    return {
        "teams": 20,
        "deployments": 300,
        "packages": 100,
        "releases": 3000,
        "advisories": 600,
        "open_exposures": 54000,
        "day180_plan_ms": round(plan_ms, 2),
        "summary_ms": round(r_sum.elapsed_ms, 2),
        "exposures_500_ms": round(r_exp.elapsed_ms, 2),
        "max_std_request_ms": round(max_std_ms, 2),
        "total_elapsed_s": round(time.monotonic() - t_start, 2),
    }


def chk_c02_02_crash_durability(client: ApiClient, hard_restart_fn: Callable[[], float]) -> Dict[str, Any]:
    """Abrupt SIGKILL restart: every prior response stays true after restart."""
    do_reset(client)
    # Seed comprehensive state before crash
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="dur-r1",
                                 json_body={"package": "libz", "version": "1.0.0", "day": 1}), 201)
    assert_status(client.request("POST", "/releases", token="tok-feed", idempotency_key="dur-r2",
                                 json_body={"package": "libz", "version": "1.2.0", "day": 1}), 201)
    assert_status(client.request("POST", "/deployments/d1/scans", token="tok-scanner", idempotency_key="dur-s1",
                                 json_body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(client.request("POST", "/advisories", token="tok-feed", idempotency_key="dur-a1",
                                 json_body={"advisory_id": "A-DUR", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                            "severity": 91, "likelihood": 400, "day": 3}), 201)
    assert_status(client.request("POST", "/advisories/A-DUR/exploited", token="tok-feed", idempotency_key="dur-e1",
                                 json_body={"day": 4}), 200)
    assert_status(client.request("POST", "/deployments/d1/changes", token="tok-ops", idempotency_key="dur-c1",
                                 json_body={"day": 5, "criticality": 5, "windows": [0, 5]}), 200)
    r_plan = client.request("POST", "/plans", token="tok-ops", idempotency_key="dur-p1",
                            json_body={"day": 5, "slots": 2})
    assert_status(r_plan, 201)
    r_ref = client.request("POST", "/deployments/d2/scans", token="tok-scanner", idempotency_key="dur-ref",
                           json_body={"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]})
    assert_error(r_ref, 409, "unknown_release")
    assert_status(client.request("POST", "/tokens", token="tok-ops", idempotency_key="dur-tok",
                                 json_body={"team_id": "t1", "token": "tok-t1-durable", "day": 6}), 200)

    sum_before = client.request("GET", "/summary", token="tok-ops").json_body
    exp_before = client.request("GET", "/exposures", token="tok-ops").json_body
    dep_before = client.request("GET", "/deployments/d1", token="tok-t1-durable").json_body

    # Hard SIGKILL & restart
    client.close_thread_connection()
    restart_s = hard_restart_fn()
    assert_true(restart_s <= 60.0, f"restart health took {restart_s:.2f}s > 60s")

    # Verify every prior response stayed true
    assert_eq(client.request("GET", "/summary", token="tok-ops").json_body, sum_before, "summary after SIGKILL")
    assert_eq(client.request("GET", "/exposures", token="tok-ops").json_body, exp_before, "exposures after SIGKILL")
    assert_eq(client.request("GET", "/deployments/d1", token="tok-t1-durable").json_body, dep_before, "dep after SIGKILL")
    assert_error(client.request("GET", "/deployments/d1", token="tok-t1"), 401, "unauthenticated", "old token after SIGKILL")
    assert_error(client.request("POST", "/tokens", token="tok-ops", idempotency_key="dur-reuse-old",
                                json_body={"team_id": "t2", "token": "tok-t1", "day": 6}),
                 409, "token_taken", "historical token after SIGKILL")
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key="dur-stale",
                                json_body={"package": "libz", "version": "2.0.0", "day": 5}),
                 409, "stale_time", "highest_day after SIGKILL")
    # Idempotency replays (2xx and 4xx refusal) survive restart
    r_p_rep = client.request("POST", "/plans", token="tok-ops", idempotency_key="dur-p1",
                             json_body={"day": 5, "slots": 2})
    assert_status(r_p_rep, 201, "plan replay after SIGKILL")
    assert_eq(r_p_rep.json_body, r_plan.json_body)
    r_ref_rep = client.request("POST", "/deployments/d2/scans", token="tok-scanner", idempotency_key="dur-ref",
                               json_body={"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]})
    assert_error(r_ref_rep, 409, "unknown_release", "refusal replay after SIGKILL")
    assert_error(client.request("POST", "/releases", token="tok-feed", idempotency_key="dur-r1",
                                json_body={"package": "libz", "version": "9.0.0", "day": 6}),
                 409, "idempotency_key_reuse", "key reuse after SIGKILL")
    return {"restart_health_s": round(restart_s, 3)}


# Registry of all standard HTTP functional checks (excluding lifecycle-owned C02-01/C02-02/C02-05 handled in runner)
STANDARD_CHECKS: List[Tuple[str, str, str, Callable[[ApiClient], Dict[str, Any]]]] = [
    ("CHK-C01-01", "C01", "Scan supremacy and plan non-mutation (Rule 1)", chk_c01_01_scan_supremacy),
    ("CHK-C01-02", "C01", "Exposure equivalence and immutable fix_by (Rules 2 & 5)", chk_c01_02_exposure_equivalence_and_immutable_fix_by),
    ("CHK-C01-03", "C01", "Plan legality and completeness (Rules 3 & 4)", chk_c01_03_plan_legality_and_completeness),
    ("CHK-C03-01", "C03", "Day monotonicity, stale_time, failure non-advance, mod 7 windows", chk_c03_01_days_and_stale_time),
    ("CHK-C03-02", "C03", "Version grammar, 9-digit bounds, numeric comparison", chk_c03_02_versions),
    ("CHK-C03-03", "C03", "Range inclusion/exclusion, null bounds, invalid ranges", chk_c03_03_ranges),
    ("CHK-C03-04", "C03", "Package/ID regex bounds and ASCII string ordering", chk_c03_04_names_and_ordering),
    ("CHK-C04-01", "C04", "Health, error envelope, malformed JSON, extra fields, bool-as-int", chk_c04_01_envelope_and_strict_validation),
    ("CHK-C04-02", "C04", "Exact 7-level request validation precedence order", chk_c04_02_check_precedence),
    ("CHK-C04-03", "C04", "Reset contract and atomic validation rejection", chk_c04_03_reset_contract),
    ("CHK-C05-01", "C05", "Exhaustive caller auth matrix (401/403/404 team isolation)", chk_c05_01_caller_auth_matrix),
    ("CHK-C05-02", "C05", "Token rotation, redaction, active & historical token_taken", chk_c05_02_token_rotation),
    ("CHK-C06-01", "C06", "Releases creation, out-of-order versions, already_released", chk_c06_01_releases),
    ("CHK-C07-01", "C07", "Advisories bounds (1-10 ranges, sev/lik), GET, already_exists", chk_c07_01_advisories_crud_and_bounds),
    ("CHK-C07-02", "C07", "Advisory exploited flag, already_exploited, summary 10x", chk_c07_02_advisory_exploited),
    ("CHK-C08-01", "C08", "Scans full replacement, sorting, empty scan, duplicate/unknown_release", chk_c08_01_scans_and_get_deployment),
    ("CHK-C08-02", "C08", "Deployment changes (criticality/windows) and immediate plan effect", chk_c08_02_deployment_changes),
    ("CHK-C09-01", "C09", "Exposures SLA fix_by tiers (0/39/40/69/70/89/90/100) and overdue boundary", chk_c09_01_sla_tiers_and_overdue),
    ("CHK-C09-02", "C09", "Exposures pagination (default 100, >100 items, limit/after, team scoping)", chk_c09_02_exposures_pagination_and_scoping),
    ("CHK-C10-01", "C10", "Plans slots bounds (0..1000), already_planned, empty/out-of-window", chk_c10_01_plans_contract),
    ("CHK-C10-02", "C10", "Plans no-downgrade, no-unreleased-fabrication, multi-advisory single-pkg", chk_c10_02_plan_version_and_multi_advisory_edges),
    ("CHK-C11-01", "C11", "Summary and exact integer risk weights (1x/5x/10x/50x, sev=0)", chk_c11_01_risk_and_summary),
    ("CHK-C12-01", "C12", "Idempotency-Key required on all 7 mutating endpoints (len 1..200)", chk_c12_01_idempotency_header_bounds),
    ("CHK-C12-02", "C12", "Idempotency 2xx/4xx replay, reuse conflict, caller scope across rotation", chk_c12_02_idempotency_replay_scoping_and_refusals),
    ("CHK-C13-01", "C13", "State transfer export/import full-fidelity round-trip", chk_c13_01_export_import_roundtrip),
    ("CHK-C13-02", "C13", "Invalid import documents return 422 and mutate nothing", chk_c13_02_invalid_import_atomic),
    ("CHK-C02-03", "C02", "50-way concurrency stress (releases, retries, scans, plan race)", chk_c02_03_concurrency_50),
    ("CHK-C02-04", "C02", "Full Section 2 volume limits (20/300/100/3000/600/30/180d) & timeouts", chk_c02_04_full_volume_limits),
]
