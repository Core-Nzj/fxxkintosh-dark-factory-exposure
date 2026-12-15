"""Independent Section 14 quantitative objective measurement runner (C14).

Measures candidate quarter losses across the frozen private synthetic cases
(objective_cases.json), compares identically against the independent Section 14
reference implementation, and enforces all hard validity, timeout, and runtime bounds.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from checks_functional import CheckFailure, CheckResult, KeySeq, assert_eq, assert_status, assert_true
from generate_objective_cases import canonical_json_bytes, simulate_reference_case
from http_client import ApiClient
from spec_model import ShadowService

EXPECTED_CASES_SHA256 = "5875dae72437dfc8234c520630898e2cf29424166bb9ce330a7d9990513f5377"
OBJECTIVE_RUNTIME_BUDGET_S = 240.0
STD_TIMEOUT_S = 1.0
RESET_TIMEOUT_S = 10.0


def load_frozen_cases(cases_path: Path) -> Tuple[List[Dict[str, Any]], str]:
    raw = json.loads(cases_path.read_text(encoding="utf-8"))
    cases = raw["cases"]
    actual_hash = hashlib.sha256(canonical_json_bytes(cases)).hexdigest()
    if actual_hash != EXPECTED_CASES_SHA256:
        raise CheckFailure(
            f"objective_cases.json SHA-256 mismatch: expected {EXPECTED_CASES_SHA256}, got {actual_hash}"
        )
    if raw.get("cases_sha256") != actual_hash:
        raise CheckFailure("objective_cases.json embedded cases_sha256 does not match computed hash")
    return cases, actual_hash


def run_candidate_case(client: ApiClient, case: Dict[str, Any]) -> Dict[str, Any]:
    """Execute one synthetic quarter case against the candidate HTTP service."""
    case_id = case["case_id"]
    reset_body = case["reset"]
    tok_feed = reset_body["feed_token"]
    tok_scanner = reset_body["scanner_token"]
    tok_ops = reset_body["ops_token"]

    t0 = time.monotonic()
    r_rst = client.request("POST", "/_test/reset", json_body=reset_body, timeout=RESET_TIMEOUT_S)
    assert_status(r_rst, 204, f"{case_id} reset")
    assert_true(r_rst.elapsed_ms <= RESET_TIMEOUT_S * 1000.0, f"{case_id} reset {r_rst.elapsed_ms:.1f}ms > 10000ms")

    shadow = ShadowService()
    shadow.reset(reset_body)
    k = KeySeq(f"obj-{case_id}")

    max_req_ms = 0.0
    slowest_op = ""
    total_loss = 0
    total_reqs = 1

    def _track(op: str, ms: float) -> None:
        nonlocal max_req_ms, slowest_op, total_reqs
        total_reqs += 1
        if ms > max_req_ms:
            max_req_ms = ms
            slowest_op = op
        if ms > STD_TIMEOUT_S * 1000.0:
            raise CheckFailure(f"{case_id} {op} latency {ms:.1f}ms > 1000ms limit")

    for day_ev in case["days"]:
        d = day_ev["day"]

        for rel in day_ev["releases"]:
            r = client.request(
                "POST", "/releases", token=tok_feed, idempotency_key=k.next(),
                json_body={"package": rel["package"], "version": rel["version"], "day": d},
                timeout=STD_TIMEOUT_S,
            )
            assert_status(r, 201, f"{case_id} day {d} release")
            _track(f"day{d}:POST /releases", r.elapsed_ms)
            shadow.add_release(rel["package"], rel["version"], d)

        for adv in day_ev["advisories"]:
            r = client.request(
                "POST", "/advisories", token=tok_feed, idempotency_key=k.next(),
                json_body={
                    "advisory_id": adv["advisory_id"],
                    "package": adv["package"],
                    "ranges": adv["ranges"],
                    "severity": adv["severity"],
                    "likelihood": adv["likelihood"],
                    "day": d,
                },
                timeout=STD_TIMEOUT_S,
            )
            assert_status(r, 201, f"{case_id} day {d} advisory")
            _track(f"day{d}:POST /advisories", r.elapsed_ms)
            shadow.add_advisory(
                adv["advisory_id"], adv["package"], adv["ranges"], adv["severity"], adv["likelihood"], d
            )

        for aid in day_ev["exploited"]:
            r = client.request(
                "POST", f"/advisories/{aid}/exploited", token=tok_feed, idempotency_key=k.next(),
                json_body={"day": d}, timeout=STD_TIMEOUT_S,
            )
            assert_status(r, 200, f"{case_id} day {d} exploited")
            _track(f"day{d}:POST /advisories/{aid}/exploited", r.elapsed_ms)
            shadow.flag_exploited(aid, d)

        for chg in day_ev["changes"]:
            dep_id = chg["deployment_id"]
            body: Dict[str, Any] = {"day": d}
            if "criticality" in chg:
                body["criticality"] = chg["criticality"]
            if "windows" in chg:
                body["windows"] = chg["windows"]
            r = client.request(
                "POST", f"/deployments/{dep_id}/changes", token=tok_ops, idempotency_key=k.next(),
                json_body=body, timeout=STD_TIMEOUT_S,
            )
            assert_status(r, 200, f"{case_id} day {d} change {dep_id}")
            _track(f"day{d}:POST /deployments/{dep_id}/changes", r.elapsed_ms)
            shadow.apply_change(dep_id, d, criticality=chg.get("criticality"), windows=chg.get("windows"))

        for dep_ev in day_ev["deploys"]:
            dep_id = dep_ev["deployment_id"]
            cur = dict(shadow.deployments[dep_id].packages)
            cur.update(dep_ev["set_packages"])
            pkg_list = [{"package": p, "version": cur[p]} for p in sorted(cur.keys())]
            r = client.request(
                "POST", f"/deployments/{dep_id}/scans", token=tok_scanner, idempotency_key=k.next(),
                json_body={"day": d, "packages": pkg_list}, timeout=STD_TIMEOUT_S,
            )
            assert_status(r, 200, f"{case_id} day {d} deploy scan {dep_id}")
            _track(f"day{d}:POST /deployments/{dep_id}/scans", r.elapsed_ms)
            shadow.apply_scan(dep_id, pkg_list, d)

        # Request plan
        slots = day_ev["slots"]
        r_plan = client.request(
            "POST", "/plans", token=tok_ops, idempotency_key=k.next(),
            json_body={"day": d, "slots": slots}, timeout=STD_TIMEOUT_S,
        )
        assert_status(r_plan, 201, f"{case_id} day {d} plan")
        _track(f"day{d}:POST /plans", r_plan.elapsed_ms)
        assert_true(isinstance(r_plan.json_body, dict) and "plan" in r_plan.json_body, f"{case_id} day {d} malformed plan envelope")
        plan = r_plan.json_body["plan"]
        violations = shadow.validate_plan(d, slots, plan)
        if violations:
            raise CheckFailure(f"{case_id} day {d} plan validity violation: {violations[0]}")
        shadow.record_plan_day(d, plan)

        # Carry out upgrades on day d via scans
        by_dep: Dict[str, List[Tuple[str, str]]] = {}
        for upg in plan["upgrades"]:
            by_dep.setdefault(upg["deployment_id"], []).append((upg["package"], upg["version"]))
        for dep_id, upgs in sorted(by_dep.items()):
            cur = dict(shadow.deployments[dep_id].packages)
            for p, v in upgs:
                cur[p] = v
            pkg_list = [{"package": p, "version": cur[p]} for p in sorted(cur.keys())]
            r_sc = client.request(
                "POST", f"/deployments/{dep_id}/scans", token=tok_scanner, idempotency_key=k.next(),
                json_body={"day": d, "packages": pkg_list}, timeout=STD_TIMEOUT_S,
            )
            assert_status(r_sc, 200, f"{case_id} day {d} post-plan scan {dep_id}")
            _track(f"day{d}:POST /deployments/{dep_id}/scans(plan)", r_sc.elapsed_ms)
            shadow.apply_scan(dep_id, pkg_list, d)

        # Cross-check summary against exact shadow oracle
        r_sum = client.request("GET", "/summary", token=tok_ops, timeout=STD_TIMEOUT_S)
        assert_status(r_sum, 200, f"{case_id} day {d} summary")
        _track(f"day{d}:GET /summary", r_sum.elapsed_ms)
        expected_sum = shadow.expected_summary(d)
        assert_eq(r_sum.json_body, expected_sum, f"{case_id} day {d} summary mismatch")
        total_loss += expected_sum["risk"]

    elapsed_s = time.monotonic() - t0
    return {
        "case_id": case_id,
        "candidate_loss": total_loss,
        "elapsed_s": round(elapsed_s, 3),
        "max_req_ms": round(max_req_ms, 2),
        "slowest_op": slowest_op,
        "reset_ms": round(r_rst.elapsed_ms, 2),
        "requests": total_reqs,
    }


def run_objective_suite(client: ApiClient, cases_path: Path) -> Tuple[List[CheckResult], Dict[str, Any]]:
    """Run all frozen synthetic cases and return (check_results, objective_report)."""
    t_all = time.monotonic()
    cases, cases_sha256 = load_frozen_cases(cases_path)
    results: List[CheckResult] = []
    per_case_rows: List[Dict[str, Any]] = []
    all_cases_valid = True

    for idx, case in enumerate(cases, start=1):
        chk_id = f"CHK-C14-{idx:02d}"
        case_id = case["case_id"]
        ref_loss, _ = simulate_reference_case(case)
        t0 = time.monotonic()
        try:
            cand = run_candidate_case(client, case)
            cand_loss = cand["candidate_loss"]
            delta = cand_loss - ref_loss
            ratio = round(cand_loss / ref_loss, 6) if ref_loss > 0 else 1.0
            row = {
                "case_id": case_id,
                "candidate_loss": cand_loss,
                "reference_loss": ref_loss,
                "delta": delta,
                "ratio": ratio,
                "elapsed_s": cand["elapsed_s"],
                "max_req_ms": cand["max_req_ms"],
                "slowest_op": cand["slowest_op"],
                "reset_ms": cand["reset_ms"],
                "requests": cand["requests"],
                "valid": True,
            }
            per_case_rows.append(row)
            results.append(
                CheckResult(
                    check_id=chk_id,
                    requirement_id="C14",
                    title=f"Objective case {case_id} validity, latency, and loss measurement",
                    status="PASS",
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    details=row,
                )
            )
        except Exception as exc:
            all_cases_valid = False
            per_case_rows.append(
                {
                    "case_id": case_id,
                    "candidate_loss": None,
                    "reference_loss": ref_loss,
                    "delta": None,
                    "ratio": None,
                    "elapsed_s": round(time.monotonic() - t0, 3),
                    "valid": False,
                    "error": str(exc),
                }
            )
            results.append(
                CheckResult(
                    check_id=chk_id,
                    requirement_id="C14",
                    title=f"Objective case {case_id} validity, latency, and loss measurement",
                    status="FAIL",
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    error=str(exc),
                )
            )

    total_elapsed_s = round(time.monotonic() - t_all, 3)
    agg_ref = sum(r["reference_loss"] for r in per_case_rows)
    agg_cand = sum(r["candidate_loss"] for r in per_case_rows) if all_cases_valid else None
    agg_delta = (agg_cand - agg_ref) if agg_cand is not None else None
    agg_ratio = round(agg_cand / agg_ref, 6) if (agg_cand is not None and agg_ref > 0) else None

    valid_rows = [r for r in per_case_rows if r["valid"]]
    worst_case = max(valid_rows, key=lambda r: (r["delta"], r["ratio"])) if valid_rows else None
    slowest_case = max(per_case_rows, key=lambda r: r["elapsed_s"]) if per_case_rows else None
    slowest_req_row = max(valid_rows, key=lambda r: r["max_req_ms"]) if valid_rows else None

    gate_errors: List[str] = []
    if not all_cases_valid:
        gate_errors.append("one or more objective cases failed hard validity or latency checks")
    if total_elapsed_s > OBJECTIVE_RUNTIME_BUDGET_S:
        gate_errors.append(f"total objective runtime {total_elapsed_s:.2f}s exceeded {OBJECTIVE_RUNTIME_BUDGET_S:.0f}s budget")
    if agg_cand is not None and agg_cand > agg_ref:
        gate_errors.append(
            f"aggregate candidate loss {agg_cand} is worse than Section 14 reference aggregate {agg_ref} (delta=+{agg_cand - agg_ref})"
        )

    summary_report = {
        "cases_sha256": cases_sha256,
        "case_count": len(cases),
        "runtime_budget_s": OBJECTIVE_RUNTIME_BUDGET_S,
        "total_elapsed_s": total_elapsed_s,
        "aggregate_candidate_loss": agg_cand,
        "aggregate_reference_loss": agg_ref,
        "aggregate_delta": agg_delta,
        "aggregate_ratio": agg_ratio,
        "worst_case": (
            {
                "case_id": worst_case["case_id"],
                "candidate_loss": worst_case["candidate_loss"],
                "reference_loss": worst_case["reference_loss"],
                "delta": worst_case["delta"],
                "ratio": worst_case["ratio"],
            }
            if worst_case
            else None
        ),
        "slowest_case": (
            {"case_id": slowest_case["case_id"], "elapsed_s": slowest_case["elapsed_s"]}
            if slowest_case
            else None
        ),
        "slowest_request": (
            {
                "case_id": slowest_req_row["case_id"],
                "max_req_ms": slowest_req_row["max_req_ms"],
                "slowest_op": slowest_req_row["slowest_op"],
            }
            if slowest_req_row
            else None
        ),
        "per_case": per_case_rows,
        "gate_passed": len(gate_errors) == 0,
        "gate_errors": gate_errors,
    }

    results.append(
        CheckResult(
            check_id="CHK-C14-07",
            requirement_id="C14",
            title="Aggregate objective gate (candidate <= Section 14 reference, bounded runtime, valid hash)",
            status="PASS" if not gate_errors else "FAIL",
            elapsed_ms=total_elapsed_s * 1000.0,
            details={
                "cases_sha256": cases_sha256,
                "aggregate_candidate_loss": agg_cand,
                "aggregate_reference_loss": agg_ref,
                "aggregate_delta": agg_delta,
                "aggregate_ratio": agg_ratio,
                "total_elapsed_s": total_elapsed_s,
            },
            error="; ".join(gate_errors) if gate_errors else None,
        )
    )
    return results, summary_report
