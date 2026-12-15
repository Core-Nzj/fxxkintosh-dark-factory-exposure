"""Portable CLI runner for Blind Verifier A's Stage 1 black-box suite (s1-blind-a-v1).

Usage examples:
  # Full Docker build + offline runtime + SIGKILL crash durability + reproducibility + all C01-C14:
  py -3.12 evidence/s1/blind/run_suite.py --candidate-dir <path-with-Dockerfile> --report-out report.json

  # Against an already-running HTTP endpoint (optional restart command for crash durability):
  py -3.12 evidence/s1/blind/run_suite.py --base-url http://127.0.0.1:8080 --report-out report.json
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

# Ensure sibling imports work regardless of current working directory.
SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from checks_functional import (
    STANDARD_CHECKS,
    CheckResult,
    assert_eq,
    assert_status,
    assert_true,
    chk_c02_02_crash_durability,
    do_reset,
)
from checks_objective import EXPECTED_CASES_SHA256, OBJECTIVE_RUNTIME_BUDGET_S, run_objective_suite
from docker_harness import DockerHarness
from http_client import ApiClient

SUITE_ID = "s1-blind-a-v1"
SPEC_SHA256 = "9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5"
SUITE_RUNTIME_BUDGET_S = 600.0


def _run_timed_check(
    check_id: str,
    req_id: str,
    title: str,
    fn: Callable[[], Dict[str, Any]],
) -> CheckResult:
    t0 = time.monotonic()
    try:
        details = fn()
        return CheckResult(
            check_id=check_id,
            requirement_id=req_id,
            title=title,
            status="PASS",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            details=details,
        )
    except Exception as exc:
        return CheckResult(
            check_id=check_id,
            requirement_id=req_id,
            title=title,
            status="FAIL",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            error=f"{type(exc).__name__}: {exc}",
        )


def _should_run(only: Optional[List[str]], check_id: str, req_id: str) -> bool:
    if not only:
        return True
    wanted = set(only)
    return check_id in wanted or req_id in wanted


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Blind Verifier A Stage 1 Black-Box Suite")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--candidate-dir", type=Path, help="Directory containing candidate Dockerfile and RUN.md")
    src.add_argument("--base-url", type=str, help="Base URL of an already running candidate HTTP service")

    parser.add_argument("--docker-mode", choices=["auto", "native", "wsl"], default="auto")
    parser.add_argument("--network-mode", choices=["internal", "bridge"], default="internal")
    parser.add_argument("--container-port", type=int, default=8080)
    parser.add_argument("--restart-cmd", type=str, default=None, help="Optional shell command to hard-restart an external --base-url target")
    parser.add_argument("--only", nargs="+", default=None, help="Filter by check_id (CHK-C01-01) or requirement_id (C01..C14)")
    parser.add_argument("--skip-objective", action="store_true", help="Skip C14 objective run (report marked incomplete)")
    parser.add_argument("--report-out", type=Path, default=None, help="Path to write full JSON report")
    parser.add_argument("--candidate-sha", type=str, default=None, help="Optional candidate commit SHA recorded in report")
    args = parser.parse_args(argv)

    t_suite_start = time.monotonic()
    results: List[CheckResult] = []
    harness: Optional[DockerHarness] = None
    objective_report: Optional[Dict[str, Any]] = None
    infra_error: Optional[str] = None
    base_url: Optional[str] = args.base_url

    try:
        # 1. Delivery & clean startup (CHK-C02-01)
        if args.candidate_dir is not None:
            def _do_build_and_start() -> Dict[str, Any]:
                nonlocal harness, base_url
                harness = DockerHarness(
                    args.candidate_dir,
                    docker_mode=args.docker_mode,
                    network_mode=args.network_mode,
                    container_port=args.container_port,
                )
                files_info = harness.check_delivery_files()
                assert_true(bool(files_info["dockerfile_exists"]), f"Dockerfile missing in {args.candidate_dir}")
                assert_true(bool(files_info["run_md_exists"]) and bool(files_info["run_md_nonempty"]), f"RUN.md missing or empty in {args.candidate_dir}")
                build_s, _ = harness.build(timeout=300)
                start_s = harness.start_container(health_timeout=60.0)
                assert_true(start_s <= 60.0, f"startup health took {start_s:.2f}s > 60s")
                base_url = harness.base_url
                return {
                    **files_info,
                    "docker_mode": harness.docker_mode,
                    "network_mode": harness.network_mode,
                    "build_s": round(build_s, 2),
                    "startup_health_s": round(start_s, 3),
                    "base_url": base_url,
                }

            res_start = _run_timed_check(
                "CHK-C02-01",
                "C02",
                "Delivery files (Dockerfile/RUN.md), Docker build, offline startup health <= 60s",
                _do_build_and_start,
            )
            results.append(res_start)
            if res_start.status != "PASS":
                raise RuntimeError(f"Startup failed: {res_start.error}")
        else:
            assert base_url is not None
            # External URL mode: verify /health works, mark Dockerfile/container-limits verification incomplete unless full Docker mode
            def _do_ext_health() -> Dict[str, Any]:
                c = ApiClient(base_url, default_timeout=1.0)
                r = c.request("GET", "/health", timeout=5.0)
                assert_status(r, 200, "GET /health")
                return {"base_url": base_url, "health_ms": round(r.elapsed_ms, 2), "mode": "external-url"}

            res_start = _run_timed_check(
                "CHK-C02-01",
                "C02",
                "External /health readiness (note: full Dockerfile/resource-limit check requires --candidate-dir)",
                _do_ext_health,
            )
            results.append(res_start)
            if res_start.status != "PASS":
                raise RuntimeError(f"Health check failed: {res_start.error}")

        assert base_url is not None
        client = ApiClient(base_url, default_timeout=1.0)

        # 2. Standard HTTP checks (C01, C03..C13, C02-03 concurrency, C02-04 volume)
        for chk_id, req_id, title, fn in STANDARD_CHECKS:
            if not _should_run(args.only, chk_id, req_id):
                continue
            res = _run_timed_check(chk_id, req_id, title, lambda f=fn: f(client))
            results.append(res)

        # 3. Crash durability check (CHK-C02-02)
        if _should_run(args.only, "CHK-C02-02", "C02"):
            if harness is not None:
                res_dur = _run_timed_check(
                    "CHK-C02-02",
                    "C02",
                    "Abrupt SIGKILL container restart durability (state, tokens, stale_time, idempotency)",
                    lambda: chk_c02_02_crash_durability(client, lambda: harness.hard_kill_and_restart(health_timeout=60.0)),
                )
                results.append(res_dur)
            elif args.restart_cmd:
                def _ext_restart() -> float:
                    t0 = time.monotonic()
                    p = subprocess.run(args.restart_cmd, shell=True, capture_output=True, timeout=90)
                    if p.returncode != 0:
                        raise RuntimeError(f"restart-cmd failed rc={p.returncode}: {p.stderr.decode('utf-8', errors='replace')}")
                    deadline = t0 + 60.0
                    while time.monotonic() < deadline:
                        try:
                            if client.request("GET", "/health", timeout=1.0).status == 200:
                                return time.monotonic() - t0
                        except Exception:
                            pass
                        time.sleep(0.15)
                    raise TimeoutError("External target did not return /health 200 within 60s after restart")

                res_dur = _run_timed_check(
                    "CHK-C02-02",
                    "C02",
                    "External hard-restart durability (state, tokens, stale_time, idempotency)",
                    lambda: chk_c02_02_crash_durability(client, _ext_restart),
                )
                results.append(res_dur)
            else:
                results.append(
                    CheckResult(
                        check_id="CHK-C02-02",
                        requirement_id="C02",
                        title="Abrupt SIGKILL container restart durability",
                        status="SKIPPED",
                        elapsed_ms=0.0,
                        error="Skipped: requires --candidate-dir or --restart-cmd",
                    )
                )

        # 4. Independent clean startup / reproducibility (CHK-C02-05)
        if _should_run(args.only, "CHK-C02-05", "C02"):
            if harness is not None:
                def _do_repro() -> Dict[str, Any]:
                    repro_s = harness.verify_fresh_reproducible_start(health_timeout=60.0)
                    assert_true(repro_s <= 60.0, f"repro container health took {repro_s:.2f}s > 60s")
                    # Also verify primary container still passes clean reset + summary
                    do_reset(client)
                    summ = client.request("GET", "/summary", token="tok-ops")
                    assert_status(summ, 200)
                    assert_eq(summ.json_body, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
                    return {"second_container_health_s": round(repro_s, 3)}

                results.append(
                    _run_timed_check(
                        "CHK-C02-05",
                        "C02",
                        "Independent clean build/run reproducibility on fresh container",
                        _do_repro,
                    )
                )
            else:
                results.append(
                    CheckResult(
                        check_id="CHK-C02-05",
                        requirement_id="C02",
                        title="Independent clean build/run reproducibility on fresh container",
                        status="SKIPPED",
                        elapsed_ms=0.0,
                        error="Skipped: requires --candidate-dir",
                    )
                )

        # 5. Quantitative objective suite (C14)
        if not args.skip_objective and (args.only is None or "C14" in args.only or any(x.startswith("CHK-C14") for x in args.only)):
            cases_path = SUITE_DIR / "objective_cases.json"
            obj_results, objective_report = run_objective_suite(client, cases_path)
            results.extend(obj_results)

    except Exception as exc:
        infra_error = f"{type(exc).__name__}: {exc}"
    finally:
        if harness is not None:
            harness.cleanup()

    total_elapsed_s = round(time.monotonic() - t_suite_start, 3)

    # Aggregate coverage by C01..C14
    req_summary: Dict[str, Dict[str, Any]] = {}
    for i in range(1, 15):
        rid = f"C{i:02d}"
        r_checks = [r for r in results if r.requirement_id == rid]
        req_summary[rid] = {
            "total": len(r_checks),
            "pass": sum(1 for r in r_checks if r.status == "PASS"),
            "fail": sum(1 for r in r_checks if r.status == "FAIL"),
            "skipped": sum(1 for r in r_checks if r.status == "SKIPPED"),
            "blocked": sum(1 for r in r_checks if r.status == "BLOCKED"),
        }

    total_pass = sum(1 for r in results if r.status == "PASS")
    total_fail = sum(1 for r in results if r.status == "FAIL")
    total_skipped = sum(1 for r in results if r.status == "SKIPPED")
    slowest_check = max(results, key=lambda r: r.elapsed_ms) if results else None

    if infra_error and total_fail == 0:
        verdict = "BLOCKED"
    elif total_fail > 0 or total_elapsed_s > SUITE_RUNTIME_BUDGET_S:
        verdict = "FAIL"
    elif total_skipped > 0 or args.only is not None or args.skip_objective:
        verdict = "INCOMPLETE"
    else:
        verdict = "PASS"

    report = {
        "suite_id": SUITE_ID,
        "spec_sha256": SPEC_SHA256,
        "cases_sha256": EXPECTED_CASES_SHA256,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "candidate_sha": args.candidate_sha,
        "mode": "docker" if args.candidate_dir else "base-url",
        "verdict": verdict,
        "infra_error": infra_error,
        "runtime_budget_s": SUITE_RUNTIME_BUDGET_S,
        "objective_runtime_budget_s": OBJECTIVE_RUNTIME_BUDGET_S,
        "total_elapsed_s": total_elapsed_s,
        "counts": {
            "total": len(results),
            "pass": total_pass,
            "fail": total_fail,
            "skipped": total_skipped,
        },
        "slowest_check": (
            {"check_id": slowest_check.check_id, "elapsed_ms": slowest_check.elapsed_ms}
            if slowest_check
            else None
        ),
        "coverage_by_requirement": req_summary,
        "objective": objective_report,
        "checks": [dataclasses.asdict(r) for r in results],
    }

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(
        f"SUITE={SUITE_ID} VERDICT={verdict} PASS={total_pass} FAIL={total_fail} "
        f"SKIPPED={total_skipped} ELAPSED={total_elapsed_s}s"
    )
    if objective_report:
        print(
            f"OBJECTIVE cases_sha256={objective_report['cases_sha256']} "
            f"cand={objective_report['aggregate_candidate_loss']} "
            f"ref={objective_report['aggregate_reference_loss']} "
            f"delta={objective_report['aggregate_delta']} "
            f"elapsed={objective_report['total_elapsed_s']}s "
            f"gate={'PASS' if objective_report['gate_passed'] else 'FAIL'}"
        )
    for r in results:
        if r.status != "PASS":
            print(f"  [{r.status}] {r.check_id} ({r.requirement_id}): {r.error}")

    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
