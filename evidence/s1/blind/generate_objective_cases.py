"""Deterministic generator for Blind Verifier A's private synthetic Stage 1 objective cases.

Generates 6 diverse 90-day quarter scenarios strictly from the Stage 1 specification,
freezes them into objective_cases.json with canonical SHA-256, and verifies each case
against the independent Section 14 reference implementation.
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from spec_model import ShadowService, parse_version

SEED = 2026121501


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _make_tokens(case_id: str, team_ids: List[str]) -> Dict[str, Any]:
    return {
        "feed_token": f"tok-{case_id}-feed",
        "scanner_token": f"tok-{case_id}-scanner",
        "ops_token": f"tok-{case_id}-ops",
        "teams": [{"team_id": tid, "token": f"tok-{case_id}-{tid}"} for tid in team_ids],
    }


def _empty_days(num_days: int, default_slots: int) -> List[Dict[str, Any]]:
    return [
        {
            "day": d,
            "releases": [],
            "advisories": [],
            "exploited": [],
            "changes": [],
            "deploys": [],  # list of {"deployment_id": ..., "set_packages": {pkg: ver}} (partial updates applied on top of running pkgs)
            "slots": default_slots,
        }
        for d in range(num_days)
    ]


def build_q01_multi_advisory_traps() -> Dict[str, Any]:
    """Q01: Overlapping multi-advisory packages with intermediate trap versions."""
    rng = random.Random(SEED + 101)
    case_id = "Q01_multi_advisory_traps"
    num_days = 90
    team_ids = [f"team-{i:02d}" for i in range(1, 5)]
    toks = _make_tokens(case_id, team_ids)

    deployments = []
    for i in range(1, 19):
        tid = team_ids[(i - 1) % len(team_ids)]
        crit = ((i * 2) % 5) + 1
        win_choices = [[0, 2, 4], [1, 3, 5], [0, 3, 6], [2, 5], [0, 1, 2, 3, 4, 5, 6]]
        deployments.append(
            {
                "deployment_id": f"dep-{i:02d}",
                "team_id": tid,
                "criticality": crit,
                "windows": sorted(win_choices[(i - 1) % len(win_choices)]),
            }
        )

    days = _empty_days(num_days, default_slots=3)
    pkgs = [f"pkg-trap-{i}" for i in range(1, 7)]

    # Release chains on day 0: 1.0.0 .. 1.5.0, plus late clean patches 2.0.0 on days 25..45
    for p in pkgs:
        for minor in range(0, 6):
            days[0]["releases"].append({"package": p, "version": f"1.{minor}.0"})
        days[25 + (pkgs.index(p) * 3)]["releases"].append({"package": p, "version": "2.0.0"})

    # Initial fleet scans on day 0: each deployment runs 4 packages at 1.0.0 or 1.1.0
    for dep in deployments:
        chosen = rng.sample(pkgs, 4)
        init_map = {p: rng.choice(["1.0.0", "1.1.0"]) for p in chosen}
        days[0]["deploys"].append({"deployment_id": dep["deployment_id"], "set_packages": init_map})

    # Overlapping & trap advisories:
    # For each pkg:
    # - Adv A: [1.0.0, 1.2.0) sev 85 (oldest fix is 1.2.0)
    # - Adv B: [1.0.0, 1.4.0) sev 80 (still open at 1.2.0!)
    # - Adv C (trap!): [1.2.0, 1.5.0) sev 92 (upgrading to 1.2.0 opens a critical trap!)
    # - Adv D (late): [1.0.0, 2.0.0) sev 72
    adv_num = 0
    for idx, p in enumerate(pkgs):
        pub_base = 2 + idx * 4
        adv_num += 1
        days[pub_base]["advisories"].append(
            {
                "advisory_id": f"ADV-Q01-{adv_num:03d}",
                "package": p,
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 85,
                "likelihood": 300,
            }
        )
        adv_num += 1
        days[pub_base + 1]["advisories"].append(
            {
                "advisory_id": f"ADV-Q01-{adv_num:03d}",
                "package": p,
                "ranges": [{"introduced": "1.0.0", "fixed": "1.4.0"}],
                "severity": 80,
                "likelihood": 250,
            }
        )
        adv_num += 1
        days[pub_base + 2]["advisories"].append(
            {
                "advisory_id": f"ADV-Q01-{adv_num:03d}",
                "package": p,
                "ranges": [{"introduced": "1.2.0", "fixed": "1.5.0"}],
                "severity": 92,
                "likelihood": 600,
            }
        )
        adv_num += 1
        days[pub_base + 22]["advisories"].append(
            {
                "advisory_id": f"ADV-Q01-{adv_num:03d}",
                "package": p,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 72 + (idx * 3),
                "likelihood": 400,
            }
        )
        # Exploit some of the trap/secondary advisories later
        if idx % 2 == 0:
            days[pub_base + 12]["exploited"].append(f"ADV-Q01-{adv_num - 2:03d}")
        days[pub_base + 30]["exploited"].append(f"ADV-Q01-{adv_num:03d}")

    return {
        "case_id": case_id,
        "description": "Overlapping multi-advisory packages with intermediate trap versions",
        "num_days": num_days,
        "reset": {
            "teams": toks["teams"],
            "deployments": deployments,
            "feed_token": toks["feed_token"],
            "scanner_token": toks["scanner_token"],
            "ops_token": toks["ops_token"],
        },
        "days": days,
    }


def build_q02_window_sparsity_cliffs() -> Dict[str, Any]:
    """Q02: Sparse weekly windows vs daily windows under tight slots and SLA cliffs."""
    rng = random.Random(SEED + 202)
    case_id = "Q02_window_sparsity_cliffs"
    num_days = 90
    team_ids = [f"team-{i:02d}" for i in range(1, 6)]
    toks = _make_tokens(case_id, team_ids)

    deployments = []
    for i in range(1, 25):
        tid = team_ids[(i - 1) % len(team_ids)]
        if i <= 10:
            # Sparse single-day weekly window, high criticality
            windows = [(i - 1) % 7]
            crit = 4 if i % 2 == 0 else 5
        elif i <= 16:
            # Twice-weekly windows
            w1 = i % 7
            windows = sorted({w1, (w1 + 3) % 7})
            crit = 3 + (i % 2)
        else:
            # Daily windows, high criticality (can wait 1 day!)
            windows = [0, 1, 2, 3, 4, 5, 6]
            crit = 5
        deployments.append(
            {
                "deployment_id": f"dep-{i:02d}",
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
            }
        )

    days = _empty_days(num_days, default_slots=2)
    for d in range(num_days):
        days[d]["slots"] = 2 if d % 7 in (0, 2, 4, 6) else 3

    pkgs = [f"svc-core-{i}" for i in range(1, 9)]
    for p in pkgs:
        for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]:
            days[0]["releases"].append({"package": p, "version": v})

    for dep in deployments:
        chosen = rng.sample(pkgs, 3)
        days[0]["deploys"].append(
            {"deployment_id": dep["deployment_id"], "set_packages": {p: "1.0.0" for p in chosen}}
        )

    adv_num = 0
    for wave, pub_day in enumerate([1, 14, 28, 42, 56, 70]):
        for j in range(4):
            p = pkgs[(wave * 2 + j) % len(pkgs)]
            adv_num += 1
            sev = [95, 90, 82, 71][j]
            fixed = ["1.2.0", "2.0.0", "2.1.0", "2.1.0"][min(wave // 2 + (j % 2), 3)]
            days[pub_day]["advisories"].append(
                {
                    "advisory_id": f"ADV-Q02-{adv_num:03d}",
                    "package": p,
                    "ranges": [{"introduced": None, "fixed": fixed}],
                    "severity": sev,
                    "likelihood": 150 + 200 * j,
                }
            )
            if j == 0 and pub_day + 5 < num_days:
                days[pub_day + 5]["exploited"].append(f"ADV-Q02-{adv_num:03d}")

    return {
        "case_id": case_id,
        "description": "Sparse weekly windows vs daily windows under tight slots and 7d/30d SLA cliffs",
        "num_days": num_days,
        "reset": {
            "teams": toks["teams"],
            "deployments": deployments,
            "feed_token": toks["feed_token"],
            "scanner_token": toks["scanner_token"],
            "ops_token": toks["ops_token"],
        },
        "days": days,
    }


def build_q03_exploit_bursts_likelihood() -> Dict[str, Any]:
    """Q03: Varying likelihood advisories with mid-quarter exploit bursts."""
    rng = random.Random(SEED + 303)
    case_id = "Q03_exploit_bursts_likelihood"
    num_days = 90
    team_ids = [f"team-{i:02d}" for i in range(1, 6)]
    toks = _make_tokens(case_id, team_ids)

    deployments = []
    for i in range(1, 26):
        tid = team_ids[(i - 1) % len(team_ids)]
        win_count = 1 + (i % 4)
        windows = sorted(rng.sample(range(7), win_count))
        deployments.append(
            {
                "deployment_id": f"dep-{i:02d}",
                "team_id": tid,
                "criticality": 1 + ((i * 3) % 5),
                "windows": windows,
            }
        )

    days = _empty_days(num_days, default_slots=3)
    pkgs = [f"lib-net-{i:02d}" for i in range(1, 11)]
    for p in pkgs:
        for v in ["0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.3.0"]:
            days[0]["releases"].append({"package": p, "version": v})
        days[35]["releases"].append({"package": p, "version": "1.4.0"})

    for dep in deployments:
        chosen = rng.sample(pkgs, 4)
        days[0]["deploys"].append(
            {
                "deployment_id": dep["deployment_id"],
                "set_packages": {p: rng.choice(["0.9.0", "1.0.0"]) for p in chosen},
            }
        )

    adv_num = 0
    for idx in range(30):
        adv_num += 1
        p = pkgs[idx % len(pkgs)]
        pub_day = (idx * 2) % 60 + 1
        high_likely = (idx % 3 == 0)
        likelihood = rng.randint(750, 980) if high_likely else rng.randint(20, 150)
        sev = rng.randint(60, 95) if high_likely else rng.randint(65, 95)
        fixed = "1.4.0" if pub_day >= 30 else rng.choice(["1.2.0", "1.3.0"])
        aid = f"ADV-Q03-{adv_num:03d}"
        days[pub_day]["advisories"].append(
            {
                "advisory_id": aid,
                "package": p,
                "ranges": [{"introduced": "0.9.0", "fixed": fixed}],
                "severity": sev,
                "likelihood": likelihood,
            }
        )
        if high_likely and pub_day + 8 < num_days:
            days[pub_day + 8]["exploited"].append(aid)

    return {
        "case_id": case_id,
        "description": "High-likelihood advisories becoming exploited mid-quarter under slot scarcity",
        "num_days": num_days,
        "reset": {
            "teams": toks["teams"],
            "deployments": deployments,
            "feed_token": toks["feed_token"],
            "scanner_token": toks["scanner_token"],
            "ops_token": toks["ops_token"],
        },
        "days": days,
    }


def build_q04_criticality_churn_self_deploys() -> Dict[str, Any]:
    """Q04: Mid-quarter deployment changes, autonomous team self-deploys, and freeze days."""
    rng = random.Random(SEED + 404)
    case_id = "Q04_criticality_churn_self_deploys"
    num_days = 90
    team_ids = [f"team-{i:02d}" for i in range(1, 5)]
    toks = _make_tokens(case_id, team_ids)

    deployments = []
    for i in range(1, 21):
        tid = team_ids[(i - 1) % len(team_ids)]
        windows = sorted(rng.sample(range(7), 2 + (i % 3)))
        deployments.append(
            {
                "deployment_id": f"dep-{i:02d}",
                "team_id": tid,
                "criticality": 1 + (i % 5),
                "windows": windows,
            }
        )

    days = _empty_days(num_days, default_slots=3)
    for d in range(num_days):
        if d % 14 in (6, 13):
            days[d]["slots"] = 0  # change freeze days
        elif d % 7 == 1:
            days[d]["slots"] = 5
        else:
            days[d]["slots"] = 2

    pkgs = [f"app-mod-{i}" for i in range(1, 9)]
    for p in pkgs:
        for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0", "2.2.0"]:
            days[0]["releases"].append({"package": p, "version": v})

    for dep in deployments:
        chosen = rng.sample(pkgs, 4)
        days[0]["deploys"].append(
            {"deployment_id": dep["deployment_id"], "set_packages": {p: "1.0.0" for p in chosen}}
        )

    # Advisories across multiple ranges
    adv_num = 0
    for idx in range(24):
        adv_num += 1
        p = pkgs[idx % len(pkgs)]
        pub_day = 2 + (idx * 3) % 72
        if idx % 2 == 0:
            ranges = [
                {"introduced": "1.0.0", "fixed": "1.2.0"},
                {"introduced": "2.0.0", "fixed": "2.2.0"},
            ]
        else:
            ranges = [{"introduced": "1.0.0", "fixed": "2.1.0"}]
        aid = f"ADV-Q04-{adv_num:03d}"
        days[pub_day]["advisories"].append(
            {
                "advisory_id": aid,
                "package": p,
                "ranges": ranges,
                "severity": [45, 75, 88, 94][idx % 4],
                "likelihood": 100 + (idx * 35) % 850,
            }
        )
        if idx % 4 == 0 and pub_day + 10 < num_days:
            days[pub_day + 10]["exploited"].append(aid)

    # Deployment changes (criticality and windows) mid-quarter
    for d_chg in (15, 30, 45, 60, 75):
        for dep in rng.sample(deployments, 4):
            chg: Dict[str, Any] = {"deployment_id": dep["deployment_id"]}
            if d_chg % 30 == 15:
                chg["criticality"] = rng.randint(1, 5)
            else:
                chg["criticality"] = rng.randint(2, 5)
                chg["windows"] = sorted(rng.sample(range(7), rng.randint(1, 4)))
            days[d_chg]["changes"].append(chg)

    # Autonomous team self-deploys (adopting 2.0.0 which may hit range 2, or adding new pkg)
    for d_dep in (10, 22, 37, 52, 68):
        for dep in rng.sample(deployments, 3):
            p = rng.choice(pkgs)
            days[d_dep]["deploys"].append(
                {
                    "deployment_id": dep["deployment_id"],
                    "set_packages": {p: rng.choice(["1.0.0", "2.0.0"])},
                }
            )

    return {
        "case_id": case_id,
        "description": "Mid-quarter criticality/window changes, autonomous self-deploys, and freeze days",
        "num_days": num_days,
        "reset": {
            "teams": toks["teams"],
            "deployments": deployments,
            "feed_token": toks["feed_token"],
            "scanner_token": toks["scanner_token"],
            "ops_token": toks["ops_token"],
        },
        "days": days,
    }


def build_q05_stacked_heavy_fleet() -> Dict[str, Any]:
    """Q05: 40 deployments, 12 packages, delayed patch releases, open-ended ranges, boundary severities."""
    rng = random.Random(SEED + 505)
    case_id = "Q05_stacked_heavy_fleet"
    num_days = 90
    team_ids = [f"team-{i:02d}" for i in range(1, 9)]
    toks = _make_tokens(case_id, team_ids)

    deployments = []
    for i in range(1, 41):
        tid = team_ids[(i - 1) % len(team_ids)]
        windows = sorted(rng.sample(range(7), 1 + (i % 3)))
        deployments.append(
            {
                "deployment_id": f"dep-{i:02d}",
                "team_id": tid,
                "criticality": 1 + ((i * 7) % 5),
                "windows": windows,
            }
        )

    days = _empty_days(num_days, default_slots=5)
    pkgs = [f"stack-lib-{i:02d}" for i in range(1, 13)]
    for idx, p in enumerate(pkgs):
        for v in ["1.0.0", "1.1.0", "1.2.0"]:
            days[0]["releases"].append({"package": p, "version": v})
        # Delayed fixes arriving mid-quarter
        days[8 + idx]["releases"].append({"package": p, "version": "1.3.0"})
        days[18 + idx]["releases"].append({"package": p, "version": "2.0.0"})

    for dep in deployments:
        chosen = rng.sample(pkgs, 5)
        days[0]["deploys"].append(
            {"deployment_id": dep["deployment_id"], "set_packages": {p: "1.0.0" for p in chosen}}
        )

    boundary_sevs = [0, 39, 40, 69, 70, 89, 90, 100]
    adv_num = 0
    for idx in range(42):
        adv_num += 1
        p = pkgs[idx % len(pkgs)]
        pub_day = 1 + (idx * 2) % 70
        sev = boundary_sevs[idx % len(boundary_sevs)]
        if idx in (0, 21):
            # Unfixable range (fixed: null) — planner must ignore and never waste slots!
            ranges = [{"introduced": "1.0.0", "fixed": None}]
        elif idx % 3 == 0:
            ranges = [{"introduced": None, "fixed": "1.3.0"}]
        else:
            ranges = [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        aid = f"ADV-Q05-{adv_num:03d}"
        days[pub_day]["advisories"].append(
            {
                "advisory_id": aid,
                "package": p,
                "ranges": ranges,
                "severity": sev,
                "likelihood": (idx * 97) % 1001,
            }
        )
        if sev >= 70 and idx % 5 == 0 and pub_day + 6 < num_days:
            days[pub_day + 6]["exploited"].append(aid)

    return {
        "case_id": case_id,
        "description": "40-deployment fleet with stacked packages, delayed patches, unfixable ranges, and boundary severities",
        "num_days": num_days,
        "reset": {
            "teams": toks["teams"],
            "deployments": deployments,
            "feed_token": toks["feed_token"],
            "scanner_token": toks["scanner_token"],
            "ops_token": toks["ops_token"],
        },
        "days": days,
    }


def build_q06_continuous_high_sla_pressure() -> Dict[str, Any]:
    """Q06: Continuous high-SLA pressure with narrow windows and late exploitation waves."""
    rng = random.Random(SEED + 606)
    case_id = "Q06_continuous_high_sla_pressure"
    num_days = 90
    team_ids = [f"team-{i:02d}" for i in range(1, 7)]
    toks = _make_tokens(case_id, team_ids)

    deployments = []
    for i in range(1, 31):
        tid = team_ids[(i - 1) % len(team_ids)]
        if i % 3 == 0:
            windows = [i % 7]
        else:
            windows = sorted({i % 7, (i + 2) % 7})
        deployments.append(
            {
                "deployment_id": f"dep-{i:02d}",
                "team_id": tid,
                "criticality": 2 + (i % 4),
                "windows": windows,
            }
        )

    days = _empty_days(num_days, default_slots=4)
    pkgs = [f"edge-pkg-{i:02d}" for i in range(1, 11)]
    for p in pkgs:
        for minor in range(0, 8):
            days[0]["releases"].append({"package": p, "version": f"1.{minor}.0"})

    for dep in deployments:
        chosen = rng.sample(pkgs, 4)
        days[0]["deploys"].append(
            {"deployment_id": dep["deployment_id"], "set_packages": {p: "1.0.0" for p in chosen}}
        )

    adv_num = 0
    for idx in range(36):
        adv_num += 1
        p = pkgs[idx % len(pkgs)]
        pub_day = 1 + (idx * 2) % 74
        tier = idx % 6
        fixed = f"1.{min(tier + 2, 7)}.0"
        aid = f"ADV-Q06-{adv_num:03d}"
        days[pub_day]["advisories"].append(
            {
                "advisory_id": aid,
                "package": p,
                "ranges": [{"introduced": "1.0.0", "fixed": fixed}],
                "severity": rng.choice([70, 78, 85, 90, 95, 100]),
                "likelihood": rng.randint(100, 900),
            }
        )
        if idx % 3 == 1 and pub_day + 4 < num_days:
            days[pub_day + 4]["exploited"].append(aid)

    return {
        "case_id": case_id,
        "description": "Continuous critical/high advisory stream across 30 deployments with narrow windows",
        "num_days": num_days,
        "reset": {
            "teams": toks["teams"],
            "deployments": deployments,
            "feed_token": toks["feed_token"],
            "scanner_token": toks["scanner_token"],
            "ops_token": toks["ops_token"],
        },
        "days": days,
    }


def simulate_reference_case(case: Dict[str, Any]) -> Tuple[int, List[int]]:
    """Run a case on the independent Section 14 reference model and return (total_loss, daily_losses)."""
    svc = ShadowService()
    svc.reset(case["reset"])
    daily_losses: List[int] = []

    for day_ev in case["days"]:
        d = day_ev["day"]
        for rel in day_ev["releases"]:
            svc.add_release(rel["package"], rel["version"], d)
        for adv in day_ev["advisories"]:
            svc.add_advisory(
                adv["advisory_id"],
                adv["package"],
                adv["ranges"],
                adv["severity"],
                adv["likelihood"],
                d,
            )
        for aid in day_ev["exploited"]:
            svc.flag_exploited(aid, d)
        for chg in day_ev["changes"]:
            svc.apply_change(
                chg["deployment_id"],
                d,
                criticality=chg.get("criticality"),
                windows=chg.get("windows"),
            )
        for dep_ev in day_ev["deploys"]:
            dep_id = dep_ev["deployment_id"]
            cur = dict(svc.deployments[dep_id].packages)
            cur.update(dep_ev["set_packages"])
            pkg_list = [{"package": k, "version": cur[k]} for k in sorted(cur.keys())]
            svc.apply_scan(dep_id, pkg_list, d)

        slots = day_ev["slots"]
        plan = svc.plan_section14_reference(d, slots)
        errs = svc.validate_plan(d, slots, plan)
        if errs:
            raise AssertionError(f"Reference plan invalid on {case['case_id']} day {d}: {errs}")

        # Apply upgrades on the plan's day via scans
        by_dep: Dict[str, List[Tuple[str, str]]] = {}
        for upg in plan["upgrades"]:
            by_dep.setdefault(upg["deployment_id"], []).append((upg["package"], upg["version"]))
        for dep_id, upgs in sorted(by_dep.items()):
            cur = dict(svc.deployments[dep_id].packages)
            for p, v in upgs:
                cur[p] = v
            pkg_list = [{"package": k, "version": cur[k]} for k in sorted(cur.keys())]
            svc.apply_scan(dep_id, pkg_list, d)

        day_loss = svc.expected_summary(d)["risk"]
        daily_losses.append(day_loss)

    return sum(daily_losses), daily_losses


def main() -> None:
    cases = [
        build_q01_multi_advisory_traps(),
        build_q02_window_sparsity_cliffs(),
        build_q03_exploit_bursts_likelihood(),
        build_q04_criticality_churn_self_deploys(),
        build_q05_stacked_heavy_fleet(),
        build_q06_continuous_high_sla_pressure(),
    ]

    ref_summary: Dict[str, int] = {}
    for c in cases:
        loss, _ = simulate_reference_case(c)
        assert loss > 0, f"Case {c['case_id']} had zero reference loss"
        ref_summary[c["case_id"]] = loss

    payload = {
        "schema_version": 1,
        "suite_id": "s1-blind-a-v1",
        "generator_seed": SEED,
        "cases": cases,
    }
    cases_hash = hashlib.sha256(canonical_json_bytes(cases)).hexdigest()
    payload["cases_sha256"] = cases_hash
    payload["reference_losses_check"] = {
        "per_case": ref_summary,
        "aggregate": sum(ref_summary.values()),
    }

    out_path = Path(__file__).resolve().parent / "objective_cases.json"
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {out_path}")
    print(f"cases_sha256={cases_hash}")
    print(f"aggregate_reference_loss={sum(ref_summary.values())}")
    for cid, val in ref_summary.items():
        print(f"  {cid}: ref_loss={val}")


if __name__ == "__main__":
    main()
