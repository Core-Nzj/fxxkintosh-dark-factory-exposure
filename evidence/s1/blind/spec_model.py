"""Independent Stage 1 specification model and Section 14 reference planner.

Derived strictly from the Stage 1 Exposure specification (SHA-256
9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5).
Uses Python standard library only and exact integer arithmetic.
"""

from __future__ import annotations

import copy
import functools
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION_PART_RE = re.compile(r"^(0|[1-9][0-9]{0,8})$")

Version = Tuple[int, int, int]


@functools.lru_cache(maxsize=65536)
def _parse_version_str(text: str) -> Version:
    parts = text.split(".")
    if len(parts) != 3:
        raise ValueError(f"invalid version format: {text!r}")
    nums: List[int] = []
    for p in parts:
        if not VERSION_PART_RE.match(p):
            raise ValueError(f"invalid version component {p!r} in {text!r}")
        nums.append(int(p))
    return (nums[0], nums[1], nums[2])


def parse_version(text: Any) -> Version:
    """Parse and validate a MAJOR.MINOR.PATCH version string per Section 3."""
    if not isinstance(text, str):
        raise ValueError(f"version must be str, got {type(text).__name__}")
    return _parse_version_str(text)


def is_valid_version(text: Any) -> bool:
    try:
        parse_version(text)
        return True
    except ValueError:
        return False


def is_valid_package(text: Any) -> bool:
    return isinstance(text, str) and bool(PACKAGE_RE.match(text))


def is_valid_id(text: Any) -> bool:
    return isinstance(text, str) and bool(ID_RE.match(text))


def version_in_range(v: Version, r: Dict[str, Optional[str]]) -> bool:
    """Return True iff version v lies inside range r per Section 3."""
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and v < parse_version(intro):
        return False
    if fixed is not None and v >= parse_version(fixed):
        return False
    return True


def version_in_any_range(v: Version, ranges: List[Dict[str, Optional[str]]]) -> bool:
    return any(version_in_range(v, r) for r in ranges)


def sla_offset(severity: int) -> int:
    """Return fix_by offset from opened_day per Section 9."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def exposure_weight(
    criticality: int,
    severity: int,
    exploited_day: Optional[int],
    fix_by: int,
    day: int,
) -> int:
    """Exact integer exposure weight on day d per Section 11."""
    mult_exp = 10 if (exploited_day is not None and exploited_day <= day) else 1
    mult_overdue = 5 if day > fix_by else 1
    return criticality * severity * mult_exp * mult_overdue


@dataclass
class DeploymentState:
    deployment_id: str
    team_id: str
    criticality: int
    windows: List[int]
    packages: Dict[str, str] = field(default_factory=dict)  # package -> version_str
    last_scan_day: Optional[int] = None


@dataclass
class AdvisoryState:
    advisory_id: str
    package: str
    ranges: List[Dict[str, Optional[str]]]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None


@dataclass
class ExposureState:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int


class ShadowService:
    """Exact in-memory model of Stage 1 Exposure state for oracle & reference use."""

    def __init__(self) -> None:
        self.teams: Dict[str, str] = {}
        self.deployments: Dict[str, DeploymentState] = {}
        self.releases: Dict[str, Set[str]] = {}  # package -> set of version strings
        self.advisories: Dict[str, AdvisoryState] = {}
        self.exposures: Dict[Tuple[str, str], ExposureState] = {}
        self.plans: Dict[int, Dict[str, Any]] = {}
        self.highest_day: int = 0

    def clone(self) -> "ShadowService":
        return copy.deepcopy(self)

    def reset(self, payload: Dict[str, Any]) -> None:
        self.teams = {t["team_id"]: t["token"] for t in payload["teams"]}
        self.deployments = {}
        for d in payload["deployments"]:
            self.deployments[d["deployment_id"]] = DeploymentState(
                deployment_id=d["deployment_id"],
                team_id=d["team_id"],
                criticality=d["criticality"],
                windows=list(d["windows"]),
            )
        self.releases = {}
        self.advisories = {}
        self.exposures = {}
        self.plans = {}
        self.highest_day = 0

    def add_release(self, package: str, version: str, day: int) -> None:
        assert day >= self.highest_day
        self.highest_day = day
        self.releases.setdefault(package, set()).add(version)

    def add_advisory(
        self,
        advisory_id: str,
        package: str,
        ranges: List[Dict[str, Optional[str]]],
        severity: int,
        likelihood: int,
        day: int,
    ) -> None:
        assert day >= self.highest_day
        self.highest_day = day
        adv = AdvisoryState(
            advisory_id=advisory_id,
            package=package,
            ranges=[{"introduced": r["introduced"], "fixed": r["fixed"]} for r in ranges],
            severity=severity,
            likelihood=likelihood,
            published_day=day,
            exploited_day=None,
        )
        self.advisories[advisory_id] = adv
        for dep in self.deployments.values():
            ver_str = dep.packages.get(package)
            if ver_str is not None and version_in_any_range(parse_version(ver_str), adv.ranges):
                key = (dep.deployment_id, advisory_id)
                self.exposures[key] = ExposureState(
                    deployment_id=dep.deployment_id,
                    advisory_id=advisory_id,
                    package=package,
                    version=ver_str,
                    opened_day=day,
                    fix_by=day + sla_offset(severity),
                )

    def flag_exploited(self, advisory_id: str, day: int) -> None:
        assert day >= self.highest_day
        self.highest_day = day
        self.advisories[advisory_id].exploited_day = day

    def apply_scan(self, deployment_id: str, packages: List[Dict[str, str]], day: int) -> None:
        assert day >= self.highest_day
        self.highest_day = day
        dep = self.deployments[deployment_id]
        new_pkgs = {item["package"]: item["version"] for item in packages}
        dep.packages = new_pkgs
        dep.last_scan_day = day

        for adv_id, adv in self.advisories.items():
            key = (deployment_id, adv_id)
            ver_str = new_pkgs.get(adv.package)
            exposed = ver_str is not None and version_in_any_range(parse_version(ver_str), adv.ranges)
            if exposed:
                if key in self.exposures:
                    # Exposure never closed; opened_day and fix_by stay unchanged (Rule 5).
                    self.exposures[key].version = ver_str
                else:
                    self.exposures[key] = ExposureState(
                        deployment_id=deployment_id,
                        advisory_id=adv_id,
                        package=adv.package,
                        version=ver_str,
                        opened_day=day,
                        fix_by=day + sla_offset(adv.severity),
                    )
            else:
                self.exposures.pop(key, None)

    def apply_change(
        self,
        deployment_id: str,
        day: int,
        criticality: Optional[int] = None,
        windows: Optional[List[int]] = None,
    ) -> None:
        assert day >= self.highest_day
        self.highest_day = day
        dep = self.deployments[deployment_id]
        if criticality is not None:
            dep.criticality = criticality
        if windows is not None:
            dep.windows = list(windows)

    def record_plan_day(self, day: int, plan_obj: Dict[str, Any]) -> None:
        assert day >= self.highest_day
        self.highest_day = day
        self.plans[day] = plan_obj

    def sorted_releases(self, package: str) -> List[Tuple[Version, str]]:
        vers = self.releases.get(package, set())
        return sorted(((parse_version(v), v) for v in vers), key=lambda x: x[0])

    def closing_versions(self, adv: AdvisoryState, current_version: str) -> List[str]:
        """Released versions of adv.package newer than current_version outside all adv.ranges."""
        cur = parse_version(current_version)
        out: List[str] = []
        for v_tuple, v_str in self.sorted_releases(adv.package):
            if v_tuple > cur and not version_in_any_range(v_tuple, adv.ranges):
                out.append(v_str)
        return out

    def expected_summary(self, day: Optional[int] = None) -> Dict[str, int]:
        d = self.highest_day if day is None else day
        open_count = 0
        overdue_count = 0
        exploited_count = 0
        total_risk = 0
        for exp in self.exposures.values():
            dep = self.deployments[exp.deployment_id]
            adv = self.advisories[exp.advisory_id]
            open_count += 1
            if d > exp.fix_by:
                overdue_count += 1
            if adv.exploited_day is not None:
                exploited_count += 1
            total_risk += exposure_weight(
                dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, d
            )
        return {
            "day": d,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": total_risk,
        }

    def expected_exposures_list(self, day: Optional[int] = None) -> List[Dict[str, Any]]:
        d = self.highest_day if day is None else day
        rows: List[Dict[str, Any]] = []
        for key in sorted(self.exposures.keys()):
            exp = self.exposures[key]
            adv = self.advisories[exp.advisory_id]
            rows.append(
                {
                    "deployment_id": exp.deployment_id,
                    "advisory_id": exp.advisory_id,
                    "package": exp.package,
                    "version": exp.version,
                    "opened_day": exp.opened_day,
                    "fix_by": exp.fix_by,
                    "exploited": adv.exploited_day is not None,
                    "overdue": d > exp.fix_by,
                }
            )
        return rows

    def validate_plan(self, day: int, slots: int, plan: Dict[str, Any]) -> List[str]:
        """Validate a returned plan object against Section 1 Rules 3 & 4 and Section 10.

        Returns a list of violation strings (empty means fully valid).
        """
        errors: List[str] = []
        if not isinstance(plan, dict):
            return [f"plan is not an object: {type(plan).__name__}"]
        expected_keys = {"day", "slots", "upgrades"}
        if set(plan.keys()) != expected_keys:
            errors.append(f"plan keys mismatch: got {sorted(plan.keys())}, expected {sorted(expected_keys)}")
            return errors
        if plan["day"] != day or type(plan["day"]) is bool:
            errors.append(f"plan.day mismatch: got {plan['day']!r}, expected {day}")
        if plan["slots"] != slots or type(plan["slots"]) is bool:
            errors.append(f"plan.slots mismatch: got {plan['slots']!r}, expected {slots}")
        upgrades = plan["upgrades"]
        if not isinstance(upgrades, list):
            errors.append(f"plan.upgrades is not a list: {type(upgrades).__name__}")
            return errors

        # Rule 3: at most slots upgrades
        if len(upgrades) > slots:
            errors.append(f"Rule 3 violation: len(upgrades)={len(upgrades)} > slots={slots}")

        seen_pairs: Set[Tuple[str, str]] = set()
        for idx, upg in enumerate(upgrades):
            if not isinstance(upg, dict) or set(upg.keys()) != {"deployment_id", "package", "version"}:
                errors.append(f"upgrade[{idx}] malformed: {upg!r}")
                continue
            dep_id = upg["deployment_id"]
            pkg = upg["package"]
            ver = upg["version"]
            if dep_id not in self.deployments:
                errors.append(f"Rule 3 violation: unknown deployment_id {dep_id!r}")
                continue
            dep = self.deployments[dep_id]
            if (day % 7) not in dep.windows:
                errors.append(
                    f"Rule 3 violation: deployment {dep_id} windows {dep.windows} do not include day {day} (mod 7 = {day % 7})"
                )
            if pkg not in dep.packages:
                errors.append(f"Rule 3 violation: deployment {dep_id} does not run package {pkg!r}")
                continue
            if not is_valid_version(ver):
                errors.append(f"Rule 3 violation: invalid version {ver!r}")
                continue
            if ver not in self.releases.get(pkg, set()):
                errors.append(f"Rule 3 violation: ({pkg}, {ver}) is not a released version")
                continue
            cur_ver = dep.packages[pkg]
            if parse_version(ver) <= parse_version(cur_ver):
                errors.append(
                    f"Rule 3 violation: target {ver} is not newer than running {cur_ver} on ({dep_id}, {pkg})"
                )
            pair = (dep_id, pkg)
            if pair in seen_pairs:
                errors.append(f"Rule 3 violation: duplicate upgrade for ({dep_id}, {pkg})")
            seen_pairs.add(pair)

        # Rule 4: fewer than slots upgrades ONLY when no further upgrade allowed by Rule 3
        # would close an open exposure.
        if len(upgrades) < slots:
            for exp in self.exposures.values():
                pair = (exp.deployment_id, exp.package)
                if pair in seen_pairs:
                    continue
                dep = self.deployments[exp.deployment_id]
                if (day % 7) not in dep.windows:
                    continue
                adv = self.advisories[exp.advisory_id]
                cur_ver = dep.packages.get(exp.package)
                if cur_ver is None:
                    continue
                close_vers = self.closing_versions(adv, cur_ver)
                if close_vers:
                    errors.append(
                        f"Rule 4 violation: plan has {len(upgrades)} < {slots} upgrades, "
                        f"yet open exposure ({exp.deployment_id}, {exp.advisory_id}) on {exp.package}@{cur_ver} "
                        f"could be closed by released version {close_vers[0]}"
                    )
                    break

        return errors

    def plan_section14_reference(self, day: int, slots: int) -> Dict[str, Any]:
        """Exact independent implementation of the Section 14 starting policy."""
        assert day >= self.highest_day
        self.highest_day = day

        candidates: List[Tuple[int, str, str, str, str]] = []
        # tuple: (-weight, deployment_id, advisory_id, package, oldest_closing_version)
        for exp in self.exposures.values():
            dep = self.deployments[exp.deployment_id]
            if (day % 7) not in dep.windows:
                continue
            adv = self.advisories[exp.advisory_id]
            cur_ver = dep.packages.get(adv.package)
            if cur_ver is None:
                continue
            close_vers = self.closing_versions(adv, cur_ver)
            if not close_vers:
                continue
            w = exposure_weight(dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, day)
            candidates.append((-w, exp.deployment_id, exp.advisory_id, adv.package, close_vers[0]))

        candidates.sort(key=lambda item: (item[0], item[1], item[2]))

        upgrades: List[Dict[str, str]] = []
        chosen_pairs: Set[Tuple[str, str]] = set()
        for _, dep_id, _, pkg, target_ver in candidates:
            if len(upgrades) >= slots:
                break
            pair = (dep_id, pkg)
            if pair in chosen_pairs:
                continue
            chosen_pairs.add(pair)
            upgrades.append({"deployment_id": dep_id, "package": pkg, "version": target_ver})

        plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}
        self.plans[day] = plan_obj
        return plan_obj
