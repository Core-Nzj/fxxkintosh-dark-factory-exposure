#!/usr/bin/env python3
"""Reproducible local evaluator for the stage-1 measured objective.

Runs the authorized simulator (input/world_1.py) against an exact committed
Service variant through a Service adapter, and against a separately
implemented section-14 reference policy, on identical synthetic quarters.

Cases (fixed before tuning):
  tuning      seeds 17, 43
  confirmation seed 89 (never tuned against)

Usage:
  py -3.12 evaluate.py --core stage-1/core.py --world input/world_1.py \
      --out evidence/s1/core/results.json
  py -3.12 evaluate.py --core stage-1/core.py --world ... --seed 89

The evaluator also supports an integrated server via --http http://127.0.0.1:PORT
(uses world_1.Http).  It measures per-case loss, aggregate loss, worst case,
per-request slowest observed time, and total runtime, and fails if a case
exceeds the §2 per-request limit.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time

TUNING_SEEDS = (17, 43)
CONFIRMATION_SEEDS = (89,)
WORLD_SHA256 = "3d0565059bbca4210cfe3cfbfb0c4766ebfe90953ab09e5075872588b879408b"
REQUEST_LIMIT = 1.0
RESET_LIMIT = 10.0
CASE_SET = {
    "tuning": list(TUNING_SEEDS),
    "confirmation": list(CONFIRMATION_SEEDS),
    "generator": "make_quarter(seed)",
    "defaults": {"deployments": 200, "teams": 8, "packages": 60,
                 "advisories": 400, "days": 90},
}


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class ServiceAdapter:
    """Presents the world_1 Http interface backed by a local core.Service."""

    def __init__(self, service):
        self.service = service
        self.calls = 0
        self.slowest = 0.0

    def _timed(self, method, target, body, headers=None):
        started = time.perf_counter()
        status, response = self.service.handle(method, target, headers or {}, body)
        elapsed = time.perf_counter() - started
        self.calls += 1
        self.slowest = max(self.slowest, elapsed)
        if elapsed > REQUEST_LIMIT:
            raise RuntimeError(f"{method} {target} took {elapsed:.3f}s > {REQUEST_LIMIT}s")
        if method != "GET" and elapsed > RESET_LIMIT:
            raise RuntimeError(f"{method} {target} took {elapsed:.3f}s")
        return status, response

    def reset(self, body):
        status, _ = self._timed("POST", "/_test/reset",
                                json.dumps(body).encode())
        if status != 204:
            raise RuntimeError(f"reset answered {status}")

    def get(self, path, token, **params):
        query = "&".join(f"{k}={v}" for k, v in params.items())
        target = path + (("?" + query) if query else "")
        status, response = self._timed(
            "GET", target, b"", {"authorization": f"Bearer {token}"})
        if status != 200:
            raise RuntimeError(f"GET {target} answered {status}: {response[:200]!r}")
        return json.loads(response)

    def post(self, path, token, body, key):
        payload = json.dumps(body).encode()
        started = time.perf_counter()
        status, response = self.service.handle(
            "POST", path, {"authorization": f"Bearer {token}",
                          "idempotency-key": key}, payload)
        elapsed = time.perf_counter() - started
        self.calls += 1
        self.slowest = max(self.slowest, elapsed)
        if elapsed > REQUEST_LIMIT:
            raise RuntimeError(f"POST {path} took {elapsed:.3f}s > {REQUEST_LIMIT}s")
        try:
            return status, json.loads(response)
        except ValueError:
            raise RuntimeError(f"POST {path} answered {status} without JSON: "
                               f"{response[:200]!r}") from None

    def close(self):
        pass

    def reconnect(self):
        pass


def reference_plan(world, day, slots):
    """Section-14 starting policy, implemented separately from the service."""
    if slots <= 0:
        return []
    candidates = []
    for deployment_id, advisory_id, exposure in world.pairs():
        if not world.windowed(deployment_id):
            continue
        closers = world.closers(advisory_id, exposure)
        if not closers:
            continue
        advisory = world.advisories[advisory_id]
        due = world.due(advisory_id, exposure["opened_day"], day)
        weight = world.risk(day, [(deployment_id, advisory_id, due)])
        candidates.append((weight, deployment_id, advisory_id, exposure, closers))
    candidates.sort(key=lambda row: (-row[0], row[1], row[2]))
    chosen, done = [], set()
    for weight, deployment_id, advisory_id, exposure, closers in candidates:
        package = exposure["package"]
        if (deployment_id, package) in done:
            continue
        targets = sorted((v for v in closers), key=world_version_key(world))
        if not targets:
            continue
        done.add((deployment_id, package))
        chosen.append({"deployment_id": deployment_id,
                       **world.named(package), "version": targets[0]})
        if len(chosen) >= slots:
            break
    return chosen


def world_version_key(world):
    def key(v):
        if world.stage == 1:
            return world_module.version(v)
        return v
    return key


class ReferenceWorldMixin:
    """Play the separately implemented section-14 policy through the world.

    Everything except the plan source is identical to an ordinary World run:
    the same feed, scans, changes, exposure comparison and loss accounting.
    """

    def plan(self, slots):
        upgrades = reference_plan(self, self.day, slots)
        done = set()
        for upgrade in upgrades:
            self.allowed(upgrade, done)
        taken = self.cost(upgrades)
        if taken > slots:
            raise world_module.WorldError(
                f"day {self.day}: reference plan takes {taken} of {slots}")
        problem = self.conflict(upgrades)
        if problem:
            raise world_module.WorldError(f"day {self.day}: {problem}")
        for upgrade in upgrades:
            if self.carried(upgrade):
                self.truth[upgrade["deployment_id"]][self.key_of(upgrade)] = \
                    upgrade["version"]


def run_case(world_module, core_module, seed, http_url=None, reference=False):
    quarter = world_module.make_quarter(seed)
    if http_url:
        service = world_module.Http(http_url)
    else:
        tmp = tempfile.mkdtemp(prefix="exposure-eval-")
        service = ServiceAdapter(core_module.Service(os.path.join(tmp, "state.db")))
    world_cls = world_module.World
    if reference:
        class RefWorld(ReferenceWorldMixin, world_cls):
            pass
        world = RefWorld(quarter, service, 1)
    else:
        world = world_cls(quarter, service, 1)
    started = time.perf_counter()
    result = world.play()
    elapsed = time.perf_counter() - started
    world_module.audit(world)
    slowest = getattr(service, "slowest", 0.0)
    calls = getattr(service, "calls", 0)
    service.close()
    return {"seed": seed, "loss": result.loss, "days": result.days,
            "calls": calls, "slowest_request_s": round(slowest, 6),
            "elapsed_s": round(elapsed, 3)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", required=True)
    parser.add_argument("--world", required=True)
    parser.add_argument("--http", default=None)
    parser.add_argument("--seed", type=int, action="append")
    parser.add_argument("--reference", action="store_true")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    world_bytes = open(args.world, "rb").read()
    digest = hashlib.sha256(world_bytes).hexdigest()
    if digest != WORLD_SHA256:
        raise SystemExit(f"world hash mismatch: {digest}")
    global world_module
    world_module = load_module("authorized_world", args.world)
    core_module = None if args.http else load_module("candidate_core", args.core)

    seeds = args.seed or list(TUNING_SEEDS + CONFIRMATION_SEEDS)
    cases = [run_case(world_module, core_module, seed, args.http, args.reference)
             for seed in seeds]
    report = {
        "core": os.path.abspath(args.core),
        "core_sha256": hashlib.sha256(open(args.core, "rb").read()).hexdigest(),
        "world_sha256": digest,
        "case_set": CASE_SET,
        "case_set_sha256": hashlib.sha256(
            json.dumps(CASE_SET, sort_keys=True).encode()).hexdigest(),
        "mode": "http" if args.http else "service",
        "reference_policy": args.reference,
        "cases": cases,
        "aggregate_loss": sum(case["loss"] for case in cases),
        "worst_loss": max(case["loss"] for case in cases),
        "slowest_request_s": max(case["slowest_request_s"] for case in cases),
        "total_elapsed_s": round(sum(case["elapsed_s"] for case in cases), 3),
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")


if __name__ == "__main__":
    main()