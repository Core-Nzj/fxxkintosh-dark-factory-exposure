# C2 correctness repair evidence

Assignment C2, run `submission-20261215`, stage 1, attempt 2, phase FIX.
Owner: DF2 Core Builder. Owned paths: `stage-1/core.py`, `evidence/s1/core/`.
Repair base (exact): `cdbb874a58c450046a38b09c5c9b34786ec13a4a` (branch
`s1-core-repair`, clean before edits). Product commit:
`f9d88521bda75fb421b529784af0c7d11d6e4cb3`.
`stage-1/core.py` SHA-256:
`362b94a10757789f8b8610da22f9a7191e2155827db0431c5963c56965d087e4`
(identical worktree and committed bytes; `core-f9d8852.py` is the exact
committed file).

The C2 specification was collected in 4 parts and verified: 14,284 UTF-8 bytes
with final LF, SHA-256
`9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5`.
No optimizer revision was made. The section-14 fallback planner is unchanged
(`git diff cdbb874..f9d8852 -- stage-1/core.py` contains no planner hunk).

## Reproductions before the fix

Commands from the repair worktree:

```
py -3.12 -B D:/DarkFactory/submission-20261215/checks/R-S1-001.py stage-1
  -> import 204 unchanged False; assertion failed
py -3.12 -B D:/DarkFactory/submission-20261215/checks/R-S1-002.py stage-1
  -> 404 not_found; assertion failed
```

## Root causes and general fixes

1. **Section 13 / R-S1-001.** `validate_import` checked only structure, so an
   altered export was accepted. The export now carries an HMAC-SHA256 signature
   (domain-separated key) over the canonical JSON of every other field, and
   import verifies it with `hmac.compare_digest` before any validation or write.
   A document the service did not produce, or whose state was changed, is
   `422 validation_failed` and cannot enter the write transaction.
2. **Section 4 / R-S1-002.** `handle_tokens` resolved the target team/role before
   the idempotent work, so an unknown team returned `404` before `stale_time`.
   Target resolution now happens inside the idempotent work after the
   stale-time check, while the repeated-key check remains first. The same
   rule is retained for all other mutating endpoints.
3. **Atomic durable state.** `run_idempotent` now commits the state change and
   the successful idempotency record in the same SQLite transaction. Refusal
   responses are stored after rollback, preserving the first-response replay
   rule, including across restarts.

## Regression results (after the fix)

```
py -3.12 -B D:/DarkFactory/submission-20261215/checks/R-S1-001.py stage-1
  -> import 422 unchanged True
py -3.12 -B D:/DarkFactory/submission-20261215/checks/R-S1-002.py stage-1
  -> 409 stale_time
py -3.12 -m unittest -v test_core   (from evidence/s1/core)
  -> Ran 18 tests, OK
```

Owned tests now also cover the stale-before-state token ordering, repeat-key
precedence over stale time, altered-export rejection with unchanged state, and
re-import of the genuine export.

## Exact-SHA measurement of the unchanged fallback

Evaluator: `evidence/s1/core/evaluate.py` / exact committed copy
`evaluate-f9d8852.py` (SHA-256
`1fc7256b574781375640df200eb5b0f0595977821a9b2c9a2fc11f12dbf634b3`).
Authorized simulator verified first: 41,429 bytes, SHA-256
`3d0565059bbca4210cfe3cfbfb0c4766ebfe90953ab09e5075872588b879408b`.
Case set unchanged: seeds 17, 43, 89, `make_quarter(seed)` defaults; case-set
SHA-256 `dc638e63d67baf729c48ff2cd8400acd37d72e66044e2698c21b28750f2389b1`.

Commands (from the repair worktree):

```
py -3.12 evidence/s1/core/evaluate.py --core stage-1/core.py \
    --world D:/DarkFactory/submission-20261215/input/world_1.py \
    --out evidence/s1/core/repair-candidate.json
py -3.12 evidence/s1/core/evaluate.py --core stage-1/core.py \
    --world D:/DarkFactory/submission-20261215/input/world_1.py \
    --reference --out evidence/s1/core/repair-reference.json
py -3.12 evidence/s1/core/evaluate.py --core stage-1/core.py \
    --world D:/DarkFactory/submission-20261215/input/world_1.py \
    --http http://127.0.0.1:8767 --out evidence/s1/core/repair-http.json
```

`--http` uses the evaluator's `world_1.Http` path against an integrated server
(Surface `server.py` with the exact committed core copied alongside; a fresh
`EXPOSURE_DB` per run). The Coordinator can rerun the same command against its
integrated container URL.

| seed | candidate loss | separate §14 reference | slowest request |
|---|---:|---:|---:|
| 17 | 59,759,458 | 59,759,458 | 0.090 s |
| 43 | 71,606,716 | 71,606,716 | 0.081 s |
| 89 | 66,086,768 | 66,086,768 | 0.062 s |
| **aggregate** | **197,452,942** | **197,452,942** | max 0.090 s |
| worst | 71,606,716 | 71,606,716 | |

HTTP mode produced identical per-case losses and aggregate (slowest 0.032 s,
46.5 s total), and the world's daily exposure comparison and final audit passed
in every run. This confirms the correctness repair preserves the unchanged
fallback policy exactly.

## Residual risk

The signature uses a fixed domain-separated key in the core. It is adequate for
the required "document the service did not produce" rule because import and
export are the same trusted service. HTTP/Docker concerns remain Surface-owned;
the core was verified through the required `Service.handle` contract and the
integrated HTTP path.