# Blind Verifier A — Stage 1 Black-Box Verification Suite (`s1-blind-a-v1`)

Independent blind verification suite authored strictly from the Stage 1 Exposure specification
(`SHA-256: 9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5`, 14,284 bytes).

- **Dependencies**: Python 3.12 standard library only (100% offline, no credentials).
- **Coverage**: `C01`–`C14` mapped 1:1 to specification sections 1–14 in `coverage_manifest.json` (38 checks total).
- **Private Synthetic Objective Cases**: Frozen in `objective_cases.json` (`cases_sha256: 5875dae72437dfc8234c520630898e2cf29424166bb9ce330a7d9990513f5377`) with independent Section 14 reference comparator. Do not share case definitions in builder messages.

## Portable Invocation

### Full Docker verification (native Docker or WSL Ubuntu root Docker via tar-over-stdin)

```powershell
py -3.12 evidence/s1/blind/run_suite.py --candidate-dir <candidate-stage-dir> --report-out <report.json>
```

Options:
- `--docker-mode auto|native|wsl` (default `auto`; automatically falls back to `wsl -d Ubuntu -u root --cd /root -- docker` and streams a tar context on stdin with no WSL drive mounts required).
- `--network-mode internal|bridge` (default `internal`; enforces zero outbound runtime network access via `docker network create --internal`).
- `--only C01 C02 ...` or `--only CHK-C04-02` for targeted check execution.

### Against an already-running service

```powershell
py -3.12 evidence/s1/blind/run_suite.py --base-url http://127.0.0.1:8080 --restart-cmd "<hard-restart-cmd>" --report-out <report.json>
```

## Runtime Bounds

- Full suite hard bound: **600 s**
- Quantitative objective suite (`C14`, 6 × 90-day quarters): **240 s**
- Container startup / restart to `/health` 200: **60 s**
- Standard request timeout: **1.0 s** (`POST /_test/reset` and `POST /_test/import`: **10.0 s**)
