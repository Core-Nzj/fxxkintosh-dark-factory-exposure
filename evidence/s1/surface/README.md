# S1 surface evidence — transport and packaging

Assignment S1 (run=submission-20261215 stage=1 attempt=1, phase=BUILD).
Seat: DF2 Surface Builder. Branch `s1-surface`, base
`b58c387ab9d26c84594877091d2477a726d0240d`.

Specification verified before acting: 14284 UTF-8 bytes, SHA-256
`9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5`
(collect the five pasted parts, strip the routing line of each,
concatenate; the text between `--- BEGIN SPECIFICATION ---` and
`--- END SPECIFICATION ---` including the final LF matches).

## Owned deliverables

- `stage-1/server.py` — HTTP transport only. Imports `core.Service`,
  keeps one shared instance (double-checked lock) on the persistent
  `EXPOSURE_DB` file, dispatches GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS
  with the raw origin-form target (query included), lowercase header
  names and the raw `Content-Length` body; replies with the core's
  status and bytes, `Content-Type: application/json` and an explicit
  `Content-Length` (0 with no bytes for empty replies). Binds
  `0.0.0.0:$PORT` (default 8000) via `ThreadingHTTPServer`.
- `stage-1/Dockerfile` — `python:3.12-slim` (locally cached, no
  installs, no build-time fetch), copies `server.py` + `core.py`,
  writable `/data` for the db file, non-root `nobody`, `EXPOSE 8000`.
- `stage-1/RUN.md` — one-command build/run.
- `stage-1/.dockerignore` — caches and db files.

No API semantics live here; auth, parsing, validation, idempotency,
persistence, stale-time and planning are the core's (§12 interface
fixed: `Service(db_path)`, `handle(method, target, headers, body)`).

## Local checks (temporary core double, this folder only)

- `fake_core.py` — stand-in implementing the exact fixed interface;
  echoes requests and persists its call log to the db file.
- `test_transport.py` — runs the real server over loopback HTTP.
  Command: `py -3.12 evidence/s1/surface/test_transport.py`
  Result (2026-12-15): **20/20 checks PASS** — health 200 + JSON
  content type + content length; POST body verbatim; query preserved;
  header names lowercased at the core; 204 with `Content-Length: 0`;
  50 concurrent requests answered (core saw 53 calls); PUT dispatched;
  fresh instance on the same db file keeps prior calls (restart).

## Docker check (WSL Ubuntu, stdin archive — no drive mapping)

Context (real `server.py`/`Dockerfile` + `fake_core.py` as `core.py`)
was tarred on Windows and piped to `wsl bash` (`tar xzf -`), because
WSL `/mnt/d` does not show this worktree. Build succeeded offline from
the cached `python:3.12-slim`; container started with `-e PORT=18000`
and answered:

```
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 16
{"status": "ok"}
```

Exit code 0. The Coordinator re-checks the integrated image with the
real `core.py`.

## Residual risks

- The real core's concurrency/persistence behaviour is outside this
  seat; the surface holds exactly one shared instance as assigned.
- Chunked request bodies are not decoded (the harness sends
  `Content-Length` bodies); a body without the header reads as empty.
- Health readiness is the core's answer forwarded verbatim.
