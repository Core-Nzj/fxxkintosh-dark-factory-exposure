"""Deterministic transport tests for stage-1/server.py.

Runs the real HTTP server (ThreadingHTTPServer) with a temporary core
double bound to a temp database, then exercises it over loopback HTTP:

- GET /health -> 200, JSON content type, correct content length
- POST body forwarded verbatim; query string preserved in the target
- header names arrive lowercase at the core
- empty-body reply -> Content-Length: 0, no bytes written
- 50 concurrent requests all answered, core saw exactly 50 calls
- a second server instance on the same db file sees prior calls
  (restart persistence of the shared instance / db path)

Run:  py -3.12 evidence/s1/surface/test_transport.py
Exits 0 on pass, 1 on failure. Uses only the standard library.
"""

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
STAGE1 = os.path.join(REPO, "stage-1")

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name} {detail}")
    if not cond:
        failures.append(f"{name} {detail}")


def serve_once(db_path):
    """Start the surface server on an ephemeral port; return (server, port)."""
    # Import a fresh copy of server.py bound to the fake core: stage its
    # own directory with server.py + fake_core.py as core.py.
    stage = tempfile.mkdtemp(prefix="surface-stage-")
    shutil.copy(os.path.join(STAGE1, "server.py"), os.path.join(stage, "server.py"))
    shutil.copy(os.path.join(HERE, "fake_core.py"), os.path.join(stage, "core.py"))
    os.environ["EXPOSURE_DB"] = db_path
    sys.path.insert(0, stage)
    import server as srv

    srv._service = None  # fresh shared instance for this run
    httpd = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    httpd.daemon_threads = True
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return srv, httpd, port, stage


def req(port, method, target, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, target, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data


def main():
    tmp = tempfile.mkdtemp(prefix="surface-test-")
    db = os.path.join(tmp, "test.db")
    srv, httpd, port, stage = serve_once(db)
    try:
        # health
        st, hd, body = req(port, "GET", "/health")
        check("health status", st == 200, f"got {st}")
        check("health content-type", hd.get("content-type") == "application/json", f"got {hd.get('content-type')}")
        check("health content-length", hd.get("content-length") == str(len(body)), f"len hdr={hd.get('content-length')} body={len(body)}")
        check("health body", json.loads(body) == {"status": "ok"})

        # POST echo: body verbatim, target with query preserved, headers lowercase
        raw = b'{"package": "libz", "version": "1.2.0", "day": 0}'
        st, hd, body = req(
            port, "POST", "/releases?x=1&y=2", body=raw,
            headers={"Content-Type": "application/json", "Idempotency-Key": "K1", "X-Custom": "VaL"},
        )
        payload = json.loads(body)
        echo = payload["echo"]
        check("post status", st == 200, f"got {st}")
        check("post target preserved", echo["target"] == "/releases?x=1&y=2", f"got {echo['target']!r}")
        check("post body verbatim", echo["body"] == raw.decode(), f"got {echo['body']!r}")
        check("headers lowercase",
              echo["headers"].get("idempotency-key") == "K1"
              and echo["headers"].get("x-custom") == "VaL"
              and echo["headers"].get("content-type") == "application/json",
              f"got {sorted(echo['headers'].keys())}")
        check("post content-length", hd.get("content-length") == str(len(body)))

        # empty reply
        st, hd, body = req(port, "GET", "/echo-empty")
        check("empty status", st == 204, f"got {st}")
        check("empty body", body == b"", f"got {body!r}")
        check("empty content-length", hd.get("content-length") == "0", f"got {hd.get('content-length')}")

        # recorded calls so far: health + post + empty = 3
        seen = json.loads(open(db, "rb").read().decode())
        check("core recorded 3 calls", len(seen) == 3, f"got {len(seen)}")
        check("core recorded post body", seen[1]["body"] == raw.decode())

        # concurrency: 50 in flight
        results = []

        def worker(i):
            try:
                s, h, b = req(port, "POST", f"/plans?i={i}", body=b'{"day": 7, "slots": 12}',
                              headers={"Content-Type": "application/json"})
                results.append((s, json.loads(b)["echo"]["target"]))
            except Exception as e:  # noqa: BLE001
                results.append(("ERR", repr(e)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        check("50 concurrent answered", len(results) == 50 and all(s == 200 for s, _ in results),
              f"got {len(results)} results, statuses={sorted(set(s for s, _ in results))}")
        seen = json.loads(open(db, "rb").read().decode())
        check("core saw 53 calls total", len(seen) == 53, f"got {len(seen)}")

        # unknown verb still dispatched (PUT reaches core)
        st, hd, body = req(port, "PUT", "/whatever", body=b"x")
        check("PUT dispatched", st == 200 and json.loads(body)["echo"]["method"] == "PUT")
    finally:
        httpd.shutdown()
        httpd.server_close()

    # restart: new server instance, same db file -> prior calls visible
    srv2, httpd2, port2, stage2 = serve_once(db)
    try:
        st, hd, body = req(port2, "GET", "/health")
        payload = json.loads(body)
        check("restart health", st == 200)
        seen = json.loads(open(db, "rb").read().decode())
        check("restart kept prior calls", len(seen) == 55, f"got {len(seen)}")
        check("restart first call is health", seen[0]["target"] == "/health")
    finally:
        httpd2.shutdown()
        httpd2.server_close()
        shutil.rmtree(stage, ignore_errors=True)
        shutil.rmtree(stage2, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        print(f"\n{len(failures)} FAILURE(S):")
        for f in failures:
            print(" -", f)
        return 1
    print("\nALL TRANSPORT CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
