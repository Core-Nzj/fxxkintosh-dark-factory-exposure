"""HTTP transport for the Exposure Stage 1 service.

All API semantics (auth, parsing, validation, retries, persistence,
concurrency rules and planning) live in ``core.Service``. This module
only moves bytes: it reads one HTTP/1.1 request per connection handler,
forwards the raw origin-form target, lowercase-named headers and raw
body to the shared ``Service`` instance, and writes its
``(status, body)`` reply back as JSON with an explicit content length.

Run directly: ``python server.py`` (binds ``0.0.0.0:$PORT``, default
8000). ``PORT`` is the only configuration; state lives in the single
database file named by ``EXPOSURE_DB`` (default ``exposure.db`` next to
this file), so a container restart reopens the same store.
"""

from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ``core`` sits next to this file in the integrated stage-1/ folder.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import Service  # noqa: E402

_HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EXPOSURE_DB") or os.path.join(_HERE, "exposure.db")

_service: Service | None = None
_service_lock = threading.Lock()


def get_service() -> Service:
    """Return the one shared Service, creating it on first use."""
    global _service
    if _service is None:
        with _service_lock:
            if _service is None:
                _service = Service(DB_PATH)
    return _service


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1.0"

    # -- plumbing -----------------------------------------------------
    def log_message(self, fmt: str, *args: object) -> None:  # keep stdout clean
        return

    def _read_body(self) -> bytes:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _dispatch(self) -> None:
        headers = {k.lower(): v for k, v in self.headers.items()}
        body = self._read_body()
        try:
            status, payload = get_service().handle(
                self.command, self.path, headers, body
            )
        except Exception:
            # Core reports domain errors itself; an escape here is a bug.
            # Answer with a well-formed 500 in the API error shape.
            status, payload = 500, (
                b'{"error": {"code": "internal_error", '
                b'"message": "internal error"}}'
            )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    # -- verbs -------------------------------------------------------- -
    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()


def main() -> None:
    port = int(os.environ.get("PORT") or "8000")
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
