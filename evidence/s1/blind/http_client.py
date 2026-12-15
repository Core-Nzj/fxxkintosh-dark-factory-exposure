"""Stdlib-only HTTP client with latency tracking, keep-alive, and raw body support."""

from __future__ import annotations

import http.client
import json
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


@dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str]
    raw_body: bytes
    elapsed_ms: float
    json_body: Any = None
    json_error: Optional[str] = None

    @property
    def text(self) -> str:
        return self.raw_body.decode("utf-8", errors="replace")


class ApiClient:
    """Thread-safe HTTP client with thread-local keep-alive connections."""

    def __init__(self, base_url: str, default_timeout: float = 1.0) -> None:
        parsed = urllib.parse.urlsplit(base_url.rstrip("/"))
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported scheme in base_url: {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.scheme = parsed.scheme
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.default_timeout = default_timeout
        self._local = threading.local()
        self._lock = threading.Lock()
        self.max_latency_ms: float = 0.0
        self.max_latency_endpoint: str = ""
        self.request_count: int = 0

    def _get_conn(self, timeout: float) -> http.client.HTTPConnection:
        conn: Optional[http.client.HTTPConnection] = getattr(self._local, "conn", None)
        if conn is not None:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self._close_local()
                    conn = None
        if conn is None:
            if self.scheme == "https":
                conn = http.client.HTTPSConnection(self.host, self.port, timeout=timeout)
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
            self._local.conn = conn
        return conn

    def _close_local(self) -> None:
        conn: Optional[http.client.HTTPConnection] = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def close_thread_connection(self) -> None:
        self._close_local()

    def request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        auth_header: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        track_latency: bool = True,
    ) -> HttpResponse:
        req_timeout = self.default_timeout if timeout is None else timeout
        full_path = self.base_path + (path if path.startswith("/") else "/" + path)

        req_headers: Dict[str, str] = {"Accept": "application/json"}
        if auth_header is not None:
            req_headers["Authorization"] = auth_header
        elif token is not None:
            req_headers["Authorization"] = f"Bearer {token}"
        if idempotency_key is not None:
            req_headers["Idempotency-Key"] = idempotency_key
        if headers:
            req_headers.update(headers)

        body_bytes: Optional[bytes]
        if raw_body is not None:
            body_bytes = raw_body
            req_headers.setdefault("Content-Type", "application/json")
        elif json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        else:
            body_bytes = None

        # Retry once on stale keep-alive socket EOF before response headers arrive.
        last_exc: Optional[BaseException] = None
        for attempt in range(2):
            conn = self._get_conn(req_timeout)
            t0 = time.perf_counter()
            try:
                conn.request(method, full_path, body=body_bytes, headers=req_headers)
                resp = conn.getresponse()
                data = resp.read()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                if hdrs.get("connection", "").lower() == "close":
                    self._close_local()
                break
            except (http.client.RemoteDisconnected, http.client.CannotSendRequest, ConnectionResetError, BrokenPipeError) as exc:
                self._close_local()
                last_exc = exc
                if attempt == 0:
                    continue
                raise
            except Exception:
                self._close_local()
                raise
        else:
            assert last_exc is not None
            raise last_exc

        parsed_json: Any = None
        json_err: Optional[str] = None
        if data:
            try:
                parsed_json = json.loads(data.decode("utf-8"))
            except Exception as exc:
                json_err = str(exc)

        if track_latency:
            with self._lock:
                self.request_count += 1
                if elapsed_ms > self.max_latency_ms:
                    self.max_latency_ms = elapsed_ms
                    self.max_latency_endpoint = f"{method} {path}"

        return HttpResponse(
            status=resp.status,
            headers=hdrs,
            raw_body=data,
            elapsed_ms=elapsed_ms,
            json_body=parsed_json,
            json_error=json_err,
        )

    def reset_latency_stats(self) -> Tuple[float, str, int]:
        with self._lock:
            snap = (self.max_latency_ms, self.max_latency_endpoint, self.request_count)
            self.max_latency_ms = 0.0
            self.max_latency_endpoint = ""
            self.request_count = 0
            return snap
