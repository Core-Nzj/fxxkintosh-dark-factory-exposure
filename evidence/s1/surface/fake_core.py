"""Temporary stand-in for stage-1/core.py used only by transport tests.

Implements the exact fixed interface the surface is written against:

    class Service(db_path: str)
    handle(method, target, headers, body) -> (status:int, body:bytes)

It records every call, echoes the request back as JSON, answers
``GET /health`` with 200, and persists its call log to ``db_path`` so a
restart test can prove the same file is reopened. It is a test double
in the surface seat's own evidence path; the real core ships from the
core builder's seat and is never replaced by this file.
"""

import json
import os


class Service:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.calls = []
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        if os.path.exists(db_path):
            with open(db_path, "rb") as fh:
                raw = fh.read()
            if raw:
                self.calls = json.loads(raw.decode("utf-8"))

    def _save(self):
        with open(self.db_path, "wb") as fh:
            fh.write(json.dumps(self.calls).encode("utf-8"))

    def handle(self, method: str, target: str, headers: dict, body: bytes):
        record = {
            "method": method,
            "target": target,
            "headers": headers,
            "body": body.decode("utf-8", "replace"),
        }
        self.calls.append(record)
        self._save()
        if method == "GET" and target.split("?", 1)[0] == "/health":
            return 200, b'{"status": "ok"}'
        if target.startswith("/echo-empty"):
            return 204, b""
        payload = {
            "echo": {
                "method": method,
                "target": target,
                "headers": headers,
                "body": body.decode("utf-8", "replace"),
            },
            "calls": len(self.calls),
        }
        return 200, json.dumps(payload).encode("utf-8")
