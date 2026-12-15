"""Exposure stage 1 - core service.

The transport (surface) calls Service.handle(method, target, headers, body);
this module owns auth, validation, state, persistence, idempotency and planning.
Python 3.12 standard library only.  State lives in SQLite so a committed
response survives an abrupt process restart.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
import urllib.parse
from contextlib import contextmanager
from functools import lru_cache

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
MAX_BODY = 64 * 1024 * 1024
# Domain-separated key for the service's own state-transfer format.  It is not
# state: it only lets import tell a document this service produced from an
# altered or foreign one before any state is replaced.
EXPORT_KEY = b"exposure-stage1-state-transfer-v1"


class Invalid(Exception):
    """A request value is malformed; the response is 422 validation_failed."""


class HttpFailure(Exception):
    def __init__(self, status: int, code: str, message: str | None = None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message or code


@lru_cache(maxsize=None)
def version(text):
    found = VERSION_RE.fullmatch(text) if isinstance(text, str) else None
    if not found:
        raise ValueError("not a version")
    return tuple(int(part) for part in found.groups())


def is_version(text) -> bool:
    try:
        version(text)
        return True
    except (ValueError, TypeError):
        return False


@lru_cache(maxsize=None)
def parsed_ranges(text):
    out = []
    for row in json.loads(text):
        intro, fixed = row["introduced"], row["fixed"]
        out.append((version(intro) if intro is not None else None,
                    version(fixed) if fixed is not None else None))
    return tuple(out)


def inside_parsed(at, ranges) -> bool:
    return any((intro is None or at >= intro) and (fixed is None or at < fixed)
               for intro, fixed in ranges)


def fix_by_day(opened: int, severity: int) -> int:
    return opened + next(days for floor, days in BANDS if severity >= floor)


def compact_json(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY, token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL,
    windows TEXT NOT NULL,
    packages TEXT NOT NULL,
    last_scan_day TEXT
);
CREATE TABLE IF NOT EXISTS callers (
    caller TEXT PRIMARY KEY,
    token TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS token_history (token TEXT PRIMARY KEY, caller TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS releases (
    package TEXT NOT NULL, version TEXT NOT NULL, day TEXT NOT NULL,
    PRIMARY KEY (package, version)
);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    ranges TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day TEXT NOT NULL,
    exploited_day TEXT
);
CREATE INDEX IF NOT EXISTS advisories_package ON advisories(package);
CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day TEXT NOT NULL,
    fix_by TEXT NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);
CREATE INDEX IF NOT EXISTS exposures_deployment ON exposures(deployment_id, advisory_id);
CREATE TABLE IF NOT EXISTS plans (
    day TEXT PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS idempotency (
    caller TEXT NOT NULL, key TEXT NOT NULL, method TEXT NOT NULL,
    path TEXT NOT NULL, body BLOB NOT NULL,
    status INTEGER NOT NULL, response BLOB NOT NULL,
    PRIMARY KEY (caller, key)
);
CREATE TABLE IF NOT EXISTS scans (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL, day TEXT NOT NULL, packages TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL, day TEXT NOT NULL,
    criticality INTEGER, windows TEXT
);
"""


class Service:
    """The Exposure service. One instance may be shared by HTTP threads."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('highest_day','0')")

    # ------------------------------------------------------------------ basics
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        else:
            self.db.execute("COMMIT")

    @staticmethod
    def error(status, code, message=None):
        return status, compact_json({"error": {"code": code,
                                               "message": message or code}})

    def highest_day(self):
        row = self.db.execute("SELECT value FROM meta WHERE key='highest_day'").fetchone()
        return int(row[0]) if row else 0

    def raise_day(self, day):
        if day > self.highest_day():
            self.db.execute("UPDATE meta SET value=? WHERE key='highest_day'", (str(day),))

    @staticmethod
    def parse_json(body):
        if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_BODY:
            raise Invalid("body")
        try:
            text = bytes(body).decode("utf-8")
            return json.loads(text, parse_constant=lambda v: (_ for _ in ()).throw(
                Invalid("json")))
        except Invalid:
            raise
        except (ValueError, UnicodeDecodeError):
            raise Invalid("json") from None

    @staticmethod
    def need_object(value, required, optional=()):
        if not isinstance(value, dict):
            raise Invalid("object")
        required, optional = set(required), set(optional)
        keys = set(value)
        if not required <= keys or not keys <= required | optional:
            raise Invalid("fields")
        return value

    @staticmethod
    def need_int(value, low=None, high=None):
        if type(value) is not int:
            raise Invalid("integer")
        if low is not None and value < low:
            raise Invalid("integer")
        if high is not None and value > high:
            raise Invalid("integer")
        return value

    @staticmethod
    def need_str(value, pattern=None, nonempty=False):
        if not isinstance(value, str):
            raise Invalid("string")
        if nonempty and not value:
            raise Invalid("string")
        if pattern is not None and pattern.fullmatch(value) is None:
            raise Invalid("string")
        return value

    @staticmethod
    def need_day(obj):
        return Service.need_int(obj.get("day"), 0)

    @staticmethod
    def need_id(value):
        return Service.need_str(value, ID_RE)

    @staticmethod
    def need_name(value):
        return Service.need_str(value, NAME_RE)

    @staticmethod
    def need_version(value):
        if not isinstance(value, str) or not is_version(value):
            raise Invalid("version")
        return value

    @staticmethod
    def need_windows(value):
        if not isinstance(value, list) or not value:
            raise Invalid("windows")
        seen = set()
        for item in value:
            if type(item) is not int or not 0 <= item <= 6 or item in seen:
                raise Invalid("windows")
            seen.add(item)
        return list(value)

    @staticmethod
    def need_criticality(value):
        return Service.need_int(value, 1, 5)

    @staticmethod
    def need_ranges(value):
        if not isinstance(value, list) or not 1 <= len(value) <= 10:
            raise Invalid("ranges")
        out = []
        for row in value:
            Service.need_object(row, ("introduced", "fixed"))
            intro, fixed = row["introduced"], row["fixed"]
            if intro is not None:
                Service.need_version(intro)
            if fixed is not None:
                Service.need_version(fixed)
            if intro is not None and fixed is not None and not version(intro) < version(fixed):
                raise Invalid("ranges")
            out.append({"introduced": intro, "fixed": fixed})
        return out

    # --------------------------------------------------------------- callers
    @staticmethod
    def bearer(headers):
        value = None
        if isinstance(headers, dict):
            value = headers.get("authorization")
            if value is None:
                for name, candidate in headers.items():
                    if isinstance(name, str) and name.lower() == "authorization":
                        value = candidate
                        break
        if not isinstance(value, str):
            return None
        parts = value.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            return None
        return parts[1]

    def caller_for_token(self, token):
        row = self.db.execute("SELECT caller FROM callers WHERE token=?", (token,)).fetchone()
        return row[0] if row else None

    @staticmethod
    def header_key(headers):
        value = None
        if isinstance(headers, dict):
            value = headers.get("idempotency-key")
            if value is None:
                for name, candidate in headers.items():
                    if isinstance(name, str) and name.lower() == "idempotency-key":
                        value = candidate
                        break
        if not isinstance(value, str) or not 1 <= len(value) <= 200:
            return None
        return value

    def require(self, caller, allowed):
        if caller is None:
            raise HttpFailure(401, "unauthenticated")
        kind = "ops" if caller == "ops" else "feed" if caller == "feed" \
            else "scanner" if caller == "scanner" else "team"
        if kind not in allowed:
            raise HttpFailure(403, "forbidden")

    def require_deployment(self, caller, deployment_id):
        row = self.db.execute(
            "SELECT team_id, criticality, windows, packages, last_scan_day "
            "FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
        if row is None:
            raise HttpFailure(404, "not_found")
        if caller.startswith("team:") and caller[5:] != row[0]:
            raise HttpFailure(404, "not_found")
        return row

    @staticmethod
    def team_caller(team_id):
        return "team:" + team_id
    # --------------------------------------------------------- state helpers
    def deployment_row(self, deployment_id, packages=None, windows=None,
                       criticality=None, last_scan_day=None):
        row = self.db.execute(
            "SELECT deployment_id, team_id, criticality, windows, packages, "
            "last_scan_day FROM deployments WHERE deployment_id=?",
            (deployment_id,)).fetchone()
        stored_packages = json.loads(row[4]) if row[4] else {}
        if packages is not None:
            stored_packages = packages
        if windows is None:
            windows = json.loads(row[3])
        if criticality is None:
            criticality = row[2]
        if last_scan_day is None:
            last_scan_day = row[5]
        return {
            "deployment_id": row[0],
            "team_id": row[1],
            "criticality": criticality,
            "windows": windows,
            "packages": [{"package": p, "version": stored_packages[p]}
                         for p in sorted(stored_packages)],
            "last_scan_day": int(last_scan_day) if last_scan_day is not None else None,
        }

    def advisory_row(self, advisory_id):
        row = self.db.execute(
            "SELECT advisory_id, package, ranges, severity, likelihood, "
            "published_day, exploited_day FROM advisories WHERE advisory_id=?",
            (advisory_id,)).fetchone()
        if row is None:
            return None
        return {"advisory_id": row[0], "package": row[1],
                "ranges": json.loads(row[2]), "severity": row[3],
                "likelihood": row[4], "published_day": int(row[5]),
                "exploited_day": int(row[6]) if row[6] is not None else None}

    def open_exposure_rows(self, caller=None, deployment_id=None):
        sql = ("SELECT e.deployment_id,e.advisory_id,e.package,e.version,"
               "e.opened_day,e.fix_by,a.severity,a.exploited_day,a.ranges "
               "FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id")
        clauses, params = [], []
        if caller is not None and caller.startswith("team:"):
            sql += " JOIN deployments d ON d.deployment_id=e.deployment_id"
            clauses.append("d.team_id=?")
            params.append(caller[5:])
        if deployment_id is not None:
            clauses.append("e.deployment_id=?")
            params.append(deployment_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY e.deployment_id,e.advisory_id"
        return self.db.execute(sql, params).fetchall()

    def shown_exposures(self, caller=None, deployment_id=None, limit=100, after=None):
        sql = ("SELECT e.deployment_id,e.advisory_id,e.package,e.version,"
               "e.opened_day,e.fix_by,a.exploited_day FROM exposures e "
               "JOIN advisories a ON a.advisory_id=e.advisory_id")
        clauses, params = [], []
        if caller is not None and caller.startswith("team:"):
            sql += " JOIN deployments d ON d.deployment_id=e.deployment_id"
            clauses.append("d.team_id=?")
            params.append(caller[5:])
        if deployment_id is not None:
            clauses.append("e.deployment_id=?")
            params.append(deployment_id)
        if after is not None:
            clauses.append("(e.deployment_id>? OR (e.deployment_id=? AND "
                           "e.advisory_id>?))")
            params.extend((after[0], after[0], after[1]))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY e.deployment_id,e.advisory_id LIMIT ?"
        params.append(limit + 1)
        rows = self.db.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        highest = self.highest_day()
        out = []
        for dep, adv, package, running, opened, due, exploited_day in rows[:limit]:
            out.append({
                "deployment_id": dep,
                "advisory_id": adv,
                "package": package,
                "version": running,
                "opened_day": int(opened),
                "fix_by": int(due),
                "exploited": exploited_day is not None,
                "overdue": highest > int(due),
            })
        return out, has_more

    def close_exposures_for(self, deployment_id, running):
        """Close exposures that no longer hold, given what the deployment runs."""
        rows = self.db.execute(
            "SELECT e.advisory_id,e.package,e.version,a.ranges FROM exposures e "
            "JOIN advisories a ON a.advisory_id=e.advisory_id "
            "WHERE e.deployment_id=?", (deployment_id,)).fetchall()
        for advisory_id, package, old_version, ranges in rows:
            if package not in running:
                self.db.execute("DELETE FROM exposures WHERE deployment_id=? "
                                "AND advisory_id=?", (deployment_id, advisory_id))
                continue
            if running[package] != old_version:
                if not inside_parsed(version(running[package]), parsed_ranges(ranges)):
                    self.db.execute("DELETE FROM exposures WHERE deployment_id=? "
                                    "AND advisory_id=?", (deployment_id, advisory_id))
                else:
                    self.db.execute(
                        "UPDATE exposures SET version=? WHERE deployment_id=? "
                        "AND advisory_id=?",
                        (running[package], deployment_id, advisory_id))

    def open_exposures_for(self, deployment_id, running, day):
        """Open exposures that newly hold for the deployment on `day`."""
        existing = {row[0] for row in self.db.execute(
            "SELECT advisory_id FROM exposures WHERE deployment_id=?",
            (deployment_id,))}
        for package, release_version in running.items():
            for advisory_id, ranges, severity in self.db.execute(
                    "SELECT advisory_id,ranges,severity FROM advisories "
                    "WHERE package=?", (package,)).fetchall():
                if advisory_id in existing:
                    continue
                if inside_parsed(version(release_version), parsed_ranges(ranges)):
                    due = fix_by_day(day, severity)
                    self.db.execute(
                        "INSERT INTO exposures(deployment_id, advisory_id, package, "
                        "version, opened_day, fix_by) VALUES(?,?,?,?,?,?)",
                        (deployment_id, advisory_id, package, release_version,
                         str(day), str(due)))

    def open_advisory_for(self, advisory_id, package, ranges, severity, day):
        parsed = parsed_ranges(ranges)
        for deployment_id, running in self.all_running():
            if package not in running:
                continue
            exists = self.db.execute(
                "SELECT 1 FROM exposures WHERE deployment_id=? AND advisory_id=?",
                (deployment_id, advisory_id)).fetchone()
            if exists:
                continue
            if inside_parsed(version(running[package]), parsed):
                due = fix_by_day(day, severity)
                self.db.execute(
                    "INSERT INTO exposures(deployment_id, advisory_id, package, "
                    "version, opened_day, fix_by) VALUES(?,?,?,?,?,?)",
                    (deployment_id, advisory_id, package, running[package],
                     str(day), str(due)))

    def reconcile(self, deployment_id, running, day):
        """Apply §1 rule 2 to one deployment after a scan or advisory change."""
        self.close_exposures_for(deployment_id, running)
        self.open_exposures_for(deployment_id, running, day)

    def all_running(self):
        for deployment_id, packages in self.db.execute(
                "SELECT deployment_id, packages FROM deployments"):
            yield deployment_id, json.loads(packages) if packages else {}

    # ---------------------------------------------------------- idempotency
    def idem_lookup(self, caller, key, method, path, body):
        if caller is None or key is None:
            return None
        row = self.db.execute(
            "SELECT method, path, body, status, response FROM idempotency "
            "WHERE caller=? AND key=?", (caller, key)).fetchone()
        if row is None:
            return None
        if row[0] != method or row[1] != path or bytes(row[2]) != bytes(body):
            raise HttpFailure(409, "idempotency_key_reuse")
        return row[3], bytes(row[4])

    def idem_store(self, caller, key, method, path, body, status, response):
        if caller is None or key is None:
            return
        self.db.execute(
            "INSERT OR REPLACE INTO idempotency(caller,key,method,path,body,status,"
            "response) VALUES(?,?,?,?,?,?,?)",
            (caller, key, method, path, bytes(body), status, bytes(response)))

    def idempotent(self, caller, key, method, path, body, action):
        """Run `action` once; replay its stored response on a repeat."""
        found = self.idem_lookup(caller, key, method, path, body)
        if found is not None:
            return found
        status, response = action()
        self.idem_store(caller, key, method, path, body, status, response)
        return status, response

    def run_idempotent(self, caller, key, method, path, body, work):
        """Execute `work()` once per key and replay its response thereafter.

        The state change and its stored response commit in one transaction, so
        an abrupt restart can never leave a sent response without its replay
        record (or vice versa).  Refusals are stored after rollback because
        they change no state.
        """
        found = self.idem_lookup(caller, key, method, path, body)
        if found is not None:
            return found
        if key is None:
            raise HttpFailure(422, "validation_failed", "missing Idempotency-Key")
        try:
            with self.tx():
                status, response = work()
                self.idem_store(caller, key, method, path, body, status, response)
        except HttpFailure as failure:
            status = failure.status
            response = compact_json({"error": {"code": failure.code,
                                               "message": failure.message}})
            with self.tx():
                self.idem_store(caller, key, method, path, body, status, response)
            return status, response
        return status, response

    @staticmethod
    def stale(day, highest):
        if day < highest:
            raise HttpFailure(409, "stale_time")
    # ---------------------------------------------------------------- health
    def handle_health(self):
        return 200, compact_json({"status": "ok"})

    # ------------------------------------------------------------------ reset
    def handle_reset(self, body):
        data = self.parse_json(body)
        self.validate_reset(data)
        with self.tx():
            for table in ("teams", "deployments", "callers", "token_history",
                          "releases", "advisories", "exposures", "plans",
                          "idempotency", "scans", "changes"):
                self.db.execute("DELETE FROM " + table)
            self.db.execute("DELETE FROM meta")
            self.db.execute("INSERT INTO meta(key,value) VALUES('highest_day','0')")
            self.db.execute("DELETE FROM sqlite_sequence WHERE name IN ('scans','changes')")
            for team in data["teams"]:
                self.db.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                                (team["team_id"], team["token"]))
                self.db.execute("INSERT INTO callers(caller,token) VALUES(?,?)",
                                (self.team_caller(team["team_id"]), team["token"]))
                self.db.execute("INSERT INTO token_history(token,caller) VALUES(?,?)",
                                (team["token"], self.team_caller(team["team_id"])))
            for dep in data["deployments"]:
                self.db.execute(
                    "INSERT INTO deployments(deployment_id,team_id,criticality,windows,"
                    "packages,last_scan_day) VALUES(?,?,?,?,?,NULL)",
                    (dep["deployment_id"], dep["team_id"], dep["criticality"],
                     compact_json(dep["windows"]).decode(), "{}"))
            for role, name in (("feed", "feed_token"),
                               ("scanner", "scanner_token"),
                               ("ops", "ops_token")):
                token = data[name]
                self.db.execute("INSERT INTO callers(caller,token) VALUES(?,?)",
                                (role, token))
                self.db.execute("INSERT INTO token_history(token,caller) VALUES(?,?)",
                                (token, role))
        return 204, b""

    def validate_reset(self, data):
        self.need_object(data, ("teams", "deployments", "feed_token",
                                "scanner_token", "ops_token"))
        teams = data["teams"]
        if not isinstance(teams, list):
            raise Invalid("teams")
        team_ids, tokens = set(), set()
        for team in teams:
            self.need_object(team, ("team_id", "token"))
            tid = self.need_id(team["team_id"])
            token = self.need_str(team["token"], nonempty=True)
            if tid in team_ids or token in tokens:
                raise Invalid("duplicate")
            team_ids.add(tid)
            tokens.add(token)
        deployments = data["deployments"]
        if not isinstance(deployments, list):
            raise Invalid("deployments")
        deployment_ids = set()
        for dep in deployments:
            self.need_object(dep, ("deployment_id", "team_id", "criticality", "windows"))
            did = self.need_id(dep["deployment_id"])
            tid = self.need_id(dep["team_id"])
            if did in deployment_ids or tid not in team_ids:
                raise Invalid("deployment")
            deployment_ids.add(did)
            self.need_criticality(dep["criticality"])
            self.need_windows(dep["windows"])
        for name in ("feed_token", "scanner_token", "ops_token"):
            token = self.need_str(data[name], nonempty=True)
            if token in tokens:
                raise Invalid("duplicate token")
            tokens.add(token)

    # ------------------------------------------------------------------ tokens
    def handle_tokens(self, caller, body, method, path, key):
        data = self.parse_json(body)
        self.need_object(data, ("token", "day"), ("role", "team_id"))
        if ("role" in data) == ("team_id" in data):
            raise Invalid("names")
        day = self.need_day(data)
        token = self.need_str(data["token"], nonempty=True)
        if "role" in data:
            role = data["role"]
            if role not in ("feed", "scanner"):
                raise Invalid("role")
            team_id = None
        else:
            team_id = self.need_id(data["team_id"])

        def work():
            # §4 order after body: repeated key (run_idempotent), stale_time,
            # then the state the request needs.
            self.stale(day, self.highest_day())
            if team_id is None:
                target_caller = role
                if not self.db.execute("SELECT 1 FROM callers WHERE caller=?",
                                       (target_caller,)).fetchone():
                    raise HttpFailure(404, "not_found")
                answer = {"token": {"role": role, "day": day}}
            else:
                if not self.db.execute("SELECT 1 FROM teams WHERE team_id=?",
                                       (team_id,)).fetchone():
                    raise HttpFailure(404, "not_found")
                target_caller = self.team_caller(team_id)
                answer = {"token": {"team_id": team_id, "day": day}}
            if self.db.execute("SELECT 1 FROM token_history WHERE token=?",
                               (token,)).fetchone():
                raise HttpFailure(409, "token_taken")
            old = self.db.execute("SELECT token FROM callers WHERE caller=?",
                                  (target_caller,)).fetchone()
            if old:
                self.db.execute("UPDATE callers SET token=? WHERE caller=?",
                                (token, target_caller))
            else:
                self.db.execute("INSERT INTO callers(caller,token) VALUES(?,?)",
                                (token, target_caller))
            self.db.execute("INSERT INTO token_history(token,caller) VALUES(?,?)",
                            (token, target_caller))
            self.raise_day(day)
            return 200, compact_json(answer)
        return self.run_idempotent(caller, key, method, path, body, work)

    # --------------------------------------------------------------- releases
    def handle_release(self, caller, body, method, path, key):
        data = self.parse_json(body)
        self.need_object(data, ("package", "version", "day"))
        package = self.need_name(data["package"])
        release_version = self.need_version(data["version"])
        day = self.need_day(data)
        def work():
            self.stale(day, self.highest_day())
            if self.db.execute(
                    "SELECT 1 FROM releases WHERE package=? AND version=?",
                    (package, release_version)).fetchone():
                raise HttpFailure(409, "already_released")
            self.db.execute(
                "INSERT INTO releases(package,version,day) VALUES(?,?,?)",
                (package, release_version, str(day)))
            self.raise_day(day)
            return 201, compact_json({"release": {"package": package,
                                                  "version": release_version,
                                                  "day": day}})
        return self.run_idempotent(caller, key, method, path, body, work)

    # -------------------------------------------------------------- advisories
    def handle_advisory(self, caller, body, method, path, key):
        data = self.parse_json(body)
        self.need_object(data, ("advisory_id", "package", "ranges", "severity",
                                "likelihood", "day"))
        advisory_id = self.need_id(data["advisory_id"])
        package = self.need_name(data["package"])
        ranges = self.need_ranges(data["ranges"])
        severity = self.need_int(data["severity"], 0, 100)
        likelihood = self.need_int(data["likelihood"], 0, 1000)
        day = self.need_day(data)
        ranges_text = compact_json(ranges).decode()
        def work():
            self.stale(day, self.highest_day())
            if self.db.execute("SELECT 1 FROM advisories WHERE advisory_id=?",
                               (advisory_id,)).fetchone():
                raise HttpFailure(409, "already_exists")
            self.db.execute(
                "INSERT INTO advisories(advisory_id,package,ranges,severity,"
                "likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,NULL)",
                (advisory_id, package, ranges_text, severity, likelihood,
                 str(day)))
            self.raise_day(day)
            self.open_advisory_for(advisory_id, package, ranges_text,
                                   severity, day)
            return 201, compact_json({"advisory": {
                "advisory_id": advisory_id, "package": package,
                "ranges": ranges, "severity": severity,
                "likelihood": likelihood, "published_day": day,
                "exploited_day": None}})
        return self.run_idempotent(caller, key, method, path, body, work)

    def handle_exploited(self, caller, advisory_id, body, method, path, key):
        if self.advisory_row(advisory_id) is None:
            raise HttpFailure(404, "not_found")
        data = self.parse_json(body)
        self.need_object(data, ("day",))
        day = self.need_day(data)

        def work():
            advisory = self.advisory_row(advisory_id)
            self.stale(day, self.highest_day())
            if advisory["exploited_day"] is not None:
                raise HttpFailure(409, "already_exploited")
            self.db.execute(
                "UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
                (str(day), advisory_id))
            self.raise_day(day)
            advisory["exploited_day"] = day
            return 200, compact_json({"advisory": advisory})
        return self.run_idempotent(caller, key, method, path, body, work)

    def handle_get_advisory(self, advisory_id):
        advisory = self.advisory_row(advisory_id)
        if advisory is None:
            raise HttpFailure(404, "not_found")
        return 200, compact_json({"advisory": advisory})

    # -------------------------------------------------------------- deployments
    def handle_scan(self, caller, deployment_id, body, method, path, key):
        self.require_deployment(caller, deployment_id)
        data = self.parse_json(body)
        self.need_object(data, ("day", "packages"))
        day = self.need_day(data)
        packages = data["packages"]
        if not isinstance(packages, list):
            raise Invalid("packages")
        running = {}
        for row in packages:
            self.need_object(row, ("package", "version"))
            package = self.need_name(row["package"])
            release_version = self.need_version(row["version"])
            if package in running:
                raise Invalid("duplicate package")
            running[package] = release_version

        def work():
            self.stale(day, self.highest_day())
            for package, release_version in running.items():
                if not self.db.execute(
                        "SELECT 1 FROM releases WHERE package=? AND version=?",
                        (package, release_version)).fetchone():
                    raise HttpFailure(409, "unknown_release")
            packages_text = compact_json(running).decode()
            self.db.execute(
                "UPDATE deployments SET packages=?, last_scan_day=? "
                "WHERE deployment_id=?",
                (packages_text, str(day), deployment_id))
            self.db.execute(
                "INSERT INTO scans(deployment_id,day,packages) VALUES(?,?,?)",
                (deployment_id, str(day), packages_text))
            self.raise_day(day)
            self.reconcile(deployment_id, running, day)
            return 200, compact_json(
                {"deployment": self.deployment_row(deployment_id)})
        return self.run_idempotent(caller, key, method, path, body, work)

    def handle_change(self, caller, deployment_id, body, method, path, key):
        self.require_deployment(caller, deployment_id)
        data = self.parse_json(body)
        self.need_object(data, ("day",), ("criticality", "windows"))
        if "criticality" not in data and "windows" not in data:
            raise Invalid("change")
        day = self.need_day(data)
        criticality = self.need_criticality(data["criticality"]) \
            if "criticality" in data else None
        windows = self.need_windows(data["windows"]) if "windows" in data else None

        def work():
            self.stale(day, self.highest_day())
            self.db.execute(
                "INSERT INTO changes(deployment_id,day,criticality,windows) "
                "VALUES(?,?,?,?)",
                (deployment_id, str(day), criticality,
                 compact_json(windows).decode() if windows is not None else None))
            sets, params = [], []
            if criticality is not None:
                sets.append("criticality=?")
                params.append(criticality)
            if windows is not None:
                sets.append("windows=?")
                params.append(compact_json(windows).decode())
            params.append(deployment_id)
            self.db.execute("UPDATE deployments SET " + ",".join(sets) +
                            " WHERE deployment_id=?", params)
            self.raise_day(day)
            return 200, compact_json(
                {"deployment": self.deployment_row(deployment_id)})
        return self.run_idempotent(caller, key, method, path, body, work)

    def handle_get_deployment(self, caller, deployment_id):
        self.require_deployment(caller, deployment_id)
        return 200, compact_json({"deployment": self.deployment_row(deployment_id)})

    # ----------------------------------------------------------------- exposures
    def handle_exposures(self, caller, query):
        deployment_id = query.get("deployment_id")
        if deployment_id is not None:
            self.need_id(deployment_id)
            self.require_deployment(caller, deployment_id)
        raw_limit = query.get("limit")
        if raw_limit is None:
            limit = 100
        else:
            if not re.fullmatch(r"[0-9]+", raw_limit):
                raise Invalid("limit")
            limit = int(raw_limit)
            if not 1 <= limit <= 500:
                raise Invalid("limit")
        after_raw = query.get("after")
        after = None
        if after_raw is not None:
            parts = after_raw.split("/")
            if len(parts) != 2:
                raise Invalid("after")
            self.need_id(parts[0])
            self.need_id(parts[1])
            after = (parts[0], parts[1])
        rows, has_more = self.shown_exposures(caller, deployment_id, limit, after)
        return 200, compact_json({"exposures": rows, "has_more": has_more})

    # -------------------------------------------------------------------- plans
    def handle_plan(self, caller, body, method, path, key):
        data = self.parse_json(body)
        self.need_object(data, ("day", "slots"))
        day = self.need_day(data)
        slots = self.need_int(data["slots"], 0, 1000)

        def work():
            self.stale(day, self.highest_day())
            if self.db.execute("SELECT 1 FROM plans WHERE day=?",
                               (str(day),)).fetchone():
                raise HttpFailure(409, "already_planned")
            upgrades = self.make_plan(day, slots)
            self.db.execute(
                "INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",
                (str(day), slots, compact_json(upgrades).decode()))
            self.raise_day(day)
            return 201, compact_json({"plan": {"day": day, "slots": slots,
                                               "upgrades": upgrades}})
        return self.run_idempotent(caller, key, method, path, body, work)

    # planner: see evidence/s1/core/evaluate.py for the separately implemented
    # section-14 reference used to measure this policy.
    def plan_policy(self):
        return "weighted-greedy"

    def make_plan(self, day, slots):
        if slots <= 0:
            return []
        releases = {}
        for package, release_version in self.db.execute(
                "SELECT package,version FROM releases"):
            releases.setdefault(package, []).append(version(release_version))
        for values in releases.values():
            values.sort()
        candidates = []
        rows = self.db.execute(
            "SELECT e.deployment_id,e.advisory_id,e.package,e.version,e.opened_day,"
            "e.fix_by,a.severity,a.exploited_day,a.ranges,d.criticality,d.windows "
            "FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id "
            "JOIN deployments d ON d.deployment_id=e.deployment_id")
        running_cache = {}
        for dep, adv, package, running, opened, due, severity, exploited_day, \
                ranges_text, criticality, windows_text in rows:
            if day % 7 not in json.loads(windows_text):
                continue
            ranges = parsed_ranges(ranges_text)
            target = None
            for at in releases.get(package, ()):
                if at <= version(running):
                    continue
                if inside_parsed(at, ranges):
                    continue
                target = at
                break
            if target is None:
                continue
            exploited = exploited_day is not None and int(exploited_day) <= day
            weight = (criticality * severity * (10 if exploited else 1)
                      * (5 if day > int(due) else 1))
            candidates.append((weight, dep, adv, package, target))
        candidates.sort(key=lambda row: (-row[0], row[1], row[2], row[3], row[4]))
        upgrades, done = [], set()
        for weight, dep, adv, package, target in candidates:
            if len(upgrades) >= slots:
                break
            if (dep, package) in done:
                continue
            done.add((dep, package))
            upgrades.append({"deployment_id": dep, "package": package,
                             "version": ".".join(str(part) for part in target)})
        return upgrades

    def weight(self, day, deployment_id, advisory, due):
        row = self.db.execute(
            "SELECT criticality FROM deployments WHERE deployment_id=?",
            (deployment_id,)).fetchone()
        criticality = row[0] if row else 1
        exploited_day = advisory["exploited_day"]
        exploited = exploited_day is not None and exploited_day <= day
        return (criticality * advisory["severity"] * (10 if exploited else 1)
                * (5 if day > due else 1))

    # ------------------------------------------------------------------- summary
    def handle_summary(self):
        highest = self.highest_day()
        rows = self.db.execute(
            "SELECT e.deployment_id,e.advisory_id,e.fix_by,a.severity,"
            "a.exploited_day,d.criticality FROM exposures e "
            "JOIN advisories a ON a.advisory_id=e.advisory_id "
            "JOIN deployments d ON d.deployment_id=e.deployment_id").fetchall()
        risk = 0
        overdue = 0
        exploited_open = 0
        for dep, adv, due, severity, exploited_day, criticality in rows:
            due = int(due)
            exploited = exploited_day is not None and int(exploited_day) <= highest
            risk += (criticality * severity * (10 if exploited else 1)
                     * (5 if highest > due else 1))
            if highest > due:
                overdue += 1
            if exploited_day is not None:
                exploited_open += 1
        return 200, compact_json({"day": highest, "open_exposures": len(rows),
                                  "overdue": overdue,
                                  "exploited_open": exploited_open, "risk": risk})

    # ------------------------------------------------------------------ transfer
    def handle_export(self):
        data = {"format": "exposure-stage1-v1", "highest_day": self.highest_day(),
                "teams": [], "deployments": [], "callers": [],
                "token_history": [], "releases": [], "advisories": [],
                "exposures": [], "plans": [], "idempotency": [], "scans": [],
                "changes": []}
        for team_id, token in self.db.execute(
                "SELECT team_id,token FROM teams ORDER BY team_id"):
            data["teams"].append({"team_id": team_id, "token": token})
        for row in self.db.execute(
                "SELECT deployment_id,team_id,criticality,windows,packages,"
                "last_scan_day FROM deployments ORDER BY deployment_id"):
            data["deployments"].append({
                "deployment_id": row[0], "team_id": row[1],
                "criticality": row[2], "windows": json.loads(row[3]),
                "packages": json.loads(row[4]) if row[4] else {},
                "last_scan_day": int(row[5]) if row[5] is not None else None})
        for caller, token in self.db.execute(
                "SELECT caller,token FROM callers ORDER BY caller"):
            data["callers"].append({"caller": caller, "token": token})
        for token, caller in self.db.execute(
                "SELECT token,caller FROM token_history ORDER BY token"):
            data["token_history"].append({"token": token, "caller": caller})
        for package, release_version, day in self.db.execute(
                "SELECT package,version,day FROM releases ORDER BY package,version"):
            data["releases"].append({"package": package, "version": release_version,
                                     "day": int(day)})
        for row in self.db.execute(
                "SELECT advisory_id,package,ranges,severity,likelihood,published_day,"
                "exploited_day FROM advisories ORDER BY advisory_id"):
            data["advisories"].append({
                "advisory_id": row[0], "package": row[1],
                "ranges": json.loads(row[2]), "severity": row[3],
                "likelihood": row[4], "published_day": int(row[5]),
                "exploited_day": int(row[6]) if row[6] is not None else None})
        for row in self.db.execute(
                "SELECT deployment_id,advisory_id,package,version,opened_day,fix_by "
                "FROM exposures ORDER BY deployment_id,advisory_id"):
            data["exposures"].append({
                "deployment_id": row[0], "advisory_id": row[1], "package": row[2],
                "version": row[3], "opened_day": int(row[4]), "fix_by": int(row[5])})
        for day, slots, upgrades in self.db.execute(
                "SELECT day,slots,upgrades FROM plans ORDER BY day"):
            data["plans"].append({"day": int(day), "slots": slots,
                                  "upgrades": json.loads(upgrades)})
        for caller, key, method, path, body, status, response in self.db.execute(
                "SELECT caller,key,method,path,body,status,response FROM idempotency "
                "ORDER BY caller,key"):
            data["idempotency"].append({
                "caller": caller, "key": key, "method": method, "path": path,
                "body": bytes(body).decode("latin-1"), "status": status,
                "response": bytes(response).decode("latin-1")})
        for row in self.db.execute(
                "SELECT deployment_id,day,packages FROM scans ORDER BY seq"):
            data["scans"].append({"deployment_id": row[0], "day": int(row[1]),
                                  "packages": json.loads(row[2])})
        for row in self.db.execute(
                "SELECT deployment_id,day,criticality,windows FROM changes ORDER BY seq"):
            data["changes"].append({
                "deployment_id": row[0], "day": int(row[1]),
                "criticality": row[2],
                "windows": json.loads(row[3]) if row[3] is not None else None})
        data["signature"] = self.export_signature(data)
        return 200, compact_json(data)

    def handle_import(self, body):
        data = self.parse_json(body)
        if not isinstance(data, dict) or data.get("format") != "exposure-stage1-v1":
            raise Invalid("format")
        self.validate_import(data)
        with self.tx():
            for table in ("teams", "deployments", "callers", "token_history",
                          "releases", "advisories", "exposures", "plans",
                          "idempotency", "scans", "changes"):
                self.db.execute("DELETE FROM " + table)
            self.db.execute("DELETE FROM meta")
            self.db.execute("DELETE FROM sqlite_sequence WHERE name IN ('scans','changes')")
            self.db.execute("INSERT INTO meta(key,value) VALUES('highest_day',?)",
                            (str(data["highest_day"]),))
            for row in data["teams"]:
                self.db.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                                (row["team_id"], row["token"]))
            for row in data["deployments"]:
                self.db.execute(
                    "INSERT INTO deployments(deployment_id,team_id,criticality,windows,"
                    "packages,last_scan_day) VALUES(?,?,?,?,?,?)",
                    (row["deployment_id"], row["team_id"], row["criticality"],
                     compact_json(row["windows"]).decode(),
                     compact_json(row["packages"]).decode(),
                     str(row["last_scan_day"]) if row["last_scan_day"] is not None else None))
            for row in data["callers"]:
                self.db.execute("INSERT INTO callers(caller,token) VALUES(?,?)",
                                (row["caller"], row["token"]))
            for row in data["token_history"]:
                self.db.execute("INSERT INTO token_history(token,caller) VALUES(?,?)",
                                (row["token"], row["caller"]))
            for row in data["releases"]:
                self.db.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)",
                                (row["package"], row["version"], str(row["day"])))
            for row in data["advisories"]:
                self.db.execute(
                    "INSERT INTO advisories(advisory_id,package,ranges,severity,"
                    "likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                    (row["advisory_id"], row["package"],
                     compact_json(row["ranges"]).decode(), row["severity"],
                     row["likelihood"], str(row["published_day"]),
                     str(row["exploited_day"]) if row["exploited_day"] is not None else None))
            for row in data["exposures"]:
                self.db.execute(
                    "INSERT INTO exposures(deployment_id,advisory_id,package,version,"
                    "opened_day,fix_by) VALUES(?,?,?,?,?,?)",
                    (row["deployment_id"], row["advisory_id"], row["package"],
                     row["version"], str(row["opened_day"]), str(row["fix_by"])))
            for row in data["plans"]:
                self.db.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",
                                (str(row["day"]), row["slots"],
                                 compact_json(row["upgrades"]).decode()))
            for row in data["idempotency"]:
                self.db.execute(
                    "INSERT INTO idempotency(caller,key,method,path,body,status,"
                    "response) VALUES(?,?,?,?,?,?,?)",
                    (row["caller"], row["key"], row["method"], row["path"],
                     row["body"].encode("latin-1"), row["status"],
                     row["response"].encode("latin-1")))
            for row in data["scans"]:
                self.db.execute(
                    "INSERT INTO scans(deployment_id,day,packages) VALUES(?,?,?)",
                    (row["deployment_id"], str(row["day"]),
                     compact_json(row["packages"]).decode()))
            for row in data["changes"]:
                self.db.execute(
                    "INSERT INTO changes(deployment_id,day,criticality,windows) "
                    "VALUES(?,?,?,?)",
                    (row["deployment_id"], str(row["day"]), row["criticality"],
                     compact_json(row["windows"]).decode()
                     if row["windows"] is not None else None))
        return 204, b""

    @staticmethod
    def export_signature(data):
        """Authenticate the service's own state-transfer document.

        The MAC covers every field except the signature itself, in a canonical
        encoding.  Import checks it before replacing anything, so a document
        the service did not produce cannot change state.
        """
        payload = {key: value for key, value in data.items() if key != "signature"}
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":")).encode("utf-8")
        return hmac.new(EXPORT_KEY, canonical, hashlib.sha256).hexdigest()

    def validate_import(self, data):
        required = {"format", "highest_day", "teams", "deployments", "callers",
                    "token_history", "releases", "advisories", "exposures",
                    "plans", "idempotency", "scans", "changes", "signature"}
        if set(data) != required:
            raise Invalid("fields")
        signature = data["signature"]
        if not isinstance(signature, str) or not hmac.compare_digest(
                signature, self.export_signature(data)):
            raise Invalid("signature")
        if type(data["highest_day"]) is not int or data["highest_day"] < 0:
            raise Invalid("highest_day")
        teams, tokens, callers = set(), set(), {}
        if not isinstance(data["teams"], list):
            raise Invalid("teams")
        for row in data["teams"]:
            self.need_object(row, ("team_id", "token"))
            tid = self.need_id(row["team_id"])
            token = self.need_str(row["token"], nonempty=True)
            if tid in teams:
                raise Invalid("duplicate")
            teams.add(tid)
        if not isinstance(data["deployments"], list):
            raise Invalid("deployments")
        deployment_ids = set()
        for row in data["deployments"]:
            self.need_object(row, ("deployment_id", "team_id", "criticality",
                                   "windows", "packages", "last_scan_day"))
            did, tid = self.need_id(row["deployment_id"]), self.need_id(row["team_id"])
            if did in deployment_ids or tid not in teams:
                raise Invalid("deployment")
            deployment_ids.add(did)
            self.need_criticality(row["criticality"])
            self.need_windows(row["windows"])
            if not isinstance(row["packages"], dict):
                raise Invalid("packages")
            for package, release_version in row["packages"].items():
                self.need_name(package)
                self.need_version(release_version)
            if row["last_scan_day"] is not None:
                self.need_int(row["last_scan_day"], 0)
        if not isinstance(data["callers"], list):
            raise Invalid("callers")
        for row in data["callers"]:
            self.need_object(row, ("caller", "token"))
            name = self.need_str(row["caller"], nonempty=True)
            token = self.need_str(row["token"], nonempty=True)
            if name in callers or token in tokens:
                raise Invalid("duplicate")
            if name.startswith("team:") and name[5:] not in teams:
                raise Invalid("caller")
            if not name.startswith("team:") and name not in ("feed", "scanner", "ops"):
                raise Invalid("caller")
            callers[name] = token
            tokens.add(token)
        if not isinstance(data["token_history"], list):
            raise Invalid("token_history")
        history = set()
        for row in data["token_history"]:
            self.need_object(row, ("token", "caller"))
            token = self.need_str(row["token"], nonempty=True)
            if token in history:
                raise Invalid("duplicate")
            history.add(token)
        if not isinstance(data["releases"], list):
            raise Invalid("releases")
        releases = set()
        for row in data["releases"]:
            self.need_object(row, ("package", "version", "day"))
            pair = (self.need_name(row["package"]), self.need_version(row["version"]))
            if pair in releases:
                raise Invalid("duplicate")
            releases.add(pair)
            self.need_int(row["day"], 0)
        if not isinstance(data["advisories"], list):
            raise Invalid("advisories")
        advisories = set()
        for row in data["advisories"]:
            self.need_object(row, ("advisory_id", "package", "ranges", "severity",
                                   "likelihood", "published_day", "exploited_day"))
            aid = self.need_id(row["advisory_id"])
            if aid in advisories:
                raise Invalid("duplicate")
            advisories.add(aid)
            self.need_name(row["package"])
            self.need_ranges(row["ranges"])
            self.need_int(row["severity"], 0, 100)
            self.need_int(row["likelihood"], 0, 1000)
            self.need_int(row["published_day"], 0)
            if row["exploited_day"] is not None:
                self.need_int(row["exploited_day"], 0)
        if not isinstance(data["exposures"], list):
            raise Invalid("exposures")
        for row in data["exposures"]:
            self.need_object(row, ("deployment_id", "advisory_id", "package",
                                   "version", "opened_day", "fix_by"))
            self.need_id(row["deployment_id"])
            self.need_id(row["advisory_id"])
            self.need_name(row["package"])
            self.need_version(row["version"])
            self.need_int(row["opened_day"], 0)
            self.need_int(row["fix_by"], 0)
        if not isinstance(data["plans"], list):
            raise Invalid("plans")
        plan_days = set()
        for row in data["plans"]:
            self.need_object(row, ("day", "slots", "upgrades"))
            day = self.need_int(row["day"], 0)
            if day in plan_days:
                raise Invalid("duplicate")
            plan_days.add(day)
            self.need_int(row["slots"], 0, 1000)
            if not isinstance(row["upgrades"], list):
                raise Invalid("upgrades")
            for upgrade in row["upgrades"]:
                self.need_object(upgrade, ("deployment_id", "package", "version"))
                self.need_id(upgrade["deployment_id"])
                self.need_name(upgrade["package"])
                self.need_version(upgrade["version"])
        if not isinstance(data["idempotency"], list):
            raise Invalid("idempotency")
        for row in data["idempotency"]:
            self.need_object(row, ("caller", "key", "method", "path", "body",
                                   "status", "response"))
            self.need_str(row["caller"], nonempty=True)
            self.need_str(row["key"], nonempty=True)
            self.need_str(row["method"], nonempty=True)
            self.need_str(row["path"], nonempty=True)
            self.need_str(row["body"])
            self.need_int(row["status"], 100, 599)
            self.need_str(row["response"])
        for name in ("scans", "changes"):
            if not isinstance(data[name], list):
                raise Invalid(name)
        for row in data["scans"]:
            self.need_object(row, ("deployment_id", "day", "packages"))
            self.need_id(row["deployment_id"])
            self.need_int(row["day"], 0)
            if not isinstance(row["packages"], dict):
                raise Invalid("packages")
            for package, release_version in row["packages"].items():
                self.need_name(package)
                self.need_version(release_version)
        for row in data["changes"]:
            self.need_object(row, ("deployment_id", "day", "criticality", "windows"))
            self.need_id(row["deployment_id"])
            self.need_int(row["day"], 0)
            if row["criticality"] is not None:
                self.need_criticality(row["criticality"])
            if row["windows"] is not None:
                self.need_windows(row["windows"])

    # --------------------------------------------------------------- routing
    def handle(self, method, target, headers, body):
        """Entry point used by the HTTP surface.

        method: uppercase HTTP method; target: raw origin-form target;
        headers: lowercase names; body: raw bytes (b'' when absent).
        Returns (status, response_bytes).
        """
        try:
            with self.lock:
                return self.dispatch(method, target, headers or {}, body or b"")
        except HttpFailure as failure:
            return self.error(failure.status, failure.code, failure.message)
        except Invalid:
            return self.error(422, "validation_failed")
        except (sqlite3.Error, ValueError, TypeError, KeyError):
            return self.error(500, "internal")

    def dispatch(self, method, target, headers, body):
        parts = urllib.parse.urlsplit(target)
        path = parts.path or "/"
        query = {}
        for name, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
            if name in query:
                query[name] = None
            else:
                query[name] = value
        if query and any(value is None for value in query.values()):
            raise HttpFailure(422, "validation_failed", "duplicate query parameter")
        segments = path.split("/")
        # ['', 'health'] etc; reject empty interior and trailing segments
        if path != "/" and path.endswith("/"):
            raise HttpFailure(404, "not_found")

        if method == "GET" and path == "/health":
            return self.handle_health()
        if path == "/_test/reset" and method == "POST":
            return self.handle_reset(body)
        if path == "/_test/export" and method == "GET":
            return self.handle_export()
        if path == "/_test/import" and method == "POST":
            return self.handle_import(body)

        caller = self.caller_for_token(self.bearer(headers))
        key = self.header_key(headers)
        clean_path = path

        if method == "POST" and path == "/tokens":
            self.require(caller, ("ops",))
            return self.handle_tokens(caller, body, method, clean_path, key)
        if method == "POST" and path == "/releases":
            self.require(caller, ("feed",))
            return self.handle_release(caller, body, method, clean_path, key)
        if method == "POST" and path == "/advisories":
            self.require(caller, ("feed",))
            return self.handle_advisory(caller, body, method, clean_path, key)
        if method == "POST" and path == "/plans":
            self.require(caller, ("ops",))
            return self.handle_plan(caller, body, method, clean_path, key)
        if method == "GET" and path == "/exposures":
            self.require(caller, ("ops", "team"))
            return self.handle_exposures(caller, query)
        if method == "GET" and path == "/summary":
            self.require(caller, ("ops",))
            return self.handle_summary()

        found = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if found and method == "POST":
            self.require(caller, ("feed",))
            advisory_id = self.need_id(urllib.parse.unquote(found.group(1)))
            return self.handle_exploited(caller, advisory_id, body, method,
                                         clean_path, key)
        found = re.fullmatch(r"/advisories/([^/]+)", path)
        if found and method == "GET":
            self.require(caller, ("ops",))
            advisory_id = self.need_id(urllib.parse.unquote(found.group(1)))
            return self.handle_get_advisory(advisory_id)
        found = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if found and method == "POST":
            self.require(caller, ("scanner",))
            deployment_id = self.need_id(urllib.parse.unquote(found.group(1)))
            return self.handle_scan(caller, deployment_id, body, method,
                                    clean_path, key)
        found = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if found and method == "POST":
            self.require(caller, ("ops",))
            deployment_id = self.need_id(urllib.parse.unquote(found.group(1)))
            return self.handle_change(caller, deployment_id, body, method,
                                      clean_path, key)
        found = re.fullmatch(r"/deployments/([^/]+)", path)
        if found and method == "GET":
            self.require(caller, ("ops", "team"))
            deployment_id = self.need_id(urllib.parse.unquote(found.group(1)))
            return self.handle_get_deployment(caller, deployment_id)
        raise HttpFailure(404, "not_found")