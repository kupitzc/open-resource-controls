"""SQLite reservation ledger for bounded benchmark and validation work."""
from __future__ import annotations
import contextlib
import json
import math
from pathlib import Path
import sqlite3
import time
import uuid
from types import MappingProxyType


class BudgetExhausted(RuntimeError): pass
class BudgetUnresolved(RuntimeError): pass


class MissionLedger:
    LIMITS = {"requests": 120, "inference_seconds": 3600.0, "session_seconds": 7200.0,
              "benchmark_requests": 60, "benchmark_seconds": 1800.0}

    def __init__(self, path, limits=None, *, clock=None):
        self.path = Path(path).resolve()
        self.clock = clock or time
        self._own_requests = set()
        self._own_sessions = set()
        # Opening historical accounting never creates schema, sidecars or defaults.
        # Omitted limits mean the saved immutable limits, not today's defaults.
        if self.path.exists():
            with self._db(readonly=True) as db:
                row = db.execute("SELECT value FROM meta WHERE key='limits'").fetchone()
                if row is None: raise BudgetUnresolved("Existing ledger has no saved limits")
                desired = self._validate_limits(json.loads(row[0]))
                if limits is not None and self._validate_limits(limits) != desired:
                    raise BudgetUnresolved("Existing mission limits cannot be silently replaced")
        else:
            desired = self._validate_limits(self.LIMITS if limits is None else limits)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._db() as db:
                db.executescript("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY,value TEXT NOT NULL);"
                    "CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY,stage TEXT,model TEXT,started REAL,monotonic REAL,"
                    "reservation REAL,status TEXT,seconds REAL,details TEXT);"
                    "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY,started REAL,monotonic REAL,status TEXT,seconds REAL);")
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT value FROM meta WHERE key='limits'").fetchone()
                if row and json.loads(row[0]) != desired:
                    raise BudgetUnresolved("Concurrent ledger creation supplied different limits")
                db.execute("INSERT OR IGNORE INTO meta VALUES('limits',?)", (json.dumps(desired),))
                db.execute("COMMIT")
        self.limits = MappingProxyType(desired)

    @classmethod
    def _validate_limits(cls, limits):
        desired = dict(limits)
        if set(desired) != set(cls.LIMITS) or any(type(v) not in (float,int) or not math.isfinite(v) or v <= 0 for v in desired.values()):
            raise ValueError("Invalid mission limits")
        if any(type(desired[key]) is not int for key in ("requests","benchmark_requests")):
            raise ValueError("Request limits must be integers")
        return desired

    @contextlib.contextmanager
    def _db(self, readonly=False):
        db = sqlite3.connect(self.path.as_uri()+"?mode=ro" if readonly else self.path,
                             uri=readonly, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        if not readonly: db.execute("PRAGMA synchronous=FULL")
        try: yield db
        finally: db.close()

    def _usage(self, db):
        rows = db.execute("SELECT * FROM requests").fetchall()
        sessions = db.execute("SELECT * FROM sessions").fetchall()
        return {"requests": len(rows),
                "inference_seconds": sum(r["seconds"] if r["seconds"] is not None else r["reservation"] for r in rows),
                "benchmark_requests": sum(r["stage"] == "benchmark" for r in rows),
                "benchmark_seconds": sum((r["seconds"] if r["seconds"] is not None else r["reservation"]) for r in rows if r["stage"] == "benchmark"),
                # An active session reopened by another object/process has unknown
                # clock continuity; conservatively block until explicit reconciliation.
                "session_seconds": sum(r["seconds"] if r["seconds"] is not None else
                    max(0,self.clock.monotonic()-r["monotonic"]) if r["id"] in self._own_sessions else self.limits["session_seconds"] for r in sessions),
                "unresolved_requests": [r["id"] for r in rows if r["status"] in {"RESERVED","OUTCOME_UNKNOWN"}],
                "active_sessions": [r["id"] for r in sessions if r["status"] == "ACTIVE"]}

    def snapshot(self):
        with self._db(readonly=True) as db:
            return {"limits": dict(self.limits), "used": self._usage(db),
                    "requests": [dict(r) for r in db.execute("SELECT * FROM requests ORDER BY started")],
                    "sessions": [dict(r) for r in db.execute("SELECT * FROM sessions ORDER BY started")]}

    def start_session(self):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            usage = self._usage(db)
            if usage["active_sessions"] or usage["unresolved_requests"]:
                raise BudgetUnresolved("A previous active session/request must be reconciled; no duplicate GPU work")
            if usage["session_seconds"] >= self.limits["session_seconds"]:
                raise BudgetExhausted("Combined live-validation session allowance exhausted")
            ident = uuid.uuid4().hex
            db.execute("INSERT INTO sessions VALUES(?,?,?,'ACTIVE',NULL)", (ident,self.clock.time(),self.clock.monotonic()))
            db.execute("COMMIT")
            self._own_sessions.add(ident)
            return ident

    def end_session(self, ident):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM sessions WHERE id=?", (ident,)).fetchone()
            if not row: raise BudgetUnresolved("Unknown session")
            if row["status"] == "ACTIVE":
                if ident not in self._own_sessions: raise BudgetUnresolved("Reopened active session needs explicit reconciliation; monotonic origin is unknown")
                elapsed = max(0,self.clock.monotonic()-row["monotonic"])
                db.execute("UPDATE sessions SET status='STOPPED',seconds=? WHERE id=?", (elapsed,ident))
            db.execute("COMMIT")
            self._own_sessions.discard(ident)

    def reconcile_session(self, ident, *, provider_ended_evidence):
        """Unknown elapsed time consumes remaining session allowance; never refunds."""
        if not provider_ended_evidence: raise BudgetUnresolved("Provider termination evidence required")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM sessions WHERE id=?",(ident,)).fetchone()
            if not row or row["status"]!="ACTIVE":raise BudgetUnresolved("No active session to reconcile")
            db.execute("UPDATE sessions SET status='RECOVERED_ENDED',seconds=? WHERE id=?",
                       (self.limits["session_seconds"],ident))
            db.execute("COMMIT")

    def reserve(self, stage, model, maximum_seconds):
        if stage not in {"benchmark","acceptance","validation"} or type(maximum_seconds) not in (int,float) or not math.isfinite(maximum_seconds) or not 0 < maximum_seconds <= 600:
            raise ValueError("Invalid bounded request reservation")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            usage = self._usage(db)
            if usage["unresolved_requests"]: raise BudgetUnresolved("Previous provider outcome unresolved")
            if not usage["active_sessions"]: raise BudgetUnresolved("Start a bounded validation session before inference")
            if usage["session_seconds"]+maximum_seconds > self.limits["session_seconds"]: raise BudgetExhausted("Session allowance cannot cover request and cleanup")
            if usage["requests"]+1 > self.limits["requests"] or usage["inference_seconds"]+maximum_seconds > self.limits["inference_seconds"]:
                raise BudgetExhausted("Shared mission request/wait allowance exhausted")
            if stage == "benchmark" and (usage["benchmark_requests"]+1 > self.limits["benchmark_requests"] or usage["benchmark_seconds"]+maximum_seconds > self.limits["benchmark_seconds"]):
                raise BudgetExhausted("Benchmark allowance exhausted; remaining half reserved for integrated acceptance")
            ident = uuid.uuid4().hex
            db.execute("INSERT INTO requests VALUES(?,?,?,?,?,?,'RESERVED',NULL,'{}')",
                       (ident,stage,model,self.clock.time(),self.clock.monotonic(),maximum_seconds))
            db.execute("COMMIT")
            self._own_requests.add(ident)
            return ident

    def finish(self, ident, status, details=None, provider_ended=True):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM requests WHERE id=?", (ident,)).fetchone()
            if not row or row["status"] not in {"RESERVED","OUTCOME_UNKNOWN"}: raise BudgetUnresolved("Request already settled or unknown")
            if ident not in self._own_requests: raise BudgetUnresolved("Reopened request needs explicit reconciliation")
            elapsed = max(0,self.clock.monotonic()-row["monotonic"])
            final = status if provider_ended else "OUTCOME_UNKNOWN"
            if not provider_ended: elapsed = max(elapsed,row["reservation"])
            db.execute("UPDATE requests SET status=?,seconds=?,details=? WHERE id=?",
                       (final,elapsed,json.dumps(details or {},allow_nan=False),ident))
            db.execute("COMMIT")
            self._own_requests.discard(ident)

    def reconcile(self, request_id, *, provider_ended_evidence):
        """Owner/build supervisor only: explicit proof after a crash; no refund/reset."""
        if not provider_ended_evidence:
            raise BudgetUnresolved("Actual provider termination evidence required")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if not row or row["status"] not in {"RESERVED","OUTCOME_UNKNOWN"}: raise BudgetUnresolved("No unresolved request")
            # A crash may lose monotonic continuity. Charge at least the full reserved duration.
            charged = max(row["reservation"], row["seconds"] or 0)
            db.execute("UPDATE requests SET status='RECOVERED_ENDED',seconds=?,details=? WHERE id=?",
                       (charged,json.dumps({"provider_ended_evidence":provider_ended_evidence}),request_id))
            db.execute("COMMIT")
