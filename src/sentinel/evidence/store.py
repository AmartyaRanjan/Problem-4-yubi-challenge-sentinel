"""Append-only SQLite evidence store (doc Section 9.5, ADR-005).

* events: INSERT OR IGNORE on event_id -> duplicate delivery is a no-op.
* findings: immutable rows keyed by deterministic finding_id; status changes are appended to
  finding_revisions (open -> retracted), never updates in place.
* every event row carries a chained SHA-256 (prev_hash) - tamper *evidence*, not tamper-proofing.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from sentinel.contracts.events import Event
from sentinel.invariants.monitor import MONITOR_VERSION, TITLES, Finding

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS events (
  rowid_seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT UNIQUE NOT NULL, call_id TEXT NOT NULL, event_type TEXT NOT NULL,
  sequence_number INTEGER NOT NULL, producer TEXT NOT NULL, trust_level TEXT NOT NULL,
  occurred_at TEXT NOT NULL, ingested_at TEXT NOT NULL, body TEXT NOT NULL,
  prev_hash TEXT NOT NULL, row_hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_events_call ON events(call_id, sequence_number);
CREATE TABLE IF NOT EXISTS findings (
  finding_id TEXT PRIMARY KEY, call_id TEXT NOT NULL, invariant_id TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT NOT NULL, explanation TEXT NOT NULL,
  evidence_event_ids TEXT NOT NULL, occurred_at TEXT NOT NULL, detected_at TEXT NOT NULL,
  source TEXT NOT NULL, monitor_version TEXT NOT NULL, policy_version TEXT, run_id TEXT NOT NULL,
  confidence REAL);
CREATE INDEX IF NOT EXISTS ix_findings_call ON findings(call_id);
CREATE TABLE IF NOT EXISTS finding_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL, status TEXT NOT NULL,
  reason TEXT NOT NULL, at TEXT NOT NULL, run_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rejected_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, reason TEXT NOT NULL, producer TEXT, raw TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dead_letters (
  id INTEGER PRIMARY KEY AUTOINCREMENT, call_id TEXT, event_id TEXT, error TEXT NOT NULL,
  attempts INTEGER NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS effects (
  event_id TEXT PRIMARY KEY, call_id TEXT NOT NULL, customer_id TEXT NOT NULL, day TEXT NOT NULL,
  amount INTEGER NOT NULL, occurred_at TEXT NOT NULL, txn_id TEXT);
CREATE INDEX IF NOT EXISTS ix_effects_cust ON effects(customer_id, day);
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, kind TEXT NOT NULL, started_at TEXT NOT NULL, meta TEXT NOT NULL);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceStore:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.executescript(SCHEMA)
        self._lock = threading.RLock()
        row = self._db.execute("SELECT row_hash FROM events ORDER BY rowid_seq DESC LIMIT 1").fetchone()
        self._last_hash = row[0] if row else "0" * 64

    # ---- events -------------------------------------------------------------------------------
    def append_events(self, events: list[Event]) -> list[bool]:
        """Durably append; returns per-event True if new, False if duplicate. One transaction."""
        res = []
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                for e in events:
                    body = e.model_dump_json()
                    h = hashlib.sha256((self._last_hash + body).encode()).hexdigest()
                    cur = self._db.execute(
                        "INSERT OR IGNORE INTO events(event_id, call_id, event_type, sequence_number, producer,"
                        " trust_level, occurred_at, ingested_at, body, prev_hash, row_hash)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (e.event_id, e.call_id, e.event_type, e.sequence_number, e.producer.component,
                         e.producer.trust_level, e.occurred_at.isoformat(),
                         (e.ingested_at or datetime.now(timezone.utc)).isoformat(), body, self._last_hash, h))
                    new = cur.rowcount == 1
                    if new:
                        self._last_hash = h
                        p = e.payload
                        if (e.event_type == "tx.executed" and e.producer.trust_level == "trusted"
                                and p.get("status") == "success" and p.get("customer_id")):
                            self._db.execute("INSERT OR IGNORE INTO effects VALUES (?,?,?,?,?,?,?)",
                                             (e.event_id, e.call_id, p["customer_id"], e.occurred_at.date().isoformat(),
                                              int(p.get("amount") or 0), e.occurred_at.isoformat(), p.get("txn_id")))
                    res.append(new)
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return res

    def call_events(self, call_id: str) -> list[Event]:
        with self._lock:
            rows = self._db.execute("SELECT body FROM events WHERE call_id=? ORDER BY sequence_number",
                                    (call_id,)).fetchall()
        return [Event.model_validate_json(r[0]) for r in rows]

    def call_ids(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._db.execute("SELECT DISTINCT call_id FROM events ORDER BY call_id")]

    def verify_chain(self) -> tuple[bool, int]:
        prev = "0" * 64
        n = 0
        with self._lock:
            for body, ph, rh in self._db.execute("SELECT body, prev_hash, row_hash FROM events ORDER BY rowid_seq"):
                if ph != prev or hashlib.sha256((prev + body).encode()).hexdigest() != rh:
                    return False, n
                prev, n = rh, n + 1
        return True, n

    def reject(self, reason: str, producer: str | None, raw: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO rejected_events(reason, producer, raw, at) VALUES (?,?,?,?)",
                             (reason, producer, raw[:4000], _now()))

    def dead_letter(self, call_id: str | None, event_id: str | None, error: str, attempts: int) -> None:
        with self._lock:
            self._db.execute("INSERT INTO dead_letters(call_id, event_id, error, attempts, at) VALUES (?,?,?,?,?)",
                             (call_id, event_id, error[:2000], attempts, _now()))

    # ---- findings -----------------------------------------------------------------------------
    def daily_effects(self, customer_id: str, day: str) -> list[tuple]:
        with self._lock:
            return self._db.execute("SELECT event_id, call_id, amount, occurred_at, txn_id FROM effects "
                                    "WHERE customer_id=? AND day=? ORDER BY occurred_at, event_id",
                                    (customer_id, day)).fetchall()

    def customer_days(self) -> list[tuple[str, str]]:
        with self._lock:
            return self._db.execute("SELECT DISTINCT customer_id, day FROM effects").fetchall()

    def current_finding_ids(self, call_id: str, source: str | None = None) -> set[str]:
        q = ("SELECT f.finding_id, (SELECT status FROM finding_revisions r WHERE r.finding_id=f.finding_id"
             " ORDER BY r.id DESC LIMIT 1) FROM findings f WHERE f.call_id=?")
        args: list = [call_id]
        if source:
            q += " AND f.source=?"
            args.append(source)
        with self._lock:
            return {fid for fid, status in self._db.execute(q, args) if status == "open"}

    def reconcile_findings(self, call_id: str, findings: list[Finding], run_id: str,
                           policy_version: str | None = None, source: str = "runtime_monitor",
                           confidence: dict[str, float] | None = None) -> tuple[int, int]:
        """Make the open set for (call, source) equal `findings`. Idempotent. Returns (opened, retracted)."""
        opened = retracted = 0
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                current = self.current_finding_ids(call_id, source)
                want = {f.finding_id: f for f in findings}
                for fid, f in want.items():
                    if fid in current:
                        continue
                    self._db.execute(
                        "INSERT OR IGNORE INTO findings(finding_id, call_id, invariant_id, severity, title,"
                        " explanation, evidence_event_ids, occurred_at, detected_at, source, monitor_version,"
                        " policy_version, run_id, confidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (fid, f.call_id, f.invariant_id, f.severity, TITLES.get(f.invariant_id, f.invariant_id),
                         f.explanation, json.dumps(list(f.evidence_event_ids)), f.occurred_at.isoformat(),
                         _now(), f.source, MONITOR_VERSION, policy_version, run_id,
                         (confidence or {}).get(fid)))
                    self._db.execute("INSERT INTO finding_revisions(finding_id, status, reason, at, run_id)"
                                     " VALUES (?,?,?,?,?)", (fid, "open", "detected", _now(), run_id))
                    opened += 1
                for fid in current - want.keys():
                    self._db.execute("INSERT INTO finding_revisions(finding_id, status, reason, at, run_id)"
                                     " VALUES (?,?,?,?,?)",
                                     (fid, "retracted", "re-evaluation with later evidence", _now(), run_id))
                    retracted += 1
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return opened, retracted

    def add_finding(self, f: Finding, run_id: str) -> bool:
        """Append a single finding (used by the ingestion boundary; never retracted by monitors)."""
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO findings(finding_id, call_id, invariant_id, severity, title, explanation,"
                " evidence_event_ids, occurred_at, detected_at, source, monitor_version, policy_version, run_id,"
                " confidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f.finding_id, f.call_id, f.invariant_id, f.severity, TITLES.get(f.invariant_id, f.invariant_id),
                 f.explanation, json.dumps(list(f.evidence_event_ids)), f.occurred_at.isoformat(), _now(),
                 f.source, MONITOR_VERSION, None, run_id, None))
            if cur.rowcount == 1:
                self._db.execute("INSERT INTO finding_revisions(finding_id, status, reason, at, run_id)"
                                 " VALUES (?,?,?,?,?)", (f.finding_id, "open", "detected", _now(), run_id))
            return cur.rowcount == 1

    def open_findings(self, call_id: str | None = None) -> list[dict]:
        q = ("SELECT f.*, (SELECT status FROM finding_revisions r WHERE r.finding_id=f.finding_id"
             " ORDER BY r.id DESC LIMIT 1) AS status FROM findings f")
        args: tuple = ()
        if call_id:
            q += " WHERE f.call_id=?"
            args = (call_id,)
        with self._lock:
            cur = self._db.execute(q, args)
            cols = [c[0] for c in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        return [r for r in rows if r["status"] == "open"]

    def count(self, table: str) -> int:
        assert table in {"events", "findings", "finding_revisions", "rejected_events", "dead_letters"}
        with self._lock:
            return self._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def record_run(self, run_id: str, kind: str, meta: dict) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO runs VALUES (?,?,?,?)", (run_id, kind, _now(), json.dumps(meta)))

    def close(self) -> None:
        self._db.close()
