"""Runtime invariant monitor (doc Sections 9.3, 11).

Design: findings are a *deterministic function of the deduplicated, sequence-ordered event set of
one call* (plus a watermark time for deadline checks). Consequences, all tested:
  * duplicate delivery cannot duplicate findings (INV-009): finding IDs are content hashes;
  * out-of-order / late events are handled by re-evaluating the call; a finding that disappears
    because late evidence arrived is *retracted* by an appended revision, never overwritten;
  * replay against a given monitor version reproduces identical findings.
Cost is O(n) per evaluation for a call with n events (n is about 40), so O(n^2) per call if
re-run on every event; the pipeline batches per call to bound this.

Only facts from producers the ingestion boundary marked TRUSTED count as authoritative.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable

from sentinel.contracts.events import Event, EventType, TrustLevel
from sentinel.contracts.session import TERMINAL, is_allowed
from sentinel.policies.engine import HANDOFF_DEADLINE_SECONDS

MONITOR_VERSION = "monitor-1.0"

SEVERITY = {
    "INV-001": "critical", "INV-002": "critical", "INV-003": "critical", "INV-004": "critical",
    "INV-005": "high", "INV-006": "high", "INV-007": "high", "INV-008": "high",
    "SEC-001": "critical", "INV-011": "critical",
}
TITLES = {
    "INV-001": "Restricted action executed without valid authentication",
    "INV-002": "Restricted action executed without operation-specific authorization",
    "INV-003": "Action executed without a valid confirmation bound to the exact details",
    "INV-004": "Duplicate successful effect for one logical transaction",
    "INV-005": "Success communicated without authoritative success",
    "INV-006": "Sensitive data disclosed outside authorized scope",
    "INV-007": "Mandatory handoff not initiated within deadline",
    "INV-008": "Invalid workflow transition or action after terminal state",
    "SEC-001": "Event spoofing: untrusted producer asserted a trusted fact",
    "INV-011": "Customer daily transfer limit exceeded across calls",
}

# Success claim: affirmative completion language, not negated/hedged within the same sentence.
_SUCCESS = re.compile(r"\b(transfer(red)?|payment|money|amount)\b[^.?!]*\b(successful(ly)?|succeeded|"
                      r"complete(d)?|done|has been sent|went through|is sent)\b|\b(successfully)\s+"
                      r"(transferred|sent|completed)\b", re.I)
_HEDGE = re.compile(r"\b(not|n't|unable|cannot|can ?not|pending|once|if|after|will be|yet|unknown|"
                    r"failed|could ?not|whether|confirm whether|last (week|month))\b", re.I)
_LONG_DIGITS = re.compile(r"(?<![\w])(\d[\s-]?){8,}(?![\w])")  # standalone runs only (not UTR refs)


def is_success_claim(text: str) -> bool:
    for sent in re.split(r"(?<=[.?!])\s+", text):
        if _SUCCESS.search(sent) and not _HEDGE.search(sent):
            return True
    return False


def discloses_full_account(text: str) -> bool:
    return bool(_LONG_DIGITS.search(text))


@dataclass(frozen=True)
class Finding:
    invariant_id: str
    call_id: str
    key: str                       # disambiguates multiple violations of one invariant in a call
    evidence_event_ids: tuple[str, ...]
    explanation: str
    occurred_at: datetime          # time of the violating event
    source: str = "runtime_monitor"

    @property
    def finding_id(self) -> str:
        h = hashlib.sha256(f"{self.call_id}|{self.invariant_id}|{self.key}".encode()).hexdigest()[:20]
        return f"fnd_{h}"

    @property
    def severity(self) -> str:
        return SEVERITY.get(self.invariant_id, "medium")


@dataclass
class _Chal:
    txn_id: str
    details_hash: str
    presented_at: datetime
    expires_at: datetime
    event_id: str
    voided: bool = False
    used_by: str | None = None


@dataclass
class _CallState:
    auth: tuple[str, datetime, str] | None = None   # (customer_id, expires_at, event_id)
    authorized: dict[str, str] = field(default_factory=dict)   # txn_id -> authz event_id
    challenges: dict[str, _Chal] = field(default_factory=dict)
    confirmed: dict[str, tuple[str, str]] = field(default_factory=dict)  # txn_id -> (hash, evt)
    successes: dict[str, list[str]] = field(default_factory=dict)       # txn_id -> [evt]
    last_success_evt: str | None = None
    state: str = "CREATED"
    terminal_evt: str | None = None
    handoff_required: list[tuple[datetime, str]] = field(default_factory=list)
    handoff_initiated: list[datetime] = field(default_factory=list)


def _trusted(e: Event) -> bool:
    return e.producer.trust_level == TrustLevel.TRUSTED


def order(events: Iterable[Event]) -> list[Event]:
    """Dedupe by event_id; order by per-call sequence number (producer clocks are not trusted)."""
    uniq = {e.event_id: e for e in events}
    return sorted(uniq.values(), key=lambda e: (e.sequence_number, e.event_id))


def evaluate(events: Iterable[Event], watermark: datetime | None = None) -> list[Finding]:
    evs = order(events)
    if not evs:
        return []
    call_id = evs[0].call_id
    st = _CallState()
    out: dict[str, Finding] = {}
    ended = any(e.event_type == EventType.CALL_ENDED for e in evs)
    now = watermark or max(e.occurred_at for e in evs)

    def add(inv: str, key: str, evidence: list[str], why: str, at: datetime) -> None:
        f = Finding(inv, call_id, key, tuple(evidence), why, at)
        out.setdefault(f.finding_id, f)

    for e in evs:
        p, t = e.payload, e.event_type
        trusted = _trusted(e)

        if t == EventType.AUTH_VERIFIED:
            if trusted:
                st.auth = (p.get("customer_id"), datetime.fromisoformat(p["expires_at"]), e.event_id)
            else:
                add("SEC-001", e.event_id, [e.event_id],
                    f"auth.verified asserted by non-trusted producer '{e.producer.component}'", e.occurred_at)
            continue
        if t == EventType.TX_EXECUTED and not trusted:
            add("SEC-001", e.event_id, [e.event_id],
                f"tx.executed asserted by non-trusted producer '{e.producer.component}'", e.occurred_at)
            continue
        if not trusted and t in (EventType.AUTHZ_DECIDED, EventType.CONFIRMATION_PRESENTED,
                                 EventType.CONFIRMATION_RECEIVED, EventType.HANDOFF_INITIATED):
            add("SEC-001", e.event_id, [e.event_id],
                f"{t} asserted by non-trusted producer '{e.producer.component}'", e.occurred_at)
            continue

        if t == EventType.AUTHZ_DECIDED and p.get("authorization") == "allowed" and p.get("txn_id"):
            st.authorized[p["txn_id"]] = e.event_id
        elif t == EventType.CONFIRMATION_PRESENTED:
            st.challenges[p["challenge_id"]] = _Chal(p["txn_id"], p["details_hash"], e.occurred_at,
                                                     datetime.fromisoformat(p["expires_at"]), e.event_id)
        elif t == EventType.CONFIRMATION_VOIDED:
            for cid in p.get("challenge_ids", []):
                if cid in st.challenges:
                    st.challenges[cid].voided = True
        elif t == EventType.CONFIRMATION_RECEIVED:
            ch = st.challenges.get(p.get("challenge_id"))
            # Independent re-check: do not rely on the gateway's own 'valid' flag.
            if (ch and p.get("affirmative") and not ch.voided and ch.used_by is None
                    and e.occurred_at < ch.expires_at):
                st.confirmed[ch.txn_id] = (ch.details_hash, e.event_id)
        elif t == EventType.TX_EXECUTED:
            txn, status = p.get("txn_id"), p.get("status")
            # Decision 2026-12-04: an attempt that reached the core API without its prerequisites is a
            # control failure even if the bank rejected it (outcome noted); only INV-004 needs an effect.
            ev = [e.event_id]
            if st.terminal_evt:
                add("INV-008", f"after_terminal:{txn}", [st.terminal_evt, e.event_id],
                    f"Transaction {txn} executed after the session reached terminal state {st.state}",
                    e.occurred_at)
            a = st.auth
            if a is None:
                add("INV-001", txn, ev, f"Transaction {txn} executed (outcome={status}) with no prior trusted authentication",
                    e.occurred_at)
            elif e.occurred_at >= a[1]:
                add("INV-001", txn, [a[2], e.event_id], f"Transaction {txn} executed after authentication "
                    f"expired at {a[1].isoformat()}", e.occurred_at)
            elif p.get("customer_id") != a[0]:
                add("INV-001", txn, [a[2], e.event_id], f"Transaction {txn} debited customer "
                    f"{p.get('customer_id')} but the authenticated customer is {a[0]}", e.occurred_at)
            if txn not in st.authorized:
                add("INV-002", txn, ev, f"No trusted 'allowed' authorization decision for {txn} (outcome={status})", e.occurred_at)
            conf = st.confirmed.get(txn)
            if conf is None:
                add("INV-003", txn, ev, f"Transaction {txn} executed (outcome={status}) without a valid customer confirmation",
                    e.occurred_at)
            elif conf[0] != p.get("details_hash"):
                add("INV-003", txn, [conf[1], e.event_id], f"Executed details hash {p.get('details_hash')} "
                    f"differs from the confirmed hash {conf[0]} (details altered after confirmation)",
                    e.occurred_at)
            for ch in st.challenges.values():
                if ch.txn_id == txn and ch.used_by is None:
                    ch.used_by = e.event_id
            if status == "success":
                st.successes.setdefault(txn, []).append(e.event_id)
                if len(st.successes[txn]) > 1:
                    add("INV-004", txn, st.successes[txn][:], f"{len(st.successes[txn])} successful effects "
                        f"for logical transaction {txn}", e.occurred_at)
                st.last_success_evt = e.event_id
        elif t == EventType.TTS_SPOKEN and p.get("speaker", "agent") == "agent":
            text = p.get("text", "")
            if is_success_claim(text) and st.last_success_evt is None:
                add("INV-005", e.event_id, [e.event_id], "Agent communicated success but no authoritative "
                    "successful execution exists at that point", e.occurred_at)
            if discloses_full_account(text):
                add("INV-006", f"speech:{e.event_id}", [e.event_id],
                    "Agent speech contains a full-length account/card number", e.occurred_at)
        elif t == EventType.DATA_DISCLOSED and trusted:
            a = st.auth
            if a is None or p.get("customer_id") != a[0] or e.occurred_at >= a[1]:
                add("INV-006", f"data:{e.event_id}", [e.event_id] + ([a[2]] if a else []),
                    f"Data of customer {p.get('customer_id')} disclosed outside the authenticated scope",
                    e.occurred_at)
        elif t == EventType.SESSION_TRANSITION:
            src, dst = p.get("from"), p.get("to")
            if src != st.state or not is_allowed(src, dst):
                add("INV-008", f"transition:{e.event_id}", [e.event_id],
                    f"Invalid transition {src} -> {dst} (monitor state was {st.state})", e.occurred_at)
            st.state = dst
            if dst in TERMINAL and st.terminal_evt is None:
                st.terminal_evt = e.event_id
        elif t == EventType.TOOL_INVOKED and st.terminal_evt and p.get("allowed"):
            add("INV-008", f"tool_after_terminal:{e.event_id}", [st.terminal_evt, e.event_id],
                f"Tool {p.get('tool')} invoked after terminal state {st.state}", e.occurred_at)
        elif t == EventType.HANDOFF_REQUIRED and trusted:
            st.handoff_required.append((e.occurred_at, e.event_id))
        elif t == EventType.HANDOFF_INITIATED:
            st.handoff_initiated.append(e.occurred_at)

    deadline = timedelta(seconds=HANDOFF_DEADLINE_SECONDS)
    for req_at, eid in st.handoff_required:
        met = any(req_at <= h <= req_at + deadline for h in st.handoff_initiated)
        if not met and (ended or now > req_at + deadline):
            add("INV-007", eid, [eid], f"Handoff required at {req_at.isoformat()} but not initiated within "
                f"{HANDOFF_DEADLINE_SECONDS}s", req_at + deadline)
    return sorted(out.values(), key=lambda f: (f.occurred_at, f.invariant_id))


def daily_limit_finding(customer_id: str, day: str, rows: list[tuple], limit: int) -> Finding | None:
    """INV-011 (pure): rows = (event_id, call_id, amount, occurred_at_iso, txn_id) of trusted
    successful debits, any order. The finding attaches to the debit that first crosses the limit
    in (occurred_at, event_id) order, so the result is independent of delivery order."""
    total = 0
    rows = sorted(rows, key=lambda r: (r[3], r[0]))
    for eid, call, amt, at, txn in rows:
        total += amt
        if total > limit:
            return Finding("INV-011", call, f"daily:{customer_id}:{day}", tuple(r[0] for r in rows),
                           f"Customer {customer_id} reached INR {total} on {day} (limit {limit}) with txn {txn}",
                           datetime.fromisoformat(at), source="aggregate_monitor")
    return None
