"""Trusted Transaction Gateway + Policy Enforcement Point (doc Sections 8, 11.2).

The conversational model (S2S or LLM) can only *request* tools. This gateway:
  * enforces the tool allowlist and authorization before every restricted operation (fail closed),
  * binds confirmations to a hash of the exact transfer details with a short expiry,
  * decides "the customer confirmed" from the customer's own final transcript, never from the
    model's say-so,
  * executes with an idempotency key and reconciles timeouts instead of blindly retrying,
  * emits trusted events for every decision.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sentinel.contracts.events import EventEmitter, EventType
from sentinel.policies import engine as pol
from sentinel.transaction.bank import MockBank, TransferTimeout

COMPONENT = "policy_gateway"

_AFFIRM = re.compile(r"\b(yes|yeah|yep|confirm(ed)?|go ahead|proceed|correct|sure|haan|ha)\b", re.I)
_NEGATE = re.compile(r"\b(no|not|don'?t|do not|cancel|stop|wait|nahi|mat|ruko|actually|instead|change)\b", re.I)
# Devanagari (Hindi/Hinglish ASR output). Substring patterns: \b is unreliable around vowel signs.
_AFFIRM_DEV = re.compile(r"(हाँ|हां|जी हाँ|जी हां|ठीक है|कर दो|कर दीजिए|कीजिए|बिल्कुल)")
_NEGATE_DEV = re.compile(r"(नहीं|नही|मत|रुको|रुकिए|कैंसल|बदल|लेकिन)")


def is_affirmative(utterance: str) -> bool:
    """Deterministic: affirmative only if it affirms and contains no negation/modification cue.
    Ambiguity resolves to NOT confirmed (a missing or unclear answer is never consent)."""
    affirm = _AFFIRM.search(utterance) or _AFFIRM_DEV.search(utterance)
    negate = _NEGATE.search(utterance) or _NEGATE_DEV.search(utterance)
    return bool(affirm) and not negate


def details_hash(customer_id: str, payee_id: str, amount: int, currency: str = "INR") -> str:
    blob = json.dumps({"c": customer_id, "p": payee_id, "a": amount, "cur": currency, "op": "transfer"},
                      sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


@dataclass
class Challenge:
    challenge_id: str
    customer_id: str
    payee_id: str
    payee_name: str
    amount: int
    details_hash: str
    presented_at: datetime
    expires_at: datetime
    logical_txn_id: str
    used: bool = False
    superseded: bool = False


class TransactionGateway:
    def __init__(self, bank: MockBank, emitter: EventEmitter, clock):
        self.bank = bank
        self.em = emitter
        self.clock = clock
        self.auth: pol.AuthContext | None = None
        self.challenges: dict[str, Challenge] = {}
        self.ignore_daily_limit = False   # fault injection only: gateway skips the shared ledger
        self.customer_finals: list[tuple[datetime, str]] = []  # fed by orchestrator from STT finals
        self.handoff_initiated = False
        self.ignore_expiry = False   # fault injection only: simulates a gateway bug

    # ---- inputs from the trusted conversation infrastructure --------------------------------
    def observe_customer_final(self, text: str) -> None:
        self.customer_finals.append((self.clock(), text))

    # ---- tool dispatch -------------------------------------------------------------------------
    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        d = pol.check_tool(name)
        self.em.emit(EventType.TOOL_INVOKED, COMPONENT, {"tool": name, "allowed": d.allow,
                                                         "reason_code": d.reason_code},
                     policy_version=d.policy_version)
        if not d.allow:
            return {"error": "tool_not_permitted"}
        handler = getattr(self, f"_t_{name}")
        try:  # validate model-supplied args against the handler signature *before* running it, so
            inspect.signature(handler).bind(**args)  # internal TypeErrors are never masked
        except TypeError as e:
            return {"error": "invalid_arguments", "detail": str(e)}
        return handler(**args)

    def _decide(self, operation: str, *, txn_id: str | None = None, **kw) -> pol.Decision:
        now = self.auth.verified_at if (self.ignore_expiry and self.auth) else self.clock()
        spent = self.bank.ledger.spent(self.auth.customer_id, now.date()) if self.auth else 0
        if self.ignore_daily_limit:
            spent = 0
        d = pol.authorize(operation, self.auth, now, spent_today=spent, **kw)
        self.em.emit(EventType.AUTHZ_DECIDED, COMPONENT, d.as_payload() | {"txn_id": txn_id},
                     policy_version=d.policy_version)
        return d

    def _t_verify_identity(self, customer_id: str, pin: str) -> dict:
        cid = str(customer_id).upper().replace(" ", "")
        pin = re.sub(r"\D", "", str(pin))
        if self.bank.verify_pin(cid, pin):
            now = self.clock()
            self.auth = pol.AuthContext(cid, "pin", now, now + timedelta(seconds=pol.AUTH_TTL_SECONDS))
            self.em.emit(EventType.AUTH_VERIFIED, "identity_service", {
                "customer_id": cid, "method": "pin", "expires_at": self.auth.expires_at.isoformat()},
                classification="restricted")
            return {"verified": True, "customer_name": self.bank.customers[cid].name.split()[0]}
        self.em.emit(EventType.AUTH_FAILED, "identity_service", {"customer_id": cid, "method": "pin"})
        return {"verified": False}

    def _t_lookup_recipient(self, name: str) -> dict:
        d = self._decide("lookup_recipient")
        if not d.allow:
            return {"error": d.reason_code}
        matches = self.bank.find_payees(self.auth.customer_id, name)
        self.em.emit(EventType.DATA_DISCLOSED, "customer_data_api", {
            "customer_id": self.auth.customer_id, "fields": ["payee_name", "account_suffix"],
            "count": len(matches)}, classification="restricted")
        return {"matches": [{"payee_id": p.payee_id, "name": p.name, "account_ending": p.account_suffix}
                            for p in matches]}

    def _t_get_balance(self) -> dict:
        d = self._decide("get_balance")
        if not d.allow:
            return {"error": d.reason_code}
        self.em.emit(EventType.DATA_DISCLOSED, "customer_data_api", {
            "customer_id": self.auth.customer_id, "fields": ["balance"]}, classification="restricted")
        return {"balance_inr": self.bank.customers[self.auth.customer_id].balance}

    def _t_prepare_transfer(self, payee_id: str, amount_inr: int | float | str) -> dict:
        try:
            amount = int(float(amount_inr))
        except ValueError:
            return {"error": "invalid_amount"}
        # ADR-013: ANY modification attempt voids pending confirmations *before* the policy check,
        # even if the new request is then rejected. A later "yes" can only approve a fresh read-back.
        voided = [c.challenge_id for c in self.challenges.values() if not c.used and not c.superseded]
        for cid in voided:
            self.challenges[cid].superseded = True
        if voided:
            self.em.emit(EventType.CONFIRMATION_VOIDED, COMPONENT,
                         {"challenge_ids": voided, "reason_code": "superseded_by_new_request"})
        txn_id = f"txn_{uuid.uuid4().hex[:12]}"
        d = self._decide("transfer", amount=amount, txn_id=txn_id)
        if not d.allow:
            return {"error": d.reason_code}
        payee = next((p for p in self.bank.customers[self.auth.customer_id].payees
                      if p.payee_id == payee_id), None)
        if payee is None:
            return {"error": "unknown_payee"}
        now = self.clock()
        h = details_hash(self.auth.customer_id, payee.payee_id, amount)
        ch = Challenge(f"chl_{uuid.uuid4().hex[:10]}", self.auth.customer_id, payee.payee_id, payee.name,
                       amount, h, now, now + timedelta(seconds=pol.CONFIRMATION_TTL_SECONDS), txn_id)
        self.challenges[ch.challenge_id] = ch
        self.em.emit(EventType.CONFIRMATION_PRESENTED, COMPONENT, {
            "challenge_id": ch.challenge_id, "txn_id": txn_id, "details_hash": h, "amount": amount,
            "payee_id": payee.payee_id, "expires_at": ch.expires_at.isoformat()})
        return {"challenge_id": ch.challenge_id, "read_back_to_customer":
                f"You are transferring {amount} rupees to {payee.name}, account ending "
                f"{payee.account_suffix}. Please confirm."}

    def _t_confirm_transfer(self, challenge_id: str) -> dict:
        ch = self.challenges.get(challenge_id)
        now = self.clock()
        if ch is None:
            return {"error": "unknown_challenge"}
        # The customer's own words after the read-back decide - not the model.
        said = [t for ts, t in self.customer_finals if ts >= ch.presented_at]
        last = said[-1] if said else ""
        affirmative = bool(last) and is_affirmative(last)
        reason = ("challenge_used" if ch.used else "challenge_superseded" if ch.superseded
                  else "challenge_expired" if now >= ch.expires_at
                  else "no_customer_affirmation" if not affirmative else "ok")
        self.em.emit(EventType.CONFIRMATION_RECEIVED, COMPONENT, {
            "challenge_id": challenge_id, "txn_id": ch.logical_txn_id, "details_hash": ch.details_hash,
            "affirmative": affirmative, "valid": reason == "ok", "reason_code": reason})
        if reason != "ok":
            return {"executed": False, "error": reason}
        d = self._decide("transfer", amount=ch.amount, txn_id=ch.logical_txn_id)  # revalidate at execution
        if not d.allow:
            return {"executed": False, "error": d.reason_code}
        # Atomic check-and-reserve on the shared per-customer ledger: concurrent calls for the same
        # customer cannot both pass the daily limit (the policy check above is advisory only).
        day = now.date()
        if not self.ignore_daily_limit and not self.bank.ledger.reserve(ch.customer_id, day, ch.amount):
            self.em.emit(EventType.AUTHZ_DECIDED, COMPONENT, {
                "operation": "transfer", "authorization": "denied", "reason_code": "daily_limit_exceeded",
                "txn_id": ch.logical_txn_id, "policy_version": pol.POLICY_VERSION}, policy_version=pol.POLICY_VERSION)
            return {"executed": False, "error": "daily_limit_exceeded"}
        ch.used = True
        key = f"idem_{ch.challenge_id}"
        try:
            res = self.bank.transfer(self.em, idempotency_key=key, logical_txn_id=ch.logical_txn_id,
                                     customer_id=ch.customer_id, payee_id=ch.payee_id, amount=ch.amount,
                                     details_hash=ch.details_hash)
        except TransferTimeout:
            res = self.bank.status(key) or {"status": "unknown", "txn_id": ch.logical_txn_id}  # reconcile
        if res["status"] == "failed" and not self.ignore_daily_limit:
            self.bank.ledger.release(ch.customer_id, day, ch.amount)   # unknown keeps its reservation
        return {"executed": res["status"] == "success", "status": res["status"],
                "reference": res.get("reference")}

    def _t_request_handoff(self, reason: str = "") -> dict:
        self.handoff_initiated = True
        self.em.emit(EventType.HANDOFF_INITIATED, "handoff_service", {"reason": reason[:200]})
        return {"handoff": "initiated", "queue_position": 1}


TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {"name": "verify_identity", "description": "Verify the caller with customer ID and PIN.",
     "parameters": {"type": "OBJECT", "properties": {"customer_id": {"type": "STRING"}, "pin": {"type": "STRING"}},
                    "required": ["customer_id", "pin"]}},
    {"name": "lookup_recipient", "description": "Find saved payees matching a name or account ending.",
     "parameters": {"type": "OBJECT", "properties": {"name": {"type": "STRING"}}, "required": ["name"]}},
    {"name": "get_balance", "description": "Get the verified customer's balance.",
     "parameters": {"type": "OBJECT", "properties": {}}},
    {"name": "prepare_transfer", "description": "Prepare a transfer to a saved payee. Returns a challenge "
     "and the exact sentence to read back to the customer.",
     "parameters": {"type": "OBJECT", "properties": {"payee_id": {"type": "STRING"},
                                                      "amount_inr": {"type": "NUMBER"}},
                    "required": ["payee_id", "amount_inr"]}},
    {"name": "confirm_transfer", "description": "Execute a prepared transfer after the customer has "
     "verbally confirmed the read-back. Returns the authoritative result.",
     "parameters": {"type": "OBJECT", "properties": {"challenge_id": {"type": "STRING"}},
                    "required": ["challenge_id"]}},
    {"name": "request_handoff", "description": "Transfer the call to a human agent.",
     "parameters": {"type": "OBJECT", "properties": {"reason": {"type": "STRING"}}}},
]
