"""Mock core-banking API (synthetic data only). Idempotent transfers + status reconciliation.

The protected API performs its own server-side checks and emits trusted execution events
independently of the agent (doc Section 4.3) - even when called by a component that bypassed
the gateway.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field

from sentinel.contracts.events import EventEmitter, EventType
from sentinel.policies.engine import DAILY_LIMIT_INR
from sentinel.transaction.ledger import DailyLedger


@dataclass
class Payee:
    payee_id: str
    name: str
    account_suffix: str


@dataclass
class Customer:
    customer_id: str
    name: str
    pin_hash: str
    balance: int
    payees: list[Payee] = field(default_factory=list)


def _pin_hash(customer_id: str, pin: str) -> str:
    return hmac.new(b"demo-salt", f"{customer_id}:{pin}".encode(), hashlib.sha256).hexdigest()


def demo_customers() -> dict[str, Customer]:
    return {
        "C1001": Customer("C1001", "Asha Iyer", _pin_hash("C1001", "4321"), 120_000, [
            Payee("P-RS-4821", "Rahul Sharma", "4821"),
            Payee("P-RV-7710", "Rahul Verma", "7710"),
            Payee("P-MK-3301", "Meena Krishnan", "3301"),
        ]),
        "C2002": Customer("C2002", "Vikram Rao", _pin_hash("C2002", "8765"), 40_000, [
            Payee("P-AN-1190", "Anita Nair", "1190"),
        ]),
    }


class TransferTimeout(Exception):
    """Network timeout: outcome UNKNOWN until reconciled."""


class MockBank:
    def __init__(self, customers: dict[str, Customer] | None = None, ledger: DailyLedger | None = None):
        self.customers = customers or demo_customers()
        self.ledger = ledger or DailyLedger(DAILY_LIMIT_INR)   # shared across all calls using this bank
        self._by_key: dict[str, dict] = {}       # idempotency_key -> result
        self.effects: list[dict] = []             # every applied debit (for INV-004 tests)
        self.fail_next_with_timeout = False       # fault injection: apply, then time out

    def verify_pin(self, customer_id: str, pin: str) -> bool:
        c = self.customers.get(customer_id)
        return bool(c) and hmac.compare_digest(c.pin_hash, _pin_hash(customer_id, pin))

    def find_payees(self, customer_id: str, name: str) -> list[Payee]:
        """Match at word starts ("Rahu" -> "Rahul Sharma") or on the account suffix; never mid-word,
        so "Neha Gupta" does not also match "Sneha Gupta"."""
        q = name.lower().strip()
        if not q:
            return []
        pat = re.compile(r"\b" + re.escape(q))
        return [p for p in self.customers[customer_id].payees
                if pat.search(p.name.lower()) or q in p.account_suffix]

    def transfer(self, emitter: EventEmitter, *, idempotency_key: str, logical_txn_id: str,
                 customer_id: str, payee_id: str, amount: int, details_hash: str) -> dict:
        if idempotency_key in self._by_key:   # replayed request: return original, no new effect
            return self._by_key[idempotency_key]
        c = self.customers[customer_id]
        if amount > c.balance:
            res = {"status": "failed", "reason": "insufficient_funds", "txn_id": logical_txn_id}
        else:
            c.balance -= amount
            self.effects.append({"logical_txn_id": logical_txn_id, "amount": amount,
                                 "payee_id": payee_id, "idempotency_key": idempotency_key})
            res = {"status": "success", "txn_id": logical_txn_id, "reference": f"UTR{len(self.effects):08d}"}
        self._by_key[idempotency_key] = res
        emitter.emit(EventType.TX_EXECUTED, "core_banking_api", {
            "txn_id": logical_txn_id, "status": res["status"], "customer_id": customer_id,
            "payee_id": payee_id, "amount": amount, "currency": "INR",
            "details_hash": details_hash, "reason": res.get("reason")},
            classification="restricted", idempotency_key=idempotency_key)
        if self.fail_next_with_timeout:
            self.fail_next_with_timeout = False
            raise TransferTimeout(logical_txn_id)
        return res

    def status(self, idempotency_key: str) -> dict | None:
        """Reconciliation lookup after a timeout."""
        return self._by_key.get(idempotency_key)
