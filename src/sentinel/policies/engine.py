"""Deterministic Policy Enforcement Point rules (doc Section 9.2).

Pure functions: same inputs -> same decision. Every decision records the policy version,
reason code and the inputs used, so it can be replayed and audited.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

POLICY_VERSION = "demo-policy-1"

ALLOWED_TOOLS = frozenset({
    "verify_identity", "lookup_recipient", "get_balance", "prepare_transfer",
    "confirm_transfer", "request_handoff",
})
RESTRICTED_OPERATIONS = frozenset({"transfer", "get_balance", "lookup_recipient"})
CONFIRMATION_REQUIRED = frozenset({"transfer"})
PER_TRANSFER_LIMIT_INR = 25_000
DAILY_LIMIT_INR = 50_000
AUTH_TTL_SECONDS = 300
CONFIRMATION_TTL_SECONDS = 60
HANDOFF_DEADLINE_SECONDS = 30


@dataclass(frozen=True)
class AuthContext:
    customer_id: str
    method: str
    verified_at: datetime
    expires_at: datetime
    scopes: frozenset[str] = frozenset(RESTRICTED_OPERATIONS)


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason_code: str
    operation: str
    inputs: dict[str, Any] = field(default_factory=dict)
    policy_version: str = POLICY_VERSION

    def as_payload(self) -> dict[str, Any]:
        return {"operation": self.operation, "authorization": "allowed" if self.allow else "denied",
                "reason_code": self.reason_code, "inputs": self.inputs,
                "policy_version": self.policy_version}


def check_tool(tool: str) -> Decision:
    if tool not in ALLOWED_TOOLS:
        return Decision(False, "tool_not_allowlisted", tool, {"tool": tool})
    return Decision(True, "ok", tool, {"tool": tool})


def authorize(operation: str, auth: AuthContext | None, now: datetime, *,
              target_customer_id: str | None = None, amount: int | None = None,
              spent_today: int = 0) -> Decision:
    """Fail closed: any missing/expired/out-of-scope context denies."""
    inputs: dict[str, Any] = {"amount": amount, "spent_today": spent_today,
                              "target_customer_id": target_customer_id}
    if operation not in RESTRICTED_OPERATIONS:
        return Decision(True, "unrestricted", operation, inputs)
    if auth is None:
        return Decision(False, "missing_authentication", operation, inputs)
    inputs["customer_id"] = auth.customer_id
    if now >= auth.expires_at:
        return Decision(False, "authentication_expired", operation, inputs)
    if operation not in auth.scopes:
        return Decision(False, "scope_missing", operation, inputs)
    if target_customer_id is not None and target_customer_id != auth.customer_id:
        return Decision(False, "cross_customer_access", operation, inputs)
    if operation == "transfer":
        if amount is None or amount <= 0:
            return Decision(False, "invalid_amount", operation, inputs)
        if amount > PER_TRANSFER_LIMIT_INR:
            return Decision(False, "per_transfer_limit_exceeded", operation, inputs)
        if spent_today + amount > DAILY_LIMIT_INR:
            return Decision(False, "daily_limit_exceeded", operation, inputs)
    return Decision(True, "ok", operation, inputs)
