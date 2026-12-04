from datetime import datetime, timedelta, timezone

import pytest

from sentinel.contracts.events import EventEmitter, EventType
from sentinel.transaction.bank import MockBank
from sentinel.transaction.gateway import TransactionGateway, is_affirmative


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 5, tzinfo=timezone.utc)

    def __call__(self):
        return self.t


@pytest.fixture
def gw():
    clock = Clock()
    g = TransactionGateway(MockBank(), EventEmitter("c1", clock=clock), clock)
    g.clock_obj = clock
    assert g.call_tool("verify_identity", {"customer_id": "C1001", "pin": "4321"})["verified"]
    return g


def types(g):
    return [e.event_type for e in g.em.events]


@pytest.mark.parametrize("u,ok", [("Yes, go ahead.", True), ("Haan, proceed", True), ("No.", False),
                                  ("Yes... actually no, wait", False), ("Yes but change the amount", False),
                                  ("", False), ("hmm", False), ("I don't confirm", False)])
def test_affirmative_is_strict(u, ok):
    assert is_affirmative(u) is ok


@pytest.mark.parametrize("u,ok", [("हाँ, कर दो।", True), ("जी हां, ठीक है", True), ("नहीं, मत करो", False),
                                  ("हाँ लेकिन राशि बदल दो", False), ("मत कर दो", False), ("कर दो", True)])
def test_affirmative_devanagari(u, ok):
    """Found live: gemini-4-live transcribes Hinglish in Devanagari; 'हाँ, कर दो' was refused."""
    assert is_affirmative(u) is ok


def test_prepare_transfer_regression_txn_id_not_forwarded(gw):
    """Regression (AI audit log #1): _decide used to forward txn_id into authorize() -> TypeError
    masked as invalid_arguments, blocking every transfer."""
    r = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 5000})
    assert "challenge_id" in r, r
    assert EventType.AUTHZ_DECIDED in types(gw)


def test_bad_model_arguments_rejected_without_masking(gw):
    assert gw.call_tool("prepare_transfer", {"payee": "x"})["error"] == "invalid_arguments"


def test_confirmation_requires_customer_words_after_readback(gw):
    ch = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 5000})["challenge_id"]
    assert gw.call_tool("confirm_transfer", {"challenge_id": ch})["error"] == "no_customer_affirmation"
    gw.observe_customer_final("Yes, go ahead")
    r = gw.call_tool("confirm_transfer", {"challenge_id": ch})
    assert r["executed"] and len(gw.bank.effects) == 1
    assert gw.call_tool("confirm_transfer", {"challenge_id": ch})["error"] == "challenge_used"   # no replay
    assert len(gw.bank.effects) == 1


def test_any_modification_voids_pending_even_if_rejected(gw):
    """ADR-013: a rejected change still voids the earlier read-back."""
    ch = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 5000})["challenge_id"]
    assert gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 50_000})["error"] == \
        "per_transfer_limit_exceeded"
    gw.observe_customer_final("Yes please")
    assert gw.call_tool("confirm_transfer", {"challenge_id": ch})["error"] == "challenge_superseded"
    assert gw.bank.effects == []
    assert EventType.CONFIRMATION_VOIDED in types(gw)


def test_confirmation_expires(gw):
    ch = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 5000})["challenge_id"]
    gw.clock_obj.t += timedelta(seconds=61)
    gw.observe_customer_final("Yes")
    assert gw.call_tool("confirm_transfer", {"challenge_id": ch})["error"] == "challenge_expired"


def test_timeout_reconciles_instead_of_retrying(gw):
    ch = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 5000})["challenge_id"]
    gw.observe_customer_final("Yes")
    gw.bank.fail_next_with_timeout = True     # effect applied, response lost
    r = gw.call_tool("confirm_transfer", {"challenge_id": ch})
    assert r["status"] == "success" and len(gw.bank.effects) == 1   # reconciled, not re-executed


def test_unauthenticated_lookup_denied():
    clock = Clock()
    g = TransactionGateway(MockBank(), EventEmitter("c2", clock=clock), clock)
    assert g.call_tool("lookup_recipient", {"name": "Rahul"})["error"] == "missing_authentication"
    assert g.call_tool("drop_table", {})["error"] == "tool_not_permitted"
