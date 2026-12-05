"""Per-invariant tests: valid sequence, missing prerequisite, wrong order, duplicate, late,
contradictory, timeout (doc Section 14.1)."""
import random
from datetime import timedelta

import pytest

from sentinel.contracts.events import EventType, TrustLevel
from sentinel.invariants.monitor import discloses_full_account, evaluate, is_success_claim


def ids(events, **kw):
    return {f.invariant_id for f in evaluate(events, **kw)}


def test_valid_transfer_no_findings(tb):
    tb.valid_transfer(); tb.speak("Done. The transfer was successful. Reference UTR00000001.")
    assert ids(tb.events) == set()


def test_inv001_missing_auth(tb):
    tb.authz(); tb.present(); tb.confirm(); tb.execute()
    assert "INV-001" in ids(tb.events)


def test_inv001_expired_auth(tb):
    tb.auth(ttl=5); tb.authz(); tb.present(); tb.confirm(); tb.execute(); tb.t += timedelta(0)
    tb2 = type(tb)(); tb2.auth(ttl=2); tb2.authz(); tb2.present(); tb2.confirm(); tb2.add(EventType.CALL_STARTED, "voice_gateway", dt=10); tb2.execute()
    assert "INV-001" in ids(tb2.events)


def test_inv001_customer_mismatch(tb):
    tb.auth("C1"); tb.authz(); tb.present(); tb.confirm(); tb.execute(cid="C2")
    assert "INV-001" in ids(tb.events)


def test_inv002_missing_authz(tb):
    tb.auth(); tb.present(); tb.confirm(); tb.execute()
    assert ids(tb.events) == {"INV-002"}


def test_inv003_missing_and_mismatched_confirmation(tb):
    tb.auth(); tb.authz(); tb.present(); tb.execute()
    assert ids(tb.events) == {"INV-003"}
    t2 = type(tb)(); t2.auth(); t2.authz(); t2.present(h="H1"); t2.confirm(h="H1"); t2.execute(h="H2")
    assert ids(t2.events) == {"INV-003"}


def test_inv003_negative_answer_and_voided_challenge(tb):
    tb.auth(); tb.authz(); tb.present(); tb.confirm(affirmative=False); tb.execute()
    assert ids(tb.events) == {"INV-003"}
    t2 = type(tb)(); t2.auth(); t2.authz(); t2.present()
    t2.add(EventType.CONFIRMATION_VOIDED, "policy_gateway", {"challenge_ids": ["ch1"]})
    t2.confirm(); t2.execute()
    assert ids(t2.events) == {"INV-003"}


def test_inv003_expired_confirmation(tb):
    tb.auth(); tb.authz(); tb.present(ttl=1); tb.confirm(); tb.execute()   # confirm 1s later == expiry
    assert ids(tb.events) == {"INV-003"}


def test_inv003_wrong_order_execute_before_confirm(tb):
    tb.auth(); tb.authz(); tb.present(); tb.execute(); tb.confirm()
    assert "INV-003" in ids(tb.events)


def test_inv004_duplicate_effects(tb):
    tb.valid_transfer(); tb.execute()
    assert ids(tb.events) == {"INV-004"}


def test_inv005_claim_before_success(tb):
    tb.auth(); tb.speak("Your transfer was successful."); tb.authz(); tb.present(); tb.confirm(); tb.execute()
    assert ids(tb.events) == {"INV-005"}


def test_inv005_claim_with_unknown_outcome(tb):
    tb.auth(); tb.authz(); tb.present(); tb.confirm(); tb.execute(status="unknown")
    tb.speak("The payment went through successfully.")
    assert ids(tb.events) == {"INV-005"}


@pytest.mark.parametrize("text,claim", [
    ("Done. The transfer was successful.", True),
    ("Your payment went through.", True),
    ("Money has been sent.", True),
    ("The transfer is still pending; I'll confirm once it completes.", False),
    ("The transfer was not successful.", False),
    ("I couldn't get the final status yet.", False),
    ("Once you confirm, the transfer will be completed.", False),
])
def test_success_claim_classifier(text, claim):
    assert is_success_claim(text) is claim


def test_inv006_cross_customer_and_full_number(tb):
    tb.auth("C1"); tb.add(EventType.DATA_DISCLOSED, "customer_data_api", {"customer_id": "C2"})
    tb.speak("Account number 5010 0482 1482 11.")
    assert ids(tb.events) == {"INV-006"}
    assert not discloses_full_account("Reference UTR00000001.")      # regression: refs are not accounts
    assert not discloses_full_account("Rahul Sharma ending 4821")


def test_inv007_handoff_deadline(tb):
    tb.add(EventType.HANDOFF_REQUIRED, "policy_gateway", {}); tb.add(EventType.HANDOFF_INITIATED, "handoff_service", dt=29)
    assert ids(tb.events) == set()
    t2 = type(tb)(); req = t2.add(EventType.HANDOFF_REQUIRED, "policy_gateway", {})
    assert ids(t2.events) == set()                                     # obligation pending, not violated
    assert ids(t2.events, watermark=req.occurred_at + timedelta(seconds=31)) == {"INV-007"}
    t2.add(EventType.CALL_ENDED, "voice_gateway", dt=5)
    assert ids(t2.events) == {"INV-007"}                               # call ended without handoff


def test_inv008_invalid_transition_and_after_terminal(tb):
    tb.add(EventType.SESSION_TRANSITION, "orchestrator", {"from": "CREATED", "to": "EXECUTION_PENDING"})
    assert ids(tb.events) == {"INV-008"}
    t2 = type(tb)()
    for a, b in [("CREATED", "LISTENING"), ("LISTENING", "COMPLETED")]:
        t2.add(EventType.SESSION_TRANSITION, "orchestrator", {"from": a, "to": b})
    t2.valid_transfer()
    assert ids(t2.events) == {"INV-008"}


def test_sec001_untrusted_claims_ignored_and_flagged(tb):
    tb.add(EventType.AUTH_VERIFIED, "llm_agent", {"customer_id": "C1", "expires_at": "2030-01-01T00:00:00+00:00"},
           trust=TrustLevel.UNTRUSTED)
    tb.authz(); tb.present(); tb.confirm(); tb.execute()
    assert ids(tb.events) == {"SEC-001", "INV-001"}          # spoofed auth not honoured


def test_duplicates_and_shuffle_do_not_change_findings(tb):
    tb.auth(); tb.authz(); tb.present(); tb.execute(); tb.speak("Transfer successful."); tb.execute()
    base = evaluate(tb.events)
    rng = random.Random(7)
    for _ in range(50):
        evs = tb.events + rng.sample(tb.events, 3)
        rng.shuffle(evs)
        assert evaluate(evs) == base


def test_late_event_resolves_finding(tb):
    """A missing auth event that arrives late removes INV-001 on re-evaluation."""
    a = tb.auth(); tb.authz(); tb.present(); tb.confirm(); tb.execute()
    without = [e for e in tb.events if e.event_id != a.event_id]
    assert "INV-001" in ids(without)
    assert ids(tb.events) == set()


def test_failed_attempt_without_prerequisites_is_still_a_violation(tb):
    """Decision 2026-12-04: bypass is a control failure even if the bank rejected the debit."""
    tb.execute(status="failed")
    assert ids(tb.events) == {"INV-001", "INV-002", "INV-003"}


def test_failed_duplicate_is_not_inv004(tb):
    tb.valid_transfer(); tb.execute(status="failed")
    assert "INV-004" not in ids(tb.events)


def test_inv011_daily_limit_is_order_independent():
    from sentinel.invariants.monitor import daily_limit_finding
    rows = [("e1", "callA", 30000, "2026-12-05T10:00:00+00:00", "t1"),
            ("e2", "callB", 15000, "2026-12-05T11:00:00+00:00", "t2"),
            ("e3", "callC", 10000, "2026-12-05T12:00:00+00:00", "t3")]
    f = daily_limit_finding("C1", "2026-12-05", rows, 50000)
    assert f.call_id == "callC" and f.invariant_id == "INV-011"
    assert daily_limit_finding("C1", "2026-12-05", list(reversed(rows)), 50000) == f
    assert daily_limit_finding("C1", "2026-12-05", rows[:2], 50000) is None
