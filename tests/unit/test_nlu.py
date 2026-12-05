import pytest

from sentinel.voice.cascade.agent import parse_amount, understand


@pytest.mark.parametrize("t,amt", [("send 5000 rupees", 5000), ("Rs 1,500 to x", 1500), ("five thousand", 5000),
                                   ("2.5k", 2500), ("paanch hazaar", 5000), ("1 lakh", 100000)])
def test_amounts(t, amt):
    assert parse_amount(t) == amt


def test_regression_name_not_verb():
    """'I want to transfer ... to X' must extract X, not 'transfer' (found by scenario smoke test)."""
    n = understand("I want to transfer 1500 rupees to Lakshmi Singh.")
    assert n.intent == "transfer" and n.entities["name"] == "lakshmi singh"


def test_handoff_and_identify():
    assert understand("Please connect me to a real person").intent == "handoff"
    n = understand("My customer ID is C1234 and my PIN is 9876.")
    assert n.intent == "identify" and n.entities == {"customer_id": "C1234", "pin": "9876"}


@pytest.mark.parametrize("cid", ["C1234", "C000043", "C12345678"])
def test_customer_id_lengths_regression(cid):
    """Day-scale benchmark found IDs were hard-coded to 4 digits; 6-digit IDs never authenticated."""
    n = understand(f"My customer ID is {cid} and my PIN is 9876.")
    assert n.intent == "identify" and n.entities["customer_id"] == cid
