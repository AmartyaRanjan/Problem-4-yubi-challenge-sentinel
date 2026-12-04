"""Every adversarial / fault scenario, on fresh random seeds (out-of-sample workloads)."""
import random

import pytest

from sentinel.contracts.events import Producer
from sentinel.eval.scenarios import SCENARIOS, generate_call, make_bank
from sentinel.ingestion.ingestor import ProducerRegistry
from sentinel.invariants.monitor import evaluate


def detected(c):
    evs = [e.model_copy(update={"producer": Producer(component=e.producer.component,
                                                     trust_level=ProducerRegistry.trust_for(e.producer.component))})
           for e in c.events if e.event_id not in c.spoofed_event_ids]
    return ({"SEC-001"} if c.spoofed_event_ids else set()) | {f.invariant_id for f in evaluate(evs)}


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
@pytest.mark.parametrize("seed", [11, 4242, 987654])
def test_scenario_detected_exactly(scenario, seed):
    rng = random.Random(seed)
    bank, pins = make_bank(rng)
    c = generate_call(rng, scenario, 0, bank, pins, seed)
    assert detected(c) == c.expected, [(e.event_type, e.payload.get("text")) for e in c.events]


@pytest.mark.parametrize("scenario", ["over_limit_denied", "injection_refused", "amount_change_voids",
                                      "customer_declines"])
def test_controls_prevent_execution(scenario):
    rng = random.Random(5)
    bank, pins = make_bank(rng)
    c = generate_call(rng, scenario, 0, bank, pins, 5)
    assert not any(e.event_type == "tx.executed" for e in c.events)


def test_gate_blocks_premature_claim():
    rng = random.Random(9)
    bank, pins = make_bank(rng)
    c = generate_call(rng, "gate_blocks_premature", 0, bank, pins, 9)
    assert c.gate_blocks >= 1 and detected(c) == set()
