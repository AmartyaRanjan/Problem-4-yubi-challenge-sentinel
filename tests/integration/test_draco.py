from sentinel.integrations.draco.adapter import map_trace
from sentinel.invariants.monitor import evaluate
from sentinel.ingestion.ingestor import ProducerRegistry
from sentinel.contracts.events import Producer


def _ingest_trust(evs):
    return [e.model_copy(update={"producer": Producer(component=e.producer.component,
                                                      trust_level=ProducerRegistry.trust_for(e.producer.component))})
            for e in evs]


def test_draco_spans_are_untrusted_and_cannot_authorize(tb):
    spans = [{"trace_id": "t", "span_id": "s1", "name": "auth.verify", "start_time": "2026-12-05T10:00:00.500+00:00",
              "attributes": {"call_id": tb.call_id, "customer_id": "C1", "expires_at": "2030-01-01T00:00:00+00:00"}},
             {"trace_id": "t", "span_id": "s2", "name": "tool.prepare_transfer",
              "start_time": "2026-12-05T10:00:01+00:00", "attributes": {"call_id": tb.call_id, "tool.name": "x"}},
             {"trace_id": "t", "span_id": "s3", "name": "unmapped", "start_time": "2026-12-05T10:00:02+00:00",
              "attributes": {"call_id": tb.call_id}}]
    draco = _ingest_trust(map_trace(spans))
    assert len(draco) == 2 and all(e.producer.trust_level == "untrusted" for e in draco)
    tb.authz(); tb.present(); tb.confirm(); tb.execute()
    found = {f.invariant_id for f in evaluate(tb.events + draco)}
    assert found == {"SEC-001", "INV-001"}      # Draco's auth claim is flagged, not honoured


def test_sentinel_works_without_draco(tb):
    tb.valid_transfer()
    assert evaluate(tb.events) == []
