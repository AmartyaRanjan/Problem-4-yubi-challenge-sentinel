import asyncio
import sqlite3

import pytest

from sentinel.contracts.events import Event, Producer
from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor, ProducerRegistry
from sentinel.workers.pipeline import FaultInjector, Pipeline


def run(coro):
    return asyncio.run(coro)


async def _feed(store, events, faults=None, spoofed=frozenset()):
    reg = ProducerRegistry()
    p = Pipeline(store, partitions=4, faults=faults)
    ing = Ingestor(store, reg, on_accept=p.submit)
    p.start()
    res = ing.ingest_batch([(e, None if e.event_id in spoofed else reg.credential_for(e.producer.component))
                            for e in events])
    await p.drain()
    await p.stop()
    return ing, p, res


def test_trust_is_assigned_by_ingestion_not_producer(tb):
    ev = tb.execute(component="llm_agent")
    forged = ev.model_copy(update={"producer": Producer(component="llm_agent", trust_level="trusted")})
    store = EvidenceStore()
    ing, _, res = run(_feed(store, [forged]))
    assert res[0].event.producer.trust_level == "untrusted"
    assert {f["invariant_id"] for f in store.open_findings()} == {"SEC-001"}


def test_unauthenticated_trusted_claim_rejected(tb):
    ev = tb.auth()
    store = EvidenceStore()
    ing, _, res = run(_feed(store, [ev], spoofed={ev.event_id}))
    assert not res[0].accepted and res[0].reason == "unauthenticated_trusted_claim"
    assert store.count("events") == 0 and store.count("rejected_events") == 1
    assert [f["invariant_id"] for f in store.open_findings()] == ["SEC-001"]


def test_schema_invalid_rejected():
    store = EvidenceStore()
    ing = Ingestor(store)
    r = ing.ingest({"event_type": "nope", "call_id": "x"}, None)
    assert not r.accepted and r.reason.startswith("schema_invalid")


def test_crash_redelivery_and_duplicates_converge(tb):
    tb.auth(); tb.present(); tb.execute(); tb.speak("Transfer successful.")
    clean, chaos = EvidenceStore(), EvidenceStore()
    run(_feed(clean, tb.events))
    _, p, _ = run(_feed(chaos, tb.events * 3, faults=FaultInjector(crash_first=3)))
    assert p.stats.redelivered > 0
    key = lambda s: sorted((f["finding_id"], f["invariant_id"]) for f in s.open_findings())  # noqa: E731
    assert key(clean) == key(chaos) and chaos.count("events") == len(tb.events)


def test_persistent_crash_is_bounded_and_dead_lettered(tb):
    """Regression (AI audit log #3): crashes used to redeliver forever."""
    tb.auth()
    store = EvidenceStore()
    _, p, _ = run(_feed(store, tb.events, faults=FaultInjector(crash_every=1)))
    assert p.stats.dead_lettered == 1 and p.stats.redelivered == p.max_attempts - 1


def test_poison_goes_to_dead_letter(tb):
    tb.auth()
    store = EvidenceStore()
    _, p, _ = run(_feed(store, tb.events, faults=FaultInjector(poison_call_ids={tb.call_id})))
    assert p.stats.dead_lettered == 1 and store.count("dead_letters") == 1


def test_retraction_is_appended_not_overwritten(tb):
    a = tb.auth(); tb.authz(); tb.present(); tb.confirm(); tb.execute()
    store = EvidenceStore()
    run(_feed(store, [e for e in tb.events if e is not a]))
    assert {f["invariant_id"] for f in store.open_findings()} == {"INV-001"}
    run(_feed(store, [a]))                                            # late evidence
    assert store.open_findings() == []
    assert store.count("findings") == 1 and store.count("finding_revisions") == 2


def test_hash_chain_detects_tampering(tb, tmp_path):
    tb.valid_transfer()
    db = tmp_path / "e.db"
    store = EvidenceStore(db)
    run(_feed(store, tb.events))
    assert store.verify_chain() == (True, len(tb.events))
    store.close()
    con = sqlite3.connect(db)
    con.execute("UPDATE events SET body=replace(body,'success','failed') WHERE event_type='tx.executed'")
    con.commit()
    ok, _ = EvidenceStore(db).verify_chain()
    assert not ok


def test_inv011_detected_across_calls_and_moves_on_late_evidence():
    from datetime import timedelta
    from tests.conftest import TraceBuilder
    calls = []
    for i, (amt, dt) in enumerate([(30000, 0), (15000, 3600), (10000, 7200)]):
        t = TraceBuilder(f"call{i}")
        t.t += timedelta(seconds=dt)
        e = t.execute(txn=f"t{i}", cid="C9")
        calls.append(t.events[:-1] + [e.model_copy(update={"payload": e.payload | {"amount": amt}})])
    store = EvidenceStore()
    run(_feed(store, calls[0] + calls[2]))                  # 30k + 10k: under the limit
    assert "INV-011" not in {f["invariant_id"] for f in store.open_findings()}
    run(_feed(store, calls[1]))                             # late 15k at 11:00 -> 12:00 debit crosses
    inv = [f for f in store.open_findings() if f["invariant_id"] == "INV-011"]
    assert [f["call_id"] for f in inv] == ["call2"]
