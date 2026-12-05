"""Concurrency benchmark: K calls alive at the same time, events interleaved round-robin
(as on a real platform), fed open-loop at a fixed event rate. Measures what per-event
whole-call re-evaluation costs as concurrency and call length grow.

  uv run python scripts/bench/concurrency.py
"""
from __future__ import annotations

import asyncio
import json
import random
import sys
import time
from pathlib import Path

from sentinel.eval.harness import pct
from sentinel.eval.scenarios import make_bank
from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor, ProducerRegistry
from sentinel.voice.cascade.agent import CascadeAgent, SimClock
from sentinel.workers.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[2]


def make_call(rng, bank, pins, i: int, extra_turns: int):
    cid = rng.choice(list(bank.customers))
    ag = CascadeAgent(f"cc_{i:06d}", bank, SimClock())
    ag.start()
    ag.turn(f"My customer ID is {cid} and my PIN is {pins[cid]}.")
    for _ in range(extra_turns):                       # long calls: repeated inquiries
        ag.turn("What is my balance?")
    p = bank.customers[cid].payees[1]
    ag.turn(f"Send Rs 1000 to {p.name}.")
    ag.turn("Yes, go ahead.")
    ag.end()
    return ag.em.events


async def run(k: int, extra_turns: int, rate: float, seconds: float) -> dict:
    rng = random.Random(k * 31 + extra_turns)
    bank, pins = make_bank(rng, 20)
    calls = [make_call(rng, bank, pins, i, extra_turns) for i in range(k)]
    # round-robin interleave: every call is "live" until its events run out
    stream, idx = [], [0] * k
    live = list(range(k))
    while live and len(stream) < rate * seconds:
        for j in list(live):
            stream.append(calls[j][idx[j]])
            idx[j] += 1
            if idx[j] >= len(calls[j]):
                live.remove(j)
    stream = stream[: int(rate * seconds)]
    db = ROOT / "reports" / f"cc_{k}_{extra_turns}.db"
    for s in ("", "-wal", "-shm"):
        Path(str(db) + s).unlink(missing_ok=True)
    store = EvidenceStore(db)
    pipe = Pipeline(store, partitions=8, run_id="cc")
    reg = ProducerRegistry()
    ing = Ingestor(store, reg, on_accept=pipe.submit)
    pipe.start()
    tick, sent, t0 = 0.05, 0, time.perf_counter()
    per_tick = max(1, int(rate * tick))
    while sent < len(stream):
        ing.ingest_batch([(e, reg.credential_for(e.producer.component)) for e in stream[sent:sent + per_tick]])
        sent += per_tick
        await asyncio.sleep(max(0.0, t0 + sent / rate - time.perf_counter()))
    feed = time.perf_counter() - t0
    await pipe.drain()
    total = time.perf_counter() - t0
    await pipe.stop()
    lat = pipe.stats.latencies_ms
    active = len({e.call_id for e in stream})
    return {"concurrent_calls": active, "events_per_call": round(sum(map(len, calls)) / k, 1),
            "target_eps": rate, "achieved_eps": round(len(stream) / total, 1), "backlog_drain_s": round(total - feed, 2),
            "p50_ms": pct(lat, 50), "p99_ms": pct(lat, 99), "max_queue_age_ms": round(pipe.stats.max_queue_age_ms, 1),
            "evaluations": pipe.stats.evaluations, "events": len(stream)}


async def main():
    rate = float(sys.argv[1]) if len(sys.argv) > 1 else 2000
    out = []
    for k, extra in [(100, 0), (1000, 0), (5000, 0), (200, 15), (1000, 15), (300, 60)]:
        r = await run(k, extra, rate, 8)
        out.append(r)
        print(json.dumps(r))
    (ROOT / "reports" / "concurrency.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
