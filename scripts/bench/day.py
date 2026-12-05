"""Full-day scale proof: 100,000 calls through ingestion -> pipeline -> evidence store, with
realistic overlap, then every call's findings are scored against its labels.

  uv run python scripts/bench/day.py [--calls 100000] [--peak 10] [--fault-rate 0.05]

* Arrivals: a daily curve with a peak hour at `--peak` calls/s (36% of the day's calls at 10/s).
* Each call's events are *delivered* over a lognormal ~3 min duration, so ~peak x 180 calls are live
  at once. Event timestamps keep their meaning (deadlines/expiry); only delivery is scheduled.
* 50,000 synthetic customers; each call gets a mini-bank (its customer + one other). Faults are
  injected into `--fault-rate` of calls; labels come from the fault, INV-011 from real debits.
* Closed-loop: the day is processed as fast as the system can, with backpressure, giving the
  capacity headroom = achieved events/s / required events/s at peak.
"""
from __future__ import annotations

import argparse
import asyncio
import heapq
import json
import math
import random
import time
from pathlib import Path

from sentinel.eval.harness import pct
from sentinel.eval.scenarios import FIRST, LAST, SCENARIOS, _CLEAN, generate_call
from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor, ProducerRegistry
from sentinel.policies.engine import DAILY_LIMIT_INR
from sentinel.transaction.bank import Customer, MockBank, Payee, _pin_hash
from sentinel.workers.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[2]


def customer(i: int) -> tuple[Customer, str]:
    r = random.Random(i * 2654435761)
    cid = f"C{i:06d}"
    pin = f"{r.randint(0, 9999):04d}"
    names = r.sample(FIRST, 3)
    payees = [Payee(f"P-{cid}-{j}", f"{n} {r.choice(LAST)}", f"{r.randint(1000, 9999)}") for j, n in enumerate(names)]
    dup = names[0]
    payees.append(Payee(f"P-{cid}-d", f"{dup} {r.choice([x for x in LAST if x != payees[0].name.split()[1]])}",
                        f"{r.randint(1000, 9999)}"))
    return Customer(cid, f"{r.choice(FIRST)} {r.choice(LAST)}", _pin_hash(cid, pin), r.randint(80_000, 200_000),
                    payees), pin


def arrivals(n: int, peak: float, rng: random.Random) -> list[float]:
    """Hourly shape: peak hour (11:00) runs at `peak`/s; the rest spread over a business-day bell."""
    peak_calls = min(n, int(peak * 3600))
    rest = n - peak_calls
    weights = {h: math.exp(-((h - 14) ** 2) / 18) for h in range(24) if h != 11}
    tot = sum(weights.values())
    out = [11 * 3600 + rng.random() * 3600 for _ in range(peak_calls)]
    for h, w in weights.items():
        out += [h * 3600 + rng.random() * 3600 for _ in range(round(rest * w / tot))]
    return sorted(out)[:n]


async def main(a) -> dict:
    rng = random.Random(a.seed)
    arr = arrivals(a.calls, a.peak, rng)
    faulty = sorted(set(SCENARIOS) - _CLEAN)
    clean = sorted(_CLEAN)
    db = ROOT / "reports" / "day.db"
    for s in ("", "-wal", "-shm"):
        Path(str(db) + s).unlink(missing_ok=True)
    store = EvidenceStore(db)
    pipe = Pipeline(store, partitions=8, run_id="day")
    reg = ProducerRegistry()
    ing = Ingestor(store, reg, on_accept=pipe.submit, run_id="day")
    pipe.start()

    expected: dict[str, set] = {}
    scen_count: dict[str, int] = {}
    debits: list[tuple] = []
    spoofed: set[str] = set()
    heap: list[tuple[float, int, object]] = []
    seq = 0
    live = peak_live = 0
    sent = gen_s = 0.0
    n_events = 0
    batch: list = []
    t0 = time.perf_counter()

    async def flush():
        nonlocal batch, n_events
        if batch:
            ing.ingest_batch([(e, None if e.event_id in spoofed else reg.credential_for(e.producer.component))
                              for e in batch])
            n_events += len(batch)
            batch = []
        while pipe.queue_depth() > 4000:          # backpressure: never let the queue grow unbounded
            await asyncio.sleep(0.001)
        await asyncio.sleep(0)

    for i, at in enumerate(arr):
        # deliver everything scheduled before this arrival
        while heap and heap[0][0] <= at:
            _, _, item = heapq.heappop(heap)
            if item == "END":
                live -= 1
                continue
            batch.append(item)
            if len(batch) >= 500:
                await flush()
        g0 = time.perf_counter()
        sc = rng.choice(faulty) if rng.random() < a.fault_rate else rng.choice(clean)
        k = rng.randrange(a.customers)
        c1, p1 = customer(k)
        c2, p2 = customer((k + 7919) % a.customers)
        bank = MockBank({c1.customer_id: c1, c2.customer_id: c2})
        call = generate_call(rng, sc, i, bank, {c1.customer_id: p1, c2.customer_id: p2}, a.seed)
        gen_s += time.perf_counter() - g0
        expected[call.call_id] = set(call.expected)
        scen_count[sc] = scen_count.get(sc, 0) + 1
        spoofed |= call.spoofed_event_ids
        dur = max(30.0, rng.lognormvariate(math.log(150), 0.5))   # median ~150 s, mean ~170 s
        evs = call.events
        t_first, t_last = evs[0].occurred_at, evs[-1].occurred_at
        span = max(1e-6, (t_last - t_first).total_seconds())
        for e in evs:
            heapq.heappush(heap, (at + (e.occurred_at - t_first).total_seconds() / span * dur, seq, e))
            seq += 1
            p = e.payload
            if (e.event_type == "tx.executed" and e.producer.component == "core_banking_api"
                    and p.get("status") == "success"):
                debits.append((p["customer_id"], e.occurred_at.date(), e.occurred_at, e.event_id, int(p["amount"]),
                               call.call_id))
        heapq.heappush(heap, (at + dur, seq, "END"))
        seq += 1
        live += 1
        peak_live = max(peak_live, live)
        if (i + 1) % 10000 == 0:
            el = time.perf_counter() - t0
            print(f"  {i + 1:>6} calls, {n_events:>8} events, {el:6.0f}s, live={live}, "
                  f"{n_events / el:,.0f} ev/s", flush=True)
    while heap:
        _, _, item = heapq.heappop(heap)
        if item != "END":
            batch.append(item)
            if len(batch) >= 500:
                await flush()
    await flush()
    await pipe.drain()
    wall = time.perf_counter() - t0
    await pipe.stop()

    # INV-011 ground truth from real debits (independent of the detector)
    debits.sort(key=lambda d: (d[0], d[1], d[2], d[3]))
    tot: dict = {}
    crossed: set = set()
    for cust, day, _, _, amt, cid in debits:
        tot[(cust, day)] = tot.get((cust, day), 0) + amt
        if tot[(cust, day)] > DAILY_LIMIT_INR and (cust, day) not in crossed:
            crossed.add((cust, day))
            expected[cid].add("INV-011")

    found: dict[str, set] = {}
    for f in store.open_findings():
        if f["source"] != "semantic_auditor":
            found.setdefault(f["call_id"], set()).add(f["invariant_id"])
    invs = sorted({i for s in expected.values() for i in s} | {i for s in found.values() for i in s})
    per = {i: {"tp": 0, "fp": 0, "fn": 0} for i in invs}
    exact = 0
    misses = []
    for cid, exp in expected.items():
        got = found.get(cid, set())
        exact += got == exp
        if got != exp and len(misses) < 20:
            misses.append({"call_id": cid, "expected": sorted(exp), "got": sorted(got)})
        for i in invs:
            per[i]["tp"] += i in exp and i in got
            per[i]["fp"] += i in got and i not in exp
            per[i]["fn"] += i in exp and i not in got
    chain_ok, chain_n = store.verify_chain()
    peak_required_eps = a.peak * (n_events / a.calls)
    achieved = n_events / wall
    res = {
        "calls": a.calls, "events": n_events, "events_per_call": round(n_events / a.calls, 1),
        "customers": a.customers, "fault_rate": a.fault_rate, "seed": a.seed,
        "peak_calls_per_s": a.peak, "peak_concurrent_calls": peak_live,
        "wall_seconds": round(wall, 1), "generation_seconds": round(gen_s, 1),
        "achieved_events_per_s_incl_generation": round(achieved, 1),
        "achieved_events_per_s_excl_generation": round(n_events / max(1e-9, wall - gen_s), 1),
        "required_events_per_s_at_peak": round(peak_required_eps, 1),
        "headroom_at_peak_x": round(n_events / max(1e-9, wall - gen_s) / peak_required_eps, 1),
        "day_compression_x": round(86400 / wall, 1),
        "event_to_finding_ms": {"p50": pct(pipe.stats.latencies_ms, 50), "p95": pct(pipe.stats.latencies_ms, 95),
                                "p99": pct(pipe.stats.latencies_ms, 99)},
        "cache_hit_rate": round(pipe.cache_hits / max(1, pipe.cache_hits + pipe.cache_misses), 4),
        "exact_match_calls": exact, "exact_match_rate": round(exact / a.calls, 6),
        "per_invariant": {i: v | {"precision": round(v["tp"] / (v["tp"] + v["fp"]), 4) if v["tp"] + v["fp"] else None,
                                  "recall": round(v["tp"] / (v["tp"] + v["fn"]), 4) if v["tp"] + v["fn"] else None}
                          for i, v in per.items()},
        "evidence_hash_chain_valid": chain_ok, "evidence_rows": chain_n,
        "dead_letters": store.count("dead_letters"), "db_bytes": db.stat().st_size,
        "scenario_mix": dict(sorted(scen_count.items())), "mismatches": misses,
    }
    store.close()
    if not a.keep_db:
        for s in ("", "-wal", "-shm"):
            Path(str(db) + s).unlink(missing_ok=True)
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=100_000)
    ap.add_argument("--peak", type=float, default=10.0)
    ap.add_argument("--customers", type=int, default=50_000)
    ap.add_argument("--fault-rate", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=20261206)
    ap.add_argument("--keep-db", action="store_true")
    a = ap.parse_args()
    out = asyncio.run(main(a))
    (ROOT / "reports" / f"day_{a.calls}.json").write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: v for k, v in out.items() if k not in ("scenario_mix", "per_invariant")}, indent=1, default=str))
    print("per-invariant:", {k: (v["precision"], v["recall"], v["tp"] + v["fn"]) for k, v in out["per_invariant"].items()})
