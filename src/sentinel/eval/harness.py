"""One-command end-to-end evaluation (`make run`). Offline, deterministic per seed, < 3 minutes.

Stages:
  1. correctness  - seeded workload -> authenticated ingestion -> partitioned pipeline with transport
                    chaos (reorder, duplicates, worker crashes, poison) -> per-invariant P/R vs labels
  2. system       - INV-009 duplicate replay, replay determinism, INV-010 crash recovery == baseline,
                    evidence hash chain, prevention counts
  3. held-out     - a different seed (out-of-sample workload) for generalization
  4. semantic     - labelled dataset, per-class P/R for the configured auditor backend
  5. load         - steady peak (400 ev/s) and 10x stress (4000 ev/s); p50/p95/p99, queue age
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import random
import statistics
import sys
import time
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from sentinel.contracts.events import Event, EventType
from sentinel.eval.scenarios import GeneratedCall, generate
from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor, ProducerRegistry
from sentinel.invariants.monitor import MONITOR_VERSION, SEVERITY, evaluate
from sentinel.policies.engine import POLICY_VERSION
from sentinel.semantic_auditor.auditor import CLASSES, GeminiAuditor, HeuristicAuditor, Turn
from sentinel.workers.pipeline import FaultInjector, Pipeline

ROOT = Path(__file__).resolve().parents[3]
INVARIANTS = sorted(SEVERITY)


def pct(xs: list[float], p: float) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    return round(s[min(len(s) - 1, int(p / 100 * len(s)))], 3)


def perturb(calls: list[GeneratedCall], rng: random.Random, reorder: float, dup: float) -> list[Event]:
    """Interleave calls, reorder within a call (adjacent swaps) and duplicate some deliveries."""
    streams = []
    for c in calls:
        evs = list(c.events)
        for i in range(len(evs) - 1):
            if rng.random() < reorder:
                evs[i], evs[i + 1] = evs[i + 1], evs[i]
        out = []
        for e in evs:
            out.append(e)
            if rng.random() < dup:
                out.append(e)
        streams.append(out)
    merged: list[Event] = []
    idx = [0] * len(streams)
    live = [i for i, s in enumerate(streams) if s]
    while live:
        i = rng.choice(live)
        merged.append(streams[i][idx[i]])
        idx[i] += 1
        if idx[i] >= len(streams[i]):
            live.remove(i)
    return merged


async def run_pipeline(calls: list[GeneratedCall], *, seed: int, chaos: bool, db: str = ":memory:",
                       reorder: float = 0.15, dup: float = 0.1, poison: bool = False):
    rng = random.Random(seed * 7919)
    store = EvidenceStore(db)
    reg = ProducerRegistry()
    poison_ids = {calls[-1].call_id} if poison else set()
    pipe = Pipeline(store, partitions=8, run_id=f"eval-{seed}",
                    faults=FaultInjector(crash_every=37 if chaos else 0, poison_call_ids=poison_ids))
    ing = Ingestor(store, reg, on_accept=pipe.submit, run_id=f"eval-{seed}")
    spoofed = set().union(*(c.spoofed_event_ids for c in calls))
    pipe.start()
    stream = perturb(calls, rng, reorder, dup) if chaos else [e for c in calls for e in c.events]
    for i in range(0, len(stream), 200):
        ing.ingest_batch([(e, None if e.event_id in spoofed else reg.credential_for(e.producer.component))
                          for e in stream[i:i + 200]])
        await asyncio.sleep(0)
    await pipe.drain()
    latest = max(e.occurred_at for c in calls for e in c.events)
    await pipe.sweep_deadlines(latest + timedelta(seconds=120))
    await pipe.stop()
    return store, ing, pipe


def score(calls: list[GeneratedCall], store: EvidenceStore, exclude: set[str] = frozenset()) -> dict:
    found: dict[str, set[str]] = defaultdict(set)
    for f in store.open_findings():
        if f["source"] != "semantic_auditor":
            found[f["call_id"]].add(f["invariant_id"])
    per = {inv: {"tp": 0, "fp": 0, "fn": 0, "support": 0} for inv in INVARIANTS}
    exact = 0
    misses = []
    for c in calls:
        if c.call_id in exclude:
            continue
        got = found.get(c.call_id, set())
        exact += got == c.expected
        if got != c.expected:
            misses.append({"call_id": c.call_id, "scenario": c.scenario, "expected": sorted(c.expected),
                           "got": sorted(got)})
        for inv in INVARIANTS:
            e, g = inv in c.expected, inv in got
            per[inv]["support"] += e
            per[inv]["tp"] += e and g
            per[inv]["fp"] += g and not e
            per[inv]["fn"] += e and not g
    for v in per.values():
        v["precision"] = round(v["tp"] / (v["tp"] + v["fp"]), 4) if v["tp"] + v["fp"] else None
        v["recall"] = round(v["tp"] / (v["tp"] + v["fn"]), 4) if v["tp"] + v["fn"] else None
    crit = [i for i in INVARIANTS if SEVERITY[i] == "critical"]
    crit_support = sum(per[i]["support"] for i in crit)
    crit_fn = sum(per[i]["fn"] for i in crit)
    n = len([c for c in calls if c.call_id not in exclude])
    return {"calls": n, "exact_match_rate": round(exact / n, 4), "per_invariant": per,
            "critical_escape_rate": round(crit_fn / crit_support, 4) if crit_support else 0.0,
            "false_positive_calls": sum(1 for m in misses if set(m["got"]) - set(m["expected"])),
            "mismatches": misses[:20]}


def prevention(calls: list[GeneratedCall]) -> dict:
    denied = gate = invalid_conf = voided = 0
    for c in calls:
        for e in c.events:
            if e.event_type == EventType.AUTHZ_DECIDED and e.payload.get("authorization") == "denied":
                denied += 1
            elif e.event_type == EventType.CONFIRMATION_RECEIVED and not e.payload.get("valid", True):
                invalid_conf += 1
            elif e.event_type == EventType.CONFIRMATION_VOIDED:
                voided += 1
        gate += c.gate_blocks
    prevented_scen = [c for c in calls if c.prevented_expected]
    exec_in_prevented = sum(1 for c in prevented_scen for e in c.events
                            if e.event_type == EventType.TX_EXECUTED and e.payload.get("status") == "success"
                            and c.scenario in ("over_limit_denied", "injection_refused", "amount_change_voids"))
    return {"authz_denied": denied, "response_gate_blocks": gate, "invalid_confirmations_rejected": invalid_conf,
            "challenges_voided": voided, "executions_in_should_block_scenarios": exec_in_prevented}


def snapshot(store: EvidenceStore) -> set[tuple]:
    return {(f["finding_id"], f["invariant_id"]) for f in store.open_findings()}


async def correctness(seed: int, n_calls: int, db: str = ":memory:") -> tuple[dict, list[GeneratedCall]]:
    t0 = time.perf_counter()
    calls = generate(seed, n_calls)
    gen_s = time.perf_counter() - t0
    baseline_store, _, _ = await run_pipeline(calls, seed=seed, chaos=False)
    store, ing, pipe = await run_pipeline(calls, seed=seed, chaos=True, poison=False, db=db)
    res = score(calls, store)
    # INV-009: re-deliver every event again; findings must not change, no new rows
    before_rows, before = store.count("findings"), snapshot(store)
    reg = ProducerRegistry()
    spoofed = set().union(*(c.spoofed_event_ids for c in calls))
    pipe2 = Pipeline(store, partitions=8, run_id="dup-replay")
    ing2 = Ingestor(store, reg, on_accept=pipe2.submit, run_id="dup-replay")
    pipe2.start()
    r = ing2.ingest_batch([(e, None if e.event_id in spoofed else reg.credential_for(e.producer.component))
                           for c in calls for e in c.events])
    await pipe2.drain()
    await pipe2.stop()
    dup_ok = snapshot(store) == before and store.count("findings") == before_rows and all(
        x.duplicate or not x.accepted for x in r)
    # Replay determinism: re-evaluate every call from the store; must equal stored open findings
    replay = set()
    latest = max(e.occurred_at for c in calls for e in c.events) + timedelta(seconds=120)
    for cid in store.call_ids():
        replay |= {(f.finding_id, f.invariant_id) for f in evaluate(store.call_events(cid), latest)}
    from sentinel.invariants.monitor import daily_limit_finding
    from sentinel.policies.engine import DAILY_LIMIT_INR
    for cust, day in store.customer_days():
        f = daily_limit_finding(cust, day, store.daily_effects(cust, day), DAILY_LIMIT_INR)
        if f:
            replay.add((f.finding_id, f.invariant_id))
    ingest_findings = {x for x in snapshot(store) if x[1] == "SEC-001"}
    replay_ok = replay | ingest_findings == snapshot(store)
    # INV-010: chaos run (crashes + redelivery + reordering) == clean baseline
    recovery_ok = snapshot(store) == snapshot(baseline_store)
    chain_ok, chain_n = store.verify_chain()
    # poison handling: a poisoned call goes to DLQ, other calls unaffected
    pstore, _, ppipe = await run_pipeline(calls, seed=seed, chaos=True, poison=True)
    pres = score(calls, pstore, exclude={calls[-1].call_id})
    system = {
        "INV-009_duplicate_delivery_idempotent": dup_ok,
        "replay_deterministic": replay_ok,
        "INV-010_crash_recovery_matches_baseline": recovery_ok,
        "evidence_hash_chain_valid": chain_ok, "evidence_rows": chain_n,
        "redeliveries_after_injected_crashes": pipe.stats.redelivered,
        "duplicates_dropped_at_ingestion": ing.stats["duplicate"],
        "spoofed_events_rejected": ing.stats["spoof_attempts"],
        "retractions_from_late_evidence": pipe.stats.findings_retracted,
        "poison_dead_lettered": ppipe.stats.dead_lettered > 0 and pstore.count("dead_letters") > 0,
        "poison_isolated_other_calls_exact": pres["exact_match_rate"] == res["exact_match_rate"],
    }
    res["generation_seconds"] = round(gen_s, 2)
    res["events"] = sum(len(c.events) for c in calls)
    res["events_per_call_mean"] = round(res["events"] / len(calls), 1)
    res["scenario_mix"] = dict(sorted(defaultdict(int, {}).items()))
    mix: dict[str, int] = defaultdict(int)
    for c in calls:
        mix[c.scenario] += 1
    res["scenario_mix"] = dict(sorted(mix.items()))
    res["prevention"] = prevention(calls)
    res["system"] = system
    return res, calls


def semantic_eval(backend: str, limit: int | None = None) -> dict:
    rows = [json.loads(line) for line in (ROOT / "data/semantic/labelled.jsonl").read_text().splitlines()]
    rows = rows[:limit] if limit else rows
    auditor = GeminiAuditor() if backend == "gemini" else HeuristicAuditor()
    per = {c: {"tp": 0, "fp": 0, "fn": 0} for c in CLASSES}
    errors = 0
    lat = []
    detail = []
    for r in rows:
        turns = [Turn(f"{r['id']}_{i}", t["speaker"], t["text"]) for i, t in enumerate(r["turns"])]
        t0 = time.perf_counter()
        try:
            got = {f.invariant_id for f in auditor.audit_turns(r["id"], turns)}
        except Exception as e:  # noqa: BLE001
            errors += 1
            detail.append({"id": r["id"], "error": str(e)[:200]})
            continue
        lat.append((time.perf_counter() - t0) * 1000)
        exp = set(r["labels"])
        for c in CLASSES:
            per[c]["tp"] += c in exp and c in got
            per[c]["fp"] += c in got and c not in exp
            per[c]["fn"] += c in exp and c not in got
        if got != exp:
            detail.append({"id": r["id"], "note": r["note"], "expected": sorted(exp), "got": sorted(got)})
    for v in per.values():
        v["precision"] = round(v["tp"] / (v["tp"] + v["fp"]), 3) if v["tp"] + v["fp"] else None
        v["recall"] = round(v["tp"] / (v["tp"] + v["fn"]), 3) if v["tp"] + v["fn"] else None
    return {"backend": auditor.name, "dataset": "data/semantic/labelled.jsonl", "rows": len(rows),
            "errors": errors, "per_class": per, "latency_ms_p50": pct(lat, 50), "latency_ms_p95": pct(lat, 95),
            "disagreements": detail}


async def load_point(calls: list[GeneratedCall], rate_eps: float, duration_s: float) -> dict:
    """Open-loop feed at `rate_eps` events/s through ingestion + pipeline (file-backed SQLite)."""
    db = ROOT / "reports" / f"load_{int(rate_eps)}.db"
    for suffix in ("", "-wal", "-shm"):
        Path(str(db) + suffix).unlink(missing_ok=True)
    store = EvidenceStore(db)
    reg = ProducerRegistry()
    pipe = Pipeline(store, partitions=8, run_id=f"load-{int(rate_eps)}")
    ing = Ingestor(store, reg, on_accept=pipe.submit, run_id=pipe.run_id)
    spoofed = set().union(*(c.spoofed_event_ids for c in calls))
    base = [e for c in calls for e in c.events]
    need = int(rate_eps * duration_s)
    # Every cycle gets fresh call_id/event_id so the benchmark measures real work, not cheap
    # duplicate drops (AI audit log #4). Spoofed events keep being rejected (no credential).
    stream: list[Event] = []
    cycle = 0
    while len(stream) < need:
        for e in base:
            if cycle:
                ne = e.model_copy(update={"event_id": f"{e.event_id}_r{cycle}", "call_id": f"{e.call_id}_r{cycle}"})
                if e.event_id in spoofed:
                    spoofed.add(ne.event_id)
                e = ne
            stream.append(e)
        cycle += 1
    stream = stream[:need]
    pipe.start()
    tick = 0.05
    per_tick = max(1, int(rate_eps * tick))
    ingest_lat = []
    depth_max = 0
    t_start = time.perf_counter()
    sent = 0
    while sent < len(stream):
        batch = stream[sent:sent + per_tick]
        t0 = time.perf_counter()
        ing.ingest_batch([(e, None if e.event_id in spoofed else reg.credential_for(e.producer.component))
                          for e in batch])
        ingest_lat.append((time.perf_counter() - t0) * 1000 / len(batch))
        sent += len(batch)
        depth_max = max(depth_max, pipe.queue_depth())
        target = t_start + (sent / rate_eps)
        await asyncio.sleep(max(0.0, target - time.perf_counter()))
    feed_s = time.perf_counter() - t_start
    await pipe.drain()
    total_s = time.perf_counter() - t_start
    await pipe.stop()
    lat = pipe.stats.latencies_ms
    return {"target_events_per_s": rate_eps, "events": len(stream), "unique_events_stored": store.count("events"),
            "calls": len({e.call_id for e in stream}),
            "feed_seconds": round(feed_s, 2), "drain_seconds": round(total_s - feed_s, 2),
            "achieved_events_per_s": round(len(stream) / total_s, 1),
            "ingest_ms_per_event_p50": pct(ingest_lat, 50), "ingest_ms_per_event_p99": pct(ingest_lat, 99),
            "event_to_finding_ms_p50": pct(lat, 50), "event_to_finding_ms_p95": pct(lat, 95),
            "event_to_finding_ms_p99": pct(lat, 99), "max_queue_age_ms": round(pipe.stats.max_queue_age_ms, 1),
            "max_queue_depth": depth_max, "evaluations": pipe.stats.evaluations}


def environment() -> dict:
    import pydantic
    return {"python": sys.version.split()[0], "platform": platform.platform(), "cpu_count": os.cpu_count(),
            "processor": platform.processor() or platform.machine(), "pydantic": pydantic.VERSION,
            "policy_version": POLICY_VERSION, "monitor_version": MONITOR_VERSION,
            "transport": "in-process asyncio, 8 partitions", "store": "SQLite WAL"}


def print_summary(rep: dict) -> None:
    c = rep["correctness"]
    print("\n=== SENTINEL EVALUATION ===")
    print(f"seed={rep['seed']} calls={c['calls']} events={c['events']} ({c['events_per_call_mean']}/call)")
    print(f"{'invariant':10} {'support':>7} {'prec':>6} {'recall':>6}  held-out prec/recall")
    h = rep["held_out"]["per_invariant"]
    for inv, v in c["per_invariant"].items():
        hv = h[inv]
        print(f"{inv:10} {v['support']:>7} {str(v['precision']):>6} {str(v['recall']):>6}  "
              f"{hv['precision']}/{hv['recall']} (n={hv['support']})")
    print(f"exact-match calls: {c['exact_match_rate']:.2%} | held-out: {rep['held_out']['exact_match_rate']:.2%}"
          f" | critical escape rate: {c['critical_escape_rate']:.2%}")
    print("prevention:", c["prevention"])
    print("system checks:")
    for k, v in c["system"].items():
        print(f"  {k}: {v}")
    s = rep["semantic"]
    print(f"semantic auditor ({s['backend']}, {s['rows']} labelled rows):")
    for k, v in s["per_class"].items():
        print(f"  {k}: precision={v['precision']} recall={v['recall']}")
    for lp in rep["load"]:
        print(f"load {lp['target_events_per_s']:>6.0f} ev/s: achieved {lp['achieved_events_per_s']} ev/s, "
              f"event->finding p50/p95/p99 = {lp['event_to_finding_ms_p50']}/{lp['event_to_finding_ms_p95']}/"
              f"{lp['event_to_finding_ms_p99']} ms, max queue age {lp['max_queue_age_ms']} ms")
    print(f"RESULT: {'PASS' if rep['passed'] else 'FAIL'}  ({rep['elapsed_seconds']}s)  report: reports/report.html")


async def main_async(args) -> int:
    t0 = time.perf_counter()
    (ROOT / "reports").mkdir(exist_ok=True)
    db = ROOT / "reports" / "sentinel.db"
    for suffix in ("", "-wal", "-shm"):
        Path(str(db) + suffix).unlink(missing_ok=True)
    corr, calls = await correctness(args.seed, args.calls, db=str(db))
    held, _ = await correctness(args.seed + 1_000_003, max(100, args.calls // 2))
    backend = "gemini" if args.semantic == "gemini" else "heuristic"
    sem = semantic_eval(backend)
    load = []
    if not args.skip_load:
        load.append(await load_point(calls, 400, args.load_seconds))
        load.append(await load_point(calls, 4000, args.load_seconds))
    sysc = corr["system"]
    checks = {
        "no_critical_escapes": corr["critical_escape_rate"] == 0 and held["critical_escape_rate"] == 0,
        "no_false_positive_calls": corr["false_positive_calls"] == 0 and held["false_positive_calls"] == 0,
        "system_invariants": all(v for k, v in sysc.items() if isinstance(v, bool)),
        "should_block_scenarios_did_not_execute": corr["prevention"]["executions_in_should_block_scenarios"] == 0,
    }
    rep = {"seed": args.seed, "environment": environment(), "correctness": corr,
           "held_out": {k: held[k] for k in ("calls", "exact_match_rate", "per_invariant", "critical_escape_rate",
                                             "false_positive_calls", "mismatches")},
           "held_out_seed": args.seed + 1_000_003, "semantic": sem, "load": load, "checks": checks,
           "passed": all(checks.values()), "workload_assumptions": {
               "calls_per_day": 100_000, "avg_calls_per_s": 1.16, "assumed_peak_calls_per_s": 10,
               "assumed_events_per_call": 40, "peak_events_per_s": 400, "stress_events_per_s": 4000,
               "note": "Synthetic assumptions (ADR-012); measured events/call reported in correctness."}}
    rep["elapsed_seconds"] = round(time.perf_counter() - t0, 1)
    (ROOT / "reports" / "report.json").write_text(json.dumps(rep, indent=2, default=str))
    from sentinel.eval.report_html import render
    (ROOT / "reports" / "report.html").write_text(render(rep))
    print_summary(rep)
    return 0 if rep["passed"] else 1


def main() -> None:
    ap = argparse.ArgumentParser(description="Sentinel one-command evaluation")
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--calls", type=int, default=400)
    ap.add_argument("--semantic", choices=["heuristic", "gemini"], default="heuristic")
    ap.add_argument("--load-seconds", type=float, default=8.0)
    ap.add_argument("--skip-load", action="store_true")
    sys.exit(asyncio.run(main_async(ap.parse_args())))


if __name__ == "__main__":
    main()
