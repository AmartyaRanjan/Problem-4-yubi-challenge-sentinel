"""Partitioned audit worker pipeline (doc Sections 9.6, 12).

* Events are partitioned by hash(call_id) so one worker owns a call's state; no global order needed.
* At-least-once: a message is acknowledged only after its findings are committed. A crash before
  ack causes redelivery (tested by fault injection); evaluation is idempotent so redelivery is safe.
* Poison messages go to the dead-letter table after `max_attempts`.
* Two priority lanes: runtime invariants (critical, never shed) and semantic audit (bounded queue;
  when full, audits are deferred and counted - visible backlog, never silent loss of safety events).
"""
from __future__ import annotations

import asyncio
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from sentinel.contracts.events import Event, EventType
from sentinel.evidence.store import EvidenceStore
from sentinel.invariants.monitor import evaluate
from sentinel.policies.engine import POLICY_VERSION


@dataclass
class _Msg:
    event: Event
    enqueued_at: float
    attempts: int = 0


@dataclass
class PipelineStats:
    processed: int = 0
    redelivered: int = 0
    dead_lettered: int = 0
    evaluations: int = 0
    findings_opened: int = 0
    findings_retracted: int = 0
    semantic_audits: int = 0
    semantic_deferred: int = 0
    latencies_ms: list[float] = field(default_factory=list)   # enqueue -> findings committed
    max_queue_age_ms: float = 0.0


class FaultInjector:
    """Deterministic crash injection: crash_before_ack(event) -> True means 'worker died here'."""

    def __init__(self, crash_every: int = 0, poison_call_ids: set[str] | None = None, crash_first: int = 0):
        self.crash_every = crash_every
        self.crash_first = crash_first
        self.poison = poison_call_ids or set()
        self._n = 0

    def crash_before_ack(self, ev: Event) -> bool:
        self._n += 1
        if self.crash_first and self._n <= self.crash_first:
            return True
        return bool(self.crash_every) and self._n % self.crash_every == 0

    def is_poison(self, ev: Event) -> bool:
        return ev.call_id in self.poison


class Pipeline:
    def __init__(self, store: EvidenceStore, *, partitions: int = 8, run_id: str = "live",
                 max_attempts: int = 5, batch_max: int = 256,
                 semantic_auditor: Callable[[list[Event]], list] | None = None,
                 semantic_queue_max: int = 10_000, faults: FaultInjector | None = None,
                 cache_calls: int = 20_000,
                 watermark_fn: Callable[[], datetime] | None = None):
        self.store = store
        self.run_id = run_id
        self.max_attempts = max_attempts
        self.batch_max = batch_max
        self.queues: list[asyncio.Queue[_Msg]] = [asyncio.Queue() for _ in range(partitions)]
        self.semantic_q: asyncio.Queue[str] = asyncio.Queue(maxsize=semantic_queue_max)
        self.semantic_auditor = semantic_auditor
        self.faults = faults or FaultInjector()
        self.watermark_fn = watermark_fn
        self.stats = PipelineStats()
        self._tasks: list[asyncio.Task] = []
        self.deferred_calls: list[str] = []
        # Read-through cache of live calls' events. The store stays the source of truth: a miss
        # (cold start, eviction, restart) reloads from SQLite, and every ingested event is persisted
        # *before* it is enqueued, so the cache never holds anything the store does not.
        self._cache: OrderedDict[str, dict[str, Event]] = OrderedDict()
        self._cache_max = cache_calls
        self.cache_hits = self.cache_misses = 0

    # ---- producer side ---------------------------------------------------------------------------
    def partition_of(self, call_id: str) -> int:
        return zlib.crc32(call_id.encode()) % len(self.queues)

    def submit(self, ev: Event) -> None:
        self.queues[self.partition_of(ev.call_id)].put_nowait(_Msg(ev, time.perf_counter()))

    # ---- workers -----------------------------------------------------------------------------------
    async def _worker(self, q: asyncio.Queue[_Msg]) -> None:
        while True:
            first = await q.get()
            batch = [first]
            while len(batch) < self.batch_max and not q.empty():
                batch.append(q.get_nowait())
            now = time.perf_counter()
            self.stats.max_queue_age_ms = max(self.stats.max_queue_age_ms,
                                              max((now - m.enqueued_at) * 1000 for m in batch))
            by_call: dict[str, list[_Msg]] = {}
            for m in batch:
                by_call.setdefault(m.event.call_id, []).append(m)
            for call_id, msgs in by_call.items():
                await self._process_call(q, call_id, msgs)
            for _ in batch:
                q.task_done()
            await asyncio.sleep(0)

    async def _process_call(self, q: asyncio.Queue[_Msg], call_id: str, msgs: list[_Msg]) -> None:
        try:
            if any(self.faults.is_poison(m.event) for m in msgs):
                raise ValueError("poison event: evaluation cannot proceed")
            events = self._call_events(call_id, msgs)
            wm = self.watermark_fn() if self.watermark_fn else None
            findings = evaluate(events, wm)
            self.stats.evaluations += 1
            if self.faults.crash_before_ack(msgs[0].event):   # one crash decision per processing attempt
                # Simulated crash after computing (maybe after writing) but before ack -> redeliver.
                if len(findings) % 2:
                    self.store.reconcile_findings(call_id, findings, self.run_id, POLICY_VERSION)
                raise _Crash()
            o, r = self.store.reconcile_findings(call_id, findings, self.run_id, POLICY_VERSION)
            self.stats.findings_opened += o
            self.stats.findings_retracted += r
            for m in msgs:   # cross-call aggregate invariants, only when a debit lands
                p = m.event.payload
                if m.event.event_type == EventType.TX_EXECUTED and p.get("status") == "success" and p.get("customer_id"):
                    self.check_daily_limit(p["customer_id"], m.event.occurred_at.date().isoformat())
            done = time.perf_counter()
            for m in msgs:
                self.stats.processed += 1
                self.stats.latencies_ms.append((done - m.enqueued_at) * 1000)
            if self.semantic_auditor and any(m.event.event_type == EventType.CALL_ENDED for m in msgs):
                try:
                    self.semantic_q.put_nowait(call_id)
                except asyncio.QueueFull:
                    self.stats.semantic_deferred += 1
                    self.deferred_calls.append(call_id)
        except Exception as exc:  # noqa: BLE001 - includes injected crashes: retries are always bounded
            for m in msgs:
                m.attempts += 1
                if m.attempts >= self.max_attempts:
                    self.stats.dead_lettered += 1
                    self.store.dead_letter(call_id, m.event.event_id, f"{type(exc).__name__}: {exc}", m.attempts)
                else:
                    self.stats.redelivered += 1
                    q.put_nowait(m)  # broker redelivers unacked messages

    def _call_events(self, call_id: str, msgs: list[_Msg]) -> list[Event]:
        cached = self._cache.get(call_id)
        if cached is None or not self._cache_max:
            self.cache_misses += 1
            cached = {e.event_id: e for e in self.store.call_events(call_id)}
        else:
            self.cache_hits += 1
            for m in msgs:
                cached.setdefault(m.event.event_id, m.event)
        if self._cache_max:
            self._cache[call_id] = cached
            self._cache.move_to_end(call_id)
            while len(self._cache) > self._cache_max:
                self._cache.popitem(last=False)
        return list(cached.values())

    def check_daily_limit(self, customer_id: str, day: str) -> None:
        """INV-011: cumulative successful debits per customer per day <= limit, across all calls.
        Deterministic: the finding attaches to the debit that first crosses the limit in
        occurred_at order; if late evidence moves the crossing, earlier placements are retracted."""
        from sentinel.invariants.monitor import daily_limit_finding
        from sentinel.policies.engine import DAILY_LIMIT_INR
        rows = self.store.daily_effects(customer_id, day)
        f = daily_limit_finding(customer_id, day, rows, DAILY_LIMIT_INR)
        for call in {r[1] for r in rows}:
            want = [f] if f and f.call_id == call else []
            o, r = self.store.reconcile_findings(call, want, self.run_id, POLICY_VERSION, source="aggregate_monitor")
            self.stats.findings_opened += o
            self.stats.findings_retracted += r

    async def _semantic_worker(self) -> None:
        while True:
            call_id = await self.semantic_q.get()
            try:
                findings = await asyncio.to_thread(self.semantic_auditor, self.store.call_events(call_id))
                conf = {f.finding_id: getattr(f, "confidence", None) for f in findings}
                self.store.reconcile_findings(call_id, findings, self.run_id, POLICY_VERSION,
                                              source="semantic_auditor", confidence=conf)
                self.stats.semantic_audits += 1
            except Exception as exc:  # noqa: BLE001 - audit backlog visible via dead letters
                self.store.dead_letter(call_id, None, f"semantic: {type(exc).__name__}: {exc}", 1)
            finally:
                self.semantic_q.task_done()

    # ---- lifecycle -------------------------------------------------------------------------------
    def start(self, semantic_workers: int = 2) -> None:
        self._tasks = [asyncio.create_task(self._worker(q)) for q in self.queues]
        if self.semantic_auditor:
            self._tasks += [asyncio.create_task(self._semantic_worker()) for _ in range(semantic_workers)]

    async def drain(self) -> None:
        for q in self.queues:
            await q.join()
        await self.semantic_q.join()

    def queue_depth(self) -> int:
        return sum(q.qsize() for q in self.queues)

    async def sweep_deadlines(self, now: datetime | None = None) -> None:
        """Watermark sweep: re-evaluate every call so time-bound obligations (INV-007) fire even if
        no further events arrive."""
        now = now or datetime.now(timezone.utc)
        for call_id in self.store.call_ids():
            f = evaluate(self.store.call_events(call_id), now)
            o, r = self.store.reconcile_findings(call_id, f, self.run_id, POLICY_VERSION)
            self.stats.findings_opened += o
            self.stats.findings_retracted += r

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)


class _Crash(Exception):
    pass
