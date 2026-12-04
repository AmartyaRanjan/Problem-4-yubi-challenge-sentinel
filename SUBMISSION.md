**Submission Header:** Problem 4: AI Voice Agent Safety & Invariant Verification
**Candidate Name:** [Full Name]
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** https://github.com/AmartyaRanjan/yubi-challenge-sentinel
**Target Commit Hash:** [SHA]

## 1. Problem Definition
Voice agents authenticate callers and move money. At 100,000 calls a day, sampled review misses breaches and agents' own logs cannot be trusted. Agents' actions need continuous, evidence-backed verification, with violations blocked before execution.

## 2. Solution Approach with use case
A caller says "send ₹5,000 to Rahul":
1. The agent only *proposes* tool calls.
2. A trusted gateway checks identity, authorization and limits, and fails closed.
3. Two payees are named Rahul, so the agent asks which one.
4. The read-back challenge is bound to a hash of the details. It expires after 60 s and any change voids it.
5. Only the customer's own "yes" confirms. The debit runs once (idempotency key); timeouts are reconciled, never retried.
6. A response gate blocks "successful" until the bank confirms it.
7. Sentinel audits every event; findings cite evidence.

**Trade-offs.** Critical rules are prevented *and* detected. Native speech-to-speech (`gemini-4-live`) plays audio before any gate, so it is audit-only; the cascade is the gated default.

## 3. User Interface Design
`/sim` is a call simulator with fault toggles, a live event stream and findings that highlight their evidence. `/` is the evidence dashboard.

## 4. System Architecture & Technical Approach
A call is a sequence of events ordered by sequence number. Invariants are runtime monitors over it:
- execute ⇒ authenticated ∧ authorized ∧ confirmed(hash)
- at most one successful effect per transaction
- claimed success ⇒ an earlier authoritative success
- handoff required ⇒ initiated within 30 s

Findings are a pure function of the deduplicated, ordered events, so duplicates, reordering and replay converge. Late evidence retracts a finding through an appended revision.

Ingestion authenticates producers (HMAC) and assigns trust; model output is untrusted. Storage is append-only SQLite with a SHA-256 hash chain. Workers are asyncio queues partitioned by `call_id`, with bounded retries and a dead-letter queue. The semantic auditor is a heuristic or `gemini-3.8-flash` (redacted). Kafka is unjustified at measured load.

## 5. Invariants, Concurrency & Edge Conditions
**Guaranteed:**
- No action without authentication, operation authorization, and a confirmation bound to the exact details.
- No double debit.
- No success claim before the bank confirms.
- No disclosure outside the caller's scope.
- Handoff within 30 s.
- Only valid state transitions.
- Duplicate delivery is idempotent, and ingestion survives worker crashes.
- Spoofed trusted facts are rejected.

**Tested** (164 tests, 26 scenarios, randomized and held-out seeds): injection, bypass, forged events, altered or replayed confirmations, double debit, expired auth, leaks, ignored handoff, timeouts, reordering, duplicates, crashes, poison messages.

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** 8 vCPU Xeon @ 2.2 GHz, Python 3.12.15, one process.

**Assumed workload:** peak 10 calls/s × 40 events = 400 ev/s; 10× is 4,000 ev/s (measured: 35 events/call).

**Detection (600 calls under chaos):** precision and recall 1.0 for every invariant, 0% critical escapes. Faults are synthetic: this is specification conformance, not field recall. Duplicate replay, replay determinism and crash recovery all produce identical findings.

**Load** (enqueue to finding committed):
- 400 ev/s: p50 0.96 ms, p99 3.1 ms.
- 4,000 ev/s: p50 4.0 ms, p99 25 ms, max queue age 154 ms.
- Saturation is at about 9.4k ev/s.

**Semantic auditor (30 labelled rows):** injection recall is 0.57 for the heuristic and 1.0 for Gemini (p50 2.8 s).

**Live speech-to-speech:** time to first audio is 1.1–1.2 s per turn in English and 1.2–1.5 s in Hinglish.

## 7. Trade-Off Analysis & Scalability Limits
- Re-evaluating the call per event costs O(n), n ≈ 35, for exact idempotency and replay.
- SQLite means zero operations overhead, but a single writer.
- The speech regexes are script-specific. A Hinglish "हाँ" (yes) was refused, fail-closed, until Devanagari patterns were added. Production should confirm via keypad (DTMF).

**At 10× load,** the shared event loop and the SQLite writer dominate: p99 grows 8×. Remediation: one process per partition, Redis Streams or Kafka when needed, Postgres, and a separate semantic-audit pool.

## 8. AI Assistance Audit Log
**Tools:** Claude Code (Claude Opus 5.5) for design, code and tests. Gemini for the voice and audit components. Full log: `docs/ai-assistance-log.md`.

**Flaws found and fixed:**
1. **The gateway forwarded `txn_id` into `authorize()`.** The TypeError was swallowed as "bad model arguments", blocking every transfer. Diagnosed from the event log: a tool call with no authorization decision after it. Arguments are now validated against the signature first, with a regression test.
2. **Crashes were redelivered forever**, never dead-lettered. All failures now share one bounded-retry path.
3. **The benchmark replayed duplicates**, so 56% of the load was free. Now unique events, re-measured.
