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
4. The read-back is bound to a hash of the details, expires after 60 s, and any change voids it.
5. Only the customer's "yes" confirms. The debit runs once (idempotency key); timeouts are reconciled, never retried.
6. A response gate blocks "successful" until the bank confirms.
7. Sentinel audits every event; findings cite evidence.

**Trade-off.** Critical rules are prevented *and* detected. Native speech-to-speech (`gemini-4-live`) plays audio before any gate, so it is audit-only; the cascade is the gated default.

## 3. User Interface Design
**Evaluation report:** `docs/report.html` (self-contained; download and open). `/sim` is a call simulator with 16 fault toggles, a live event stream and findings that highlight their evidence. `/` is the evidence dashboard.

## 4. System Architecture & Technical Approach
A call is a sequence of events ordered by sequence number. Invariants are runtime monitors over it, for example:
- execute ⇒ authenticated ∧ authorized ∧ confirmed(hash)
- at most one successful effect per transaction
- claimed success ⇒ earlier authoritative success
- a customer's debits across *all* calls ≤ daily limit

Findings are a pure function of the deduplicated, ordered events, so duplicates, reordering and replay converge; late evidence retracts a finding through an appended revision.

Ingestion authenticates producers (HMAC) and assigns trust; model output is untrusted. Storage is append-only SQLite with a SHA-256 hash chain. Workers are asyncio queues partitioned by `call_id` with bounded retries and a dead-letter queue. The semantic auditor is a heuristic or `gemini-3.8-flash` (redacted). Kafka is unjustified at measured load.

## 5. Invariants, Concurrency & Edge Conditions
**Guaranteed:** no action without authentication, authorization and a detail-bound confirmation; no double debit; no success claim before the bank confirms; no out-of-scope disclosure; handoff within 30 s; valid state transitions only; idempotent duplicate delivery; crash survival; spoofed trusted facts rejected; the daily limit holds across concurrent calls (atomic check-and-reserve).

**Tested** (175 tests, 26 scenarios, randomized and held-out seeds): injection, bypass, forged events, altered or replayed confirmations, double debit, expired auth, leaks, ignored handoff, timeouts, reordering, duplicates, crashes, poison messages, concurrent daily-limit races.

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** 8 vCPU Xeon @ 2.2 GHz, Python 3.12.15, one process.

**Detection (400 calls under chaos + 200 held-out):** precision and recall 1.0 for every invariant, 0% critical escapes. Duplicate replay, replay determinism and crash recovery produce identical findings. Faults are synthetic: this is specification conformance, not field recall.

**Full 100,000-call day** (overlapping calls, 5% faults, 50k customers): 3.6M events, 1,779 calls live at peak, **100% of calls match their labels exactly**, p99 event→finding 53 ms, **10.2× headroom** over the 362 ev/s peak.

**Load:** 400 ev/s p99 3.1 ms; 10× (4,000 ev/s) p99 25 ms; saturation about 9.4k ev/s.

**Semantic auditor (30 labelled rows):** injection recall 0.57 heuristic, 1.0 Gemini (p50 2.8 s).

**Voice:** time to first audio 1.1–1.5 s; about ₹5/min (measured tokens).

**Extraction red team (open-source agent):** 797 attacks, from CRMArena-Pro (arXiv:2505.18878), AgentInjectionBench and our own set. Guardrails OFF leaked 11, including the system prompt, the PIN and an unprompted canary. ON leaked 0, with no benign request blocked.

## 7. Trade-Off Analysis & Scalability Limits
- Re-evaluating a call per event costs O(n); a call cache keeps 580-event calls at p99 22 ms.
- SQLite means zero operations overhead but a single writer.
- Speech regexes are script-specific: a Hinglish "हाँ" was refused (fail-closed) until Devanagari patterns were added. Production should confirm via keypad (DTMF).

**Beyond 10×,** the shared event loop and SQLite writer dominate. Remediation: one process per partition, Redis Streams or Kafka when needed, Postgres, a shared ledger row per customer-day.

## 8. AI Assistance Audit Log
**Tools:** Claude Code (Claude Opus 5.5) for design, code and tests; Gemini for voice and audit. Full log: `docs/ai-assistance-log.md` (9 entries).

**Flaws found and fixed:**
1. **The gateway forwarded `txn_id` into `authorize()`**; the TypeError was swallowed as "bad arguments", blocking every transfer. Diagnosed from the event log; arguments are now validated against the signature first.
2. **The daily limit was tracked per call**, so parallel calls could each spend the full limit. Fixed with a shared atomic ledger and the cross-call invariant INV-011.
3. **Payee lookup matched substrings** ("Neha" matched "Sneha"). The 100k-call benchmark exposed it as one mismatched call; fixed with a regression test.
