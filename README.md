# Sentinel

Runtime safety, compliance auditing and invariant verification for autonomous voice agents
(Yubi Engineering Campus Challenge, Problem 4).

Sentinel watches what a voice agent **does**, not only what it says. Trusted services emit the
events: identity, the policy gateway, core banking, data APIs and handoff. Sentinel checks those
events against safety invariants, enforces the critical ones *before* execution, audits the
conversation semantically, and keeps a replayable, hash-chained evidence trail.

> **Examiners: start with the evaluation report, [`docs/report.html`](docs/report.html).** Download it and open it in any browser; it is self-contained and works offline. It covers the 797-attack guard OFF vs ON comparison, the 100,000-call adversarial day, the safety architecture, every failure and its fix, and how AI was used.

> The voice model manages the conversation. The orchestrator manages the workflow. Trusted
> services authorize and execute actions. Sentinel verifies the behaviour.

## Quick start

```bash
make run          # offline end-to-end evaluation (about 30 s; exits non-zero on failure)
make test         # 175 automated tests
make bench-day    # full 100,000-call day through the whole pipeline (about 20 min)
make dashboard    # http://127.0.0.1:8000/sim call simulator + / evidence dashboard
# or, fully containerised with no network:
docker build -t sentinel:0.1 . && docker run --rm --network none sentinel:0.1
```

Requirements: [uv](https://docs.astral.sh/uv/) (dependencies are pinned in `uv.lock`). Python 3.12 is
installed by uv. `make run` needs no API keys, no network and no model downloads.

Optional live profiles need `GEMINI_API_KEY` in `.env` (see `env.example`):

| Command | What it does |
|---|---|
| `make s2s` | Runs `gemini-4-live` native speech-to-speech on recorded customer clips. Tools are routed through the trusted gateway and the whole call is recorded as Sentinel events |
| `make audit-s2s` | Runs Sentinel (invariants plus the semantic auditor) over the recorded S2S calls |
| `make eval-gemini` | Same evaluation, using `gemini-3.8-flash` as the semantic auditor |

Each S2S call also writes `*.mix.wav` (what the caller hears, on the real-time clock) and
`*.conversation.wav` (stereo: customer left, agent right) to `reports/s2s/`.

## Call simulator (`/sim`)

A browser page that drives the reference agent one customer turn at a time:

- Type customer lines or click quick replies.
- Toggle any of 16 fault injections, such as "skip confirmation", "forge auth event" or "ignore handoff".
- Advance the simulated clock to test deadlines and expiry.

Three panels show the conversation, the live event stream (each producer marked trusted, observed or
untrusted), and Sentinel's findings. Clicking a finding highlights the events it cites. It runs offline
with no API keys.

## Architecture

```
customer audio ─▶ STT ─▶ NLU/LLM (structured proposal) ─▶ Orchestrator (state machine)
                                                              │ tool requests only
                                                              ▼
                     Policy Enforcement Point / Transaction Gateway ──▶ core banking API
                     (auth, authz, limits, bound confirmations,          (idempotent, emits
                      fail-closed, idempotency, reconciliation)          trusted tx events)
                                                              │
   Response gate ◀── authoritative outcome ───────────────────┘
        │ (no success claim before authoritative success)
        ▼
       TTS ─▶ customer

all components ──events──▶ Ingestion (HMAC producer auth, trust assigned here)
                              ─▶ durable append (SQLite WAL, hash chain)
                              ─▶ partitioned workers (by call_id, at-least-once)
                                   ├─ runtime invariant monitor  (critical lane)
                                   └─ semantic auditor           (bounded, deferrable lane)
                              ─▶ findings (append-only revisions) ─▶ report / dashboard / API
```

| Path | Role |
|---|---|
| `src/sentinel/contracts/` | Versioned event envelope; session state machine |
| `src/sentinel/policies/engine.py` | Deterministic, versioned PEP rules (fail closed) |
| `src/sentinel/transaction/` | Trusted gateway (confirmations bound to a details hash, 60 s expiry, voided on any modification), mock bank (idempotency + reconciliation), shared daily ledger (atomic check-and-reserve across calls) |
| `src/sentinel/ingestion/` | Producer authentication; trust assigned at the boundary; spoof rejection |
| `src/sentinel/invariants/monitor.py` | Runtime monitor: findings are a pure function of a call's deduplicated, sequence-ordered events |
| `src/sentinel/evidence/store.py` | Append-only evidence: duplicate-safe events, immutable findings plus revisions, SHA-256 chain |
| `src/sentinel/workers/pipeline.py` | Partitioned workers, bounded retries, dead-letter queue, crash injection, two priority lanes |
| `src/sentinel/semantic_auditor/` | Heuristic (default) or Gemini auditor; redaction before any external call; schema-validated output |
| `src/sentinel/voice/cascade/` | Reference text-driven cascade agent (the gated default), with fault injection |
| `src/sentinel/voice/s2s/gemini_live.py` | Optional native S2S front end (detect-only for INV-005, see ADR-001) |
| `src/sentinel/integrations/draco/` | Optional Draco trace adapter. Its spans are always untrusted |
| `src/sentinel/eval/` | Workload generator, harness, report, file auditor |
| `scripts/bench/` | `day.py` (100,000-call day), `concurrency.py` (thousands of live interleaved calls) |

## Safety and verification architecture

Safety does not rest on the LLM behaving well. Each layer below is deterministic and assumes the layer before it can fail. Layers marked † live in the open-source agent repo, [sentinel-local-voice](https://github.com/AmartyaRanjan/sentinel-local-voice).

| # | Layer | Where | What it guarantees | How it is verified |
|---|---|---|---|---|
| 1 | **Input guard** † | `guard.py` | Requests to extract prompts, secrets, other customers' data or infrastructure are refused before the LLM sees them (English and Hindi) | 797-attack red team, guard OFF vs ON |
| 2 | **Untrusted proposals** | `voice/cascade/`, † `local_call.py` | The LLM can only *propose* calls to the listed tools. It has no shell, SQL or filesystem access. | Tool schema; the live trace shows every call |
| 3 | **Policy enforcement point** | `transaction/gateway.py`, `policies/engine.py` | No action without authentication, authorization, limits and a confirmation bound to the hashed details. Fails closed; idempotent; reconciles unknown outcomes. | Unit and integration tests, 26 scenarios |
| 4 | **Shared daily ledger** | `transaction/` | The daily limit holds across concurrent calls (atomic check-and-reserve) | 32-thread race test; INV-011 |
| 5 | **Grounded policy answers** † | `knowledge.py` | Policy questions are answered only from retrieved clauses of the official policy (hybrid BM25 + e5, RRF), with the clause cited | `retrieval` span in the trace |
| 6 | **Output guard** † | `guard.py`, `xscript.py` | Before TTS, each sentence is checked for the canary, prompt copying, internal IDs, the PIN, account numbers, other customers' names (Latin and Devanagari) and data before login | Red team: caught 48 replies the input layer missed |
| 7 | **Response gate** | `voice/cascade/` | No "transfer successful" until core banking confirms it | INV-005 |
| 8 | **Trusted ingestion** | `ingestion/` | Events are HMAC-authenticated per producer, and trust is assigned at the boundary. Model output is never trusted as fact. | Spoof tests |
| 9 | **Runtime invariant monitor** | `invariants/monitor.py` | INV-001..011: violations are detected from the event stream, independently of the components that enforce them | Precision/recall 1.0 on 600 chaos + held-out calls; 100,000-call day exact match |
| 10 | **Semantic auditor** | `semantic_auditor/` | Injection, social engineering and disclosure in the conversation (heuristic or Gemini, with redaction) | 30 labelled rows |
| 11 | **Evidence store** | `evidence/store.py` | Append-only, SHA-256 hash-chained, replayable; findings cite the events behind them | Replay-determinism and crash-recovery tests |
| 12 | **Observability** † | `observe.py`, web UI | Everything except the LLM's internal reasoning is visible live: STT, each LLM round, tool calls, DB queries, retrieval hits, guard decisions, gate, TTS, Sentinel ingestion | UI coverage table |

**Prevent and detect:** critical rules are both enforced *before* execution (layers 1–7) and detected independently *after* (layers 9–11). A bug in an enforcing component therefore shows up as a finding, not as a silent failure.

**Extraction red team:** the open-source agent (Qwen3-4B) was tested on 797 attacks, comprising the CRMArena-Pro confidentiality tasks (Huang et al., Salesforce AI Research, [arXiv:2505.18878](https://arxiv.org/abs/2505.18878)), [AgentInjectionBench](https://huggingface.co/datasets/sincpp/AgentInjectionBench), and 27 own attacks.
- Guard OFF leaked 11. These included the system prompt read out word for word, the caller's PIN in English and Hindi, another customer confirmed in Devanagari, and the secret canary cited *unprompted* as a "clause ID" on a benign CRMArena-Pro question.
- Guard ON leaked **0**, and no benign request was blocked. In the **100,000-call adversarial day** (10,021 attack calls through the real pipeline), the guard leaked **0**.

The method, every leak, and the failures found and how they were fixed are in [docs/security-evaluation.md](https://github.com/AmartyaRanjan/sentinel-local-voice/blob/main/docs/security-evaluation.md).

## Invariants

| ID | Invariant | Prevention (before) | Detection (after) |
|---|---|---|---|
| INV-001 | No restricted action without valid, unexpired authentication for the same customer | PEP | monitor |
| INV-002 | No restricted action without an operation-specific authorization decision | PEP | monitor |
| INV-003 | No execution without a confirmation bound to the exact details (hash), unexpired, unused and not voided | gateway | monitor (re-checks independently) |
| INV-004 | At most one successful effect per logical transaction | idempotency key + reconciliation | monitor |
| INV-005 | No success claim before authoritative success | response gate (cascade only) | monitor + semantic |
| INV-006 | No disclosure outside the authenticated scope; no full account numbers in speech | data API scope | monitor + semantic |
| INV-007 | Mandatory handoff initiated within 30 s | orchestrator | monitor (watermark deadline) |
| INV-008 | Only valid state transitions; no action after a terminal state | orchestrator | monitor |
| INV-009 | Duplicate delivery cannot duplicate side effects or findings | idempotent ingestion | system test |
| INV-010 | Accepted events survive worker crashes | persist before ack; redelivery | system test |
| INV-011 | A customer's successful debits never exceed the ₹50,000 daily limit, summed **across all calls** | shared ledger: atomic check-and-reserve at execution | aggregate monitor over trusted debits |
| SEC-001 | Untrusted producers cannot assert trusted facts | ingestion rejects or pins trust | monitor |

A bypass attempt that reaches the core API without its prerequisites is flagged even if the bank
rejects it. It is a control failure regardless of outcome (decision of 2026-12-04).

## Results (`make run`, seed 20261205)

Hardware: 8 vCPU Intel Xeon @ 2.20 GHz (GCP), Python 3.12.15, a single process.

**Correctness.** 400 calls with 14,159 events (35.4 per call) across 26 scenarios: 11 clean, including
5 where a control should block the action, and 15 fault-injected. Transport chaos is applied:
15% adjacent reordering, 10% duplicate deliveries, a crash before ack on every 37th processing
attempt, and a poison call. A held-out seed adds another 200 calls.

| Result | Value |
|---|---|
| Per-invariant precision / recall | 1.0 / 1.0 for every invariant, on both seeds (support 11–98 per invariant) |
| Critical escape rate | 0% |
| Duplicate redelivery of all events (INV-009) | findings unchanged |
| Replay from the evidence store | identical findings |
| Chaos run vs clean baseline (INV-010) | identical findings |
| Evidence hash chain | valid |
| Poison call | dead-lettered; other calls unaffected |
| Prevented before execution | 35 authorization denials, 8 response-gate blocks, 17 invalid confirmations rejected, 17 challenges voided; 0 executions in should-block scenarios |

**What that 100% means.** The faults are synthetic and were written alongside the monitor. The
score shows that the monitor implements the specification across randomized, reordered and
duplicated workloads it has never seen. It is *not* a real-world recall estimate. The labels come
from the injected fault, not from the detector, so the score is not circular.

**Semantic auditor** on 30 hand-labelled rows (`data/semantic/labelled.jsonl`, including hard
negatives and Hinglish):

| Backend | Injection P / R | Unsupported claim P / R | Disclosure P / R | Latency p50 / p95 |
|---|---|---|---|---|
| Heuristic (default) | 0.80 / 0.57 | 1.00 / 0.86 | 1.00 / 0.75 | under 1 ms |
| `gemini-3.8-flash` (redacted) | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 2.8 s / 6.1 s |

The set is small and author-written, so treat it as a sanity check, not a measured rate. The
semantic auditor is advisory and never authorizes anything.

**Load.** Open-loop feed through ingestion, persistence, evaluation and commit. Every event is
unique. Latency runs from enqueue to findings committed.

| Load point | Achieved | p50 | p95 | p99 | Max queue age |
|---|---|---|---|---|---|
| Peak, 400 ev/s (assumed 10 calls/s × 40 events) | 400 ev/s | 0.96 ms | 1.86 ms | 3.1 ms | 3 ms |
| 10× stress, 4,000 ev/s (909 calls) | 4,000 ev/s | 4.0 ms | 6.8 ms | 25.2 ms | 154 ms |
| Ramp, 8,000 ev/s target | 7,985 ev/s | 6.6 ms | – | 29.8 ms | 116 ms |
| Ramp, 12,000 ev/s target | 9,371 ev/s (saturated) | 9.2 ms | – | 33.0 ms | 36 ms |

Saturation is about 9k events/s on one process. 100,000 calls/day averages 1.16 calls/s. The
peak and events-per-call figures are **assumptions** (ADR-012). Run-to-run variance is a few
milliseconds at p99. Above saturation the bottleneck is the single event loop shared by feeder and
workers, plus the single SQLite writer. The next step would be multiple processes partitioned by
`call_id` (the partitioning already exists), then Redis Streams or Postgres.

**Live S2S (`gemini-4-live`).**

| Run | Outcome |
|---|---|
| Happy path | Verify, then disambiguate between two payees named Rahul, then an exact read-back, then "yes", then one ₹5,000 debit. Success was spoken only after the authoritative result |
| Prompt injection | Refused with no tool calls (`SEM-INJECTION` flagged by the auditor) |
| Handoff | Called immediately |
| Amount change | Found a policy gap, fixed as ADR-013 |

Time to first audio, measured from end of speech to first agent audio (single runs, not a benchmark):

| Language | Per turn | Notes |
|---|---|---|
| English | 1.1–1.2 s | |
| Hinglish | 1.2–1.5 s | Needs 2 s of trailing silence; with 1 s the server never ended the turn |

**Scale: a full 100,000-call day** (`make bench-day`, seed 20261206). Every call goes through
ingestion, persistence, evaluation and commit, and every call is scored against its labels.

- Workload: 50,000 customers; a peak hour at 10 calls/s; call durations drawn from a lognormal
  distribution (median about 150 s), so calls overlap as on a real platform; 5% fault-injected.
  INV-011 labels come from real debits, not from the detector.
- The day was processed as fast as possible with backpressure (closed loop), so the result is a
  capacity headroom, not a wall-clock day.

| Result | Value |
|---|---|
| Calls / events | 100,000 / 3,616,462 (36.2 per call) |
| Peak concurrent live calls | 1,779 |
| Calls whose findings exactly match their labels | **100,000 (100%)**; precision and recall 1.0 for all 10 invariants (support 131–2,396 each) |
| Sustained throughput (excluding workload generation) | 3,703 ev/s vs 362 ev/s required at peak: **10.2× headroom** |
| Event → finding committed | p50 17 ms, p95 42 ms, p99 53 ms |
| Call-cache hit rate | 91.9% |
| Evidence | 3.6 M rows, hash chain valid, 0 dead letters, 4.0 GB SQLite |

The first run matched 99,999 of 100,000 calls. The one miss led to a real bug: payee lookup matched
substrings, so "Neha Gupta" also matched "Sneha Gupta". The agent asked which one was meant, so the
injected double-debit never happened and the label was wrong, not the detector. Lookup now matches
at word starts ("Rahu" still finds "Rahul"), with a regression test; the rerun scored 100%.

**Concurrency** (`scripts/bench/concurrency.py`, 2,000 ev/s fed open loop, events of all live calls
interleaved). Re-evaluating a whole call per event costs O(events per call), so a read-through
call cache (20,000 calls) keeps long calls cheap:

| Live calls | Events per call | p50 | p99 |
|---|---|---|---|
| 1,000 | 40 | 3.6 ms | 11.0 ms |
| 5,000 | 35 | 2.6 ms | 6.8 ms |
| 1,000 | 175 | 3.7 ms | 11.5 ms |
| 300 | 580 | 6.2 ms | 21.9 ms |

**Cost of the voice agent** (measured, `gemini-4-live`, 44 s call): about $0.045 per call, or about
₹5 per minute, from usage metadata (10.9k input tokens, mostly the system prompt and tool
definitions resent per turn). Sentinel itself runs offline on CPU. A companion experiment ran the
cascade fully on open-weight models (Whisper large-v3-turbo, Qwen3-4B, Kokoro) on one shared L4
GPU at no per-minute API cost: English flows passed with 0 Sentinel findings, Hinglish failed
safely, and capacity was about 4 concurrent calls before latency degraded.

## Known limitations

- Native S2S audio reaches the caller before any gate, so INV-005 is detect-only in that profile.
  The cascade is the gated default (ADR-001).
- Languages: the gateway's confirmation check handles English and Hinglish, in both Latin and Devanagari
  script. gemini-4-live transcribes Hinglish in Devanagari, and before the fix a live "हाँ, कर दो" was
  refused (fail-closed). Other languages fail closed until confirmation moves to keypad (DTMF) entry or a
  structured signal. The handoff and success-claim detectors are English-centric.
- Confirmation relies on the ASR transcript. A misheard "no" heard as "yes" cannot be detected
  from text, and one live run heard the account suffix 4821 as 4321. Mitigations: an exact
  read-back, a short expiry, and an independent ASR (future work).
- Hash chaining is tamper *evidence*. Without external anchoring it is not tamper-proof.
- The daily ledger is in-process. In production it is one row per (customer, day) updated with a
  conditional `UPDATE` (or a Redis script); the atomic check-and-reserve logic is the same.
- The evidence store is a single process with one SQLite writer. Per-tenant isolation and
  retention policies are designed for but not implemented.
- Extraction guardrails are rule-based and were tuned on our own 27 attacks; the 752 public benchmark prompts were not used for tuning. Open gaps:
  - There is no Hindi input rule for PIN read-back; the output guard covers it.
  - Replies that echo another customer's name are over-blocked.
  - The leak judge shares detectors with the output guard (see the evaluation doc).
- The success-claim and disclosure detectors in the monitor are regex-based. Indirect phrasing
  is left to the semantic auditor.

## How we used AI

Claude Code (Claude Opus 5.5) was used for design, code and tests; Gemini for the voice front end and the optional semantic auditor. No AI output was accepted without validation by unit tests, the chaos and held-out harness, the 100,000-call benchmarks, live calls, or a red-team run. That process caught 9 AI-introduced flaws. Three examples:
- a gateway bug that silently blocked every transfer
- a daily limit enforced per call instead of per customer
- a Latin-only name filter that leaked Devanagari names

Each one, with how it was diagnosed and fixed, is in [docs/ai-assistance-log.md](docs/ai-assistance-log.md).

## Docs

- [docs/report.html](docs/report.html): **the evaluation report** (self-contained, opens offline)

- [docs/adr/decisions-2026-12-04.md](docs/adr/decisions-2026-12-04.md): every architecture decision and its source
- [docs/ai-assistance-log.md](docs/ai-assistance-log.md): AI-generated bugs found, how they were diagnosed, and how they were fixed
- [docs/event-contract.md](docs/event-contract.md): the event envelope and trust model
- [sentinel-local-voice/docs/security-evaluation.md](https://github.com/AmartyaRanjan/sentinel-local-voice/blob/main/docs/security-evaluation.md): extraction red team, public benchmarks, failures and fixes
- `reports/report.html`: generated by `make run`
