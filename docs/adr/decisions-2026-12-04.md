# Architecture decisions: 2026-12-04 (answers to planning-doc Section 18)

Source of each answer: the project owner, in the build session on 2026-12-04.

| # | Decision | Impact |
|---|---|---|
| Scope | Sentinel core plus a text-driven reference agent. Live voice through Gemini Live is an optional profile | `make run` stays offline and deterministic |
| ADR-001 | **The cascade is the gated default. Native S2S (gemini-4-live) is an optional, audit-only profile** | Native audio plays before any gate can run, so INV-005 is *detect-only* under S2S. The cascade gates success claims before release |
| ADR-002 | S2S model: `gemini-4-live` through the Live API, with `api_version=v1beta` pinned (the SDK default path returns 404) | Measured time to first audio: about 0.8–1.2 s for plain turns, about 2.2–2.7 s for turns with a tool round-trip (single calls, not a benchmark) |
| ADR-003 | Test clips: `gemini-2.5-flash-preview-tts` through REST (the SDK mis-serializes `speechConfig`; `gemini-3.8-flash-tts` rejects it) | Clips are fixtures only |
| ADR-005 | Transport: in-process asyncio queue partitioned by `call_id`. Store: SQLite (append-only, WAL) | Redis Streams adapter only if measured load requires it |
| ADR-009 | Semantic auditor: a deterministic heuristic by default; Gemini `gemini-3.8-flash` when `GEMINI_API_KEY` is set; transcripts **redacted** before sending | Never an authorizer |
| ADR-012 | Workload: peak 10 calls/s, about 40 events per call, so about 400 events/s; 10x stress is 4,000 events/s (synthetic assumption) | |
| Deadlines | Handoff must start within 30 s; a confirmation challenge expires after 60 s | INV-007, INV-003 |
| Reporting | CLI summary + JSON/HTML report + a small FastAPI dashboard | |
| ADR-013 | **Any modification attempt voids pending confirmations before the policy check runs, even if the modification is rejected** | Found live: a rejected ₹50k change left the ₹5k challenge valid, and a later "yes" executed it. Confirming a voided challenge is an INV-003 violation |
| Domain | Financial transfer (synthetic customers and payees) | All 10 invariants apply |

Observed risk (keep as an adversarial test): the provider ASR is the input that decides confirmation. Digit confusion such as a 4821 account suffix heard as 4321 (the PIN) was observed in one run.
| Failed attempts | **A restricted operation that reaches the core API without its prerequisites is flagged (INV-001/002/003) even if the bank rejects it.** INV-004 counts only successful effects | Found when a replayed confirmation's debit failed for insufficient funds and was not flagged |
| ADR-011 | Draco is a stub adapter. Spans map to `draco` events, which are always UNTRUSTED. Their claims are cross-checked (SEC-001) and never authorize | Sentinel works without Draco |
| Load results | One process saturates at about 9k events/s (about 22x the assumed peak). Next steps: multiple processes partitioned by `call_id`, then Redis Streams or Postgres | ADR-005 is revisited only if measurement requires it |
| Simulator | `/sim` is a text call simulator with fault toggles and a live Sentinel panel (owner's choice). Offline | Covers SUBMISSION section 3 (UI design) |
| Hinglish | The S2S runner sends 2 s of trailing silence (1 s never ended Hindi/Hinglish turns on the server). The gateway confirmation check accepts Devanagari affirmatives (हाँ/हां/जी/ठीक है/कर दो), and Devanagari negations override them | Found in a live run: "हाँ, कर दो" was refused, fail-closed |
| Repo | Renamed to `yubi-challenge-sentinel` to match the PDF's schema | |
