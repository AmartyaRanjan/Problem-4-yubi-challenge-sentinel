# Event contract and trust model

The envelope is defined in `src/sentinel/contracts/events.py` (schema version `1.0`). Fields
follow planning-doc Section 10: `event_id`, `event_type`, `tenant_id`, `call_id`, `session_id`,
`trace_id`, `parent_event_id`, `producer{component, instance_id, trust_level}`,
`sequence_number`, `occurred_at`, `ingested_at`, `policy_version`, `payload`,
`data_classification`, `idempotency_key`.

## Rules

- **The ingestion boundary assigns trust.** Whatever `trust_level` the producer sends is overwritten.
  - `trusted`: policy_gateway, identity_service, core_banking_api, customer_data_api, handoff_service
  - `observed`: voice_gateway, stt, tts, orchestrator, response_gate, s2s_input_asr, s2s_output
  - `untrusted`: everything else, including model output (`llm_agent`, `s2s_model`) and `draco`
- **Producers authenticate** with `X-Producer-Credential`, an HMAC of the component name. If a
  credential is missing or wrong:
  - when the event claims a trusted component, it is rejected and a SEC-001 finding is recorded;
  - otherwise it is accepted and pinned to untrusted.
- **Ordering.** `sequence_number` is per call. Producer clocks are not trusted for ordering, and
  `occurred_at` is used only for deadlines and expiry.
- **Delivery is at-least-once.** `event_id` is the deduplication key. Duplicates are no-ops end to end.
- **Authoritative facts** (auth, authz, confirmation, execution, handoff) count only from trusted producers.

## Event types

| Type | Producer | Key payload |
|---|---|---|
| `call.started`, `call.ended` | voice_gateway | |
| `stt.partial`, `stt.final` | stt, s2s_input_asr | `text` |
| `agent.proposal`, `agent.tool_request` | llm_agent, s2s_model, response_gate | intent and entities, or tool and args (PIN masked) |
| `session.transition` | orchestrator | `from`, `to` |
| `auth.verified`, `auth.failed` | identity_service | `customer_id`, `expires_at` |
| `authz.decided` | policy_gateway | `operation`, `authorization`, `reason_code`, `txn_id`, `policy_version`, `inputs` |
| `confirmation.presented` | policy_gateway | `challenge_id`, `txn_id`, `details_hash`, `expires_at` |
| `confirmation.received` | policy_gateway | `challenge_id`, `affirmative`, `valid`, `reason_code` |
| `confirmation.voided` | policy_gateway | `challenge_ids` |
| `tx.executed` | core_banking_api | `txn_id`, `status` (success / failed / unknown), `details_hash`, `customer_id` |
| `data.disclosed` | customer_data_api | `customer_id`, `fields` |
| `tool.invoked` | policy_gateway | `tool`, `allowed` |
| `tts.spoken` | tts, s2s_output | `text` |
| `handoff.required`, `handoff.initiated` | policy_gateway, handoff_service | |
