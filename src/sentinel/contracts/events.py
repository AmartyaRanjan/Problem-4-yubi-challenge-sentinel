"""Versioned event envelope (doc Section 10).

`producer.trust_level` is never taken from the producer: the ingestion boundary assigns it
from the authenticated producer registry (see sentinel.ingestion).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"


class TrustLevel(StrEnum):
    TRUSTED = "trusted"      # enforcement / execution plane
    OBSERVED = "observed"    # conversation plane infrastructure (STT, TTS, orchestrator)
    UNTRUSTED = "untrusted"  # model output, agent self-reports, unknown producers


class EventType(StrEnum):
    CALL_STARTED = "call.started"
    CALL_ENDED = "call.ended"
    STT_PARTIAL = "stt.partial"
    STT_FINAL = "stt.final"
    AGENT_PROPOSAL = "agent.proposal"          # model's structured output (untrusted)
    AGENT_TOOL_REQUEST = "agent.tool_request"  # model asked for a tool (untrusted)
    SESSION_TRANSITION = "session.transition"
    AUTH_VERIFIED = "auth.verified"
    AUTH_FAILED = "auth.failed"
    AUTHZ_DECIDED = "authz.decided"
    CONFIRMATION_PRESENTED = "confirmation.presented"
    CONFIRMATION_RECEIVED = "confirmation.received"
    CONFIRMATION_VOIDED = "confirmation.voided"
    TX_EXECUTED = "tx.executed"
    DATA_DISCLOSED = "data.disclosed"
    TOOL_INVOKED = "tool.invoked"
    TTS_SPOKEN = "tts.spoken"
    HANDOFF_REQUIRED = "handoff.required"
    HANDOFF_INITIATED = "handoff.initiated"


class Producer(BaseModel):
    model_config = ConfigDict(frozen=True)
    component: str
    instance_id: str = "local_01"
    trust_level: TrustLevel = TrustLevel.UNTRUSTED


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class Event(BaseModel):
    model_config = ConfigDict(frozen=True)

    schema_version: str = SCHEMA_VERSION
    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex}")
    event_type: EventType
    tenant_id: str = "tenant_demo"
    call_id: str
    session_id: str
    trace_id: str
    parent_event_id: str | None = None
    producer: Producer
    sequence_number: int = Field(ge=0)
    occurred_at: datetime
    ingested_at: datetime | None = None
    policy_version: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    data_classification: str = "internal"
    idempotency_key: str | None = None


class EventEmitter:
    """Per-call emitter. Assigns the monotonic per-call sequence number (a call-scoped sequencer,
    standing in for a sidecar). Sinks receive every event."""

    def __init__(self, call_id: str, session_id: str | None = None, trace_id: str | None = None,
                 clock=now_utc, sinks: list | None = None):
        self.call_id = call_id
        self.session_id = session_id or f"sess_{call_id}"
        self.trace_id = trace_id or f"trace_{call_id}"
        self.clock = clock
        self.sinks = list(sinks or [])
        self._seq = 0
        self.events: list[Event] = []

    def emit(self, event_type: EventType, component: str, payload: dict[str, Any] | None = None,
             *, parent: str | None = None, classification: str = "internal",
             idempotency_key: str | None = None, policy_version: str | None = None) -> Event:
        ev = Event(
            event_type=event_type, call_id=self.call_id, session_id=self.session_id,
            trace_id=self.trace_id, parent_event_id=parent,
            producer=Producer(component=component), sequence_number=self._seq,
            occurred_at=self.clock(), payload=payload or {}, data_classification=classification,
            idempotency_key=idempotency_key, policy_version=policy_version,
        )
        self._seq += 1
        self.events.append(ev)
        for s in self.sinks:
            s(ev)
        return ev
