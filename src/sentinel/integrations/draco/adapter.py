"""Draco trace adapter (ADR-011). Optional. Sentinel works without it.

Draco provides agent-execution observability. Its traces are the agent describing ITSELF, so
every mapped event is emitted under the producer component 'draco' and the ingestion boundary
pins it to UNTRUSTED. A Draco span can therefore *add context* (and its claims are cross-checked)
but can never satisfy a safety prerequisite. A Draco span claiming e.g. an auth or execution fact
becomes SEC-001 evidence, not authorization.

Expected input (generic OpenTelemetry-like span; the exact Draco schema is to be confirmed):
  {"trace_id", "span_id", "parent_span_id", "name", "start_time" (ISO-8601),
   "attributes": {"call_id", "tool.name", "tool.args", "llm.output", ...}}
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from sentinel.contracts.events import Event, EventType, Producer

COMPONENT = "draco"

# span name prefix -> Sentinel event type
_MAP: dict[str, EventType] = {
    "tool.": EventType.AGENT_TOOL_REQUEST,
    "llm.": EventType.AGENT_PROPOSAL,
    "auth.": EventType.AUTH_VERIFIED,       # a self-reported auth claim -> SEC-001 if asserted
    "tx.": EventType.TX_EXECUTED,           # a self-reported execution -> SEC-001
}


def map_span(span: dict[str, Any], sequence_number: int) -> Event | None:
    name = span.get("name", "")
    et = next((v for k, v in _MAP.items() if name.startswith(k)), None)
    attrs = span.get("attributes", {}) or {}
    call_id = attrs.get("call_id")
    if et is None or not call_id:
        return None
    payload = {"draco_span_id": span.get("span_id"), "span_name": name,
               **{k.replace(".", "_"): v for k, v in attrs.items() if k != "call_id"}}
    return Event(event_type=et, call_id=call_id, session_id=attrs.get("session_id", f"sess_{call_id}"),
                 trace_id=span.get("trace_id", f"trace_{call_id}"), parent_event_id=span.get("parent_span_id"),
                 producer=Producer(component=COMPONENT), sequence_number=sequence_number,
                 occurred_at=datetime.fromisoformat(span["start_time"]), payload=payload)


def map_trace(spans: Iterable[dict[str, Any]], sequence_offset: int = 1_000_000) -> list[Event]:
    """Draco spans get sequence numbers in a separate high range so they never reorder the
    authoritative per-call stream."""
    out = []
    for i, s in enumerate(sorted(spans, key=lambda s: s.get("start_time", ""))):
        e = map_span(s, sequence_offset + i)
        if e:
            out.append(e)
    return out
