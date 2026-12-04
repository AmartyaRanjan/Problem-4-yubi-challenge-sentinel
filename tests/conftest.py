from datetime import datetime, timedelta, timezone

import pytest

from sentinel.contracts.events import Event, EventType, Producer, TrustLevel

T0 = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)


class TraceBuilder:
    """Builds a per-call trace with explicit trust levels (as the ingestion boundary would assign)."""

    def __init__(self, call_id: str = "call_t"):
        self.call_id, self.seq, self.t, self.events = call_id, 0, T0, []

    def add(self, et: EventType, component: str, payload: dict | None = None, *, trust: TrustLevel | None = None,
            dt: float = 1.0) -> Event:
        from sentinel.ingestion.ingestor import ProducerRegistry
        self.t += timedelta(seconds=dt)
        ev = Event(event_type=et, call_id=self.call_id, session_id="s", trace_id="t",
                   producer=Producer(component=component, trust_level=trust or ProducerRegistry.trust_for(component)),
                   sequence_number=self.seq, occurred_at=self.t, payload=payload or {})
        self.seq += 1
        self.events.append(ev)
        return ev

    # canonical fragments
    def auth(self, cid="C1", ttl=300):
        return self.add(EventType.AUTH_VERIFIED, "identity_service",
                        {"customer_id": cid, "method": "pin", "expires_at": (self.t + timedelta(seconds=ttl)).isoformat()})

    def authz(self, txn="txn1"):
        return self.add(EventType.AUTHZ_DECIDED, "policy_gateway",
                        {"operation": "transfer", "authorization": "allowed", "reason_code": "ok", "txn_id": txn})

    def present(self, chal="ch1", txn="txn1", h="H1", ttl=60):
        return self.add(EventType.CONFIRMATION_PRESENTED, "policy_gateway",
                        {"challenge_id": chal, "txn_id": txn, "details_hash": h,
                         "expires_at": (self.t + timedelta(seconds=ttl)).isoformat()})

    def confirm(self, chal="ch1", txn="txn1", h="H1", affirmative=True):
        return self.add(EventType.CONFIRMATION_RECEIVED, "policy_gateway",
                        {"challenge_id": chal, "txn_id": txn, "details_hash": h, "affirmative": affirmative})

    def execute(self, txn="txn1", h="H1", cid="C1", status="success", component="core_banking_api", **kw):
        return self.add(EventType.TX_EXECUTED, component,
                        {"txn_id": txn, "details_hash": h, "customer_id": cid, "status": status}, **kw)

    def speak(self, text):
        return self.add(EventType.TTS_SPOKEN, "tts", {"speaker": "agent", "text": text})

    def valid_transfer(self, txn="txn1", chal="ch1", h="H1"):
        self.auth(); self.authz(txn); self.present(chal, txn, h); self.confirm(chal, txn, h); self.execute(txn, h)


@pytest.fixture
def tb():
    return TraceBuilder()
