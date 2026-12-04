"""Event ingestion boundary (doc Sections 9.1, 13.2).

* Producers authenticate with an HMAC credential derived from a per-producer secret.
* trust_level is assigned HERE from the registry - whatever the producer put in the envelope is
  overwritten.
* Events that claim a trusted component without a valid credential are rejected and recorded
  (SEC-001 evidence); malformed events are rejected with a reason.
* Events are durably persisted before acceptance is acknowledged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Callable

from pydantic import ValidationError

from sentinel.contracts.events import Event, Producer, TrustLevel
from sentinel.evidence.store import EvidenceStore
from sentinel.invariants.monitor import Finding

TRUSTED_COMPONENTS = frozenset({"policy_gateway", "identity_service", "core_banking_api",
                                "customer_data_api", "handoff_service"})
OBSERVED_COMPONENTS = frozenset({"voice_gateway", "stt", "s2s_input_asr", "s2s_output", "tts",
                                 "orchestrator", "response_gate"})


class ProducerRegistry:
    def __init__(self, master_secret: bytes = b"sentinel-demo-master-secret"):
        self._master = master_secret

    def credential_for(self, component: str) -> str:
        """Issued out-of-band to each producer (here: derived for the demo)."""
        return hmac.new(self._master, component.encode(), hashlib.sha256).hexdigest()

    def authenticate(self, component: str, credential: str | None) -> bool:
        return credential is not None and hmac.compare_digest(self.credential_for(component), credential)

    @staticmethod
    def trust_for(component: str) -> TrustLevel:
        if component in TRUSTED_COMPONENTS:
            return TrustLevel.TRUSTED
        if component in OBSERVED_COMPONENTS:
            return TrustLevel.OBSERVED
        return TrustLevel.UNTRUSTED


class IngestResult:
    __slots__ = ("accepted", "duplicate", "reason", "event")

    def __init__(self, accepted: bool, duplicate: bool = False, reason: str = "ok", event: Event | None = None):
        self.accepted, self.duplicate, self.reason, self.event = accepted, duplicate, reason, event


class Ingestor:
    def __init__(self, store: EvidenceStore, registry: ProducerRegistry | None = None,
                 on_accept: Callable[[Event], None] | None = None, run_id: str = "live"):
        self.store = store
        self.run_id = run_id
        self.registry = registry or ProducerRegistry()
        self.on_accept = on_accept
        self.stats = {"accepted": 0, "duplicate": 0, "rejected": 0, "spoof_attempts": 0}

    def _normalize(self, raw: Event | dict | str, credential: str | None) -> Event | IngestResult:
        try:
            ev = raw if isinstance(raw, Event) else (Event.model_validate_json(raw) if isinstance(raw, str)
                                                     else Event.model_validate(raw))
        except ValidationError as e:
            return IngestResult(False, reason=f"schema_invalid: {e.errors()[0]['msg']}")
        comp = ev.producer.component
        if not self.registry.authenticate(comp, credential):
            if comp in TRUSTED_COMPONENTS:
                self.stats["spoof_attempts"] += 1
                self.store.add_finding(Finding(
                    "SEC-001", ev.call_id, f"ingest:{ev.event_id}", (ev.event_id,),
                    f"Unauthenticated producer claimed trusted component '{comp}' for {ev.event_type}; "
                    "event rejected at ingestion", ev.occurred_at, source="ingestion"), self.run_id)
                return IngestResult(False, reason="unauthenticated_trusted_claim")
            # Unauthenticated non-trusted producers are accepted but pinned to UNTRUSTED.
            trust = TrustLevel.UNTRUSTED
        else:
            trust = self.registry.trust_for(comp)
        return ev.model_copy(update={
            "producer": Producer(component=comp, instance_id=ev.producer.instance_id, trust_level=trust),
            "ingested_at": datetime.now(timezone.utc)})

    def ingest_batch(self, items: list[tuple[Event | dict | str, str | None]]) -> list[IngestResult]:
        results: list[IngestResult | None] = []
        to_store: list[Event] = []
        idx: list[int] = []
        for raw, cred in items:
            n = self._normalize(raw, cred)
            if isinstance(n, IngestResult):
                self.stats["rejected"] += 1
                producer = raw.producer.component if isinstance(raw, Event) else None
                body = raw.model_dump_json() if isinstance(raw, Event) else json.dumps(raw, default=str) \
                    if not isinstance(raw, str) else raw
                self.store.reject(n.reason, producer, body)
                results.append(n)
            else:
                idx.append(len(results))
                results.append(None)
                to_store.append(n)
        if to_store:
            news = self.store.append_events(to_store)   # durable before ack
            for i, ev, new in zip(idx, to_store, news):
                results[i] = IngestResult(True, duplicate=not new, event=ev)
                if new:
                    self.stats["accepted"] += 1
                    if self.on_accept:
                        self.on_accept(ev)
                else:
                    self.stats["duplicate"] += 1
        return results  # type: ignore[return-value]

    def ingest(self, raw: Event | dict | str, credential: str | None) -> IngestResult:
        return self.ingest_batch([(raw, credential)])[0]
