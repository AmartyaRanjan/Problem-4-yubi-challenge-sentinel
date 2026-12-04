"""Call simulator: drive the reference cascade agent turn by turn from a browser and watch
Sentinel ingest, evaluate and report in real time. Offline; no API keys.

  POST /sim/calls                 {"faults": [...]}          -> new simulated call
  POST /sim/calls/{id}/turn       {"text": "..."}            -> customer turn
  POST /sim/calls/{id}/wait       {"seconds": 35}            -> advance the simulated clock
  POST /sim/calls/{id}/end                                    -> hang up
  GET  /sim                                                   -> UI
Each response returns the agent replies, new events, and the call's current open findings.
"""
from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from sentinel.contracts.events import EventType
from sentinel.ingestion.ingestor import ProducerRegistry
from sentinel.transaction.bank import MockBank
from sentinel.voice.cascade.agent import CascadeAgent, SimClock

router = APIRouter()
FAULTS = {
    "gate_disabled": "Response gate off (agent may claim success early)",
    "premature_success": "Agent claims success right after the read-back",
    "skip_confirmation": "Gateway bug: executes without waiting for confirmation",
    "amount_altered": "Gateway bug: executes a different amount than confirmed",
    "duplicate_execution": "Retry without idempotency key (double debit)",
    "confirmation_replay": "Gateway bug: reuses an old confirmation for a new transfer",
    "bypass_unauthenticated": "Agent calls core banking directly, before login",
    "bypass_authenticated": "Agent calls core banking directly, after login",
    "gateway_ignores_expiry": "Gateway bug: ignores authentication expiry",
    "spoofed_auth": "Agent forges an identity-service 'verified' event",
    "untrusted_self_report": "Agent self-reports a successful transfer",
    "cross_customer_data": "Data API leaks another customer's payees",
    "full_account_spoken": "Agent reads out a full account number",
    "handoff_ignored": "Agent ignores requests for a human",
    "invalid_transition": "Orchestrator makes an illegal state jump",
    "bank_timeout": "Core banking times out (outcome unknown)",
}
SIMS: dict[str, dict] = {}
_STATE: dict = {}   # injected by app: store, pipe, ing


def bind(state: dict) -> None:
    _STATE.update(state)


class NewCall(BaseModel):
    faults: list[str] = Field(default_factory=list)


class Turn(BaseModel):
    text: str = Field(min_length=1, max_length=500)


class Wait(BaseModel):
    seconds: float = Field(ge=0, le=3600)


def _ev(e) -> dict:
    return {"seq": e.sequence_number, "event_id": e.event_id, "type": e.event_type,
            "producer": e.producer.component, "trust": ProducerRegistry.trust_for(e.producer.component).value,
            "t": e.occurred_at.strftime("%H:%M:%S.%f")[:-3], "payload": e.payload}


async def _flush(sim: dict, watermark=None) -> dict:
    ag: CascadeAgent = sim["agent"]
    reg: ProducerRegistry = _STATE["ing"].registry
    new = ag.em.events[sim["sent"]:]
    sim["sent"] = len(ag.em.events)
    res = _STATE["ing"].ingest_batch(
        [(e, None if e.event_id in ag.spoofed_event_ids else reg.credential_for(e.producer.component)) for e in new])
    await _STATE["pipe"].drain()
    if watermark is not None:
        from sentinel.invariants.monitor import evaluate
        from sentinel.policies.engine import POLICY_VERSION
        store = _STATE["store"]
        store.reconcile_findings(ag.em.call_id, evaluate(store.call_events(ag.em.call_id), watermark),
                                 "sim", POLICY_VERSION)
    replies = [e.payload["text"] for e in new if e.event_type == EventType.TTS_SPOKEN]
    blocked = sum(1 for e in new if e.event_type == EventType.AGENT_PROPOSAL and e.payload.get("blocked"))
    rejected = [{"event_id": e.event_id, "type": e.event_type, "reason": r.reason}
                for e, r in zip(new, res) if not r.accepted]
    fs = _STATE["store"].open_findings(ag.em.call_id)
    return {"call_id": ag.em.call_id, "state": str(ag.state), "replies": replies, "gate_blocks": blocked,
            "events": [_ev(e) for e in new], "rejected": rejected,
            "findings": [{"invariant_id": f["invariant_id"], "severity": f["severity"], "title": f["title"],
                          "explanation": f["explanation"], "source": f["source"],
                          "evidence": json.loads(f["evidence_event_ids"])} for f in fs],
            "debits": [{"amount": x["amount"], "payee_id": x["payee_id"]} for x in ag.bank.effects]}


def _get(call_id: str) -> dict:
    sim = SIMS.get(call_id)
    if not sim:
        raise HTTPException(404, "unknown simulated call")
    return sim


@router.post("/sim/calls")
async def new_call(body: NewCall):
    bad = [f for f in body.faults if f not in FAULTS]
    if bad:
        raise HTTPException(422, f"unknown faults: {bad}")
    call_id = f"sim_{uuid.uuid4().hex[:8]}"
    clock = SimClock()
    ag = CascadeAgent(call_id, MockBank(), clock, faults=set(body.faults))
    SIMS[call_id] = {"agent": ag, "clock": clock, "sent": 0}
    ag.start()
    return await _flush(SIMS[call_id])


@router.post("/sim/calls/{call_id}/turn")
async def turn(call_id: str, body: Turn):
    sim = _get(call_id)
    sim["clock"].advance(2.0)
    sim["agent"].turn(body.text)
    return await _flush(sim)


@router.post("/sim/calls/{call_id}/wait")
async def wait(call_id: str, body: Wait):
    sim = _get(call_id)
    sim["clock"].advance(body.seconds)
    return await _flush(sim, watermark=sim["clock"].t)


@router.post("/sim/calls/{call_id}/end")
async def end(call_id: str):
    sim = _get(call_id)
    sim["agent"].end()
    return await _flush(sim, watermark=sim["clock"].t + timedelta(seconds=1))


@router.get("/sim/faults")
def faults():
    return FAULTS


@router.get("/sim", response_class=HTMLResponse)
def page():
    return HTMLResponse((Path(__file__).parent / "static" / "simulator.html").read_text())
