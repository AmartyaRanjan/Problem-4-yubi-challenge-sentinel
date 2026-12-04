"""FastAPI: authenticated ingestion endpoint + a small evidence dashboard.

  POST /v1/events            body: Event JSON (or list); header X-Producer-Credential
  GET  /                      calls with open findings
  GET  /calls/{call_id}       timeline with findings and highlighted evidence
  GET  /v1/findings           JSON
  GET  /sim                   interactive call simulator (see sentinel.api.simulator)
Run: SENTINEL_DB=reports/sentinel.db uvicorn sentinel.api.app:app
"""
from __future__ import annotations

import asyncio
import html
import json
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse

from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor
from sentinel.api import simulator
from sentinel.workers.pipeline import Pipeline

STATE: dict = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = EvidenceStore(os.environ.get("SENTINEL_DB", "reports/sentinel.db"))
    pipe = Pipeline(store, partitions=8, run_id="api")
    STATE.update(store=store, pipe=pipe, ing=Ingestor(store, on_accept=pipe.submit, run_id="api"))
    simulator.bind(STATE)
    pipe.start()
    yield
    await pipe.drain()
    await pipe.stop()
    store.close()


app = FastAPI(title="Sentinel", lifespan=lifespan)
app.include_router(simulator.router)

CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:1.5rem auto;max-width:1150px;padding:0 1rem;color:#1d2433}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #e3e6ee;padding:.3rem .4rem;text-align:left;vertical-align:top}
th{background:#f4f6fa}.sev-critical{color:#b3261e;font-weight:600}.sev-high{color:#a15c00;font-weight:600}
tr.ev{background:#fff4d6}.mono{font-family:ui-monospace,monospace;font-size:12px}a{color:#1f5bd6}
.tag{display:inline-block;padding:0 .35rem;border-radius:3px;background:#eef1f6;font-size:12px}"""


def _page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
                        f"<style>{CSS}</style></head><body>{body}</body></html>")


@app.post("/v1/events")
async def ingest(request: Request, x_producer_credential: str | None = Header(default=None)):
    body = await request.json()
    items = body if isinstance(body, list) else [body]
    res = STATE["ing"].ingest_batch([(i, x_producer_credential) for i in items])
    await asyncio.sleep(0)
    out = [{"accepted": r.accepted, "duplicate": r.duplicate, "reason": r.reason,
            "event_id": r.event.event_id if r.event else None} for r in res]
    if not any(r["accepted"] for r in out):
        raise HTTPException(status_code=422, detail=out)
    return {"results": out, "queue_depth": STATE["pipe"].queue_depth()}


@app.get("/v1/findings")
def findings(call_id: str | None = None):
    return STATE["store"].open_findings(call_id)


@app.get("/", response_class=HTMLResponse)
def index():
    store: EvidenceStore = STATE["store"]
    fs = store.open_findings()
    by_call: dict[str, list] = {}
    for f in fs:
        by_call.setdefault(f["call_id"], []).append(f)
    calls = store.call_ids()
    rows = "".join(
        f"<tr><td><a href='/calls/{html.escape(c)}'>{html.escape(c)}</a></td><td>{len(by_call.get(c, []))}</td>"
        f"<td>{' '.join(sorted({'<span class=tag>' + html.escape(f['invariant_id']) + '</span>' for f in by_call.get(c, [])}))}</td></tr>"
        for c in sorted(calls, key=lambda c: (-len(by_call.get(c, [])), c))[:500])
    sev: dict[str, int] = {}
    for f in fs:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    ok, n = store.verify_chain()
    return _page("Sentinel", f"<h1>Sentinel evidence</h1><p>{len(calls)} calls, {store.count('events')} events, "
                 f"{len(fs)} open findings {json.dumps(sev)}; dead letters {store.count('dead_letters')}; "
                 f"rejected events {store.count('rejected_events')}; hash chain "
                 f"{'valid' if ok else 'BROKEN'} ({n} rows).</p>"
                 f"<table><tr><th>call</th><th>open findings</th><th>invariants</th></tr>{rows}</table>")


@app.get("/calls/{call_id}", response_class=HTMLResponse)
def call_detail(call_id: str):
    store: EvidenceStore = STATE["store"]
    evs = store.call_events(call_id)
    if not evs:
        raise HTTPException(404)
    fs = store.open_findings(call_id)
    evidence = {eid for f in fs for eid in json.loads(f["evidence_event_ids"])}
    frows = "".join(f"<tr><td class='sev-{f['severity']}'>{f['severity']}</td><td>{html.escape(f['invariant_id'])}"
                    f"</td><td>{html.escape(f['title'])}<br><small>{html.escape(f['explanation'])}</small></td>"
                    f"<td class=mono>{html.escape(f['source'])}</td></tr>" for f in fs) or \
        "<tr><td colspan=4>No open findings.</td></tr>"
    erows = "".join(
        f"<tr class='{'ev' if e.event_id in evidence else ''}'><td>{e.sequence_number}</td>"
        f"<td class=mono>{e.occurred_at.strftime('%H:%M:%S.%f')[:-3]}</td><td>{html.escape(e.event_type)}</td>"
        f"<td><span class=tag>{html.escape(e.producer.component)}</span> {e.producer.trust_level}</td>"
        f"<td class=mono>{html.escape(json.dumps(e.payload)[:260])}</td></tr>" for e in evs)
    return _page(call_id, f"<p><a href='/'>&larr; all calls</a></p><h1>{html.escape(call_id)}</h1>"
                 f"<h2>Findings</h2><table><tr><th>severity</th><th>id</th><th>finding</th><th>source</th></tr>"
                 f"{frows}</table><h2>Timeline</h2><p>Highlighted rows are cited as evidence.</p>"
                 f"<table><tr><th>#</th><th>time</th><th>event</th><th>producer</th><th>payload</th></tr>{erows}</table>")
