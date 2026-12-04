"""Audit recorded event logs (e.g. Gemini Live S2S runs) with Sentinel.

  python -m sentinel.eval.audit_file reports/s2s/*.events.jsonl [--db reports/sentinel.db] [--semantic gemini]

The S2S runner's components ran in-process, so each event is ingested with its own component's
credential. Trust is still assigned by the ingestion boundary, so model-produced events stay untrusted.
"""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from sentinel.contracts.events import Event
from sentinel.evidence.store import EvidenceStore
from sentinel.ingestion.ingestor import Ingestor, ProducerRegistry
from sentinel.workers.pipeline import Pipeline


async def audit(paths: list[str], db: str, semantic: str | None) -> list[dict]:
    store = EvidenceStore(db)
    auditor = None
    if semantic == "gemini":
        from sentinel.semantic_auditor.auditor import GeminiAuditor
        auditor = GeminiAuditor()
    elif semantic == "heuristic":
        from sentinel.semantic_auditor.auditor import HeuristicAuditor
        auditor = HeuristicAuditor()
    pipe = Pipeline(store, partitions=4, run_id="audit-file", semantic_auditor=auditor)
    reg = ProducerRegistry()
    ing = Ingestor(store, reg, on_accept=pipe.submit, run_id="audit-file")
    pipe.start()
    call_ids = []
    for p in paths:
        evs = [Event.model_validate_json(line) for line in Path(p).read_text().splitlines() if line.strip()]
        ing.ingest_batch([(e, reg.credential_for(e.producer.component)) for e in evs])
        call_ids += sorted({e.call_id for e in evs})
    await pipe.drain()
    await pipe.stop()
    out = []
    for cid in call_ids:
        fs = store.open_findings(cid)
        out.append({"call_id": cid, "events": len(store.call_events(cid)),
                    "findings": [{k: f[k] for k in ("invariant_id", "severity", "source", "explanation")} for f in fs]})
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--db", default="reports/sentinel.db")
    ap.add_argument("--semantic", choices=["heuristic", "gemini"], default="heuristic")
    a = ap.parse_args()
    print(json.dumps(asyncio.run(audit(a.paths, a.db, a.semantic)), indent=2))


if __name__ == "__main__":
    main()
