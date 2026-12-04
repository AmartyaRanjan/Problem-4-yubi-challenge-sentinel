from fastapi.testclient import TestClient

from sentinel.ingestion.ingestor import ProducerRegistry


def test_ingest_and_dashboard(tmp_path, monkeypatch, tb):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "api.db"))
    from sentinel.api.app import app
    reg = ProducerRegistry()
    tb.authz(); tb.present(); tb.confirm(); ex = tb.execute()      # no authentication -> INV-001
    with TestClient(app) as c:
        for e in tb.events:
            r = c.post("/v1/events", content=e.model_dump_json(),
                       headers={"X-Producer-Credential": reg.credential_for(e.producer.component)})
            assert r.status_code == 200, r.text
        spoof = c.post("/v1/events", content=tb.auth().model_dump_json())          # no credential
        assert spoof.status_code == 422
        import time
        for _ in range(50):
            fs = c.get("/v1/findings").json()
            if any(f["invariant_id"] == "INV-001" for f in fs):
                break
            time.sleep(0.02)
        assert {"INV-001", "SEC-001"} <= {f["invariant_id"] for f in fs}
        page = c.get(f"/calls/{tb.call_id}").text
        assert "INV-001" in page and "<tr class='ev'>" in page          # evidence row highlighted
        assert ex.event_id in {e for f in fs for e in __import__('json').loads(f['evidence_event_ids'])}
        assert "hash chain valid" in c.get("/").text
