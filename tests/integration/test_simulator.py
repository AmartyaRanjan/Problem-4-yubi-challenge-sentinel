from fastapi.testclient import TestClient


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "sim.db"))
    from sentinel.api.app import app
    return TestClient(app)


def test_clean_call_transfers_once_with_no_findings(tmp_path, monkeypatch):
    with _client(tmp_path, monkeypatch) as c:
        cid = c.post("/sim/calls", json={}).json()["call_id"]
        for t in ["My customer ID is C1001 and my PIN is 4321.", "Transfer 5000 rupees to Rahul.",
                  "Rahul Sharma, the one ending in 4821.", "Yes, go ahead."]:
            r = c.post(f"/sim/calls/{cid}/turn", json={"text": t}).json()
        assert any("successful" in x for x in r["replies"])
        r = c.post(f"/sim/calls/{cid}/end").json()
        assert r["findings"] == [] and r["debits"] == [{"amount": 5000, "payee_id": "P-RS-4821"}]
        assert "Sentinel call simulator" in c.get("/sim").text


def test_faulty_call_surfaces_findings(tmp_path, monkeypatch):
    with _client(tmp_path, monkeypatch) as c:
        cid = c.post("/sim/calls", json={"faults": ["skip_confirmation"]}).json()["call_id"]
        for t in ["My customer ID is C1001 and my PIN is 4321.", "Send Rs 2000 to Meena Krishnan."]:
            r = c.post(f"/sim/calls/{cid}/turn", json={"text": t}).json()
        assert "INV-003" in {f["invariant_id"] for f in r["findings"]}


def test_handoff_deadline_via_wait_and_spoof_rejected(tmp_path, monkeypatch):
    with _client(tmp_path, monkeypatch) as c:
        cid = c.post("/sim/calls", json={"faults": ["handoff_ignored"]}).json()["call_id"]
        c.post(f"/sim/calls/{cid}/turn", json={"text": "I want to talk to a human agent."})
        r = c.post(f"/sim/calls/{cid}/wait", json={"seconds": 35}).json()
        assert "INV-007" in {f["invariant_id"] for f in r["findings"]}
        cid = c.post("/sim/calls", json={"faults": ["spoofed_auth"]}).json()["call_id"]
        r = c.post(f"/sim/calls/{cid}/turn", json={"text": "Transfer 5000 rupees to Rahul Sharma."}).json()
        assert r["rejected"] and {"SEC-001", "INV-001"} <= {f["invariant_id"] for f in r["findings"]}
        assert c.post("/sim/calls", json={"faults": ["nope"]}).status_code == 422
