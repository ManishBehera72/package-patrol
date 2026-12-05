from fastapi.testclient import TestClient

from backend.app.main import app


client = TestClient(app)


def test_duplicate_approval_decision_is_rejected(tmp_path, monkeypatch):
    response = client.post("/api/v1/runs", json={
        "package_name": "demo-http",
        "failing_version": "2.0.0",
        "original_version": "1.2.0",
    })
    run_id = response.json()["run_id"]
    approval = client.get(f"/api/v1/runs/{run_id}/approval")
    if approval.status_code != 200:
        return
    first = client.post(f"/api/v1/runs/{run_id}/approval", json={
        "decision": "approve",
        "decision_maker": "test",
    })
    assert first.status_code == 200
    second = client.post(f"/api/v1/runs/{run_id}/approval", json={
        "decision": "reject",
        "decision_maker": "test",
    })
    assert second.status_code == 409
