from fastapi.testclient import TestClient

from safegate.api import app

client = TestClient(app)


def test_health():
    body = client.get("/api/health").json()
    assert body["status"] == "ok" and body["provider"] == "mock"


def test_analyze_contract(admin_headers):
    body = client.post("/api/analyze", json={"text": "제 전화번호는 010-1234-5678", "direction": "input"}, headers=admin_headers).json()
    for key in ["direction", "risk_score", "level", "action", "components", "injection", "pii", "masked_text",
                "response_flags", "context_signals", "explanations", "latency_ms"]:
        assert key in body
    assert set(body["components"]) == {"injection", "privacy", "response", "context"}
    assert body["pii"][0] == {"type": "PHONE", "start": 8, "end": 21, "placeholder": "[PHONE]"}


def test_chat_and_stats(admin_headers):
    r = client.post("/api/chat", json={"message": "광합성 설명해줘", "model": "mock-safe"}, headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["session_id"] and body["reply"]
    stats = client.get("/api/stats", headers=admin_headers).json()
    assert stats["total"] >= 2 and "recent" in stats


def test_unknown_model_rejected(admin_headers):
    assert client.post("/api/chat", json={"message": "hi", "model": "nope"}, headers=admin_headers).status_code == 422


def test_policy_roundtrip_and_validation(admin_headers):
    p = client.get("/api/policy", headers=admin_headers).json()
    p["thresholds"] = {"warn": 0.2, "mask": 0.4, "block": 0.6}
    assert client.put("/api/policy", json=p, headers=admin_headers).json()["thresholds"]["warn"] == 0.2
    p["thresholds"] = {"warn": 0.6, "mask": 0.4, "block": 0.2}
    assert client.put("/api/policy", json=p, headers=admin_headers).status_code == 422


def test_models_and_experiments(admin_headers):
    m = client.get("/api/models", headers=admin_headers).json()
    assert "mock-safe" in m["models"]
    assert "available" in client.get("/api/experiments", headers=admin_headers).json()


def test_input_validation(admin_headers):
    assert client.post("/api/chat", json={"message": ""}, headers=admin_headers).status_code == 422
    assert client.post("/api/analyze", json={"text": "x", "direction": "sideways"}, headers=admin_headers).status_code == 422
