"""T-A1-GATE-09 (Python side): the token guards every /v1 route, and the sklearn path sees placeholders.

The sidecar app is called in process through FastAPI's test client; the API's own test drives the
same routes over a real socket.
"""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from gate_samples import UPPER, draw

import app.main as sidecar

V1_CALLS = [
    ("/v1/score", {"findings": [{"id": "f1", "title": "SQL injection"}]}),
    ("/v1/train", {"findings": [{"id": "f1"}, {"id": "f2"}], "labels": [1, 0]}),
    ("/v1/gate/prepare", {"spans": [{"text": "const a = 1;", "provenance": "code"}], "settings": {}}),
    ("/v1/gate/validate", {"reply": "{}", "canaries": {"instruction": "CANARY-I-1", "data": "CANARY-D-1"}}),
    ("/v1/reach", {"files": [{"path": "svc.py", "content": "x = 1\n"}], "queries": [{"id": "q1", "symbols": ["yaml.load"]}]}),
    ("/v1/reach/diff-symbols", {"source": "x = 1\n", "lines": [1]}),
]


@pytest.fixture
def client():
    return TestClient(sidecar.app)


@pytest.fixture
def token(monkeypatch):
    value = secrets.token_hex(16)
    monkeypatch.setenv("AI_PYTHON_TOKEN", value)
    return value


@pytest.mark.parametrize("route,body", V1_CALLS, ids=[c[0] for c in V1_CALLS])
def test_with_a_token_set_every_v1_route_refuses_a_request_without_it(client, token, route, body):
    assert client.post(route, json=body).status_code == 401
    assert client.post(route, json=body, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post(route, json=body, headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert client.post(route, json=body, headers={"X-Spectra-Token": token}).status_code == 200


@pytest.mark.parametrize("route,body", V1_CALLS, ids=[c[0] for c in V1_CALLS])
def test_with_no_token_set_the_sidecar_answers_as_it_always_has(client, monkeypatch, route, body):
    monkeypatch.delenv("AI_PYTHON_TOKEN", raising=False)
    assert client.post(route, json=body).status_code == 200


def test_health_stays_open(client, token):
    assert client.get("/health").json()["ok"] is True


def test_the_scorer_receives_placeholders_when_the_gate_asks(client, monkeypatch):
    monkeypatch.delenv("AI_PYTHON_TOKEN", raising=False)
    key = "AKIA" + draw(UPPER, 16)
    seen = []
    real = sidecar.scorer.score
    monkeypatch.setattr(sidecar.scorer, "score", lambda feats: (seen.extend(feats), real(feats))[1])
    finding = {"id": "f1", "title": "Hard-coded key", "description": f"key {key} in config", "snippet": f'const k = "{key}";'}

    gated = client.post("/v1/score", json={"findings": [finding], "redact": True}).json()
    assert key not in repr(seen) and "«SECRET:aws-access-key#1»" in seen[0].snippet
    assert gated["redacted"] == 1 and key not in str(gated["inputs"])

    seen.clear()
    plain = client.post("/v1/score", json={"findings": [finding]}).json()
    assert key in seen[0].snippet, "without the flag the scorer gets what it always got"
    assert set(plain) == {"scores", "algorithm"}, "and the answer has the shape it always had"


def test_prepare_refuses_an_unknown_provenance_and_validate_returns_the_retry(client, monkeypatch):
    monkeypatch.delenv("AI_PYTHON_TOKEN", raising=False)
    refused = client.post("/v1/gate/prepare", json={"spans": [{"text": "x", "provenance": "website"}]})
    assert refused.status_code == 422

    prepared = client.post("/v1/gate/prepare", json={"spans": [{"text": "Return JSON.", "provenance": "system"}, {"text": "x", "provenance": "code"}], "settings": {"promptVersion": "t"}}).json()
    verdict = client.post(
        "/v1/gate/validate",
        json={"reply": '{"wrong": 1}', "canaries": prepared["canaries"], "schema": {"type": "object", "required": ["findings"]}, "messages": prepared["messages"]},
    ).json()
    assert verdict["outcome"] == "schema_failed"
    assert verdict["retryMessages"][:2] == prepared["messages"] and "findings" in verdict["retryMessages"][-1]["content"]
