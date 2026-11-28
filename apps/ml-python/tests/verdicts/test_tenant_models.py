"""T-A2-VRD-08 (Python side): one model per tenant, labels redacted on the way in, kept across a restart.

The sidecar app is called in process through FastAPI's test client, with the model directory set
to a temporary folder for the test. Credentials below are drawn fresh per run and belong to nobody.
"""

from __future__ import annotations

import secrets
import string

import pytest
from fastapi.testclient import TestClient

import app.main as sidecar
from algorithms.tenant_models import TenantModels

ALPHABET = string.ascii_uppercase + string.digits


def draw(n: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


@pytest.fixture
def models(tmp_path, monkeypatch):
    monkeypatch.delenv("AI_PYTHON_TOKEN", raising=False)
    registry = TenantModels(sidecar.scorer, tmp_path, min_labels=4)
    monkeypatch.setattr(sidecar, "models", registry)
    return registry


@pytest.fixture
def client():
    return TestClient(sidecar.app)


def finding(i: int, snippet: str = "db.query(sql)") -> dict:
    return {"id": f"f{i}", "type": "sqli", "severity": "high", "title": "SQL injection", "file": "src/app.js", "line": 10 + i, "snippet": snippet}


def test_labels_train_the_tenants_own_model_and_nobody_elses(client, models, tmp_path):
    key = "AKIA" + draw(16)
    rows = [finding(1, f'const key = "{key}";'), finding(2), finding(3), finding(4)]
    labels = [1, 0, 1, 0]

    # Three labels: not enough, the tenant still scores with the shared bootstrap.
    first = client.post("/v1/train", json={"tenant_id": "tenant-a", "findings": rows[:3], "labels": labels[:3]}).json()
    assert first["ok"] is True and first["fitted"] is False and first["labels"] == 3
    assert models.scorer_for("tenant-a") is sidecar.scorer

    # The fourth: fitted on the tenant's labels, the bootstrap replaced for this tenant only.
    second = client.post("/v1/train", json={"tenant_id": "tenant-a", "findings": rows[3:], "labels": labels[3:]}).json()
    assert second["ok"] is True and second["fitted"] is True and second["replacedBootstrap"] is True and second["labels"] == 4
    assert models.scorer_for("tenant-a") is not sidecar.scorer
    assert models.scorer_for("tenant-b") is sidecar.scorer
    assert models.scorer_for(None) is sidecar.scorer

    files = sorted(p.name for p in tmp_path.glob("*.joblib"))
    assert files == ["tenant-a.joblib"], "one file, for the one tenant that taught anything"
    assert key.encode() not in (tmp_path / "tenant-a.joblib").read_bytes(), "the credential beside a label is in no file"

    # Scoring names the tenant's model; another tenant gets the shared one.
    mine = client.post("/v1/score", json={"tenant_id": "tenant-a", "findings": [finding(9)]}).json()
    theirs = client.post("/v1/score", json={"tenant_id": "tenant-b", "findings": [finding(9)]}).json()
    assert mine["scores"][0]["id"] == "f9" and theirs["scores"][0]["id"] == "f9"


def test_a_restart_keeps_what_the_tenant_taught(client, models, tmp_path):
    rows = [finding(1), finding(2), finding(3), finding(4), finding(5)]
    client.post("/v1/train", json={"tenant_id": "tenant-r", "findings": rows, "labels": [1, 0, 1, 0, 1]})
    assert models.model("tenant-r").fitted_on == 5

    again = TenantModels(sidecar.scorer, tmp_path, min_labels=4)
    reloaded = again.model("tenant-r")
    assert reloaded.y.tolist() == [1, 0, 1, 0, 1]
    assert reloaded.fitted_on == 5
    assert again.scorer_for("tenant-r") is not sidecar.scorer, "the model is fitted again from the stored labels"
    assert again.scorer_for("tenant-x") is sidecar.scorer


def test_text_is_redacted_before_it_is_vectorised(client, models, monkeypatch):
    seen: list[list[str]] = []
    real = models.train

    def spy(tenant_id, feats, labels):
        seen.append([f.snippet or "" for f in feats])
        return real(tenant_id, feats, labels)

    monkeypatch.setattr(models, "train", spy)
    key = "AKIA" + draw(16)
    client.post("/v1/train", json={"tenant_id": "tenant-s", "findings": [finding(1, f'const key = "{key}";'), finding(2)], "labels": [1, 0]})
    assert seen and key not in seen[0][0]
    assert "«SECRET:" in seen[0][0]


def test_a_file_of_another_tenant_is_refused(tmp_path):
    import joblib

    joblib.dump({"tenant_id": "someone-else", "X": [], "y": [], "fitted_on": 0}, tmp_path / "tenant-z.joblib")
    registry = TenantModels(sidecar.scorer, tmp_path, min_labels=4)
    with pytest.raises(ValueError):
        registry.model("tenant-z")
