"""POST /v1/reach and POST /v1/reach/diff-symbols (Phase 2, WP-2.2 and WP-2.1): the wire contract."""

import pytest
from fastapi.testclient import TestClient

import app.main as sidecar

VIEW = (
    "import yaml\n"
    "from flask import Flask, request\n"
    "app = Flask(__name__)\n\n"
    "@app.route('/import', methods=['POST'])\n"
    "def import_config():\n"
    "    return yaml.load(request.data)\n"
)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("AI_PYTHON_TOKEN", raising=False)
    return TestClient(sidecar.app)


def reach_body(files, queries):
    return {"files": [{"path": p, "content": c} for p, c in files.items()], "queries": [{"id": q, "symbols": s} for q, s in queries.items()]}


def test_reach_answers_each_query_with_the_engine_version(client):
    r = client.post("/v1/reach", json=reach_body({"app/views.py": VIEW}, {"hit": ["yaml.load"], "miss": ["json.loads"]}))
    assert r.status_code == 200
    body = r.json()
    assert body["engine"] == "reach-1.1.0"
    by_id = {x["id"]: x for x in body["results"]}
    assert by_id["hit"]["status"] == "reachable"
    assert by_id["hit"]["path"][-1] == "yaml.load"
    assert by_id["miss"]["status"] == "not_reachable"


@pytest.mark.parametrize("path", ["../secret.py", "/abs/x.py", "C:/x.py", "a\\b.py", "notes.txt"])
def test_reach_refuses_paths_outside_the_snapshot(client, path):
    r = client.post("/v1/reach", json=reach_body({path: "x = 1\n"}, {"q": ["yaml.load"]}))
    assert r.status_code == 422


def test_reach_refuses_symbols_that_are_not_names(client):
    r = client.post("/v1/reach", json=reach_body({"a.py": "x = 1\n"}, {"q": ["yaml.load; drop"]}))
    assert r.status_code == 422


def test_reach_refuses_an_oversize_file(client):
    r = client.post("/v1/reach", json=reach_body({"big.py": "x" * 1_000_001}, {"q": ["yaml.load"]}))
    assert r.status_code == 413


def test_diff_symbols_names_the_function_around_each_line(client):
    source = "import os\n\ndef load(raw):\n    return raw\n"
    r = client.post("/v1/reach/diff-symbols", json={"source": source, "lines": [1, 4]})
    assert r.status_code == 200
    assert r.json()["results"] == [
        {"line": 1, "qualname": None},
        {"line": 4, "qualname": "load"},
    ]


def test_diff_symbols_refuses_line_zero(client):
    r = client.post("/v1/reach/diff-symbols", json={"source": "x = 1\n", "lines": [0]})
    assert r.status_code == 422
