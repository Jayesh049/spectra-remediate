"""
SPECTRA ML Algorithms (Python)
------------------------------
Owns classical ML / future DL algorithms for *advisory* scoring only.
Does NOT invent vulnerabilities or rewrite remediates — Node Layer D/F stay authoritative.

13 October 2026 (P1, QUARANTINE-GATE): the LLM gate's two routes, /v1/gate/prepare and
/v1/gate/validate, and a shared token. Once AI_PYTHON_TOKEN is set in the sidecar's environment,
every /v1 route refuses a request that does not carry it, /v1/score and /v1/train included; with it
unset the sidecar answers as it always has. /health stays open and says nothing about the data.
"""

from __future__ import annotations

import hmac
import os
import sys
from pathlib import Path
from typing import Any

# Allow `algorithms` imports when started via uvicorn app.main:app
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from algorithms.features import FindingFeatures, vectorize_batch
from algorithms.scorer import FindingScorer
from algorithms.tenant_models import TenantModels
from spectra_analysis.gate import engine as gate
from spectra_analysis.gate.redact import redact
from spectra_analysis.reach import service as reach_service

app = FastAPI(
    title="SPECTRA ML Algorithms",
    description="Python algorithm sidecar for advisory triage / Shield features",
    version="0.1.0",
)

scorer = FindingScorer()
# One model per tenant, trained on that tenant's labels and kept on disk (04 VERDICT-MEMORY, P2);
# a tenant without enough labels, or no tenant at all, scores with the shared bootstrap above.
models = TenantModels(scorer)


def _token_from_env_file() -> None:
    """The API reads the repository's .env; the sidecar is started on its own, so it reads the one
    line it needs from the same file, and only when the variable is not already set."""
    if os.environ.get("AI_PYTHON_TOKEN"):
        return
    env_file = _ROOT.parents[1] / ".env"
    try:
        lines = env_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        key, _, value = line.strip().partition("=")
        if key.strip() == "AI_PYTHON_TOKEN" and value.strip():
            os.environ["AI_PYTHON_TOKEN"] = value.strip().strip("\"'")
            return


_token_from_env_file()


def require_token(authorization: str | None = Header(default=None), x_spectra_token: str | None = Header(default=None)) -> None:
    """The shared token, read from the environment on every request, compared in constant time."""
    expected = os.environ.get("AI_PYTHON_TOKEN", "")
    if not expected:
        return
    given = x_spectra_token or ""
    if not given and authorization and authorization.lower().startswith("bearer "):
        given = authorization[7:]
    if not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="This sidecar needs its token (AI_PYTHON_TOKEN).")


v1 = APIRouter(prefix="/v1", dependencies=[Depends(require_token)])


class FindingIn(BaseModel):
    id: str
    type: str = "unknown"
    severity: str = "medium"
    title: str = ""
    description: str = ""
    file: str | None = None
    line: int | None = None
    source: str = "sast"
    snippet: str | None = None


class ScoreRequest(BaseModel):
    findings: list[FindingIn] = Field(default_factory=list)
    # Set by the API when the gate is on: the text fields are redacted before the scorer sees them,
    # and the redacted findings come back so the call can be recorded as the scorer saw it.
    redact: bool = False
    # The tenant whose model scores; none means the shared bootstrap.
    tenant_id: str | None = None


class ScoreOut(BaseModel):
    id: str
    confidence: float
    likelyFalsePositive: bool
    priorityRank: int
    rationale: str
    provider: str = "python-ml"
    model: str
    algorithm: str
    triagedAt: str


class ScoreResponse(BaseModel):
    scores: list[ScoreOut]
    algorithm: str
    redacted: int | None = None
    inputs: list[FindingIn] | None = None


class TrainRequest(BaseModel):
    """Optional labeled rows for incremental fit (lab / offline)."""

    findings: list[FindingIn]
    labels: list[int] = Field(
        ...,
        description="1 = true positive, 0 = false positive, same order as findings",
    )
    # The tenant the labels belong to: its model, and nobody else's, learns from them.
    tenant_id: str | None = None
    # Text fields are redacted before anything is stored or learned; off only for the lab path.
    redact: bool = True


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "service": "spectra-ml-python",
        "algorithm": scorer.algorithm_name,
        "fitted": scorer.is_fitted,
        "models": models.summary(),
    }


def _redacted_findings(findings: list[FindingIn]) -> tuple[list[FindingIn], int]:
    """Title, description and snippet with every secret and piece of personal data replaced."""
    kinds: dict[str, int] = {}
    seen: dict[str, str] = {}
    out = []
    for f in findings:
        fields = {}
        for name in ("title", "description", "snippet"):
            value = getattr(f, name)
            if value:
                r = redact(value, start=kinds, seen=seen)
                kinds = r.kinds
                seen.update({v: k for k, v in r.placeholders.items()})
                value = r.text
            fields[name] = value
        out.append(f.model_copy(update=fields))
    return out, len(seen)


@v1.post("/score", response_model=ScoreResponse, response_model_exclude_none=True)
def score(req: ScoreRequest) -> ScoreResponse:
    redacted: int | None = None
    if req.redact:
        req.findings, redacted = _redacted_findings(req.findings)
    feats = [
        FindingFeatures(
            id=f.id,
            type=f.type,
            severity=f.severity,
            title=f.title,
            description=f.description,
            file=f.file,
            line=f.line,
            source=f.source,
            snippet=f.snippet,
        )
        for f in req.findings
    ]
    active = models.scorer_for(req.tenant_id)
    results = active.score(feats)
    if req.redact:
        return ScoreResponse(scores=results, algorithm=active.algorithm_name, redacted=redacted, inputs=req.findings)
    return ScoreResponse(scores=results, algorithm=active.algorithm_name)


@v1.post("/train")
def train(req: TrainRequest) -> dict[str, Any]:
    if len(req.findings) != len(req.labels):
        return {"ok": False, "error": "findings and labels length mismatch"}
    if req.redact:
        req.findings, _ = _redacted_findings(req.findings)
    feats = [
        FindingFeatures(
            id=f.id,
            type=f.type,
            severity=f.severity,
            title=f.title,
            description=f.description,
            file=f.file,
            line=f.line,
            source=f.source,
            snippet=f.snippet,
        )
        for f in req.findings
    ]
    info = models.train(req.tenant_id, feats, req.labels)
    return {"ok": True, **info}


class GateSpanIn(BaseModel):
    text: str
    provenance: str
    label: str = ""
    path: str | None = None
    line: int | None = None


class GatePrepareIn(BaseModel):
    spans: list[GateSpanIn]
    settings: dict[str, Any] = Field(default_factory=dict)
    callsToday: int = 0
    jsonReply: bool = True


class GateValidateIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    reply: str
    canaries: dict[str, str]
    shape: dict[str, Any] | None = Field(default=None, alias="schema")
    # The messages of the call, so a reply of the wrong shape comes back with the stricter retry.
    messages: list[dict[str, str]] | None = None


@v1.post("/gate/prepare")
def gate_prepare(req: GatePrepareIn) -> dict[str, Any]:
    """Spans with provenance in; the messages to send, the canaries and the placeholder map out, or
    the reason no call should be made. The settings come from the API with every request."""
    try:
        prepared = gate.prepare([s.model_dump() for s in req.spans], req.settings, calls_today=req.callsToday, json_reply=req.jsonReply)
    except (TypeError, ValueError) as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return prepared.to_dict()


@v1.post("/gate/validate")
def gate_validate(req: GateValidateIn) -> dict[str, Any]:
    """A reply in; ok, rejected for a canary, or the wrong shape (with the retry to send) out."""
    verdict = gate.judge(req.reply, req.canaries, req.shape)
    out: dict[str, Any] = {"ok": verdict.ok, "outcome": verdict.outcome, "reason": verdict.reason, "parsed": verdict.parsed, "problems": verdict.problems}
    if verdict.outcome == "schema_failed" and req.messages:
        out["retryMessages"] = gate.stricter(req.messages, verdict.problems)
    return out


class ReachFileIn(BaseModel):
    path: str
    content: str


class ReachQueryIn(BaseModel):
    id: str
    symbols: list[str]


class ReachIn(BaseModel):
    """One project snapshot (its Python files) and the findings' vulnerable symbols to look for in it."""

    files: list[ReachFileIn]
    queries: list[ReachQueryIn]


class DiffSymbolsIn(BaseModel):
    """A file as it was before a fix, and the 1-based lines the fix changed in it."""

    source: str
    lines: list[int]


@v1.post("/reach")
def reach(req: ReachIn) -> dict[str, Any]:
    """Reachable, unknown or not_reachable for each query, with the call path when one exists (WP-2.2)."""
    try:
        files = reach_service.check_files([(f.path, f.content) for f in req.files])
        queries = reach_service.check_queries([(q.id, q.symbols) for q in req.queries])
    except reach_service.RequestError as error:
        raise HTTPException(status_code=error.status, detail=str(error)) from error
    return reach_service.assess(files, queries)


@v1.post("/reach/diff-symbols")
def reach_diff_symbols(req: DiffSymbolsIn) -> dict[str, Any]:
    """The qualified name of the function around each changed line; none for module code, comments, docstrings (WP-2.1)."""
    try:
        reach_service.check_diff(req.source, req.lines)
    except reach_service.RequestError as error:
        raise HTTPException(status_code=error.status, detail=str(error)) from error
    return reach_service.diff_symbols(req.source, req.lines)


app.include_router(v1)
