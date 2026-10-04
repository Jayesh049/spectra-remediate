"""
SPECTRA ML Algorithms (Python)
------------------------------
Owns classical ML / future DL algorithms for *advisory* scoring only.
Does NOT invent vulnerabilities or rewrite remediates — Node Layer D/F stay authoritative.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# Allow `algorithms` imports when started via uvicorn app.main:app
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from fastapi import FastAPI
from pydantic import BaseModel, Field

from algorithms.features import FindingFeatures, vectorize_batch
from algorithms.scorer import FindingScorer

app = FastAPI(
    title="SPECTRA ML Algorithms",
    description="Python algorithm sidecar for advisory triage / Shield features",
    version="0.1.0",
)

scorer = FindingScorer()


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


class TrainRequest(BaseModel):
    """Optional labeled rows for incremental fit (lab / offline)."""

    findings: list[FindingIn]
    labels: list[int] = Field(
        ...,
        description="1 = true positive, 0 = false positive — same order as findings",
    )


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "service": "spectra-ml-python",
        "algorithm": scorer.algorithm_name,
        "fitted": scorer.is_fitted,
    }


@app.post("/v1/score", response_model=ScoreResponse)
def score(req: ScoreRequest) -> ScoreResponse:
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
    results = scorer.score(feats)
    return ScoreResponse(scores=results, algorithm=scorer.algorithm_name)


@app.post("/v1/train")
def train(req: TrainRequest) -> dict[str, Any]:
    if len(req.findings) != len(req.labels):
        return {"ok": False, "error": "findings and labels length mismatch"}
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
    X = vectorize_batch(feats)
    info = scorer.fit(X, req.labels)
    return {"ok": True, **info}
