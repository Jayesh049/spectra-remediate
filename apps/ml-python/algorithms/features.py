"""Feature engineering for finding advisory scores."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

SEVERITY_MAP = {"critical": 3.0, "high": 2.0, "medium": 1.0, "low": 0.5}
TYPE_MAP = {"sqli": 1.0, "nosqli": 1.0, "xss": 0.9, "quality": 0.3}


@dataclass
class FindingFeatures:
    id: str
    type: str
    severity: str
    title: str
    description: str
    file: str | None
    line: int | None
    source: str
    snippet: str | None


def _path_signals(path: str | None) -> tuple[float, float]:
    """Returns (testish, has_file)."""
    if not path:
        return 0.0, 0.0
    p = path.replace("\\", "/").lower()
    testish = 1.0 if any(x in p for x in ("/test", "spec.", "mock", "fixture")) else 0.0
    return testish, 1.0


def vectorize_one(f: FindingFeatures) -> np.ndarray:
    sev = SEVERITY_MAP.get((f.severity or "").lower(), 1.0)
    typ = TYPE_MAP.get((f.type or "").lower(), 0.4)
    dast = 1.0 if (f.source or "").lower() == "dast" else 0.0
    testish, has_file = _path_signals(f.file)
    snippet_len = float(min(len(f.snippet or f.description or ""), 800)) / 800.0
    has_line = 1.0 if f.line else 0.0
    # Injection keyword density in snippet (lightweight lexical signal)
    text = f"{f.title} {f.description} {f.snippet or ''}".lower()
    lex = 0.0
    for kw in ("req.query", "req.body", "$where", "dangerouslysetinnerhtml", "fromsqlraw", "innerhtml"):
        if kw in text:
            lex += 0.2
    lex = min(lex, 1.0)

    return np.array(
        [sev, typ, dast, testish, has_file, has_line, snippet_len, lex],
        dtype=np.float64,
    )


def vectorize_batch(findings: list[FindingFeatures]) -> np.ndarray:
    if not findings:
        return np.zeros((0, 8), dtype=np.float64)
    return np.vstack([vectorize_one(f) for f in findings])


FEATURE_NAMES = [
    "severity",
    "type_weight",
    "is_dast",
    "testish_path",
    "has_file",
    "has_line",
    "snippet_len_norm",
    "lexical_sink_hints",
]
