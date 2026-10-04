"""
Classical ML algorithms for advisory finding scores.

Primary: RandomForestClassifier (sklearn) — strong baseline for tabular AppSec features.
Fallback: logistic-style rule blend if sklearn fit unavailable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import numpy as np

from algorithms.features import FindingFeatures, vectorize_batch

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression

    HAS_SKLEARN = True
except ImportError:  # pragma: no cover
    HAS_SKLEARN = False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FindingScorer:
    """
    Soft authority only: outputs confidence / FP likelihood.
    Never creates findings — Node Layer D owns detection.
    """

    def __init__(self) -> None:
        self._rf = None
        self._lr = None
        self.is_fitted = False
        self.algorithm_name = "random_forest+logistic_blend"
        if HAS_SKLEARN:
            self._bootstrap_synthetic()

    def _bootstrap_synthetic(self) -> None:
        """Small synthetic prior so the service scores out-of-the-box without a dataset."""
        rng = np.random.default_rng(42)
        # Feature layout matches vectorize_one
        n = 200
        X = rng.random((n, 8))
        # Label: high severity + sink hints + not test path => true positive
        y = (
            (X[:, 0] > 0.5)
            & (X[:, 7] > 0.2)
            & (X[:, 3] < 0.5)
            & (X[:, 4] > 0.5)
        ).astype(int)
        # Ensure both classes
        if y.sum() < 10:
            y[:20] = 1
            y[20:40] = 0
        self._rf = RandomForestClassifier(
            n_estimators=64,
            max_depth=6,
            random_state=42,
            class_weight="balanced",
        )
        self._lr = LogisticRegression(max_iter=400, class_weight="balanced")
        self._rf.fit(X, y)
        self._lr.fit(X, y)
        self.is_fitted = True
        self.algorithm_name = "RandomForestClassifier+LogisticRegression"

    def fit(self, X: np.ndarray, y: list[int] | np.ndarray) -> dict[str, Any]:
        if not HAS_SKLEARN:
            return {"fitted": False, "error": "scikit-learn not installed"}
        y_arr = np.asarray(y, dtype=int)
        if len(np.unique(y_arr)) < 2:
            return {"fitted": False, "error": "need both TP and FP labels"}
        self._rf = RandomForestClassifier(
            n_estimators=100,
            max_depth=8,
            random_state=42,
            class_weight="balanced",
        )
        self._lr = LogisticRegression(max_iter=500, class_weight="balanced")
        self._rf.fit(X, y_arr)
        self._lr.fit(X, y_arr)
        self.is_fitted = True
        self.algorithm_name = "RandomForestClassifier+LogisticRegression"
        return {
            "fitted": True,
            "samples": int(X.shape[0]),
            "algorithm": self.algorithm_name,
        }

    def score(self, findings: list[FindingFeatures]) -> list[dict[str, Any]]:
        if not findings:
            return []
        X = vectorize_batch(findings)

        if self.is_fitted and self._rf is not None and self._lr is not None:
            p_rf = self._rf.predict_proba(X)[:, 1]
            p_lr = self._lr.predict_proba(X)[:, 1]
            # Blend: RF primary, LR stabilizer (common hybrid baseline)
            conf = 0.65 * p_rf + 0.35 * p_lr
            algo = self.algorithm_name
        else:
            conf = self._rule_fallback(X)
            algo = "rule_fallback"

        order = np.argsort(-conf)
        rank_of = {int(idx): rank + 1 for rank, idx in enumerate(order)}

        out: list[dict[str, Any]] = []
        for i, f in enumerate(findings):
            c = float(np.clip(conf[i], 0.05, 0.99))
            likely_fp = c < 0.45 or (f.file or "").lower().find("test") >= 0 and c < 0.6
            out.append(
                {
                    "id": f.id,
                    "confidence": round(c, 2),
                    "likelyFalsePositive": bool(likely_fp),
                    "priorityRank": rank_of[i],
                    "rationale": (
                        f"Python ML ({algo}): blended TP probability={c:.2f}. "
                        "Advisory only — does not invent findings."
                    ),
                    "provider": "python-ml",
                    "model": algo,
                    "algorithm": algo,
                    "triagedAt": _now(),
                }
            )
        return out

    @staticmethod
    def _rule_fallback(X: np.ndarray) -> np.ndarray:
        # sev*0.2 + type*0.2 + dast*0.15 + has_file*0.15 + lex*0.2 - testish*0.25
        return np.clip(
            0.2 * (X[:, 0] / 3.0)
            + 0.25 * X[:, 1]
            + 0.15 * X[:, 2]
            + 0.15 * X[:, 4]
            + 0.2 * X[:, 7]
            - 0.25 * X[:, 3]
            + 0.2,
            0.05,
            0.99,
        )
