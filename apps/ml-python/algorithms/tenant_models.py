"""
One model per tenant (04 VERDICT-MEMORY, WP-A2.7, 22 October 2026).

A tenant's labels (its decisions, applied suggestions and disagreements, as the API sends them to
/v1/train) are kept with the tenant's id in one joblib file each, under SPECTRA_MODEL_DIR
(apps/ml-python/.models by default). While a tenant has fewer than SPECTRA_MIN_LABELS labels, or
not both classes, it scores with the shared synthetic bootstrap; from then on with a model fitted
on its own labels only, refitted on every batch. A restart reloads the files, so nothing a tenant
taught is lost. The feature rows are numbers (algorithms/features.py); the text they came from was
redacted in the sidecar before vectorising and is never written here.
"""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from algorithms.features import FindingFeatures, vectorize_batch
from algorithms.scorer import FindingScorer

DEFAULT_MIN_LABELS = 200
_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]")


def _min_labels() -> int:
    try:
        return max(2, int(os.environ.get("SPECTRA_MIN_LABELS", DEFAULT_MIN_LABELS)))
    except ValueError:
        return DEFAULT_MIN_LABELS


class TenantModel:
    """The labels of one tenant, and the model fitted on them once there are enough."""

    def __init__(self, tenant_id: str, file: Path) -> None:
        self.tenant_id = tenant_id
        self.file = file
        self.X = np.zeros((0, 8), dtype=np.float64)
        self.y = np.zeros((0,), dtype=int)
        self.scorer: FindingScorer | None = None
        self.fitted_on = 0

    def load(self) -> None:
        if not self.file.exists():
            return
        data = joblib.load(self.file)
        if data.get("tenant_id") != self.tenant_id:
            raise ValueError(f"{self.file} belongs to another tenant")
        self.X = np.asarray(data["X"], dtype=np.float64).reshape(-1, 8)
        self.y = np.asarray(data["y"], dtype=int)
        self.fitted_on = int(data.get("fitted_on", 0))
        if self.fitted_on:
            self._refit()

    def save(self) -> None:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.file.with_suffix(".tmp")
        joblib.dump({"tenant_id": self.tenant_id, "X": self.X, "y": self.y, "fitted_on": self.fitted_on}, tmp)
        os.replace(tmp, self.file)

    def _refit(self) -> dict[str, Any]:
        scorer = FindingScorer()
        info = scorer.fit(self.X, self.y)
        if info.get("fitted"):
            self.scorer = scorer
            self.fitted_on = int(self.y.shape[0])
        return info

    def add(self, X: np.ndarray, y: list[int], min_labels: int) -> dict[str, Any]:
        self.X = np.vstack([self.X, X])
        self.y = np.concatenate([self.y, np.asarray(y, dtype=int)])
        labels = int(self.y.shape[0])
        enough = labels >= min_labels and len(np.unique(self.y)) >= 2
        info: dict[str, Any] = {"tenant": self.tenant_id, "labels": labels, "minLabels": min_labels}
        if enough:
            fit = self._refit()
            info.update({"fitted": bool(fit.get("fitted")), "replacedBootstrap": bool(fit.get("fitted")), "algorithm": fit.get("algorithm")})
        else:
            info.update({"fitted": False, "replacedBootstrap": False, "reason": "not enough labels yet" if labels < min_labels else "one class only"})
        self.save()
        return info


class TenantModels:
    """The registry: one TenantModel per tenant, loaded from disk when first asked for."""

    def __init__(self, shared: FindingScorer, directory: str | os.PathLike[str] | None = None, min_labels: int | None = None) -> None:
        self.shared = shared
        self.dir = Path(directory or os.environ.get("SPECTRA_MODEL_DIR") or Path(__file__).resolve().parents[1] / ".models")
        self.min_labels = min_labels if min_labels is not None else _min_labels()
        self._models: dict[str, TenantModel] = {}
        self._lock = threading.Lock()

    def _file(self, tenant_id: str) -> Path:
        return self.dir / f"{_UNSAFE.sub('_', tenant_id)}.joblib"

    def model(self, tenant_id: str) -> TenantModel:
        with self._lock:
            found = self._models.get(tenant_id)
            if found is None:
                found = TenantModel(tenant_id, self._file(tenant_id))
                found.load()
                self._models[tenant_id] = found
            return found

    def scorer_for(self, tenant_id: str | None) -> FindingScorer:
        if not tenant_id:
            return self.shared
        model = self.model(tenant_id)
        return model.scorer if model.scorer is not None else self.shared

    def train(self, tenant_id: str | None, feats: list[FindingFeatures], labels: list[int]) -> dict[str, Any]:
        X = vectorize_batch(feats)
        if not tenant_id:
            # The lab path: the shared scorer, as before the programme.
            return {"tenant": None, **self.shared.fit(X, labels)}
        return self.model(tenant_id).add(X, labels, self.min_labels)

    def summary(self) -> dict[str, Any]:
        files = sorted(p.name for p in self.dir.glob("*.joblib")) if self.dir.exists() else []
        return {"dir": str(self.dir), "tenantsOnDisk": len(files), "minLabels": self.min_labels, "loaded": len(self._models)}
