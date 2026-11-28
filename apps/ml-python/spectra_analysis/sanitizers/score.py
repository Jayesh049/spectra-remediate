"""The evidence sum per sink class, against the settings in data/algorithms/cleanse-infer.yaml."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from spectra_analysis.sanitizers.flow import FlowResult
from spectra_analysis.sanitizers.model import CLASSES, ClassScore
from spectra_analysis.sanitizers.signals import Signals

REPO_ROOT = Path(__file__).resolve().parents[4]
SETTINGS_FILE = REPO_ROOT / "data" / "algorithms" / "cleanse-infer.yaml"

DEFAULTS = {
    "version": "cleanse-dev",
    "threshold": 0.8,
    "weights": {"knownCall": 0.6, "genericCall": 0.3, "strictValidator": 0.5, "validationShape": 0.35, "naming": 0.2, "consistentUse": 0.2, "negative": -0.6},
    "minCallSitesForUse": 2,
    "maxFunctionLines": 200,
}


@dataclass(frozen=True)
class Settings:
    version: str
    threshold: float
    weights: dict
    min_call_sites: int
    max_function_lines: int

    @classmethod
    def load(cls, file: str | Path | None = None) -> "Settings":
        data = dict(DEFAULTS)
        path = Path(file) if file else SETTINGS_FILE
        if path.exists():
            try:
                import yaml  # PyYAML, installed with the sidecar

                loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                data.update({k: v for k, v in loaded.items() if k in DEFAULTS})
            except ImportError:
                pass
        weights = dict(DEFAULTS["weights"])
        weights.update(data.get("weights") or {})
        return cls(
            version=str(data["version"]),
            threshold=float(data["threshold"]),
            weights=weights,
            min_call_sites=int(data["minCallSitesForUse"]),
            max_function_lines=int(data["maxFunctionLines"]),
        )


def score(signals: Signals, flow: FlowResult, use_ratio: dict[str, tuple[int, int]], settings: Settings) -> dict[str, ClassScore]:
    """Per class: the sum of the weighted signals, with the evidence that produced it.

    `use_ratio` is {class: (sites followed by a sink of the class, sites in all)} from the ledger's
    project-wide pass. A leaky function scores 0 everywhere: that gate is not a weight.
    """
    w = settings.weights
    out: dict[str, ClassScore] = {}
    strict = bool(flow.raw_returns) and not flow.leaky and len(flow.guarded_returns) == len(flow.raw_returns)
    for cls in CLASSES:
        total = 0.0
        evidence: list[str] = []
        if flow.leaky:
            out[cls] = ClassScore(0.0, [f"leaky: {flow.reason}"])
            continue
        if cls in signals.known_calls:
            total += w["knownCall"]
            evidence.append(f"calls {signals.known_calls[cls][0]}")
        elif signals.generic_calls:
            # A number parser alone is not a sanitizer of anything in particular: it needs a name, a
            # guard or consistent use before sinks to reach the threshold (seen on the corpora, 22 Oct 2026).
            total += w["genericCall"]
            evidence.append(f"coerces with {signals.generic_calls[0]} (generic)")
        shapes = [label for label, classes in signals.validation if cls in classes]
        if shapes:
            total += w["validationShape"]
            evidence.append(f"validates with {shapes[0]}")
        if strict and shapes and any(s in ("anchored pattern", "allow-list membership", "numeric parse") for s in shapes):
            total += w["strictValidator"]
            evidence.append("every raw return is guarded by a check that rejects the rest")
        if cls in signals.naming:
            word = signals.naming[cls]
            total += w["naming"] * (0.5 if word.endswith("(generic)") else 1.0)
            evidence.append(f"named {word}")
        sites, total_sites = use_ratio.get(cls, (0, 0))
        if total_sites >= settings.min_call_sites and sites * 2 >= total_sites and sites > 0:
            total += w["consistentUse"]
            evidence.append(f"used before {cls} sinks at {sites} of {total_sites} call sites")
        if cls in signals.negative:
            total += w["negative"]
            evidence.append(f"concatenates the input into {cls} text: {signals.negative[cls]}")
        if flow.returns and not flow.transformed_returns and not flow.raw_returns:
            evidence.append("no value returned")
        out[cls] = ClassScore(max(0.0, min(1.0, total)), evidence)
    return out
