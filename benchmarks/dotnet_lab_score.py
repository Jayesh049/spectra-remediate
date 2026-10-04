"""Python scorer for the .NET lab (Phase 14 / Checkpoint 9).

The TypeScript engine still produces detections (Node owns the analyzers). This script
independently scores `labs/labels.json` against that output, using the same TP/FP/FN/TN
rules as the rest of SPECTRA's Python benches (`scoring.py`). When the ml-python
tree-sitter pipeline is installed, it also parses the lab C# tree and records CFG coverage.

    python benchmarks/dotnet_lab_score.py
    python benchmarks/test_dotnet_lab_score.py
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent

LABELS = REPO / "labs" / "labels.json"
NODE_REPORT = ROOT / "out" / "dotnet-lab-score.json"
PYTHON_REPORT = ROOT / "out" / "dotnet-lab-score-python.json"
LAB = REPO / "labs" / "DotNetSecurityLab"

# Labels name a weakness class; scoring.py keys off CWE. The map is the mandate CWE for each class.
WEAKNESS_CWE: dict[str, int] = {
    "sql-injection": 89,
    "xss": 79,
    "idor": 639,
    "authorization": 862,
    "ssrf": 918,
    "file-upload": 434,
    "jwt": 347,
    "csrf": 352,
    "dotnet-config": 16,
    "authentication": 287,
    "path-traversal": 22,
    "cors": 942,
    "dependency": 1395,
}


def hit(detections: list[dict], label: dict) -> bool:
    needle = label["path"]
    if needle.startswith("Vulnerable/"):
        needle = needle[len("Vulnerable/") :]
    elif needle.startswith("Secure/"):
        needle = needle[len("Secure/") :]
    leaf = needle.split("/")[-1]
    weakness = label["weakness"]
    return any(
        d.get("weakness") == weakness
        and (
            d.get("file") == needle
            or str(d.get("file", "")).endswith(leaf)
            or str(d.get("file", "")).endswith(needle)
        )
        for d in detections
    )


def score_labels(labels: list[dict], detections: dict[str, list[dict]]) -> dict:
    tp = fp = fn = tn = 0
    rows = []
    for label in labels:
        found = hit(detections.get(label["twin"], []), label)
        if label["expected"] == "tp":
            bucket = "tp" if found else "fn"
            if found:
                tp += 1
            else:
                fn += 1
        else:
            bucket = "fp" if found else "tn"
            if found:
                fp += 1
            else:
                tn += 1
        rows.append({**label, "found": found, "bucket": bucket})
    total = max(1, tp + tn + fp + fn)
    return {
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "detectionAccuracy": (tp + tn) / total,
        "rows": rows,
    }


def per_cwe(rows: list[dict]) -> dict:
    buckets: dict[int, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    for row in rows:
        cwe = WEAKNESS_CWE.get(row["weakness"])
        if cwe is None:
            continue
        buckets[cwe][row["bucket"]] += 1
    out = {}
    for cwe, b in sorted(buckets.items()):
        tp, fp, fn = b["tp"], b["fp"], b["fn"]
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        out[str(cwe)] = {**b, "precision": precision, "recall": recall}
    return out


def _ml_python_paths() -> list[Path]:
    ml = REPO / "apps" / "ml-python"
    paths = [ml]
    venv = ml / ".venv"
    if (venv / "Lib" / "site-packages").is_dir():
        paths.append(venv / "Lib" / "site-packages")
    else:
        for site in (venv / "lib").glob("python*/site-packages"):
            paths.append(site)
    return paths


def csharp_cfg_coverage() -> dict | None:
    """Parse Vulnerable + Secure .cs files with the existing Python tree-sitter pipeline, if present."""
    ml = REPO / "apps" / "ml-python"
    if not ml.is_dir():
        return None
    for extra in reversed(_ml_python_paths()):
        sys.path.insert(0, str(extra))
    try:
        from spectra_analysis.pipeline import AnalysisConfig, analyze_bytes
        from spectra_analysis.languages.registry import detect_language
    except Exception as error:  # pragma: no cover - optional sidecar
        return {"available": False, "reason": str(error)}

    started = time.perf_counter()
    files = 0
    functions = 0
    failed = 0
    by_status: dict[str, int] = defaultdict(int)
    for twin in ("Vulnerable", "Secure"):
        root = LAB / twin
        if not root.is_dir():
            continue
        for path in root.rglob("*.cs"):
            if any(part in {"bin", "obj"} for part in path.parts):
                continue
            detected = detect_language(path.name)
            if detected is None:
                continue
            files += 1
            try:
                fa = analyze_bytes(path.read_bytes(), path.name, detected[0], detected[1], AnalysisConfig(jobs=1))
            except Exception:
                failed += 1
                by_status["failed"] += 1
                continue
            by_status[str(fa.file.get("parse_status", "ok"))] += 1
            functions += len(fa.functions)
    return {
        "available": True,
        "files": files,
        "functions": functions,
        "failed": failed,
        "byStatus": dict(by_status),
        "processingTimeMs": round((time.perf_counter() - started) * 1000),
        "intelligence": "tree-sitter C# CFG from apps/ml-python; not a live advisory check",
    }


def verification_accuracy() -> float | None:
    log = os.environ.get("SPECTRA_LAB_TEST_LOG")
    if not log:
        return None
    try:
        data = json.loads(Path(log).read_text(encoding="utf-8"))
        return data["passed"] / max(1, data["passed"] + data["failed"])
    except (OSError, KeyError, TypeError, json.JSONDecodeError):
        return None


def main() -> int:
    labels_doc = json.loads(LABELS.read_text(encoding="utf-8"))
    if not NODE_REPORT.is_file():
        print(f"No Node report at {NODE_REPORT}. Run: node --import tsx benchmarks/dotnet-lab-score.mjs", file=sys.stderr)
        return 2
    node = json.loads(NODE_REPORT.read_text(encoding="utf-8"))
    detections = node.get("detections") or {}
    if not detections:
        print("Node report has no detections[]; re-run bench:dotnet-lab so Python can score independently.", file=sys.stderr)
        return 2

    result = score_labels(labels_doc["labels"], detections)
    cwe = per_cwe(result["rows"])
    cfg = csharp_cfg_coverage()
    report = {
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scorer": "python",
        "counts": result["counts"],
        "detectionAccuracy": result["detectionAccuracy"],
        "verificationAccuracy": verification_accuracy(),
        "perCwe": cwe,
        "csharpCfg": cfg,
        "nodeCounts": node.get("counts"),
        "rows": result["rows"],
        "intelligence": "offline labels vs Node detections; C# CFG from ml-python when installed; not a live advisory check unless SPECTRA_OSV_REFRESHED=1",
    }
    PYTHON_REPORT.parent.mkdir(parents=True, exist_ok=True)
    PYTHON_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    c = result["counts"]
    print(
        f"python  TP {c['tp']}  FP {c['fp']}  FN {c['fn']}  TN {c['tn']}  "
        f"accuracy {result['detectionAccuracy'] * 100:.1f}%"
    )
    if cfg and cfg.get("available"):
        print(f"csharp CFG  files {cfg['files']}  functions {cfg['functions']}  failed {cfg['failed']}  {cfg['processingTimeMs']}ms")
    elif cfg:
        print(f"csharp CFG  skipped ({cfg.get('reason', 'unavailable')})")
    print(f"wrote {PYTHON_REPORT}")

    node_counts = node.get("counts") or {}
    if node_counts and node_counts != c:
        print(f"disagree with Node counts {node_counts}", file=sys.stderr)
        return 1
    if c["fn"] or c["fp"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
