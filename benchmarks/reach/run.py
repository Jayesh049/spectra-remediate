"""Run the reachability benchmark (Phase 2, WP-2.2, T-P2-REA-20) and write the scores.

    apps/ml-python/.venv/Scripts/python.exe benchmarks/reach/run.py

Gates (the plan's, and the ones that decide a release):
  - false_not_reachable == 0: a vulnerable path the engine says cannot exist is the dangerous error.
  - accuracy >= 0.95: the share of cases where the answer matches the label.

Exit code 1 when either gate fails. Results go to benchmarks/reach/out/reach-results.json.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "apps" / "ml-python"))
sys.path.insert(0, str(HERE))

from cases import build_cases  # noqa: E402
from spectra_analysis.reach import service  # noqa: E402

ACCURACY_GATE = 0.95


def score(cases: list[dict]) -> dict:
    rows = []
    for case in cases:
        files = service.check_files(list(case["files"].items()))
        queries = service.check_queries([("q", case["symbols"])])
        answer = service.assess(files, queries)["results"][0]
        predicted = answer["status"]
        rows.append({
            "id": case["id"],
            "kind": case["kind"],
            "expected": case["expected"],
            "predicted": predicted,
            "correct": predicted == case["expected"],
            "false_not_reachable": case["expected"] == "reachable" and predicted == "not_reachable",
            "note": answer.get("note", ""),
        })

    total = len(rows)
    correct = sum(1 for r in rows if r["correct"])
    by_kind: dict[str, dict[str, int]] = {}
    for r in rows:
        bucket = by_kind.setdefault(r["kind"], {"total": 0, "correct": 0})
        bucket["total"] += 1
        bucket["correct"] += int(r["correct"])
    confusion = Counter((r["expected"], r["predicted"]) for r in rows)
    false_not_reachable = sum(1 for r in rows if r["false_not_reachable"])
    accuracy = correct / total if total else 0.0
    return {
        "cases": total,
        "correct": correct,
        "accuracy": round(accuracy, 4),
        "false_not_reachable": false_not_reachable,
        "gates": {
            "false_not_reachable_zero": false_not_reachable == 0,
            "accuracy_at_least_0_95": accuracy >= ACCURACY_GATE,
        },
        "by_kind": by_kind,
        "confusion": {f"{e}->{p}": n for (e, p), n in sorted(confusion.items())},
        "rows": rows,
    }


def main() -> int:
    result = score(build_cases())
    out = HERE / "out"
    out.mkdir(exist_ok=True)
    (out / "reach-results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    print(f"reachability benchmark: {result['correct']}/{result['cases']} correct, accuracy {result['accuracy']:.4f}")
    print(f"false not_reachable: {result['false_not_reachable']} (gate: 0)")
    for row in result["rows"]:
        if not row["correct"]:
            print(f"  MISS {row['id']} {row['kind']}: expected {row['expected']}, got {row['predicted']} ({row['note']})")
    return 0 if all(result["gates"].values()) else 1


if __name__ == "__main__":
    sys.exit(main())
