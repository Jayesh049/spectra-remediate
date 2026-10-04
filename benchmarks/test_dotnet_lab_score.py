"""Checks for the Python .NET-lab scorer.

Run directly (`python benchmarks/test_dotnet_lab_score.py`) or through pytest.
The TS engine still detects; Python must score the labels the same way, and the
labelled files must actually exist.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(ROOT))

from scoring import Expectation, Finding, score  # noqa: E402
from dotnet_lab_score import WEAKNESS_CWE, hit, per_cwe, score_labels  # noqa: E402


def test_labels_point_at_real_files() -> None:
    labels = json.loads((REPO / "labs" / "labels.json").read_text(encoding="utf-8"))
    lab = REPO / "labs" / "DotNetSecurityLab"
    seen: set[str] = set()
    for row in labels["labels"]:
        assert row["id"] not in seen, row["id"]
        seen.add(row["id"])
        assert row["twin"] in {"vulnerable", "secure"}
        assert row["expected"] in {"tp", "tn"}
        assert row["weakness"] in WEAKNESS_CWE, row["weakness"]
        path = lab / row["path"]
        assert path.is_file(), f"missing {row['path']}"


def test_hit_matches_on_relative_and_leaf_paths() -> None:
    detections = [{"weakness": "xss", "file": "Controllers/CommentsController.cs"}]
    label = {
        "path": "Vulnerable/Controllers/CommentsController.cs",
        "weakness": "xss",
        "twin": "vulnerable",
        "expected": "tp",
    }
    assert hit(detections, label)
    assert not hit([{"weakness": "idor", "file": "Controllers/CommentsController.cs"}], label)
    assert hit([{"weakness": "xss", "file": "CommentsController.cs"}], label)


def test_score_labels_counts_tp_fp_fn_tn() -> None:
    labels = [
        {"id": "a", "path": "Vulnerable/A.cs", "weakness": "xss", "twin": "vulnerable", "expected": "tp"},
        {"id": "b", "path": "Vulnerable/B.cs", "weakness": "xss", "twin": "vulnerable", "expected": "tp"},
        {"id": "c", "path": "Secure/A.cs", "weakness": "xss", "twin": "secure", "expected": "tn"},
        {"id": "d", "path": "Secure/B.cs", "weakness": "xss", "twin": "secure", "expected": "tn"},
    ]
    detections = {
        "vulnerable": [{"weakness": "xss", "file": "A.cs"}],
        "secure": [{"weakness": "xss", "file": "B.cs"}],
    }
    result = score_labels(labels, detections)
    assert result["counts"] == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
    assert abs(result["detectionAccuracy"] - 0.5) < 1e-9


def test_per_cwe_follows_the_label_buckets() -> None:
    rows = [
        {"weakness": "sql-injection", "bucket": "tp"},
        {"weakness": "sql-injection", "bucket": "tn"},
        {"weakness": "xss", "bucket": "fp"},
    ]
    by_cwe = per_cwe(rows)
    assert by_cwe["89"]["tp"] == 1
    assert by_cwe["89"]["tn"] == 1
    assert by_cwe["79"]["fp"] == 1
    assert abs(by_cwe["79"]["precision"] - 0.0) < 1e-9


def test_scoring_py_still_judges_a_csharp_line() -> None:
    """The shared Python scorer treats a C# SQLi hit the same as a JS one."""
    expectations = [Expectation(id="e1", file="ProductsController.cs", start=27, end=27, cwe=89)]
    findings = [Finding(file="ProductsController.cs", line=27, cwe=89, rule_id="aise.csharp.sqli.tainted-sql-string")]
    s = score(expectations, findings, fully_labelled_files={"ProductsController.cs"})
    assert (s.tp, s.fp, s.fn) == (1, 0, 0)


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted((n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)):
        try:
            fn()
            print(f"  ok   {name}")
        except AssertionError as error:
            failures += 1
            print(f"  FAIL {name}: {error}")
    print(f"\n{'all python lab-score checks passed' if not failures else f'{failures} python lab-score checks failed'}")
    raise SystemExit(1 if failures else 0)
