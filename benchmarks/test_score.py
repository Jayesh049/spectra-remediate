"""T-P0-BENCH: the scoring is checked against numbers worked out by hand.

Run it directly (`python benchmarks/test_score.py`) or through pytest; both work, because a
benchmark whose scoring is wrong is worse than no benchmark at all.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from scoring import Expectation, Finding, score  # noqa: E402


def test_hand_worked_fixture() -> None:
    """Three labelled lines, four reported findings, every outcome known in advance.

    app.js:10  labelled CWE-89   reported at line 11  -> true positive (within tolerance)
    app.js:20  labelled CWE-79   not reported         -> missed
    app.js:30  safe look-alike   reported at line 30  -> false positive
    app.js:40  nothing labelled  reported at line 40  -> false positive (the file is fully labelled)
    other.js:5 nothing labelled  reported at line 5   -> unlabelled, counts neither way
    """
    expectations = [
        Expectation(id="e1", file="app.js", start=10, end=10, cwe=89),
        Expectation(id="e2", file="app.js", start=20, end=20, cwe=79),
        Expectation(id="e3", file="app.js", start=30, end=30, cwe=79, must_detect=False),
    ]
    findings = [
        Finding(file="app.js", line=11, cwe=89),
        Finding(file="app.js", line=30, cwe=79),
        Finding(file="app.js", line=40, cwe=89),
        Finding(file="other.js", line=5, cwe=89),
    ]

    s = score(expectations, findings, fully_labelled_files={"app.js"})

    assert (s.tp, s.fp, s.fn) == (1, 2, 1), (s.tp, s.fp, s.fn)
    assert s.unlabelled == 1
    assert abs(s.precision - 1 / 3) < 1e-9
    assert abs(s.recall - 1 / 2) < 1e-9
    assert abs(s.f1 - 0.4) < 1e-9
    assert s.per_cwe[89]["tp"] == 1
    assert s.per_cwe[79]["fn"] == 1


def test_duplicate_reports_count_against_precision() -> None:
    expectations = [Expectation(id="e1", file="a.js", start=5, end=5, cwe=79)]
    findings = [Finding(file="a.js", line=5, cwe=79), Finding(file="a.js", line=5, cwe=79)]

    s = score(expectations, findings, fully_labelled_files={"a.js"})

    assert (s.tp, s.fp, s.duplicates) == (1, 1, 1)
    assert abs(s.precision - 0.5) < 1e-9
    assert s.recall == 1.0


def test_related_cwes_are_treated_as_the_same_weakness() -> None:
    expectations = [Expectation(id="e1", file="a.js", start=5, end=5, cwe=943)]
    findings = [Finding(file="a.js", line=5, cwe=89)]

    s = score(expectations, findings, fully_labelled_files={"a.js"})

    assert (s.tp, s.fp, s.fn) == (1, 0, 0)


def test_a_run_that_finds_nothing() -> None:
    """An empty run is a total miss, not a perfect score."""
    expectations = [Expectation(id="e1", file="a.js", start=5, end=5, cwe=79)]

    s = score(expectations, [], fully_labelled_files={"a.js"})

    assert (s.tp, s.fp, s.fn) == (0, 0, 1)
    assert s.precision == 1.0, "precision says nothing when nothing was reported"
    assert s.recall == 0.0, "recall is what catches an empty run"


def test_an_empty_corpus_scores_as_nothing_to_prove() -> None:
    s = score([], [], fully_labelled_files=set())
    assert (s.tp, s.fp, s.fn) == (0, 0, 0)
    assert (s.precision, s.recall) == (1.0, 1.0)


def test_the_corpus_labels_are_well_formed() -> None:
    manifest = json.loads((ROOT / "corpus" / "manifest.json").read_text(encoding="utf-8"))
    repo = ROOT.parent
    seen: set[str] = set()

    for sample in manifest["samples"]:
        root = repo / sample["root"]
        assert root.is_dir(), f"{sample['id']}: {sample['root']} is missing"
        for name in sample.get("fullyLabelled", []):
            assert (root / name).is_file(), f"{sample['id']}: {name} is missing"
        for e in sample["expectations"]:
            key = f"{sample['id']}/{e['id']}"
            assert key not in seen, f"duplicate label {key}"
            seen.add(key)
            assert e["file"] in sample["fullyLabelled"], f"{key}: labelled lines belong to a fully labelled file"
            assert 1 <= e["start"] <= e["end"], f"{key}: line range"
            lines = (root / e["file"]).read_text(encoding="utf-8").splitlines()
            assert e["end"] <= len(lines), f"{key}: line {e['end']} is past the end of {e['file']}"
            assert e["why"], f"{key}: every label says why"


def test_thresholds_are_present_and_sane() -> None:
    floors = json.loads((ROOT / "thresholds.json").read_text(encoding="utf-8"))
    assert floors, "the benchmark has floors to fail against"
    for scanner, floor in floors.items():
        assert 0 < floor["precision"] <= 1, scanner
        assert 0 < floor["recall"] <= 1, scanner


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted((n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)):
        try:
            fn()
            print(f"  ok   {name}")
        except AssertionError as error:
            failures += 1
            print(f"  FAIL {name}: {error}")
    print(f"\n{'all scoring checks passed' if not failures else f'{failures} scoring checks failed'}")
    raise SystemExit(1 if failures else 0)
