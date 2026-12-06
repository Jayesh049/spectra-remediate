"""Score our rules on the real-world corpora, per application and per language (Phase 1b, step 7).

Labels come from two places, never from scanner output:
  - OWASP BenchmarkJava's own answer key (expectedresults-1.2.csv), one test case per file;
  - benchmarks/corpora/<id>.labels.json, written by reading each application's code.

Only the weaknesses our rules claim for a language are scored. A finding in a file marked fully
labelled that matches no expectation is a false positive; elsewhere it is reported as unlabelled.
A second report of an already-labelled vulnerability is not counted as a false alarm.

    python benchmarks/score_corpora.py            score and enforce the per-language floors
    python benchmarks/score_corpora.py --report   score and print, without enforcing
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scoring import Expectation, Finding, Score, cwe_family, score  # noqa: E402

ROOT = Path(__file__).resolve().parent
FINDINGS = ROOT / "out" / "corpora-findings.json"
LABELS = ROOT / "corpora"
THRESHOLDS = ROOT / "corpora-thresholds.json"
SCORE_OUT = ROOT / "out" / "corpora-score.json"

# OWASP Benchmark categories our Java rules claim, and the CWE each is scored as.
BENCHMARK_CATEGORIES = {
    "cmdi": 78,
    "ldapi": 90,
    "pathtraver": 22,
    "sqli": 89,
    "xpathi": 643,
    "xss": 79,
    # Coverage wave 2 (29 Sep 2026): the rules now claim these too.
    "crypto": 327,
    "hash": 328,
    "weakrand": 330,
    "securecookie": 614,
    "trustbound": 501,
}
BENCHMARK_DIR = "src/main/java/org/owasp/benchmark/testcode"


def claimed(cwe: int, claims: set[int]) -> bool:
    return bool(cwe_family(cwe) & set().union(*(cwe_family(c) for c in claims)))


def benchmark_labels(root: Path) -> tuple[list[Expectation], set[str], set[int]]:
    expectations: list[Expectation] = []
    files: set[str] = set()
    with open(root / "expectedresults-1.2.csv", encoding="utf-8") as handle:
        for row in csv.reader(handle):
            if not row or row[0].startswith("#"):
                continue
            name, category, real = row[0].strip(), row[1].strip(), row[2].strip() == "true"
            if category not in BENCHMARK_CATEGORIES:
                continue
            file = f"{BENCHMARK_DIR}/{name}.java"
            files.add(file)
            # Each test case is a whole file with one weakness: any line counts.
            expectations.append(Expectation(id=name, file=file, start=1, end=100_000, cwe=BENCHMARK_CATEGORIES[category], must_detect=real))
    return expectations, files, set(BENCHMARK_CATEGORIES.values())


def corpus_labels(corpus: str) -> tuple[list[Expectation], set[str], set[int]] | None:
    path = LABELS / f"{corpus}.labels.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    expectations = [
        Expectation(id=e["id"], file=e["file"], start=e["start"], end=e["end"], cwe=e["cwe"], must_detect=e.get("mustDetect", True))
        for e in data["expectations"]
    ]
    return expectations, set(data["fullyLabelled"]), set(data["claims"])


def pct(value: float) -> str:
    return f"{value * 100:5.1f}%"


def add(total: Score, part: Score) -> None:
    total.tp += part.tp
    total.fp += part.fp
    total.fn += part.fn
    total.duplicates += part.duplicates
    total.unlabelled += part.unlabelled
    for cwe, counts in part.per_cwe.items():
        for key, value in counts.items():
            total.per_cwe[cwe][key] += value


def main() -> int:
    enforce = "--report" not in sys.argv
    if not FINDINGS.exists():
        sys.exit("No findings yet. Run: node --import tsx benchmarks/run-corpora.mjs")
    results = json.loads(FINDINGS.read_text(encoding="utf-8"))["corpora"]
    floors = json.loads(THRESHOLDS.read_text(encoding="utf-8"))

    by_language: dict[str, Score] = {}
    report: dict[str, dict] = {}
    for corpus, entry in results.items():
        if corpus == "benchmark-java":
            labels = benchmark_labels(Path(entry["root"]).expanduser())
        else:
            labels = corpus_labels(corpus)
        if labels is None:
            print(f"{corpus}: no labels, not scored")
            continue
        expectations, fully, claims = labels
        # Only score expectations whose CWE the corpus claims; findings already filter the same way.
        expectations = [e for e in expectations if claimed(e.cwe, claims)]
        findings = [
            Finding(file=f["file"], line=f["line"], cwe=f["cwe"], rule_id=f["ruleId"])
            for f in entry["findings"]
            if claimed(f["cwe"], claims)
        ]
        s = score(expectations, findings, fully, tolerance=2, count_duplicates_as_fp=False)
        language = entry["languages"][0]
        add(by_language.setdefault(language, Score()), s)

        print(f"\n{corpus} ({language})")
        print(f"  true {s.tp}  false {s.fp}  missed {s.fn}  unlabelled {s.unlabelled}")
        print(f"  precision {pct(s.precision)}   recall {pct(s.recall)}")
        for cwe in sorted(s.per_cwe):
            c = s.per_cwe[cwe]
            if c["tp"] + c["fp"] + c["fn"]:
                print(f"    CWE-{cwe:<5} tp {c['tp']:<4} fp {c['fp']:<4} fn {c['fn']:<4}")
        report[corpus] = {"language": language, "tp": s.tp, "fp": s.fp, "fn": s.fn, "unlabelled": s.unlabelled,
                          "precision": round(s.precision, 4), "recall": round(s.recall, 4)}

    print("\nper language")
    failures: list[str] = []
    for language, s in sorted(by_language.items()):
        floor = floors.get(language, floors.get("default", {}))
        p_floor, r_floor = floor.get("precision", 0), floor.get("recall", 0)
        ok = s.precision >= p_floor and s.recall >= r_floor
        mark = "ok" if ok else "BELOW FLOOR"
        print(f"  {language:<7} precision {pct(s.precision)}  recall {pct(s.recall)}   (floor {pct(p_floor)} / {pct(r_floor)})  {mark}")
        if not ok:
            failures.append(language)
        report[f"language:{language}"] = {"tp": s.tp, "fp": s.fp, "fn": s.fn, "precision": round(s.precision, 4), "recall": round(s.recall, 4)}

    SCORE_OUT.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    if failures and enforce:
        print(f"\nbelow the floor: {', '.join(failures)}")
        return 1
    print("\ncorpora scored" + ("" if enforce else " (report only)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
