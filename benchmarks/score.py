"""Benchmark scoring (Phase 0, WP-0.8).

Reads the labelled corpus and what the scanners reported, scores it with `scoring.py` from the
source documents, prints precision and recall overall and per CWE, and fails when a scanner falls
below the floor recorded in `thresholds.json`.

    python benchmarks/score.py            score and enforce the floors
    python benchmarks/score.py --update   write today's numbers back as the floors
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scoring import Expectation, Finding, score  # noqa: E402

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
MANIFEST = ROOT / "corpus" / "manifest.json"
FINDINGS = ROOT / "out" / "findings.json"
THRESHOLDS = ROOT / "thresholds.json"


def load() -> tuple[dict, dict]:
    if not FINDINGS.exists():
        sys.exit("No findings yet. Run: node --import tsx benchmarks/run.mjs")
    return json.loads(MANIFEST.read_text(encoding="utf-8")), json.loads(FINDINGS.read_text(encoding="utf-8"))


def expectations_for(sample: dict) -> list[Expectation]:
    return [
        Expectation(
            id=e["id"],
            file=e["file"],
            start=e["start"],
            end=e["end"],
            cwe=e["cwe"],
            must_detect=e.get("mustDetect", True),
        )
        for e in sample["expectations"]
    ]


def findings_for(entry: dict) -> list[Finding]:
    return [
        Finding(file=f["file"], line=f["line"], cwe=f["cwe"], rule_id=f.get("ruleId", ""))
        for f in entry["findings"]
    ]


def pct(value: float) -> str:
    return f"{value * 100:5.1f}%"


def main() -> int:
    update = "--update" in sys.argv
    manifest, results = load()
    by_sample = {s["id"]: s for s in manifest["samples"]}
    thresholds = json.loads(THRESHOLDS.read_text(encoding="utf-8")) if THRESHOLDS.exists() else {}
    report: dict[str, dict] = {}
    failures: list[str] = []

    for scanner, data in results["scanners"].items():
        expectations: list[Expectation] = []
        findings: list[Finding] = []
        labelled: set[str] = set()
        # A scanner is judged only on the languages it reads.
        extensions = tuple(data.get("extensions") or [])
        reads = lambda name: not extensions or name.endswith(extensions)

        for entry in data["samples"]:
            sample = by_sample[entry["sample"]]
            prefix = f"{sample['id']}/"
            for e in expectations_for(sample):
                if not reads(e.file):
                    continue
                expectations.append(
                    Expectation(
                        id=f"{prefix}{e.id}",
                        file=f"{prefix}{e.file}",
                        start=e.start,
                        end=e.end,
                        cwe=e.cwe,
                        must_detect=e.must_detect,
                    )
                )
            for f in findings_for(entry):
                findings.append(Finding(file=f"{prefix}{f.file}", line=f.line, cwe=f.cwe, rule_id=f.rule_id))
            labelled.update(f"{prefix}{name}" for name in sample.get("fullyLabelled", []) if reads(name))

        s = score(expectations, findings, labelled)
        report[scanner] = {
            "tp": s.tp,
            "fp": s.fp,
            "fn": s.fn,
            "duplicates": s.duplicates,
            "unlabelled": s.unlabelled,
            "precision": round(s.precision, 4),
            "recall": round(s.recall, 4),
            "f1": round(s.f1, 4),
            "perCwe": {
                str(cwe): {"tp": c["tp"], "fp": c["fp"], "fn": c["fn"]} for cwe, c in sorted(s.per_cwe.items())
            },
        }

        print(f"\n{scanner}")
        print(f"  found {s.tp + s.fp} | true {s.tp}  false {s.fp}  missed {s.fn}  duplicates {s.duplicates}")
        print(f"  precision {pct(s.precision)}   recall {pct(s.recall)}   f1 {pct(s.f1)}")
        print("  per CWE:")
        for cwe, counts in sorted(s.per_cwe.items()):
            total = counts["tp"] + counts["fp"]
            missed = counts["tp"] + counts["fn"]
            p = counts["tp"] / total if total else 1.0
            r = counts["tp"] / missed if missed else 1.0
            print(f"    CWE-{cwe:<4} tp {counts['tp']:<3} fp {counts['fp']:<3} fn {counts['fn']:<3} precision {pct(p)} recall {pct(r)}")

        floor = thresholds.get(scanner)
        if floor and not update:
            if s.precision + 1e-9 < floor["precision"]:
                failures.append(f"{scanner}: precision {pct(s.precision)} is below the floor {pct(floor['precision'])}")
            if s.recall + 1e-9 < floor["recall"]:
                failures.append(f"{scanner}: recall {pct(s.recall)} is below the floor {pct(floor['recall'])}")

    (ROOT / "out" / "score.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if update:
        floors = {
            scanner: {"precision": report[scanner]["precision"], "recall": report[scanner]["recall"]}
            for scanner in report
        }
        THRESHOLDS.write_text(json.dumps(floors, indent=2) + "\n", encoding="utf-8")
        print(f"\nwrote floors to {THRESHOLDS.relative_to(REPO)}")
        return 0

    if failures:
        print("\nbenchmark failed:")
        for f in failures:
            print(f"  {f}")
        return 1

    print("\nbenchmark passed: every scanner is at or above its floor")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
