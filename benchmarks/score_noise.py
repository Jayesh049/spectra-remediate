"""Score the P2 noise run (benchmarks/out/noise-findings.json) against the corpus labels.

Per corpus and in all:
  cleansed true positives   cleansed findings that match a labelled real weakness (must_detect) in a
                            fully labelled file, with the same tolerance as score_corpora.py: the exit
                            gate asks for zero
  flows                     the taint findings sanitizer-flows.labels.json says pass only through a
                            real sanitizer, and how many of them the pass cleansed
  ledger precision          labelled true over labelled true plus false, across the corpora
  replay                    the share of signatures that stay exact after each mutation
Writes benchmarks/out/noise-score.json and prints the table.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scoring import cwe_family  # noqa: E402
from score_corpora import benchmark_labels, corpus_labels  # noqa: E402

ROOT = Path(__file__).resolve().parent
FINDINGS = ROOT / "out" / "noise-findings.json"
FLOWS = ROOT / "corpora" / "sanitizer-flows.labels.json"
OUT = ROOT / "out" / "noise-score.json"
TOLERANCE = 2


def expectations_for(corpus: str, root: str):
    if corpus == "benchmark-java":
        return benchmark_labels(Path(root).expanduser())
    return corpus_labels(corpus)


def is_true_positive(cleansed: dict, expectations, files: set[str]) -> bool:
    file = cleansed["file"].replace("\\", "/")
    if file not in files:
        return False
    for e in expectations:
        if not e.must_detect or e.file != file:
            continue
        if not (e.start - TOLERANCE <= cleansed["line"] <= e.end + TOLERANCE):
            continue
        if any(c in cwe_family(e.cwe) for c in cleansed.get("cwe", [])) or not cleansed.get("cwe"):
            return True
    return False


def main() -> int:
    data = json.loads(FINDINGS.read_text(encoding="utf-8"))
    flows = json.loads(FLOWS.read_text(encoding="utf-8")) if FLOWS.exists() else {"corpora": {}}
    total = {"taint": 0, "cleansed": 0, "cleansedTruePositives": 0, "flows": 0, "flowsCleansed": 0, "ledgerTrue": 0, "ledgerFalse": 0, "ledgerUnlabelled": 0, "replay": {"total": 0, "reindented": 0, "moved": 0, "copied": 0, "renamed": 0}}
    rows = []
    for corpus, r in data["corpora"].items():
        labelled = expectations_for(corpus, r["root"])
        tps = []
        if labelled:
            expectations, files, _claims = labelled
            tps = [c for c in r["cleansed"] if is_true_positive(c, expectations, files)]
        expected_flows = flows["corpora"].get(corpus, [])
        hit = [
            f for f in expected_flows
            if any(c["file"].replace("\\", "/").endswith(f["file"]) and abs(c["line"] - f["line"]) <= TOLERANCE for c in r["cleansed"])
        ]
        row = {
            "corpus": corpus,
            "taint": r["taint"],
            "ledger": len(r["ledger"]),
            "ledgerTrue": r["ledgerTrue"],
            "ledgerFalse": r["ledgerFalse"],
            "ledgerUnlabelled": r["ledgerUnlabelled"],
            "cleansed": len(r["cleansed"]),
            "cleansedRate": r["cleansedRate"],
            "cleansedTruePositives": len(tps),
            "cleansedTruePositiveList": tps,
            "flows": len(expected_flows),
            "flowsCleansed": len(hit),
            "replay": r["replay"],
        }
        rows.append(row)
        for k in ("taint", "cleansedTruePositives", "flows", "flowsCleansed", "ledgerTrue", "ledgerFalse", "ledgerUnlabelled"):
            total[k] += row[k]
        total["cleansed"] += row["cleansed"]
        for k in total["replay"]:
            total["replay"][k] += r["replay"][k]

    precision_n = total["ledgerTrue"] + total["ledgerFalse"]
    summary = {
        "cleansedRate": total["cleansed"] / total["taint"] if total["taint"] else 0.0,
        "cleansedTruePositives": total["cleansedTruePositives"],
        "ledgerPrecision": total["ledgerTrue"] / precision_n if precision_n else None,
        "flowsCleansedRate": total["flowsCleansed"] / total["flows"] if total["flows"] else None,
        "replayExact": {k: (total["replay"][k] / total["replay"]["total"] if total["replay"]["total"] else None) for k in ("reindented", "moved", "copied", "renamed")},
    }
    OUT.write_text(json.dumps({"generatedAt": data["generatedAt"], "settings": data["settings"], "rows": rows, "total": total, "summary": summary}, indent=1) + "\n", encoding="utf-8")

    print(f"{'corpus':<16}{'taint':>7}{'ledger':>8}{'true':>6}{'false':>7}{'cleansed':>10}{'rate':>8}{'cl.TP':>7}{'flows':>7}{'hit':>5}   replay exact (reindent/move/copy/rename)")
    for row in rows:
        rp = row["replay"]
        print(
            f"{row['corpus']:<16}{row['taint']:>7}{row['ledger']:>8}{row['ledgerTrue']:>6}{row['ledgerFalse']:>7}{row['cleansed']:>10}{row['cleansedRate'] * 100:>7.1f}%{row['cleansedTruePositives']:>7}{row['flows']:>7}{row['flowsCleansed']:>5}   {rp['reindented']}/{rp['moved']}/{rp['copied']}/{rp['renamed']} of {rp['total']}"
        )
    s = summary
    print(
        f"\nall: cleansed {total['cleansed']} of {total['taint']} taint findings ({s['cleansedRate'] * 100:.1f}%), cleansed true positives {s['cleansedTruePositives']}, "
        f"ledger precision {('%.0f%%' % (s['ledgerPrecision'] * 100)) if s['ledgerPrecision'] is not None else 'n/a'} on {precision_n} labelled entries, "
        f"flows cleansed {total['flowsCleansed']} of {total['flows']}, replay exact "
        + ", ".join(f"{k} {v * 100:.1f}%" if v is not None else f"{k} n/a" for k, v in s["replayExact"].items())
    )
    print("wrote benchmarks/out/noise-score.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
