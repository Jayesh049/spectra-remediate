"""Export dual-reach reviewer packets for REA cases (no expected labels).

Writes evals/dual-reach/packets/<caseId>/ with source files + REVIEWER.md.
Does not write engExpected into packet files — that stays in pairs.json for scoring only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))

from cases import build_cases  # noqa: E402

PAIRS = REPO / "evals" / "dual-reach" / "pairs.json"
OUT = REPO / "evals" / "dual-reach" / "packets"


def main() -> int:
    pairs = json.loads(PAIRS.read_text(encoding="utf-8"))
    wanted = [p["caseId"] for p in pairs.get("pairs", [])]
    by_id = {c["id"]: c for c in build_cases()}

    missing = [cid for cid in wanted if cid not in by_id]
    if missing:
        print(f"export_dual_packets: missing cases {missing}", file=sys.stderr)
        return 1

    if OUT.exists():
        for child in OUT.iterdir():
            if child.is_dir():
                for f in child.rglob("*"):
                    if f.is_file():
                        f.unlink()
                for d in sorted(child.rglob("*"), reverse=True):
                    if d.is_dir():
                        d.rmdir()
                child.rmdir()
    OUT.mkdir(parents=True, exist_ok=True)

    catalog = {"id": "WP-2.2-dual-reach-packets", "slots": []}
    for i, case_id in enumerate(wanted, start=1):
        case = by_id[case_id]
        dest = OUT / case_id
        dest.mkdir(parents=True, exist_ok=True)
        for rel, src in case["files"].items():
            path = dest / "project" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(src, encoding="utf-8")
        meta = {
            "caseId": case_id,
            "slot": i,
            "kind": case["kind"],
            "symbols": case["symbols"],
            "files": list(case["files"].keys()),
            "note": "No engExpected here — judge reachability from project/ sources only.",
        }
        (dest / "case-meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        (dest / "REVIEWER.md").write_text(
            f"""# Dual-reach slot {i} — {case_id}

Finding symbol(s): `{', '.join(case['symbols'])}`

Inspect `project/` and decide whether a call to those symbols is **reachable** from a web route or task entry point.

Allowed labels: `reachable` | `not_reachable` | `unknown`

Do **not** look up eng expected labels in `cases.py` or `pairs.json`.

**Preferred:** fill `judgment-template.json` in the exported worksheet folder (`npm run eval:dual-reach:worksheets`), then `npm run eval:dual-reach:progress` → `npm run eval:dual-reach:import`.
Alternate: edit the matching slot in `evals/dual-reach/pairs.json` (status stays `pending` until both reviewers are filled).
""",
            encoding="utf-8",
        )
        catalog["slots"].append(
            {
                "slot": i,
                "caseId": case_id,
                "packet": f"packets/{case_id}",
                "kind": case["kind"],
            }
        )

    (REPO / "evals" / "dual-reach" / "case-catalog.json").write_text(
        json.dumps(catalog, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"id": "export_dual_packets", "slots": len(wanted), "out": str(OUT)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
