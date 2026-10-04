"""The repository's own deliberately vulnerable sample apps."""

from __future__ import annotations

from helpers import REPO_ROOT, graph_of
from spectra_analysis.pipeline import analyze_bytes, analyze_path

SAMPLES = REPO_ROOT / "samples"


def test_repo_samples_analyze_cleanly():
    results = analyze_path(str(SAMPLES))
    assert results
    assert {fa.file["language"] for fa in results} >= {"javascript", "typescript", "csharp"}
    assert not [fa.file["path"] for fa in results if fa.file["parse_status"] == "failed"]
    assert not [v for fa in results for v in fa.violations]


def test_user_by_name_handler_cfg():
    raw = (SAMPLES / "vulnerable-mern" / "server.js").read_bytes()
    fa = analyze_bytes(raw, "server.js")
    fn = next(f for f in fa.functions if f["start_line"] == 14 and f["unit_kind"] == "lambda")
    assert fn["name"] == "<anonymous@L14>"
    assert sorted(graph_of(fa, fn).edges) == sorted(
        [
            ("ENTRY", "1:lexical_declaration", "FALLTHROUGH"),
            ("1:lexical_declaration", "2:lexical_declaration", "FALLTHROUGH"),
            ("2:lexical_declaration", "5:expression_statement", "FALLTHROUGH"),
            ("5:expression_statement", "EXIT", "FALLTHROUGH"),
        ]
    )
