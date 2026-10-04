"""Every CFG in the golden files must match the hand-written expectation exactly."""

from __future__ import annotations

import json

import pytest

from helpers import GOLDEN, analyze_fixture, function_by_name, graph_of


def _cases():
    for golden in sorted(GOLDEN.glob("*.json")):
        language = golden.stem
        for fixture, functions in json.loads(golden.read_text(encoding="utf-8")).items():
            for qualified, expected in functions.items():
                yield pytest.param(language, fixture, qualified, expected, id=f"{language}/{fixture}::{qualified}")


CASES = list(_cases())


def test_goldens_cover_every_language():
    languages = {case.values[0] for case in CASES}
    assert languages == {"javascript", "typescript", "python", "java", "csharp", "c", "cpp", "go", "php"}


@pytest.mark.parametrize("language,fixture,qualified,expected", CASES)
def test_cfg_matches_golden(language, fixture, qualified, expected):
    fa = analyze_fixture(language, fixture)
    assert fa.file["parse_status"] == "ok", f"fixture {fixture} does not parse cleanly: {fa.file}"
    fn = function_by_name(fa, qualified)
    assert fn["cfg_status"] == "ok"
    graph = graph_of(fa, fn)

    assert not graph.duplicates, f"ambiguous labels, adjust the fixture: {graph.duplicates}"
    got = sorted(graph.edges)
    want = sorted(tuple(edge) for edge in expected["edges"])
    missing = sorted(set(want) - set(got))
    extra = sorted(set(got) - set(want))
    assert got == want, f"\nmissing edges: {missing}\nunexpected edges: {extra}"
    assert graph.unreachable == set(expected.get("unreachable", []))
    assert not graph.unconnected - {"EXIT"}, f"nodes with no edges: {graph.unconnected}"
    assert not [v for v in fa.violations if v["function_id"] == fn["function_id"]]
