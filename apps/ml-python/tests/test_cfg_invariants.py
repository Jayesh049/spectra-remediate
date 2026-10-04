"""Structural invariants on every CFG, including damaged and pathological sources."""

from __future__ import annotations

import random

import pytest

from helpers import all_fixture_paths
from spectra_analysis.cfg.analysis import reachability, validate
from spectra_analysis.pipeline import analyze_bytes
from spectra_analysis.schema import CfgNodeKind as K, EdgeKind as EK

FIXTURE_FILES = all_fixture_paths()


def _id(path):
    return f"{path.parent.name}/{path.name}"


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=_id)
def test_every_fixture_cfg_is_well_formed(path):
    fa = analyze_bytes(path.read_bytes(), path.name)
    assert fa.file["parse_status"] == "ok"
    assert fa.functions
    assert not fa.violations, fa.violations[:5]
    assert {f["cfg_status"] for f in fa.functions} == {"ok"}


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=_id)
def test_truncated_sources_never_raise_and_stay_well_formed(path):
    data = path.read_bytes()
    rng = random.Random(f"{path.parent.name}/{path.name}")
    for cut in sorted({rng.randrange(1, len(data)) for _ in range(15)}):
        fa = analyze_bytes(data[:cut], path.name)
        assert fa.file["parse_status"] in ("ok", "partial"), (cut, fa.file["skip_reason"])
        assert not fa.violations, (cut, fa.violations[:3])


def test_deep_nesting_is_truncated_not_crashed():
    depth = 1200
    source = "function f(x) {\n" + "if (x) {\n" * depth + "g();\n" + "}\n" * depth + "}\n"
    fa = analyze_bytes(source.encode(), "deep.js")
    fn = next(f for f in fa.functions if f["name"] == "f")
    assert fn["cfg_status"] == "truncated"
    assert (fn["cfg_nodes"], fn["cfg_edges"]) == (2, 1)
    assert not fa.violations


def test_long_else_if_chain_is_built_iteratively():
    n = 3000
    source = (
        "function f(x) {\n  if (x === 0) { a(); }\n"
        + "".join(f"  else if (x === {i}) {{ a(); }}\n" for i in range(1, n))
        + "}\n"
    )
    fa = analyze_bytes(source.encode(), "chain.js")
    fn = next(f for f in fa.functions if f["name"] == "f")
    assert fn["cfg_status"] == "ok"
    assert fn["cyclomatic"] == n + 1
    assert not fa.violations


def test_infinite_loop_leaves_exit_unreachable_without_a_violation():
    fa = analyze_bytes(b"function spin() {\n  for (;;) {\n    tick();\n  }\n}\n", "spin.js")
    fn = next(f for f in fa.functions if f["name"] == "spin")
    assert fn["exit_reachable"] is False
    assert not fa.violations


def test_validator_catches_malformed_graphs():
    kinds = [K.ENTRY, K.EXIT, K.STATEMENT, K.STATEMENT]
    edges = [(0, 2, EK.FALLTHROUGH), (2, 0, EK.BACK), (3, 1, EK.FALLTHROUGH), (1, 3, EK.FALLTHROUGH)]
    codes = {code for code, _ in validate(kinds, edges, reachability(4, edges))}
    assert {"edge_into_entry", "edge_out_of_exit"} <= codes

    kinds = [K.ENTRY, K.EXIT, K.STATEMENT]
    edges = [(0, 2, EK.FALLTHROUGH)]
    codes = {code for code, _ in validate(kinds, edges, reachability(3, edges))}
    assert codes == {"dead_end", "exit_unreachable"}

    assert validate([K.EXIT, K.ENTRY], [], [True, False])[0][0] == "entry_exit"
