"""Shared test helpers: fixture analysis and golden-friendly CFG labels."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from spectra_analysis.pipeline import AnalysisConfig, analyze_bytes

TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
GOLDEN = TESTS / "golden"
REPO_ROOT = TESTS.parents[2]


@lru_cache(maxsize=None)
def analyze_fixture(language: str, name: str):
    path = FIXTURES / language / name
    return analyze_bytes(path.read_bytes(), name, config=AnalysisConfig())


def all_fixture_paths() -> list:
    return sorted(p for p in FIXTURES.rglob("*") if p.is_file())


def function_by_name(fa, qualified: str) -> dict:
    matches = [f for f in fa.functions if f["qualified_name"] == qualified]
    names = sorted(f["qualified_name"] for f in fa.functions)
    assert len(matches) == 1, f"expected one function {qualified!r}, found {len(matches)} among {names}"
    return matches[0]


@dataclass
class Graph:
    labels: dict  # cfg_node_id -> label
    edges: list  # (src label, dst label, kind)
    unreachable: set
    duplicates: list
    unconnected: set  # nodes with no edge at all


def graph_of(fa, fn: dict) -> Graph:
    """Labels are ENTRY, EXIT, or `<line offset in the function>:<grammar type>`."""
    start = fn["start_line"]
    types = fa.ast["type"]
    nodes = fa.cfg_nodes
    labels, unreachable = {}, set()
    for i, owner in enumerate(nodes["function_id"]):
        if owner != fn["function_id"]:
            continue
        kind = nodes["kind"][i]
        if kind in ("ENTRY", "EXIT"):
            label = kind
        else:
            label = f"{nodes['start_line'][i] - start}:{types[nodes['ast_node_id'][i]]}"
        labels[nodes["cfg_node_id"][i]] = label
        if not nodes["reachable"][i] and kind != "ENTRY":
            unreachable.add(label)
    edges, touched = [], set()
    e = fa.cfg_edges
    for i, owner in enumerate(e["function_id"]):
        if owner != fn["function_id"]:
            continue
        src, dst = e["src"][i], e["dst"][i]
        touched.update((src, dst))
        edges.append((labels[src], labels[dst], e["kind"][i]))
    duplicates = [label for label, count in Counter(labels.values()).items() if count > 1]
    unconnected = {label for nid, label in labels.items() if nid not in touched}
    return Graph(labels, edges, unreachable, duplicates, unconnected)
