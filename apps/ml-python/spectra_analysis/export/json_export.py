"""JSON Lines for whole runs, and one nested JSON document for a single file."""

from __future__ import annotations

import json
from pathlib import Path

from ..schema import TABLES


def _rows_from_columns(columns: dict):
    names = list(columns)
    for values in zip(*(columns[n] for n in names)):
        yield dict(zip(names, values))


class JsonlRunWriter:
    def __init__(self, out_dir: str) -> None:
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.handles = {name: open(self.out / f"{name}.jsonl", "w", encoding="utf-8", newline="\n") for name in TABLES}

    def _write(self, name: str, rows) -> None:
        handle = self.handles[name]
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True))
            handle.write("\n")

    def add(self, fa) -> None:
        self._write("files", [fa.file])
        self._write("ast_nodes", _rows_from_columns(fa.ast))
        self._write("functions", fa.functions)
        self._write("cfg_nodes", _rows_from_columns(fa.cfg_nodes))
        self._write("cfg_edges", _rows_from_columns(fa.cfg_edges))
        self._write("timings", [fa.timings])
        self._write("cfg_violations", fa.violations)

    def close(self) -> None:
        for handle in self.handles.values():
            handle.close()


def file_to_dict(fa, include_ast: bool = False) -> dict:
    """One file as a nested document: each function carries its own CFG nodes and edges."""
    nodes_by_fn: dict = {}
    for row in _rows_from_columns(fa.cfg_nodes):
        nodes_by_fn.setdefault(row.pop("function_id"), []).append(row)
    edges_by_fn: dict = {}
    for row in _rows_from_columns(fa.cfg_edges):
        edges_by_fn.setdefault(row.pop("function_id"), []).append(row)
    functions = []
    for fn in fa.functions:
        functions.append({**fn, "nodes": nodes_by_fn.get(fn["function_id"], []), "edges": edges_by_fn.get(fn["function_id"], [])})
    doc = {"file": fa.file, "functions": functions, "violations": fa.violations}
    if include_ast:
        doc["ast_nodes"] = list(_rows_from_columns(fa.ast))
    return doc
