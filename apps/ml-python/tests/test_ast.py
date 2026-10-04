"""The ast_nodes table: structure, spans, columns, kinds and error accounting."""

from __future__ import annotations

from collections import defaultdict

from spectra_analysis.pipeline import AnalysisConfig, analyze_bytes
from spectra_analysis.schema import AST_SCHEMA, NodeKind

SOURCE = 'msg = "日本"; value = 1\nif value:\n    print(msg)\n'.encode("utf-8")


def _rows(fa):
    cols = fa.ast
    return [dict(zip(cols, values)) for values in zip(*cols.values())]


def test_columns_match_schema():
    fa = analyze_bytes(SOURCE, "sample.py")
    assert list(fa.ast) == [name for name, _ in AST_SCHEMA]
    lengths = {len(values) for values in fa.ast.values()}
    assert lengths == {fa.file["ast_nodes"]}


def test_tree_structure_is_consistent():
    fa = analyze_bytes(SOURCE, "sample.py")
    rows = _rows(fa)
    assert [r["node_id"] for r in rows] == list(range(len(rows)))
    assert rows[0]["parent_id"] == -1 and rows[0]["type"] == "module"
    children = defaultdict(list)
    for row in rows[1:]:
        parent = rows[row["parent_id"]]
        assert row["parent_id"] < row["node_id"]
        assert parent["start_byte"] <= row["start_byte"] <= row["end_byte"] <= parent["end_byte"]
        children[row["parent_id"]].append(row["child_index"])
    for indexes in children.values():
        assert indexes == list(range(len(indexes)))


def test_named_only_by_default_and_anonymous_on_request():
    named = analyze_bytes(SOURCE, "sample.py")
    everything = analyze_bytes(SOURCE, "sample.py", config=AnalysisConfig(named_only=False))
    assert all(named.ast["is_named"])
    assert everything.file["ast_nodes"] > named.file["ast_nodes"]
    assert "=" in {r["type"] for r in _rows(everything) if not r["is_named"]}


def test_byte_spans_and_code_point_columns():
    fa = analyze_bytes(SOURCE, "sample.py")
    value = next(r for r in _rows(fa) if r["type"] == "identifier" and r["text"] == "value" and r["start_line"] == 1)
    assert SOURCE[value["start_byte"]:value["end_byte"]] == b"value"
    # `msg = "日本"; ` is 12 code points but 16 bytes, so a byte column would say 17
    assert value["start_col"] == 13
    assert value["end_col"] == 18


def test_normalized_kinds_and_text():
    rows = _rows(analyze_bytes(SOURCE, "sample.py"))
    kinds = {r["type"]: r["kind"] for r in rows}
    assert kinds["module"] == NodeKind.MODULE
    assert kinds["if_statement"] == NodeKind.IF
    assert kinds["call"] == NodeKind.CALL
    assert kinds["string"] == NodeKind.LITERAL
    assert kinds["identifier"] == NodeKind.IDENTIFIER
    assert kinds["assignment"] == NodeKind.ASSIGN
    statement = next(r for r in rows if r["type"] == "if_statement")
    assert statement["text"] is None
    assert next(r for r in rows if r["type"] == "string")["text"] == '"日本"'


def test_kind_ids_are_frozen():
    # Phase 2 uses these integers as feature ids; changing one silently corrupts trained models.
    assert [k.value for k in NodeKind] == list(range(len(NodeKind)))
    assert (NodeKind.FUNCTION, NodeKind.CALL, NodeKind.IDENTIFIER, NodeKind.WITH) == (3, 19, 23, 34)


def test_files_longer_than_256_lines_are_safe():
    # Regression: py-tree-sitter 0.26.0's Point.row/.column getters corrupt the heap for values
    # above 256, which crashed the process on long files. Points are now read by index.
    source = b"".join(f"x{i} = {i}\n".encode() for i in range(3000)) + b"def f():\n    return 1\n"
    fa = analyze_bytes(source, "long.py")
    assert fa.file["parse_status"] == "ok"
    assert fa.file["loc"] == 3002
    assert max(fa.ast["start_line"]) == 3002  # the module root itself ends after the final newline
    fn = next(f for f in fa.functions if f["name"] == "f")
    assert (fn["start_line"], fn["end_line"]) == (3001, 3002)


def test_package_never_reads_point_attributes():
    import re
    from pathlib import Path

    import spectra_analysis

    root = Path(spectra_analysis.__file__).parent
    offenders = [
        f"{path.relative_to(root)}:{number}"
        for path in root.rglob("*.py")
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"(_point|\bstart|\bend)\.(row|column)\b", line)
    ]
    assert not offenders, f"read points by index, not .row/.column: {offenders}"


def test_syntax_errors_are_counted_not_fatal():
    fa = analyze_bytes(b"def broken(:\n    if x\n        return 1\n", "broken.py")
    assert fa.file["parse_status"] == "partial"
    assert fa.file["error_nodes"] + fa.file["missing_nodes"] >= 1
    assert any(fa.ast["is_error"]) or fa.file["missing_nodes"]
    assert not fa.violations
