"""Which function a changed line sits in (Phase 2, WP-2.1, PATCHLENS).

The fix miner (apps/api/src/services/feeds/patchlens.ts) hands over the line numbers a fix changed,
in the file as it was before the fix. This answers, for each line, the qualified name of the def or
class around it (`Loader.load`, `outer.inner`), or nothing when the line is module-level code, a
comment, or part of a docstring. Comments and docstrings name no function: a fix that only touches
them is not a fix to the code.
"""

from __future__ import annotations

from tree_sitter import Node, Parser

from .project import PY


def _span_rows(node: Node) -> range:
    return range(node.start_point[0], node.end_point[0] + 1)


def enclosing_symbols(source: bytes, lines: list[int]) -> list[dict]:
    """For each 1-based line: {"line": n, "qualname": "Class.method" or None}. A fresh parser per call."""
    root = Parser(PY).parse(source).root_node
    defs: list[tuple[int, int, str]] = []        # (start row, end row, qualified name)
    silent: set[int] = set()                     # rows of comments and docstrings

    def text(node: Node | None) -> str:
        return "" if node is None else source[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def visit(node: Node, prefix: str) -> None:
        for child in node.children:
            if child.type == "comment":
                silent.update(_span_rows(child))
                continue
            if child.type == "expression_statement" and child.named_children and child.named_children[0].type == "string":
                silent.update(_span_rows(child))  # a docstring, or a string used as a no-op
                continue
            if child.type == "decorated_definition":
                definition = child.child_by_field_name("definition")
                if definition is not None and definition.type in ("function_definition", "class_definition"):
                    name = text(definition.child_by_field_name("name"))
                    qualname = f"{prefix}.{name}" if prefix else name
                    defs.append((child.start_point[0], child.end_point[0], qualname))
                    visit(definition, qualname)
                    continue
            if child.type in ("function_definition", "class_definition"):
                name = text(child.child_by_field_name("name"))
                qualname = f"{prefix}.{name}" if prefix else name
                defs.append((child.start_point[0], child.end_point[0], qualname))
                visit(child, qualname)
                continue
            visit(child, prefix)

    visit(root, "")
    line_count = source.count(b"\n") + 1
    out: list[dict] = []
    for line in lines:
        row = line - 1
        if row < 0 or row >= line_count or row in silent:
            out.append({"line": line, "qualname": None})
            continue
        containing = [d for d in defs if d[0] <= row <= d[1]]
        # The innermost def is the one that starts last.
        best = max(containing, key=lambda d: d[0]) if containing else None
        out.append({"line": line, "qualname": best[2] if best else None})
    return out
