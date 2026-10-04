"""Tree-sitter tree -> the `ast_nodes` table, with normalized kinds and code-point columns."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .languages.spec import LanguageSpec, Role
from .schema import AST_SCHEMA, NodeKind, UnitKind, new_columns

_ROLE_KIND = {
    Role.BLOCK: NodeKind.BLOCK,
    Role.IF: NodeKind.IF,
    Role.WHILE: NodeKind.LOOP,
    Role.DO_WHILE: NodeKind.LOOP,
    Role.FOR: NodeKind.LOOP,
    Role.FOR_EACH: NodeKind.LOOP,
    Role.LOOP: NodeKind.LOOP,
    Role.SWITCH: NodeKind.SWITCH,
    Role.TRY: NodeKind.TRY,
    Role.WITH: NodeKind.WITH,
    Role.RETURN: NodeKind.RETURN,
    Role.THROW: NodeKind.THROW,
    Role.BREAK: NodeKind.BREAK,
    Role.CONTINUE: NodeKind.CONTINUE,
    Role.GOTO: NodeKind.GOTO,
    Role.LABEL: NodeKind.LABEL,
    Role.FALLTHROUGH: NodeKind.STATEMENT,
    Role.EMPTY: NodeKind.STATEMENT,
}

_LITERAL_TYPES = frozenset(
    {
        "string", "number", "integer", "float", "true", "false", "null", "nil", "none", "char",
        "character", "encapsed_string", "template_string", "concatenated_string", "string_content",
        "string_fragment", "heredoc", "nowdoc", "boolean", "undefined",
    }
)
_IDENTIFIER_TYPES = frozenset({"name", "variable_name", "label_name", "this", "self", "super"})
_MEMBER_HINTS = ("member", "field_access", "field_expression", "attribute", "subscript", "selector", "element_access", "array_access")
_IMPORT_TYPES = frozenset({"using_directive", "preproc_include", "namespace_use_declaration", "package_clause", "package_declaration"})


def _heuristic_kind(t: str) -> NodeKind:
    low = t.lower()
    if t == "ERROR":
        return NodeKind.ERROR
    if "comment" in low:
        return NodeKind.COMMENT
    if "import" in low or t in _IMPORT_TYPES:
        return NodeKind.IMPORT
    if "call" in low or "invocation" in low or low in ("new_expression", "object_creation_expression"):
        return NodeKind.CALL
    if "assignment" in low:
        return NodeKind.ASSIGN
    if "parameter" in low:
        return NodeKind.PARAMETER
    if "declaration" in low or "declarator" in low:
        return NodeKind.DECLARATION
    if "identifier" in low or t in _IDENTIFIER_TYPES:
        return NodeKind.IDENTIFIER
    if "literal" in low or t in _LITERAL_TYPES:
        return NodeKind.LITERAL
    if any(h in low for h in _MEMBER_HINTS):
        return NodeKind.MEMBER_ACCESS
    if "binary" in low or "comparison" in low or "boolean_operator" in low:
        return NodeKind.BINARY_OP
    if "unary" in low or "not_operator" in low or "update_expression" in low:
        return NodeKind.UNARY_OP
    if "type" in low:
        return NodeKind.TYPE
    if low.endswith("_statement"):
        return NodeKind.STATEMENT
    if "expression" in low:
        return NodeKind.EXPRESSION
    return NodeKind.OTHER


def classify(spec: LanguageSpec, t: str) -> NodeKind:
    """Normalized kind for a raw node type: explicit spec knowledge first, then name heuristics."""
    if t in spec.kinds:
        return spec.kinds[t]
    role = spec.roles.get(t)
    if role is not None:
        return _ROLE_KIND[role]
    if t in spec.function_types:
        return NodeKind.LAMBDA if spec.function_types[t] is UnitKind.LAMBDA else NodeKind.FUNCTION
    if t in spec.class_types:
        return NodeKind.CLASS
    if t in spec.module_types:
        return NodeKind.MODULE
    if t in spec.case_types:
        return NodeKind.CASE
    if t in spec.catch_types:
        return NodeKind.CATCH
    if t in spec.finally_types:
        return NodeKind.FINALLY
    if t in spec.call_types:
        return NodeKind.CALL
    if t in spec.elif_types:
        return NodeKind.IF
    return _heuristic_kind(t)


_KIND_CACHE: dict = {}


def _kind_table(spec: LanguageSpec) -> dict:
    return _KIND_CACHE.setdefault(spec.name, {})


class PositionMapper:
    """1-based code-point columns from tree-sitter's byte columns; free for ASCII sources."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.ascii = data.isascii()
        self._line_starts: list | None = None

    def col(self, row: int, byte_col: int) -> int:
        if self.ascii or byte_col == 0:
            return byte_col + 1
        if self._line_starts is None:
            self._line_starts = [0] + [m.end() for m in re.finditer(b"\n", self.data)]
        start = self._line_starts[row] if row < len(self._line_starts) else len(self.data)
        segment = self.data[start:start + byte_col]
        if segment.isascii():
            return byte_col + 1
        return len(segment.decode("utf-8", "replace")) + 1


@dataclass
class AstResult:
    columns: dict
    id_of: dict  # tree-sitter node.id -> node_id
    functions: list  # function-type nodes, in pre-order
    error_nodes: int
    missing_nodes: int
    count: int


def extract_ast(tree, data: bytes, spec: LanguageSpec, file_id: str, *, named_only: bool = True, text_cap: int = 256) -> AstResult:
    """One iterative pre-order walk (no recursion, so deep trees cannot overflow)."""
    cols = new_columns(AST_SCHEMA)
    c_file, c_id, c_parent, c_index = cols["file_id"], cols["node_id"], cols["parent_id"], cols["child_index"]
    c_field, c_type, c_kind, c_named = cols["field_name"], cols["type"], cols["kind"], cols["is_named"]
    c_err, c_miss, c_sb, c_eb = cols["is_error"], cols["is_missing"], cols["start_byte"], cols["end_byte"]
    c_sl, c_sc, c_el, c_ec, c_text = cols["start_line"], cols["start_col"], cols["end_line"], cols["end_col"], cols["text"]

    kinds = _kind_table(spec)
    function_types = spec.function_types
    ident, literal = int(NodeKind.IDENTIFIER), int(NodeKind.LITERAL)
    positions = PositionMapper(data)

    id_of: dict = {}
    functions: list = []
    child_counters: dict = {}
    ancestors: list = []
    errors = missing = 0
    next_id = 0

    cursor = tree.walk()
    while True:
        node = cursor.node
        if node.is_error:
            errors += 1
        if node.is_missing:
            missing += 1
        parent = ancestors[-1] if ancestors else -1

        if node.is_named or not named_only:
            nid = next_id
            next_id += 1
            index = child_counters.get(parent, 0)
            child_counters[parent] = index + 1
            node_type = node.type
            kind = kinds.get(node_type)
            if kind is None:
                kind = kinds[node_type] = int(classify(spec, node_type))
            # Points are read by index, never as .row/.column: in py-tree-sitter 0.26.0 those
            # getters mishandle reference counts for values above 256 and corrupt the heap
            # (a native crash on any file longer than 256 lines). tests/test_ast.py guards this.
            start, end = node.start_point, node.end_point
            c_file.append(file_id)
            c_id.append(nid)
            c_parent.append(parent)
            c_index.append(index)
            c_field.append(cursor.field_name)
            c_type.append(node_type)
            c_kind.append(kind)
            c_named.append(node.is_named)
            c_err.append(node.is_error)
            c_miss.append(node.is_missing)
            c_sb.append(node.start_byte)
            c_eb.append(node.end_byte)
            c_sl.append(start[0] + 1)
            c_sc.append(positions.col(start[0], start[1]))
            c_el.append(end[0] + 1)
            c_ec.append(positions.col(end[0], end[1]))
            if kind == ident or kind == literal:
                raw = data[node.start_byte:min(node.end_byte, node.start_byte + text_cap)]
                c_text.append(raw.decode("utf-8", "ignore"))
            else:
                c_text.append(None)
            id_of[node.id] = nid
            if node_type in function_types:
                functions.append(node)
            current = nid
        else:
            current = parent

        if cursor.goto_first_child():
            ancestors.append(current)
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return AstResult(cols, id_of, functions, errors, missing, next_id)
            ancestors.pop()
