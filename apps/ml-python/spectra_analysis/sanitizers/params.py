"""The parameters of a function, per language, from the tree-sitter node.

Grammars differ in where a parameter's name sits: a bare identifier under the list (JavaScript,
Python), a `name` field on a parameter node (Java, C#, Go, PHP), a `pattern` field (TypeScript), or
the left side of a default (`x = 1`). One rule covers them: find the list, and for each entry take
its name field, else its pattern or left field, else the entry itself, descending until a leaf that
is an identifier. The receiver (`self`, `cls`, `this`) is not a parameter.
"""

from __future__ import annotations

from spectra_analysis.sanitizers.model import Param

_IDENTIFIER_TYPES = frozenset({"identifier", "variable_name", "name", "property_identifier", "shorthand_property_identifier_pattern"})
_RECEIVERS = frozenset({"self", "cls", "this", "$this"})
_NAME_FIELDS = ("name", "pattern", "left")


def _is_identifier(node) -> bool:
    return node.type in _IDENTIFIER_TYPES or (node.type.endswith("identifier") and node.named_child_count == 0)


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _name_of(entry):
    """The identifier that names a parameter entry, or None for a destructuring pattern."""
    node = entry
    for _ in range(6):
        if _is_identifier(node):
            return node
        nxt = None
        for field in _NAME_FIELDS:
            nxt = node.child_by_field_name(field)
            if nxt is not None:
                break
        if nxt is None:
            # Python's typed_parameter and Go's parameter_declaration keep the name as a plain child.
            nxt = next((c for c in node.named_children if _is_identifier(c)), None)
        if nxt is None:
            return None
        node = nxt
    return None


def parameters(node) -> list[Param]:
    """Named parameters of a function node, in order. Patterns without a single name are skipped."""
    container = node.child_by_field_name("parameters")
    entries: list = []
    if container is None:
        single = node.child_by_field_name("parameter")  # `x => ...`
        if single is not None:
            entries = [single]
    else:
        entries = [c for c in container.named_children if c.is_named and c.type not in ("comment", "keyword_separator", "positional_separator")]
    out: list[Param] = []
    for entry in entries:
        names = []
        if entry.type == "parameter_declaration":  # Go: `a, b string`
            names = list(entry.children_by_field_name("name"))
        else:
            name = _name_of(entry)
            names = [name] if name is not None else []
        type_node = entry.child_by_field_name("type")
        type_text = _text(type_node) if type_node is not None else None
        for name in names:
            text = _text(name).lstrip("$")
            if text in _RECEIVERS:
                continue
            out.append(Param(index=len(out), name=text, type_text=type_text))
    return out
