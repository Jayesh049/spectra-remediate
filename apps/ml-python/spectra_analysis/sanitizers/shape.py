"""A hash of a function's shape that survives a rename and a move.

The function's syntax tree is written out in pre-order as node types, with its identifiers folded:
parameters become their position, names bound inside the function become their order of first
appearance, everything else (callees, properties, globals) keeps its text, and literals become their
kind. The function's own name and its file are left out. So renaming the function, renaming a
local, moving the file or re-indenting the code gives the same hash; changing what the body does
gives a different one.
"""

from __future__ import annotations

import hashlib

from spectra_analysis.sanitizers.model import Param

_LITERAL_HINTS = ("string", "number", "integer", "float", "true", "false", "null", "nil", "none", "template", "heredoc")
_IDENTIFIER_HINTS = ("identifier", "variable_name", "name")
_BINDING_TYPES = ("variable_declarator", "assignment_expression", "assignment", "short_var_declaration", "augmented_assignment", "var_spec", "const_spec")


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _is_identifier(node) -> bool:
    if node.type == "variable_name":  # PHP: `$id`, with a `name` child
        return True
    return node.named_child_count == 0 and any(h in node.type for h in _IDENTIFIER_HINTS) and node.type != "type_identifier"


def _is_literal(node) -> bool:
    return node.named_child_count == 0 and any(h in node.type for h in _LITERAL_HINTS) or node.type in ("string", "template_string", "encapsed_string", "concatenated_string")


def _locals_bound(body, function_types: frozenset) -> list[str]:
    """Names bound inside the body, in order of first binding, nested functions left out."""
    out: list[str] = []
    seen: set[str] = set()
    stack = [body]
    while stack:
        node = stack.pop(0)
        if node.type in _BINDING_TYPES:
            for field in ("name", "left"):
                target = node.child_by_field_name(field)
                if target is not None and _is_identifier(target):
                    name = _text(target).lstrip("$")
                    if name not in seen:
                        seen.add(name)
                        out.append(name)
        stack.extend(c for c in node.named_children if c.type not in function_types)
    return out


def shape_hash(node, body, params: list[Param], function_types: frozenset, own_name: str | None) -> str:
    folds: dict[str, str] = {p.name: f"$p{p.index}" for p in params}
    for i, name in enumerate(_locals_bound(body, function_types)):
        folds.setdefault(name, f"$l{i}")
    parts: list[str] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if current.is_named and current.type != "comment":
            if current.type == "variable_name":
                raw = _text(current).lstrip("$")
                parts.append("$self" if raw == own_name else folds.get(raw, raw))
                continue  # its `name` child is the same identifier
            if _is_identifier(current):
                raw = _text(current).lstrip("$")
                if raw == own_name:
                    parts.append("$self")
                else:
                    parts.append(folds.get(raw, raw))
            elif _is_literal(current):
                parts.append(f"$lit:{current.type}")
            else:
                parts.append(current.type)
        # Children in source order: push reversed so the first child is popped first.
        stack.extend(reversed([c for c in current.children if c.is_named]))
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:16]
