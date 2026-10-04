"""Find the CFG units in a file: functions, methods, lambdas, initializers, and module top level."""

from __future__ import annotations

from dataclasses import dataclass

from .languages.spec import Hooks, LanguageSpec
from .schema import UnitKind


@dataclass
class Unit:
    node: object  # tree-sitter Node: the function, or the root for a module unit
    body: object | None
    kind: UnitKind
    name: str
    qualified_name: str


def _anonymous(node) -> str:
    return f"<anonymous@L{node.start_point[0] + 1}>"


def unit_name(node, hooks: Hooks) -> str:
    return hooks.function_name(node) or _anonymous(node)


def qualified_name(node, name: str, hooks: Hooks, spec: LanguageSpec) -> str:
    parts = [name]
    qualifier = hooks.qualifier(node)
    if qualifier:
        parts.append(qualifier)
    parent = node.parent
    while parent is not None:
        if parent.type in spec.class_types:
            owner = parent.child_by_field_name("name")
            parts.append(hooks.text(owner) if owner is not None else f"<{parent.type}>")
        elif parent.type in spec.function_types:
            parts.append(unit_name(parent, hooks))
        parent = parent.parent
    return ".".join(reversed(parts))


def discover_units(root, function_nodes: list, hooks: Hooks, spec: LanguageSpec) -> list:
    units = []
    if spec.module_unit:
        units.append(Unit(root, root, UnitKind.MODULE, "<module>", "<module>"))
    for node in function_nodes:
        body = hooks.function_body(node)
        if body is None:  # declarations without a body: interface members, abstract methods, auto accessors
            continue
        name = unit_name(node, hooks)
        units.append(Unit(node, body, hooks.unit_kind(node, name), name, qualified_name(node, name, hooks, spec)))
    return units
