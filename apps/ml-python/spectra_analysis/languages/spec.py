"""Language specs, and the hooks the generic CFG builder calls.

A spec is data: which raw tree-sitter node types play which control-flow role, and
which types are functions, calls, cases, handlers and so on. Hooks are the small
amount of code for shapes that really differ between grammars (where the else
branch lives, how a case lists its statements). The CFG builder never names a
concrete node type, so a new language is a new spec, its hooks and its goldens.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Mapping

from ..schema import NodeKind, UnitKind

if TYPE_CHECKING:
    from tree_sitter import Node


class Role(str, Enum):
    BLOCK = "block"
    IF = "if"
    WHILE = "while"
    DO_WHILE = "do_while"
    FOR = "for"
    FOR_EACH = "for_each"
    LOOP = "loop"  # one node type with several loop shapes (Go's for); the hooks decide
    SWITCH = "switch"
    TRY = "try"
    WITH = "with"  # a header then a body: with, using, lock, synchronized
    RETURN = "return"
    THROW = "throw"
    BREAK = "break"
    CONTINUE = "continue"
    GOTO = "goto"
    LABEL = "label"
    FALLTHROUGH = "fallthrough"
    EMPTY = "empty"


LOOP_ROLES = frozenset({Role.WHILE, Role.DO_WHILE, Role.FOR, Role.FOR_EACH, Role.LOOP})


@dataclass
class IfParts:
    condition: Node | None
    consequence: Node | None
    alternatives: list
    initializer: Node | None = None


@dataclass
class Alternative:
    kind: str  # "elif" | "else" | "stmt"
    node: Node
    condition: Node | None
    body: Node | None


@dataclass
class LoopParts:
    style: str  # "while" | "do_while" | "for" | "for_each" | "infinite"
    condition: Node | None = None
    body: Node | None = None
    init: list = field(default_factory=list)
    update: list = field(default_factory=list)
    else_body: Node | None = None


@dataclass
class CaseParts:
    node: Node
    is_default: bool
    body: list
    falls_through: bool
    label_text: str | None = None


@dataclass
class SwitchParts:
    subject: Node | None
    cases: list
    initializer: Node | None = None
    exhaustive_without_default: bool = False  # Go select: no path skips every case


@dataclass
class HandlerParts:
    node: Node
    body: Node | None


@dataclass
class TryParts:
    body: Node | None
    handlers: list = field(default_factory=list)
    else_body: Node | None = None
    finally_node: Node | None = None
    finally_body: Node | None = None
    resources: Node | None = None


@dataclass
class WithParts:
    header: Node | None
    body: Node | None


@dataclass(frozen=True)
class LanguageSpec:
    name: str
    grammars: tuple
    extensions: tuple
    roles: Mapping[str, Role]
    function_types: Mapping[str, UnitKind]
    class_types: frozenset = frozenset()
    call_types: frozenset = frozenset()
    module_types: frozenset = frozenset()
    skip_types: frozenset = frozenset()
    elif_types: frozenset = frozenset()
    else_types: frozenset = frozenset()
    catch_types: frozenset = frozenset()
    finally_types: frozenset = frozenset()
    case_types: frozenset = frozenset()
    label_name_types: frozenset = frozenset()
    kinds: Mapping[str, NodeKind] = field(default_factory=dict)
    extra_types: frozenset = frozenset()  # named types the hooks rely on
    anonymous_tokens: frozenset = frozenset()  # keyword tokens the hooks rely on
    for_init_fields: tuple = ("initializer",)
    for_condition_fields: tuple = ("condition",)
    for_update_fields: tuple = ("update",)
    module_unit: bool = False
    hooks_class: type | None = None

    def referenced_types(self) -> set:
        """Every named node type this spec names. A test checks each one exists in the grammar."""
        return (
            set(self.roles)
            | set(self.function_types)
            | set(self.kinds)
            | self.class_types
            | self.call_types
            | self.module_types
            | self.skip_types
            | self.elif_types
            | self.else_types
            | self.catch_types
            | self.finally_types
            | self.case_types
            | self.label_name_types
            | self.extra_types
        )

    def make_hooks(self) -> Hooks:
        return (self.hooks_class or Hooks)(self)


_BINDING_FIELDS = ("name", "left", "key", "declarator", "property")


def _contains(outer: Node, inner: Node) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


class Hooks:
    """Field-driven defaults that fit most grammars; languages override the odd shapes."""

    def __init__(self, spec: LanguageSpec) -> None:
        self.spec = spec

    # ---- helpers -------------------------------------------------------------------

    @staticmethod
    def text(node: Node | None) -> str | None:
        return None if node is None else node.text.decode("utf-8", "replace")

    def is_skippable(self, node: Node) -> bool:
        return (not node.is_named) or node.is_extra or node.type in self.spec.skip_types

    def statements_of(self, node: Node, exclude_fields: frozenset = frozenset()) -> list:
        """Named, non-skippable children, optionally leaving out some fields."""
        out = []
        for i, child in enumerate(node.children):
            if self.is_skippable(child):
                continue
            if exclude_fields and node.field_name_for_child(i) in exclude_fields:
                continue
            out.append(child)
        return out

    # ---- statements ----------------------------------------------------------------

    def role(self, node: Node) -> Role | None:
        return self.spec.roles.get(node.type)

    def block_statements(self, node: Node) -> list:
        return [c for c in node.named_children if not self.is_skippable(c)]

    # ---- if ------------------------------------------------------------------------

    def if_parts(self, node: Node) -> IfParts:
        consequence = node.child_by_field_name("consequence") or node.child_by_field_name("body")
        return IfParts(
            node.child_by_field_name("condition"),
            consequence,
            list(node.children_by_field_name("alternative")),
        )

    def classify_alternative(self, alt: Node) -> Alternative:
        if alt.type in self.spec.elif_types:
            body = alt.child_by_field_name("consequence") or alt.child_by_field_name("body")
            return Alternative("elif", alt, alt.child_by_field_name("condition"), body)
        if alt.type in self.spec.else_types:
            body = alt.child_by_field_name("body")
            if body is None:
                inner = self.block_statements(alt)
                body = inner[0] if inner else None
            return Alternative("else", alt, None, body)
        return Alternative("stmt", alt, None, alt)

    # ---- loops ---------------------------------------------------------------------

    def loop_parts(self, node: Node, role: Role) -> LoopParts:
        body = node.child_by_field_name("body")
        if role is Role.WHILE:
            return LoopParts("while", node.child_by_field_name("condition"), body, else_body=self.loop_else(node))
        if role is Role.DO_WHILE:
            return LoopParts("do_while", node.child_by_field_name("condition"), body)
        if role is Role.FOR_EACH:
            return LoopParts("for_each", None, body, else_body=self.loop_else(node))
        if role is Role.FOR:
            conditions = self._field_nodes(node, self.spec.for_condition_fields)
            return LoopParts(
                "for",
                conditions[0] if conditions else None,
                body,
                init=self._field_nodes(node, self.spec.for_init_fields),
                update=self._field_nodes(node, self.spec.for_update_fields),
            )
        raise ValueError(f"{self.spec.name}: no loop shape for role {role} on {node.type}")

    def loop_else(self, node: Node) -> Node | None:
        return None

    def _field_nodes(self, node: Node, names: tuple) -> list:
        out = []
        for name in names:
            out.extend(c for c in node.children_by_field_name(name) if not self.is_skippable(c))
        return out

    # ---- switch --------------------------------------------------------------------

    def switch_parts(self, node: Node) -> SwitchParts:
        raise NotImplementedError(f"{self.spec.name} has no switch hook for {node.type}")

    # ---- try -----------------------------------------------------------------------

    def clause_body(self, clause: Node) -> Node | None:
        body = clause.child_by_field_name("body")
        if body is not None:
            return body
        blocks = [c for c in clause.named_children if self.role(c) is Role.BLOCK]
        return blocks[-1] if blocks else None

    def try_parts(self, node: Node) -> TryParts:
        parts = TryParts(node.child_by_field_name("body"), resources=node.child_by_field_name("resources"))
        for child in node.named_children:
            if child.type in self.spec.catch_types:
                parts.handlers.append(HandlerParts(child, self.clause_body(child)))
            elif child.type in self.spec.finally_types:
                parts.finally_node = child
                parts.finally_body = self.clause_body(child)
            elif child.type in self.spec.else_types:
                parts.else_body = self.clause_body(child)
        return parts

    def with_parts(self, node: Node) -> WithParts:
        named = self.block_statements(node)
        body = node.child_by_field_name("body")
        if body is None and named:
            body = named[-1]
        header = next((c for c in named if body is None or c.id != body.id), None)
        return WithParts(header, body)

    # ---- labels and jumps ----------------------------------------------------------

    def label_parts(self, node: Node) -> tuple:
        label = node.child_by_field_name("label")
        if label is None:
            label = next((c for c in node.named_children if c.type in self.spec.label_name_types), None)
        inner = node.child_by_field_name("body")
        if inner is None:
            rest = [c for c in self.block_statements(node) if label is None or c.id != label.id]
            inner = rest[-1] if rest else None
        return self.text(label), inner

    def jump_label(self, node: Node) -> str | None:
        label = node.child_by_field_name("label")
        if label is None:
            label = next((c for c in node.named_children if c.type in self.spec.label_name_types), None)
        return self.text(label)

    def jump_levels(self, node: Node) -> int:
        return 1

    def goto_target(self, node: Node) -> tuple:
        return ("label", self.jump_label(node))

    # ---- functions -----------------------------------------------------------------

    def function_body(self, node: Node) -> Node | None:
        return node.child_by_field_name("body")

    def function_name(self, node: Node) -> str | None:
        name = node.child_by_field_name("name")
        if name is not None:
            return self.text(name)
        return self.binding_name(node)

    def binding_name(self, node: Node) -> str | None:
        """Name an anonymous function after what it is bound to: `const g = function () {}`."""
        parent = node.parent
        while parent is not None and parent.type == "parenthesized_expression":
            parent = parent.parent
        if parent is None:
            return None
        for field_name in _BINDING_FIELDS:
            candidate = parent.child_by_field_name(field_name)
            if candidate is not None and not _contains(candidate, node):
                text = self.text(candidate)
                if text and len(text) <= 120 and "\n" not in text:
                    return text
        if parent.type == "variable_declarator":
            ident = next((c for c in parent.named_children if c.type == "identifier"), None)
            if ident is not None and not _contains(ident, node):
                return self.text(ident)
        return None

    def qualifier(self, node: Node) -> str | None:
        """An extra owner name that is not an enclosing class (Go method receivers)."""
        return None

    def unit_kind(self, node: Node, name: str | None) -> UnitKind:
        return self.spec.function_types.get(node.type, UnitKind.FUNCTION)

    # ---- exceptions ----------------------------------------------------------------

    def may_throw(self, node: Node) -> bool:
        """Does this statement or expression contain a call? Nested function bodies do not count."""
        calls, functions = self.spec.call_types, self.spec.function_types
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in calls:
                return True
            for child in current.named_children:
                if child.type not in functions:
                    stack.append(child)
        return False
