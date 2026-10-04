"""Go.

`defer` is modelled as an ordinary statement where it appears; the deferred call
is not re-attached to function exit. `panic`/`recover` are not modelled.
"""

from __future__ import annotations

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, LoopParts, Role as R, SwitchParts

_CASE_TYPES = ("expression_case", "type_case", "default_case", "communication_case")


class GoHooks(Hooks):
    def loop_parts(self, node, role):
        """One `for` node, four shapes: `for {}`, `for cond {}`, `for init; cond; post {}`, `for k, v := range x {}`."""
        body = node.child_by_field_name("body")
        header = next(
            (c for c in node.named_children if not self.is_skippable(c) and (body is None or c.id != body.id)),
            None,
        )
        if header is None:
            return LoopParts("infinite", None, body)
        if header.type == "for_clause":
            return LoopParts(
                "for",
                header.child_by_field_name("condition"),
                body,
                init=list(header.children_by_field_name("initializer")),
                update=list(header.children_by_field_name("update")),
            )
        if header.type == "range_clause":
            return LoopParts("for_each", None, body)
        return LoopParts("while", header, body)

    def if_parts(self, node):
        parts = super().if_parts(node)
        parts.initializer = node.child_by_field_name("initializer")
        return parts

    def switch_parts(self, node):
        """Cases never fall through unless a `fallthrough` statement says so."""
        cases = []
        for case in node.named_children:
            if case.type not in _CASE_TYPES:
                continue
            statements = []
            for child in case.named_children:
                if child.type == "statement_list":
                    statements.extend(s for s in child.named_children if not self.is_skippable(s))
            value = (
                case.child_by_field_name("value")
                or case.child_by_field_name("type")
                or case.child_by_field_name("communication")
            )
            cases.append(CaseParts(case, case.type == "default_case", statements, False, self.text(value)))
        return SwitchParts(
            node.child_by_field_name("value"),
            cases,
            initializer=node.child_by_field_name("initializer"),
            exhaustive_without_default=node.type == "select_statement",
        )

    def qualifier(self, node):
        if node.type != "method_declaration":
            return None
        receiver = node.child_by_field_name("receiver")
        for param in receiver.named_children if receiver is not None else []:
            receiver_type = param.child_by_field_name("type")
            if receiver_type is not None:
                return self.text(receiver_type).lstrip("*").split("[")[0]
        return None


GO = LanguageSpec(
    name="go",
    grammars=("go",),
    extensions=(".go",),
    roles={
        "block": R.BLOCK,
        "statement_list": R.BLOCK,
        "if_statement": R.IF,
        "for_statement": R.LOOP,
        "expression_switch_statement": R.SWITCH,
        "type_switch_statement": R.SWITCH,
        "select_statement": R.SWITCH,
        "return_statement": R.RETURN,
        "break_statement": R.BREAK,
        "continue_statement": R.CONTINUE,
        "goto_statement": R.GOTO,
        "labeled_statement": R.LABEL,
        "fallthrough_statement": R.FALLTHROUGH,
        "empty_statement": R.EMPTY,
    },
    function_types={"function_declaration": U.FUNCTION, "method_declaration": U.METHOD, "func_literal": U.LAMBDA},
    call_types=frozenset({"call_expression"}),
    module_types=frozenset({"source_file"}),
    skip_types=frozenset({"comment", "empty_statement"}),
    case_types=frozenset(_CASE_TYPES),
    label_name_types=frozenset({"label_name"}),
    extra_types=frozenset({"for_clause", "range_clause"}),
    hooks_class=GoHooks,
)
