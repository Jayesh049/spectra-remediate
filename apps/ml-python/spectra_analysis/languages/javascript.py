"""JavaScript (with JSX), TypeScript and TSX."""

from __future__ import annotations

import dataclasses

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, Role as R, SwitchParts

_ROLES = {
    "statement_block": R.BLOCK,
    "if_statement": R.IF,
    "while_statement": R.WHILE,
    "do_statement": R.DO_WHILE,
    "for_statement": R.FOR,
    "for_in_statement": R.FOR_EACH,  # both for...in and for...of
    "switch_statement": R.SWITCH,
    "try_statement": R.TRY,
    "with_statement": R.WITH,
    "return_statement": R.RETURN,
    "throw_statement": R.THROW,
    "break_statement": R.BREAK,
    "continue_statement": R.CONTINUE,
    "labeled_statement": R.LABEL,
    "empty_statement": R.EMPTY,
}


class JsHooks(Hooks):
    def switch_parts(self, node):
        body = node.child_by_field_name("body")
        cases = []
        for case in body.named_children if body is not None else []:
            if case.type not in ("switch_case", "switch_default"):
                continue
            statements = [s for s in case.children_by_field_name("body") if not self.is_skippable(s)]
            cases.append(
                CaseParts(
                    case,
                    case.type == "switch_default",
                    statements,
                    True,
                    self.text(case.child_by_field_name("value")),
                )
            )
        return SwitchParts(node.child_by_field_name("value"), cases)

    def unit_kind(self, node, name):
        if node.type == "method_definition" and name == "constructor":
            return U.CONSTRUCTOR
        return super().unit_kind(node, name)


JAVASCRIPT = LanguageSpec(
    name="javascript",
    grammars=("javascript",),
    extensions=(".js", ".mjs", ".cjs", ".jsx"),
    roles=_ROLES,
    function_types={
        "function_declaration": U.FUNCTION,
        "generator_function_declaration": U.FUNCTION,
        "function_expression": U.FUNCTION,
        "generator_function": U.FUNCTION,
        "arrow_function": U.LAMBDA,
        "method_definition": U.METHOD,
        "class_static_block": U.INITIALIZER,
    },
    class_types=frozenset({"class_declaration", "class"}),
    call_types=frozenset({"call_expression", "new_expression"}),
    module_types=frozenset({"program"}),
    skip_types=frozenset({"comment", "hash_bang_line", "empty_statement"}),
    else_types=frozenset({"else_clause"}),
    catch_types=frozenset({"catch_clause"}),
    finally_types=frozenset({"finally_clause"}),
    case_types=frozenset({"switch_case", "switch_default"}),
    label_name_types=frozenset({"statement_identifier"}),
    for_init_fields=("initializer",),
    for_condition_fields=("condition",),
    for_update_fields=("increment",),
    module_unit=True,
    hooks_class=JsHooks,
)

TYPESCRIPT = dataclasses.replace(
    JAVASCRIPT,
    name="typescript",
    grammars=("typescript", "tsx"),
    extensions=(".ts", ".mts", ".cts", ".tsx"),
    class_types=JAVASCRIPT.class_types
    | {"abstract_class_declaration", "interface_declaration", "internal_module"},
)
