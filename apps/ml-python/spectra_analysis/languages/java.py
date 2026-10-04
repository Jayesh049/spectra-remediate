"""Java."""

from __future__ import annotations

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, Role as R, SwitchParts


class JavaHooks(Hooks):
    def switch_parts(self, node):
        """Classic `case x:` groups fall through; arrow rules `case x ->` do not.

        The grammar parses both switch statements and switch expressions as
        switch_expression, so one hook covers both.
        """
        block = node.child_by_field_name("body")
        cases = []
        for case in block.named_children if block is not None else []:
            if case.type not in ("switch_block_statement_group", "switch_rule"):
                continue
            labels = [c for c in case.named_children if c.type == "switch_label"]
            statements = [c for c in case.named_children if c.type != "switch_label" and not self.is_skippable(c)]
            is_default = any(self.text(label).strip().startswith("default") for label in labels)
            first_value = next((label for label in labels if not self.text(label).strip().startswith("default")), None)
            cases.append(
                CaseParts(
                    case,
                    is_default,
                    statements,
                    case.type == "switch_block_statement_group",
                    self.text(first_value),
                )
            )
        return SwitchParts(node.child_by_field_name("condition"), cases)

    def function_body(self, node):
        if node.type == "static_initializer":
            return next((c for c in node.named_children if c.type == "block"), None)
        return node.child_by_field_name("body")

    def function_name(self, node):
        if node.type == "static_initializer":
            return "<clinit>"
        return super().function_name(node)


JAVA = LanguageSpec(
    name="java",
    grammars=("java",),
    extensions=(".java",),
    roles={
        "block": R.BLOCK,
        "constructor_body": R.BLOCK,
        "if_statement": R.IF,
        "while_statement": R.WHILE,
        "do_statement": R.DO_WHILE,
        "for_statement": R.FOR,
        "enhanced_for_statement": R.FOR_EACH,
        "switch_expression": R.SWITCH,
        "try_statement": R.TRY,
        "try_with_resources_statement": R.TRY,
        "synchronized_statement": R.WITH,
        "return_statement": R.RETURN,
        "throw_statement": R.THROW,
        "break_statement": R.BREAK,
        "continue_statement": R.CONTINUE,
        "labeled_statement": R.LABEL,
    },
    function_types={
        "method_declaration": U.METHOD,
        "constructor_declaration": U.CONSTRUCTOR,
        "compact_constructor_declaration": U.CONSTRUCTOR,
        "lambda_expression": U.LAMBDA,
        "static_initializer": U.INITIALIZER,
    },
    class_types=frozenset(
        {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "annotation_type_declaration"}
    ),
    call_types=frozenset({"method_invocation", "object_creation_expression", "explicit_constructor_invocation"}),
    module_types=frozenset({"program"}),
    skip_types=frozenset({"line_comment", "block_comment"}),
    catch_types=frozenset({"catch_clause"}),
    finally_types=frozenset({"finally_clause"}),
    case_types=frozenset({"switch_block_statement_group", "switch_rule"}),
    label_name_types=frozenset({"identifier"}),
    extra_types=frozenset({"switch_label"}),
    for_init_fields=("init",),
    for_condition_fields=("condition",),
    for_update_fields=("update",),
    hooks_class=JavaHooks,
)
