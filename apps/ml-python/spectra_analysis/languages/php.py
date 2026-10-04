"""PHP (the full grammar, with inline HTML text nodes)."""

from __future__ import annotations

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, Role as R, SwitchParts


class PhpHooks(Hooks):
    def role(self, node):
        # `throw` is an expression in PHP 8; a statement made of one is a throw.
        if node.type == "expression_statement":
            inner = [c for c in node.named_children if not self.is_skippable(c)]
            if len(inner) == 1 and inner[0].type == "throw_expression":
                return R.THROW
        return super().role(node)

    def switch_parts(self, node):
        body = node.child_by_field_name("body")
        cases = []
        for case in body.named_children if body is not None else []:
            if case.type not in ("case_statement", "default_statement"):
                continue
            statements = self.statements_of(case, frozenset({"value"}))
            cases.append(
                CaseParts(
                    case,
                    case.type == "default_statement",
                    statements,
                    True,
                    self.text(case.child_by_field_name("value")),
                )
            )
        return SwitchParts(node.child_by_field_name("condition"), cases)

    def label_parts(self, node):
        # `done:` stands alone; the statements after it are its siblings.
        name = next((c for c in node.named_children if c.type == "name"), None)
        return self.text(name), None

    def jump_label(self, node):
        return None

    def jump_levels(self, node):
        """`break 2;` leaves two enclosing loops or switches."""
        literal = next((c for c in node.named_children if c.type == "integer"), None)
        if literal is None:
            return 1
        try:
            return max(1, int(self.text(literal)))
        except ValueError:
            return 1

    def goto_target(self, node):
        name = next((c for c in node.named_children if c.type == "name"), None)
        return ("label", self.text(name))

    def unit_kind(self, node, name):
        if node.type == "method_declaration" and name and name.lower() == "__construct":
            return U.CONSTRUCTOR
        return super().unit_kind(node, name)


PHP = LanguageSpec(
    name="php",
    grammars=("php",),
    extensions=(".php", ".phtml"),
    roles={
        "compound_statement": R.BLOCK,
        "colon_block": R.BLOCK,
        "if_statement": R.IF,
        "while_statement": R.WHILE,
        "do_statement": R.DO_WHILE,
        "for_statement": R.FOR,
        "foreach_statement": R.FOR_EACH,
        "switch_statement": R.SWITCH,
        "try_statement": R.TRY,
        "return_statement": R.RETURN,
        "break_statement": R.BREAK,
        "continue_statement": R.CONTINUE,
        "goto_statement": R.GOTO,
        "named_label_statement": R.LABEL,
        "empty_statement": R.EMPTY,
    },
    function_types={
        "function_definition": U.FUNCTION,
        "method_declaration": U.METHOD,
        "anonymous_function": U.LAMBDA,
        "arrow_function": U.LAMBDA,
    },
    class_types=frozenset(
        {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration", "namespace_definition"}
    ),
    call_types=frozenset(
        {
            "function_call_expression",
            "member_call_expression",
            "scoped_call_expression",
            "nullsafe_member_call_expression",
            "object_creation_expression",
        }
    ),
    module_types=frozenset({"program"}),
    skip_types=frozenset({"comment", "php_tag", "empty_statement"}),
    elif_types=frozenset({"else_if_clause"}),
    else_types=frozenset({"else_clause"}),
    catch_types=frozenset({"catch_clause"}),
    finally_types=frozenset({"finally_clause"}),
    case_types=frozenset({"case_statement", "default_statement"}),
    extra_types=frozenset({"throw_expression", "name", "integer", "expression_statement"}),
    for_init_fields=("initialize",),
    for_condition_fields=("condition",),
    for_update_fields=("update",),
    module_unit=True,
    hooks_class=PhpHooks,
)
