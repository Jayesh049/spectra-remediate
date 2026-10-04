"""C and C++.

The preprocessor is not expanded. `#if`/`#ifdef` blocks inside a function are
flattened into one statement sequence, a documented approximation.
"""

from __future__ import annotations

import dataclasses

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, Role as R, SwitchParts

_PREPROC_HEADER_FIELDS = frozenset({"name", "condition", "argument"})


class CHooks(Hooks):
    def block_statements(self, node):
        if node.type.startswith("preproc_"):
            return self.statements_of(node, _PREPROC_HEADER_FIELDS)
        return super().block_statements(node)

    def switch_parts(self, node):
        body = node.child_by_field_name("body")
        cases = []
        for case in body.named_children if body is not None else []:
            if case.type != "case_statement":
                continue
            value = case.child_by_field_name("value")
            statements = self.statements_of(case, frozenset({"value"}))
            cases.append(CaseParts(case, value is None, statements, True, self.text(value)))
        return SwitchParts(node.child_by_field_name("condition"), cases)

    def function_name(self, node):
        if node.type != "function_definition":
            return super().function_name(node)
        declarator = node.child_by_field_name("declarator")
        while declarator is not None and declarator.type != "function_declarator":
            declarator = declarator.child_by_field_name("declarator")
        if declarator is None:
            return None
        return self.text(declarator.child_by_field_name("declarator"))


class CppHooks(CHooks):
    def unit_kind(self, node, name):
        if node.type == "function_definition":
            parent = node.parent
            if parent is not None and parent.type == "template_declaration":
                parent = parent.parent
            if (parent is not None and parent.type == "field_declaration_list") or (name and "::" in name):
                return U.METHOD
        return super().unit_kind(node, name)


_C_ROLES = {
    "compound_statement": R.BLOCK,
    "if_statement": R.IF,
    "while_statement": R.WHILE,
    "do_statement": R.DO_WHILE,
    "for_statement": R.FOR,
    "switch_statement": R.SWITCH,
    "return_statement": R.RETURN,
    "break_statement": R.BREAK,
    "continue_statement": R.CONTINUE,
    "goto_statement": R.GOTO,
    "labeled_statement": R.LABEL,
    "preproc_if": R.BLOCK,
    "preproc_ifdef": R.BLOCK,
    "preproc_else": R.BLOCK,
    "preproc_elif": R.BLOCK,
}

C = LanguageSpec(
    name="c",
    grammars=("c",),
    extensions=(".c", ".h"),
    roles=_C_ROLES,
    function_types={"function_definition": U.FUNCTION},
    call_types=frozenset({"call_expression"}),
    module_types=frozenset({"translation_unit"}),
    skip_types=frozenset({"comment"}),
    else_types=frozenset({"else_clause"}),
    case_types=frozenset({"case_statement"}),
    label_name_types=frozenset({"statement_identifier"}),
    extra_types=frozenset({"function_declarator"}),
    for_init_fields=("initializer",),
    for_condition_fields=("condition",),
    for_update_fields=("update",),
    hooks_class=CHooks,
)

CPP = dataclasses.replace(
    C,
    name="cpp",
    grammars=("cpp",),
    extensions=(".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp", ".h"),
    roles={
        **_C_ROLES,
        "for_range_loop": R.FOR_EACH,
        "try_statement": R.TRY,
        "throw_statement": R.THROW,
        "co_return_statement": R.RETURN,
    },
    function_types={"function_definition": U.FUNCTION, "lambda_expression": U.LAMBDA},
    class_types=frozenset({"class_specifier", "struct_specifier", "namespace_definition"}),
    call_types=frozenset({"call_expression", "new_expression"}),
    catch_types=frozenset({"catch_clause"}),
    extra_types=frozenset({"function_declarator", "field_declaration_list", "template_declaration"}),
    hooks_class=CppHooks,
)
