"""C#."""

from __future__ import annotations

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, Role as R, SwitchParts

_ACCESSOR_KEYWORDS = ("get", "set", "init", "add", "remove")


class CSharpHooks(Hooks):
    def role(self, node):
        # `yield break;` ends the iterator the way `return;` ends a method.
        if node.type == "yield_statement" and any(c.type == "break" for c in node.children):
            return R.RETURN
        return super().role(node)

    def _is_statement(self, node):
        return node.type in self.spec.roles or node.type.endswith("_statement") or node.type == "block"

    def switch_parts(self, node):
        """Sections never fall through (the compiler forbids it); `goto case` is an explicit jump."""
        body = node.child_by_field_name("body")
        cases = []
        for section in body.named_children if body is not None else []:
            if section.type != "switch_section":
                continue
            statements, labels = [], []
            for child in section.named_children:
                if self.is_skippable(child):
                    continue
                (statements if self._is_statement(child) else labels).append(child)
            is_default = any(c.type == "default" for c in section.children)
            cases.append(CaseParts(section, is_default, statements, False, self.text(labels[0]) if labels else None))
        return SwitchParts(node.child_by_field_name("value"), cases)

    def goto_target(self, node):
        tokens = [c.type for c in node.children]
        if "default" in tokens:
            return ("default", None)
        if "case" in tokens:
            value = next(iter(node.named_children), None)
            return ("case", self.text(value))
        return ("label", self.jump_label(node))

    def function_name(self, node):
        if node.type == "accessor_declaration":
            keyword = next((c.type for c in node.children if c.type in _ACCESSOR_KEYWORDS), "accessor")
            owner = node.parent.parent if node.parent is not None else None
            owner_name = owner.child_by_field_name("name") if owner is not None else None
            return f"{self.text(owner_name) or '<property>'}.{keyword}"
        if node.type == "destructor_declaration":
            name = node.child_by_field_name("name")
            return f"~{self.text(name)}" if name is not None else "~<destructor>"
        if node.type == "operator_declaration":
            symbol = next((c.type for c in node.children if not c.is_named and c.type not in ("operator", "(", ")")), "?")
            return f"operator{symbol}"
        return super().function_name(node)


CSHARP = LanguageSpec(
    name="csharp",
    grammars=("c_sharp",),
    extensions=(".cs",),
    roles={
        "block": R.BLOCK,
        "if_statement": R.IF,
        "while_statement": R.WHILE,
        "do_statement": R.DO_WHILE,
        "for_statement": R.FOR,
        "foreach_statement": R.FOR_EACH,
        "switch_statement": R.SWITCH,
        "try_statement": R.TRY,
        "using_statement": R.WITH,
        "lock_statement": R.WITH,
        "checked_statement": R.WITH,
        "unsafe_statement": R.WITH,
        "fixed_statement": R.WITH,
        "return_statement": R.RETURN,
        "throw_statement": R.THROW,
        "break_statement": R.BREAK,
        "continue_statement": R.CONTINUE,
        "goto_statement": R.GOTO,
        "labeled_statement": R.LABEL,
        "empty_statement": R.EMPTY,
    },
    function_types={
        "method_declaration": U.METHOD,
        "constructor_declaration": U.CONSTRUCTOR,
        "destructor_declaration": U.METHOD,
        "operator_declaration": U.METHOD,
        "conversion_operator_declaration": U.METHOD,
        "local_function_statement": U.FUNCTION,
        "lambda_expression": U.LAMBDA,
        "anonymous_method_expression": U.LAMBDA,
        "accessor_declaration": U.METHOD,
    },
    class_types=frozenset(
        {
            "class_declaration",
            "struct_declaration",
            "interface_declaration",
            "record_declaration",
            "enum_declaration",
            "namespace_declaration",
            "file_scoped_namespace_declaration",
        }
    ),
    call_types=frozenset({"invocation_expression", "object_creation_expression"}),
    module_types=frozenset({"compilation_unit"}),
    skip_types=frozenset({"comment", "empty_statement"}),
    catch_types=frozenset({"catch_clause"}),
    finally_types=frozenset({"finally_clause"}),
    case_types=frozenset({"switch_section"}),
    label_name_types=frozenset({"identifier"}),
    extra_types=frozenset({"arrow_expression_clause", "yield_statement"}),
    anonymous_tokens=frozenset({"default", "case", "break", "get", "set", "init", "add", "remove"}),
    for_init_fields=("initializer",),
    for_condition_fields=("condition",),
    for_update_fields=("update",),
    hooks_class=CSharpHooks,
)
