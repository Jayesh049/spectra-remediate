"""Python."""

from __future__ import annotations

from ..schema import UnitKind as U
from .spec import CaseParts, Hooks, LanguageSpec, Role as R, SwitchParts


class PythonHooks(Hooks):
    def loop_else(self, node):
        alternative = node.child_by_field_name("alternative")
        return alternative.child_by_field_name("body") if alternative is not None else None

    def switch_parts(self, node):
        """match/case: no fall-through, and `case _:` with no guard is the default."""
        body = node.child_by_field_name("body")
        cases = []
        for case in body.named_children if body is not None else []:
            if case.type != "case_clause":
                continue
            patterns = [p for p in case.named_children if p.type == "case_pattern"]
            wildcard = (
                case.child_by_field_name("guard") is None
                and len(patterns) == 1
                and self.text(patterns[0]).strip() == "_"
            )
            consequence = case.child_by_field_name("consequence")
            cases.append(CaseParts(case, wildcard, [consequence] if consequence is not None else [], False))
        return SwitchParts(node.child_by_field_name("subject"), cases)

    def jump_label(self, node):
        return None

    def unit_kind(self, node, name):
        if node.type == "function_definition" and self._in_class(node):
            return U.CONSTRUCTOR if name == "__init__" else U.METHOD
        return super().unit_kind(node, name)

    @staticmethod
    def _in_class(node):
        parent = node.parent
        if parent is not None and parent.type == "decorated_definition":
            parent = parent.parent
        return (
            parent is not None
            and parent.type == "block"
            and parent.parent is not None
            and parent.parent.type == "class_definition"
        )


PYTHON = LanguageSpec(
    name="python",
    grammars=("python",),
    extensions=(".py", ".pyw"),
    roles={
        "block": R.BLOCK,
        "if_statement": R.IF,
        "while_statement": R.WHILE,
        "for_statement": R.FOR_EACH,
        "match_statement": R.SWITCH,
        "try_statement": R.TRY,
        "with_statement": R.WITH,
        "return_statement": R.RETURN,
        "raise_statement": R.THROW,
        "break_statement": R.BREAK,
        "continue_statement": R.CONTINUE,
    },
    function_types={"function_definition": U.FUNCTION, "lambda": U.LAMBDA},
    class_types=frozenset({"class_definition"}),
    call_types=frozenset({"call"}),
    module_types=frozenset({"module"}),
    skip_types=frozenset({"comment"}),
    elif_types=frozenset({"elif_clause"}),
    else_types=frozenset({"else_clause"}),
    catch_types=frozenset({"except_clause"}),
    finally_types=frozenset({"finally_clause"}),
    case_types=frozenset({"case_clause"}),
    extra_types=frozenset({"case_pattern", "decorated_definition"}),
    module_unit=True,
    hooks_class=PythonHooks,
)
