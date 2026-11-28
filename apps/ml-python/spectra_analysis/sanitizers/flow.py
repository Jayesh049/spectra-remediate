"""Does every return path transform or reject the input? A def/use pass over the existing CFG.

The question a sanitizer must answer with yes. The CFG (cfg/builder.py) already gives one node per
statement, condition and handler, with RETURN and THROW edges. This module adds the little data
flow the question needs:

  aliases   which locals still hold the raw input at each node (a forward may-analysis: `a = p`
            makes `a` an alias, any other assignment to `a` ends it);
  raw       whether an expression hands the input back with its content intact: the alias itself,
            a property of it, a concatenation or template that includes it, a string method that
            only trims or changes case, a ternary or logical arm that is raw;
  guarded   whether a raw return is reached only through a condition that tests the input and
            whose other side cannot reach a raw return (it throws, returns something else, or
            calls a rejecting function such as abort, fail, exit or panic).

A raw return that is not guarded makes the function leaky, and a leaky function never enters the
ledger, whatever its other signals say.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from spectra_analysis.cfg.builder import CfgBuilder
from spectra_analysis.languages.spec import LOOP_ROLES, Role
from spectra_analysis.sanitizers.model import Param
from spectra_analysis.schema import ENTRY_ID, EXIT_ID, CfgNodeKind as NK, EdgeKind as EK

# String methods that keep the input's content: the result is still raw for every sink class.
RAW_METHODS = frozenset(
    {
        "trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "toLowerCase", "toUpperCase", "substring", "substr",
        "slice", "padStart", "padEnd", "normalize", "toString", "valueOf", "strip", "lstrip", "rstrip", "lower", "upper",
        "title", "capitalize", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant",
        "Substring", "ToString", "TrimSpace", "ToLower", "ToUpper", "strtolower", "strtoupper", "ltrim", "rtrim", "trim",
        "ucfirst", "lcfirst", "mb_strtolower", "mb_strtoupper", "to_s", "downcase", "upcase", "chomp", "squish",
    }
)
# Coercions that flatten a value without making its contents safe (the scanner's COERCIONS).
RAW_CALLS = frozenset({"str", "repr", "String", "strval", "fmt.Sprint", "fmt.Sprintf", "sprintf", "format"})

# A statement that ends the request or the process. Nothing after it on the same path is reached.
REJECT_CALLS = re.compile(
    r"(?<![\w.$])(?:abort|fail|exit|die|panic|os\.Exit|process\.exit|sys\.exit|Environment\.Exit|http\.Error|"
    r"res\.(?:sendStatus|status)\s*\(\s*4\d\d|reply\.code\s*\(\s*4\d\d|throw\b|raise\b|return\s+(?:false|null|nil|None|undefined|''|\"\"|0)\s*;?\s*$)",
    re.MULTILINE,
)

_IDENTIFIER_HINTS = ("identifier", "variable_name", "name")
_MEMBER_TYPES = ("member_expression", "attribute", "field_access", "subscript_expression", "subscript", "element_access_expression", "selector_expression", "index_expression", "member_access_expression", "array_access", "optional_chaining")
_CONDITIONAL_TYPES = ("conditional_expression", "ternary_expression", "conditional")
_CONCAT_OPERATORS = frozenset({"+", ".", "+=", ".=", "??", "||", "or", "and", "&&", "%"})
_WRAPPERS = ("parenthesized_expression", "await_expression", "non_null_expression", "as_expression", "satisfies_expression", "type_assertion", "cast_expression", "unary_expression", "yield_expression", "spread_element")
_ASSIGN_TYPES = ("assignment_expression", "assignment", "augmented_assignment_expression", "augmented_assignment", "variable_declarator", "short_var_declaration", "compound_assignment_expr", "var_spec", "const_spec")
_INTERPOLATION_TYPES = ("template_string", "encapsed_string", "interpolated_string_expression", "string", "concatenated_string", "formatted_string", "interpolation")


@dataclass
class FlowResult:
    leaky: bool
    reason: str | None
    returns: int
    raw_returns: list[int] = field(default_factory=list)
    guarded_returns: list[int] = field(default_factory=list)
    transformed_returns: list[str] = field(default_factory=list)
    input_conditions: list[str] = field(default_factory=list)
    node_count: int = 0
    # Every return is a comparison, a boolean or a negation: the function answers yes or no and hands
    # nothing back to send to a sink, so it is not a sanitizer in the scanner's sense.
    predicate: bool = False
    # Names bound inside the body from the input (`const out = p.trim()`), for the signals.
    derived_names: list[str] = field(default_factory=list)


_BOOLEAN_OPERATORS = frozenset({"==", "===", "!=", "!==", "<", ">", "<=", ">=", "&&", "||", "and", "or", "not", "instanceof", "in", "is", "is not"})
_BOOLEAN_LITERALS = frozenset({"true", "false", "True", "False", "boolean"})


def _is_boolean(expr) -> bool:
    if expr is None:
        return False
    t = expr.type
    if t in _BOOLEAN_LITERALS or t.endswith("parenthesized_expression") and _is_boolean(_first_expression(expr)):
        return True
    if "binary" in t or "boolean_operator" in t or "comparison" in t:
        return (_operator(expr) in _BOOLEAN_OPERATORS) or any(_is_boolean(c) for c in expr.named_children)
    if "unary" in t or t == "not_operator":
        return _operator(expr) in ("!", "not") or any(_is_boolean(c) for c in expr.named_children)
    if t in ("return_statement",):
        return _is_boolean(_first_expression(expr))
    return False


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _is_identifier(node) -> bool:
    # PHP's `$id` is a variable_name node with a `name` child; every other grammar's identifier is a leaf.
    if node.type == "variable_name":
        return True
    return node.named_child_count == 0 and any(h in node.type for h in _IDENTIFIER_HINTS) and node.type != "type_identifier"


def _name(node) -> str:
    return _text(node).lstrip("$")


def _operator(node) -> str | None:
    op = node.child_by_field_name("operator")
    if op is not None:
        return _text(op)
    for child in node.children:
        if not child.is_named:
            return child.type
    return None


def _first_expression(node):
    return next((c for c in node.named_children if "type" not in c.type and c.type != "comment"), None)


def _callee_name(call) -> str:
    fn = call.child_by_field_name("function") or call.child_by_field_name("name") or _first_expression(call)
    if fn is None:
        return ""
    text = _text(fn)
    return text.rsplit(".", 1)[-1].rsplit("->", 1)[-1].rsplit("::", 1)[-1]


def _receiver(call):
    fn = call.child_by_field_name("function") or _first_expression(call)
    if fn is None:
        return None
    if fn.type in _MEMBER_TYPES or "member" in fn.type or fn.type in ("attribute", "field_access", "selector_expression", "member_call_expression"):
        return fn.child_by_field_name("object") or fn.child_by_field_name("operand") or _first_expression(fn)
    return None


def raw_params(expr, aliases: dict, call_types: frozenset) -> set[int]:
    """The parameters whose content this expression hands back intact; empty when it hands back none."""
    found: set[int] = set()
    stack = [expr]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        if _is_identifier(node):
            name = _name(node)
            if name in aliases:
                found.add(aliases[name])
            continue
        t = node.type
        if t in call_types or t in ("member_call_expression", "scoped_call_expression"):
            name = _callee_name(node)
            receiver = _receiver(node)
            if receiver is not None and name in RAW_METHODS:
                stack.append(receiver)
            elif name in RAW_CALLS or _text(node.child_by_field_name("function") or node).split("(")[0] in RAW_CALLS:
                args = node.child_by_field_name("arguments")
                stack.extend(args.named_children if args is not None else [])
            continue
        if "binary" in t or "boolean_operator" in t or t == "concatenation_expression":
            if _operator(node) in _CONCAT_OPERATORS or _operator(node) is None:
                stack.extend(node.named_children)
            continue
        if t in _CONDITIONAL_TYPES or "conditional" in t or "ternary" in t:
            arms = [a for a in (node.child_by_field_name(f) for f in ("consequence", "alternative", "body")) if a is not None] or node.named_children[1:]
            stack.extend(arms)
            continue
        if t in _MEMBER_TYPES or any(m in t for m in ("member_expression", "attribute", "field_access", "subscript", "element_access", "selector")):
            stack.append(node.child_by_field_name("object") or node.child_by_field_name("operand") or node.child_by_field_name("value") or _first_expression(node))
            continue
        if t in _WRAPPERS or t.endswith("parenthesized_expression") or t in _INTERPOLATION_TYPES or "template" in t or "interpolat" in t or t == "f_string" or t in (
            "array", "list", "object", "dictionary", "tuple", "pair", "array_creation_expression", "composite_literal", "literal_value", "initializer_list", "arguments", "argument_list", "expression_list", "return_statement", "expression_statement", "yield"
        ):
            stack.extend(c for c in node.named_children if "type" not in c.type)
            continue
    return found


def is_raw(expr, aliases, call_types: frozenset) -> bool:
    """Does this expression hand the input back with its content intact?"""
    if isinstance(aliases, dict):
        return bool(raw_params(expr, aliases, call_types))
    return bool(raw_params(expr, {name: 0 for name in aliases}, call_types))


def _is_raw_legacy(expr, aliases: set[str], call_types: frozenset) -> bool:
    if expr is None:
        return False
    t = expr.type
    if _is_identifier(expr):
        return _name(expr) in aliases
    if t in _WRAPPERS or t.endswith("parenthesized_expression"):
        return any(is_raw(c, aliases, call_types) for c in expr.named_children if "type" not in c.type)
    if t in _MEMBER_TYPES or any(m in t for m in ("member_expression", "attribute", "field_access", "subscript", "element_access", "selector")):
        base = expr.child_by_field_name("object") or expr.child_by_field_name("operand") or expr.child_by_field_name("value") or _first_expression(expr)
        return is_raw(base, aliases, call_types)
    if t in call_types or t == "member_call_expression" or t == "scoped_call_expression":
        name = _callee_name(expr)
        receiver = _receiver(expr)
        if receiver is not None and name in RAW_METHODS:
            return is_raw(receiver, aliases, call_types)
        if name in RAW_CALLS or _text(expr.child_by_field_name("function") or expr).split("(")[0] in RAW_CALLS:
            args = expr.child_by_field_name("arguments")
            return any(is_raw(a, aliases, call_types) for a in (args.named_children if args is not None else []))
        return False
    if t in _CONDITIONAL_TYPES or "conditional" in t or "ternary" in t:
        arms = [expr.child_by_field_name(f) for f in ("consequence", "alternative", "body")]
        arms = [a for a in arms if a is not None]
        if not arms:
            arms = expr.named_children[1:]
        return any(is_raw(a, aliases, call_types) for a in arms)
    if "binary" in t or "boolean_operator" in t or t == "concatenation_expression":
        op = _operator(expr)
        if op in _CONCAT_OPERATORS or op is None:
            return any(is_raw(c, aliases, call_types) for c in expr.named_children)
        return False
    if t in _INTERPOLATION_TYPES or "template" in t or "interpolat" in t or t == "f_string":
        return any(is_raw(c, aliases, call_types) for c in expr.named_children)
    if t in ("array", "list", "object", "dictionary", "tuple", "pair", "array_creation_expression", "composite_literal", "literal_value", "initializer_list", "arguments", "argument_list", "expression_list"):
        return any(is_raw(c, aliases, call_types) for c in expr.named_children)
    if t in ("return_statement", "expression_statement", "yield"):
        return any(is_raw(c, aliases, call_types) for c in expr.named_children)
    return False


def _references(node, aliases, function_types: frozenset) -> bool:
    return bool(_referenced_params(node, aliases, function_types))


def _referenced_params(node, aliases, function_types: frozenset) -> set[int]:
    """The parameters an expression mentions, through their aliases."""
    found: set[int] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if _is_identifier(current):
            name = _name(current)
            if name in aliases:
                found.add(aliases[name] if isinstance(aliases, dict) else 0)
        stack.extend(c for c in current.named_children if c.type not in function_types)
    return found


def _assignments(node, function_types: frozenset):
    """(target name, value node) pairs inside a statement, nested functions left out."""
    out = []
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in _ASSIGN_TYPES:
            target = current.child_by_field_name("left") or current.child_by_field_name("name")
            value = current.child_by_field_name("right") or current.child_by_field_name("value")
            if target is not None:
                targets = [target] if _is_identifier(target) else [c for c in target.named_children if _is_identifier(c)]
                for tg in targets:
                    out.append((_name(tg), value, "augmented" in current.type or "compound" in current.type))
        stack.extend(c for c in current.named_children if c.type not in function_types)
    return out


def _condition_expression(node, hooks):
    role = hooks.role(node)
    try:
        if role is Role.IF:
            return hooks.if_parts(node).condition
        if role in LOOP_ROLES:
            return hooks.loop_parts(node, role).condition
        if role is Role.SWITCH:
            return hooks.switch_parts(node).subject
    except Exception:
        return None
    return None


def _returned(node, hooks, named_results: list[str]):
    """The expression a RETURN node returns: for a bare Go `return`, the named results."""
    if node is None:
        return None, named_results
    if hooks.role(node) is Role.RETURN:
        expr = _first_expression(node)
        return expr, (named_results if expr is None else [])
    return node, []  # an expression-bodied function


def _dominators(n: int, preds: list[list[int]], reachable: list[bool]) -> list[set[int]]:
    all_nodes = {i for i in range(n) if reachable[i]}
    dom = [set(all_nodes) for _ in range(n)]
    dom[ENTRY_ID] = {ENTRY_ID}
    changed = True
    while changed:
        changed = False
        for v in range(n):
            if v == ENTRY_ID or not reachable[v]:
                continue
            ps = [p for p in preds[v] if reachable[p]]
            new = set.intersection(*(dom[p] for p in ps)) | {v} if ps else {v}
            if new != dom[v]:
                dom[v] = new
                changed = True
    return dom


def _reaches(start: int, target: int, succ: list[list[int]], blocked: set[int]) -> bool:
    if start in blocked:
        return False
    seen = {start}
    stack = [start]
    while stack:
        cur = stack.pop()
        if cur == target:
            return True
        for nxt in succ[cur]:
            if nxt not in seen and nxt not in blocked:
                seen.add(nxt)
                stack.append(nxt)
    return False


def analyse(unit_node, body, params: list[Param], hooks, spec, guard_ok=None) -> FlowResult:
    """`guard_ok(condition_text)` says whether a condition is a validation (a pattern, an allow-list,
    a parse); a plain null or length check guards nothing. Without it every condition on the input counts."""
    call_types = spec.call_types
    function_types = frozenset(spec.function_types)
    built = CfgBuilder(hooks).build(unit_node, body, is_module=False)
    nodes, edges = built.nodes, built.edges
    n = len(nodes)
    succ: list[list[int]] = [[] for _ in range(n)]
    preds: list[list[int]] = [[] for _ in range(n)]
    kinds: dict[tuple[int, int], set] = {}
    for s, d, k in edges:
        succ[s].append(d)
        preds[d].append(s)
        kinds.setdefault((s, d), set()).add(k)

    reachable = [False] * n
    stack = [ENTRY_ID]
    reachable[ENTRY_ID] = True
    while stack:
        cur = stack.pop()
        for nxt in succ[cur]:
            if not reachable[nxt]:
                reachable[nxt] = True
                stack.append(nxt)

    named_results: list[str] = []
    result = unit_node.child_by_field_name("result")
    if result is not None and result.type == "parameter_list":
        for decl in result.named_children:
            named_results.extend(_name(c) for c in decl.children_by_field_name("name"))

    # Forward may-analysis of which locals alias the raw input (name -> the parameter it came from), to a fixpoint.
    start: dict[str, int] = {p.name: p.index for p in params}
    for name in named_results:
        start.setdefault(name, -1)
    before: list[dict] = [{} for _ in range(n)]
    after: list[dict] = [{} for _ in range(n)]
    before[ENTRY_ID] = dict(start)
    after[ENTRY_ID] = dict(start)
    derived_names: list[str] = []
    gen_kill: dict[int, list] = {}
    for i, node in enumerate(nodes):
        if node.ast is None:
            continue
        if node.kind is NK.CONDITION:
            cond = _condition_expression(node.ast, hooks)
            gen_kill[i] = _assignments(cond, function_types) if cond is not None else []
        elif node.kind is NK.STATEMENT:
            gen_kill[i] = _assignments(node.ast, function_types)
        else:
            gen_kill[i] = []
    changed = True
    rounds = 0
    while changed and rounds < 50:
        changed = False
        rounds += 1
        for i in range(n):
            if not reachable[i] or i == ENTRY_ID:
                continue
            inc: dict = {}
            for p in preds[i]:
                inc.update(after[p])
            out = dict(inc)
            for target, value, augmented in gen_kill.get(i, []):
                if augmented:
                    continue  # `a += x` keeps whatever a was
                sources = raw_params(value, inc, call_types) if value is not None else set()
                if sources:
                    out[target] = min(sources)
                else:
                    out.pop(target, None)
                    if value is not None and _referenced_params(value, inc, function_types) and target not in derived_names:
                        derived_names.append(target)
            if inc != before[i] or out != after[i]:
                before[i], after[i] = inc, out
                changed = True

    # Returns and their classification.
    raw_returns: list[int] = []
    raw_sources: dict[int, set[int]] = {}
    transformed: list[str] = []
    boolean_returns: list[bool] = []
    returns = 0
    for i, node in enumerate(nodes):
        if not reachable[i] or node.kind is not NK.STATEMENT:
            continue
        if not any(EK.RETURN in kinds.get((i, d), set()) or EK.FINALLY in kinds.get((i, d), set()) and hooks.role(node.ast) is Role.RETURN for d in succ[i]):
            continue
        if hooks.role(node.ast) is not Role.RETURN and not (len(succ[i]) == 1 and EK.RETURN in kinds.get((i, succ[i][0]), set())):
            continue
        returns += 1
        expr, results = _returned(node.ast, hooks, named_results)
        if results:
            if any(r in before[i] and before[i][r] >= 0 for r in results):
                raw_returns.append(i)
                raw_sources[i] = {before[i][r] for r in results if r in before[i]}
            continue
        if expr is None:
            continue
        sources = raw_params(expr, before[i], call_types)
        if sources:
            raw_returns.append(i)
            raw_sources[i] = sources
        else:
            transformed.append(_text(expr)[:200])
            boolean_returns.append(_is_boolean(expr))

    conditions = [
        _text(c)[:200]
        for i, node in enumerate(nodes)
        if reachable[i] and node.kind is NK.CONDITION and node.ast is not None
        for c in [_condition_expression(node.ast, hooks)]
        if c is not None and _references(c, before[i], function_types)
    ]

    predicate = bool(transformed) and all(boolean_returns) and not raw_returns
    if not raw_returns:
        return FlowResult(leaky=False, reason=None, returns=returns, transformed_returns=transformed, input_conditions=conditions, node_count=n, predicate=predicate, derived_names=derived_names)

    # A raw return is acceptable only when it is guarded: a dominating condition on the input whose
    # other side can reach no raw return (it throws, returns something else, or rejects by a call).
    dom = _dominators(n, preds, reachable)
    rejecting = {i for i, node in enumerate(nodes) if node.kind is NK.STATEMENT and node.ast is not None and REJECT_CALLS.search(_text(node.ast))}
    guarded: list[int] = []
    for r in raw_returns:
        ok = False
        for d in dom[r]:
            node = nodes[d]
            if node.kind is not NK.CONDITION or node.ast is None:
                continue
            cond = _condition_expression(node.ast, hooks)
            if cond is None:
                continue
            # The check must be on the parameter that is handed back, not on some other one.
            if not (_referenced_params(cond, before[d], function_types) & raw_sources.get(r, set())):
                continue
            if guard_ok is not None and not guard_ok(_text(cond)):
                continue
            # A branch that only rejects (throws, exits, answers 4xx) does not reach the return.
            blocked = {d} | rejecting
            branches = succ[d]
            towards = [b for b in branches if _reaches(b, r, succ, blocked)]
            others = [b for b in branches if b not in towards]
            if not others or not towards:
                continue
            if any(_reaches(o, raw, succ, blocked) for o in others for raw in raw_returns):
                continue
            ok = True
            break
        if ok:
            guarded.append(r)
    leaky_at = [r for r in raw_returns if r not in guarded]
    if leaky_at:
        line = nodes[leaky_at[0]].start_line
        return FlowResult(leaky=True, reason=f"returns the input raw at line {line} with no check that rejects it", returns=returns, raw_returns=raw_returns, guarded_returns=guarded, transformed_returns=transformed, input_conditions=conditions, node_count=n, derived_names=derived_names)
    return FlowResult(leaky=False, reason=None, returns=returns, raw_returns=raw_returns, guarded_returns=guarded, transformed_returns=transformed, input_conditions=conditions, node_count=n, derived_names=derived_names)
