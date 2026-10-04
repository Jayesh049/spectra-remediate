"""Intraprocedural, statement-level control-flow graphs built from the syntax tree.

One CFG per unit (function, method, lambda, initializer, module top level).
Node 0 is ENTRY and node 1 is EXIT. Every other node is one statement, one branch
condition, one case label, one exception handler, one finally clause or one label.

Approximations, all conservative (they add paths and never remove real ones):
  * a condition is one node: short-circuit and ternary operators are not split;
  * a finally block's exits lead to every destination that entered it;
  * inside a try, a statement containing a call may raise to every handler, and an
    explicit throw reaches every handler (handler types are not matched);
  * exceptions escaping every try are drawn only for explicit throws;
  * Go `defer` stays where it is written, and C preprocessor branches are flattened.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..languages.spec import LOOP_ROLES, Hooks, Role
from ..schema import ENTRY_ID, EXIT_ID, CfgNodeKind as NK, CfgStatus, EdgeKind as EK

MAX_DEPTH = 400


class Truncated(Exception):
    pass


@dataclass
class CfgNode:
    kind: NK
    ast: object | None  # tree-sitter Node, or None for ENTRY and EXIT
    start_line: int
    end_line: int


@dataclass
class BuiltCfg:
    nodes: list
    edges: list  # (src, dst, EdgeKind)
    status: CfgStatus
    unresolved_jumps: int


# Frames describe what encloses the statement being built. eq=False keeps comparisons by identity.

@dataclass(eq=False)
class _LoopFrame:
    labels: frozenset = frozenset()
    continue_target: int = -1
    breaks: list = field(default_factory=list)


@dataclass(eq=False)
class _SwitchFrame:
    labels: frozenset = frozenset()
    breaks: list = field(default_factory=list)
    fallthrough: list = field(default_factory=list)
    cases: dict = field(default_factory=dict)
    default: int | None = None
    case_gotos: list = field(default_factory=list)


@dataclass(eq=False)
class _LabelFrame:
    labels: frozenset = frozenset()
    breaks: list = field(default_factory=list)


@dataclass(eq=False)
class _TryFrame:
    labels: frozenset = frozenset()
    phase: str = "body"  # "body" while the try block builds, then "handlers"
    handlers: list = field(default_factory=list)
    finally_node: int | None = None
    pending: list = field(default_factory=list)


@dataclass(frozen=True)
class _Jump:
    kind: str  # "return" | "throw" | "exception" | "break" | "continue"
    target: object = None  # the frame a break or continue leaves


def _lines(node) -> tuple:
    return node.start_point[0] + 1, node.end_point[0] + 1


def _first_line(node) -> tuple:
    row = node.start_point[0] + 1
    return row, row


class CfgBuilder:
    def __init__(self, hooks: Hooks, max_depth: int = MAX_DEPTH) -> None:
        self.h = hooks
        self.max_depth = max_depth

    # ---- public --------------------------------------------------------------------

    def build(self, unit, body, *, is_module: bool) -> BuiltCfg:
        self._reset(unit)
        status = CfgStatus.OK
        try:
            entry = [(ENTRY_ID, EK.FALLTHROUGH)]
            if body is None:
                exits = entry
            elif is_module or self.h.role(body) is Role.BLOCK:
                exits = self._seq(self.h.block_statements(body), entry)
            else:
                # expression body: `x => x + 1`, `int M() => 1;`, `lambda y: y`
                n = self._new(NK.STATEMENT, body)
                self._connect(entry, n)
                self._edge(n, EXIT_ID, EK.RETURN)
                exits = []
            self._connect(exits, EXIT_ID)
            self._resolve_gotos()
        except (Truncated, RecursionError):
            self._reset(unit)
            self._edge(ENTRY_ID, EXIT_ID, EK.FALLTHROUGH)
            status = CfgStatus.TRUNCATED
        if status is CfgStatus.OK and (self.unresolved or unit.has_error):
            status = CfgStatus.PARTIAL
        assert all(s >= 0 for s, _, _ in self.edges), "unsubstituted placeholder edge"
        return BuiltCfg(self.nodes, list(self.edges), status, self.unresolved)

    # ---- graph primitives ----------------------------------------------------------

    def _reset(self, unit) -> None:
        first, last = _lines(unit)
        self.nodes = [CfgNode(NK.ENTRY, None, first, first), CfgNode(NK.EXIT, None, last, last)]
        self.edges: dict = {}
        self.frames: list = []
        self.labels: dict = {}
        self.gotos: list = []
        self.unresolved = 0
        self.depth = 0
        self.try_depth = 0
        self.pending_labels: frozenset = frozenset()
        self._next_placeholder = -1

    def _new(self, kind: NK, ast, lines: tuple | None = None) -> int:
        start, end = lines if lines is not None else _lines(ast)
        self.nodes.append(CfgNode(kind, ast, start, end))
        return len(self.nodes) - 1

    def _edge(self, src: int, dst: int, kind: EK) -> None:
        self.edges[(src, dst, kind)] = None

    def _connect(self, exits: list, dst: int) -> None:
        for src, kind in exits:
            self._edge(src, dst, kind)

    def _placeholder(self) -> int:
        """A stand-in predecessor, for a region whose entry nodes are only known after it is built."""
        self._next_placeholder -= 1
        return self._next_placeholder

    def _substitute(self, placeholder: int, preds: list) -> None:
        moved = [(dst, kind) for (src, dst, kind) in self.edges if src == placeholder]
        for key in [key for key in self.edges if key[0] == placeholder]:
            del self.edges[key]
        for dst, _ in moved:
            for src, kind in preds:
                self._edge(src, dst, kind)

    # ---- statements ----------------------------------------------------------------

    def _seq(self, statements: list, preds: list) -> list:
        # Statements after a return still get nodes: with no predecessors they are reported unreachable.
        for statement in statements:
            preds = self._stmt(statement, preds)
        return preds

    def _stmt(self, node, preds: list) -> list:
        if node is None:
            return preds
        labels, self.pending_labels = self.pending_labels, frozenset()
        self.depth += 1
        if self.depth > self.max_depth:
            raise Truncated()
        try:
            role = self.h.role(node)
            if role in LOOP_ROLES:
                return self._loop(node, preds, labels, role)
            if role is Role.SWITCH:
                return self._switch(node, preds, labels)
            if role is Role.LABEL:
                return self._label(node, preds, labels)
            if labels:
                return self._region(preds, labels, lambda p: self._dispatch(node, p, role))
            return self._dispatch(node, preds, role)
        finally:
            self.depth -= 1

    def _dispatch(self, node, preds: list, role: Role | None) -> list:
        if role is None:
            return self._simple(node, preds)
        if role is Role.EMPTY:
            return preds
        if role is Role.BLOCK:
            return self._seq(self.h.block_statements(node), preds)
        if role is Role.IF:
            return self._if(node, preds)
        if role is Role.TRY:
            return self._try(node, preds)
        if role is Role.WITH:
            return self._with(node, preds)
        if role is Role.RETURN:
            return self._return(node, preds)
        if role is Role.THROW:
            return self._throw(node, preds)
        if role is Role.BREAK:
            return self._jump(node, preds, "break")
        if role is Role.CONTINUE:
            return self._jump(node, preds, "continue")
        if role is Role.GOTO:
            return self._goto(node, preds)
        if role is Role.FALLTHROUGH:
            return self._fallthrough(node, preds)
        return self._simple(node, preds)

    def _simple(self, node, preds: list) -> list:
        n = self._new(NK.STATEMENT, node)
        self._connect(preds, n)
        self._maybe_throw(n, node)
        return [(n, EK.FALLTHROUGH)]

    def _region(self, preds: list, labels: frozenset, build) -> list:
        """A labeled statement that is not a loop or switch: `label: { ... break label; }`."""
        frame = _LabelFrame(labels=labels)
        self.frames.append(frame)
        try:
            exits = build(preds)
        finally:
            self.frames.pop()
        return exits + frame.breaks

    def _label(self, node, preds: list, labels: frozenset) -> list:
        text, inner = self.h.label_parts(node)
        n = self._new(NK.LABEL, node, _first_line(node))
        self._connect(preds, n)
        if text is not None:
            self.labels.setdefault(text, n)
        out = [(n, EK.FALLTHROUGH)]
        if inner is None:
            return out
        self.pending_labels = labels | ({text} if text is not None else frozenset())
        return self._stmt(inner, out)

    # ---- branches ------------------------------------------------------------------

    def _if(self, node, preds: list) -> list:
        """Iterative over `else if` chains, so a long chain cannot exhaust the stack."""
        exits: list = []
        current = node
        while True:
            parts = self.h.if_parts(current)
            if parts.initializer is not None:
                init = self._new(NK.STATEMENT, parts.initializer)
                self._connect(preds, init)
                self._maybe_throw(init, parts.initializer)
                preds = [(init, EK.FALLTHROUGH)]
            condition = self._new(NK.CONDITION, current, _lines(parts.condition) if parts.condition is not None else _first_line(current))
            self._connect(preds, condition)
            self._maybe_throw(condition, parts.condition)
            exits += self._stmt(parts.consequence, [(condition, EK.TRUE)])
            false_branch = [(condition, EK.FALSE)]
            next_if = None
            for alt_node in parts.alternatives:
                alt = self.h.classify_alternative(alt_node)
                if alt.kind == "elif":
                    elif_node = self._new(NK.CONDITION, alt.node, _lines(alt.condition) if alt.condition is not None else _first_line(alt.node))
                    self._connect(false_branch, elif_node)
                    self._maybe_throw(elif_node, alt.condition)
                    exits += self._stmt(alt.body, [(elif_node, EK.TRUE)])
                    false_branch = [(elif_node, EK.FALSE)]
                    continue
                if alt.body is not None and self.h.role(alt.body) is Role.IF:
                    next_if = alt.body
                else:
                    exits += self._stmt(alt.body, false_branch)
                    false_branch = []
                break
            if next_if is None:
                return exits + false_branch
            current, preds = next_if, false_branch

    def _switch(self, node, preds: list, labels: frozenset) -> list:
        parts = self.h.switch_parts(node)
        if parts.initializer is not None:
            init = self._new(NK.STATEMENT, parts.initializer)
            self._connect(preds, init)
            self._maybe_throw(init, parts.initializer)
            preds = [(init, EK.FALLTHROUGH)]
        head = self._new(NK.CONDITION, node, _lines(parts.subject) if parts.subject is not None else _first_line(node))
        self._connect(preds, head)
        self._maybe_throw(head, parts.subject)

        frame = _SwitchFrame(labels=labels)
        self.frames.append(frame)
        carry: list = []  # exits of the previous case that fall into the next one
        has_default = False
        try:
            for case in parts.cases:
                case_node = self._new(NK.CASE, case.node, _first_line(case.node))
                if case.is_default:
                    has_default = True
                    frame.default = case_node
                elif case.label_text is not None:
                    frame.cases.setdefault(case.label_text.strip(), case_node)
                self._edge(head, case_node, EK.DEFAULT if case.is_default else EK.CASE)
                self._connect(carry, case_node)
                self._connect(frame.fallthrough, case_node)
                frame.fallthrough = []
                exits = self._seq(case.body, [(case_node, EK.FALLTHROUGH)])
                if case.falls_through:
                    carry = exits
                else:
                    frame.breaks.extend(exits)
                    carry = []
        finally:
            self.frames.pop()

        for src, kind, text in frame.case_gotos:
            target = frame.default if kind == "default" else frame.cases.get((text or "").strip())
            if target is None:
                self.unresolved += 1
                self._edge(src, EXIT_ID, EK.GOTO)
            else:
                self._edge(src, target, EK.GOTO)

        exits = frame.breaks + carry + frame.fallthrough
        if not has_default and not parts.exhaustive_without_default:
            exits.append((head, EK.DEFAULT))
        return exits

    # ---- loops ---------------------------------------------------------------------

    def _loop(self, node, preds: list, labels: frozenset, role: Role) -> list:
        parts = self.h.loop_parts(node, role)
        frame = _LoopFrame(labels=labels)

        if parts.style == "do_while":
            condition = self._new(NK.CONDITION, node, _lines(parts.condition) if parts.condition is not None else _first_line(node))
            frame.continue_target = condition
            entry = self._placeholder()
            self.frames.append(frame)
            try:
                body_exits = self._stmt(parts.body, [(entry, EK.FALLTHROUGH)])
            finally:
                self.frames.pop()
            self._connect(body_exits, condition)
            self._maybe_throw(condition, parts.condition)
            self._substitute(entry, preds + [(condition, EK.BACK)])
            return [(condition, EK.FALSE)] + frame.breaks

        if parts.style == "for":
            for init in parts.init:
                n = self._new(NK.STATEMENT, init)
                self._connect(preds, n)
                self._maybe_throw(n, init)
                preds = [(n, EK.FALLTHROUGH)]

        if parts.condition is not None:
            head_lines = _lines(parts.condition)
        else:
            head_lines = (node.start_point[0] + 1, (parts.body or node).start_point[0] + 1)
        head = self._new(NK.CONDITION, node, head_lines)
        self._connect(preds, head)
        self._maybe_throw(head, parts.condition)

        update = None
        if parts.style == "for" and parts.update:
            update = self._new(
                NK.STATEMENT,
                parts.update[0],
                (parts.update[0].start_point[0] + 1, parts.update[-1].end_point[0] + 1),
            )
        frame.continue_target = update if update is not None else head

        self.frames.append(frame)
        try:
            body_exits = self._stmt(parts.body, [(head, EK.TRUE)])
        finally:
            self.frames.pop()

        if update is not None:
            self._connect(body_exits, update)
            self._edge(update, head, EK.BACK)
        else:
            self._connect([(s, EK.BACK if k is EK.FALLTHROUGH else k) for s, k in body_exits], head)

        has_exit = parts.style in ("while", "for_each") or (parts.style == "for" and parts.condition is not None)
        exits: list = []
        if has_exit:
            exits = self._stmt(parts.else_body, [(head, EK.FALSE)])
        return exits + frame.breaks

    # ---- regions -------------------------------------------------------------------

    def _with(self, node, preds: list) -> list:
        parts = self.h.with_parts(node)
        last = (parts.body.start_point[0] + 1) if parts.body is not None else node.end_point[0] + 1
        n = self._new(NK.STATEMENT, node, (node.start_point[0] + 1, last))
        self._connect(preds, n)
        self._maybe_throw(n, parts.header)
        return self._stmt(parts.body, [(n, EK.FALLTHROUGH)])

    def _try(self, node, preds: list) -> list:
        parts = self.h.try_parts(node)
        frame = _TryFrame()
        if parts.finally_node is not None:
            frame.finally_node = self._new(NK.FINALLY, parts.finally_node, _first_line(parts.finally_node))
        frame.handlers = [self._new(NK.HANDLER, h.node, _first_line(h.node)) for h in parts.handlers]

        index = len(self.frames)
        self.frames.append(frame)
        self.try_depth += 1
        try:
            body_preds = preds
            if parts.resources is not None:
                resources = self._new(NK.STATEMENT, parts.resources)
                self._connect(preds, resources)
                self._maybe_throw(resources, parts.resources)
                body_preds = [(resources, EK.FALLTHROUGH)]
            normal = self._stmt(parts.body, body_preds)
            frame.phase = "handlers"  # the else block and the handlers are not guarded by these handlers
            normal = self._stmt(parts.else_body, normal)
            for handler, handler_node in zip(parts.handlers, frame.handlers):
                normal = normal + self._stmt(handler.body, [(handler_node, EK.FALLTHROUGH)])
        finally:
            self.frames.pop()
            self.try_depth -= 1

        if frame.finally_node is None:
            return normal
        finally_node = frame.finally_node
        self._connect(normal, finally_node)
        finally_exits = self._stmt(parts.finally_body, [(finally_node, EK.FALLTHROUGH)])
        for jump in frame.pending:
            self._route([(s, EK.FINALLY) for s, _ in finally_exits], jump, start=index)
        return [(s, EK.FALLTHROUGH) for s, _ in finally_exits] if normal else []

    # ---- jumps ---------------------------------------------------------------------

    def _return(self, node, preds: list) -> list:
        n = self._new(NK.STATEMENT, node)
        self._connect(preds, n)
        self._maybe_throw(n, node)
        self._route([(n, EK.RETURN)], _Jump("return"))
        return []

    def _throw(self, node, preds: list) -> list:
        n = self._new(NK.STATEMENT, node)
        self._connect(preds, n)
        self._route([(n, EK.THROW)], _Jump("throw"))
        return []

    def _jump(self, node, preds: list, kind: str) -> list:
        n = self._new(NK.STATEMENT, node)
        self._connect(preds, n)
        edge_kind = EK.BREAK if kind == "break" else EK.CONTINUE
        target = self._find_target(kind, self.h.jump_label(node), self.h.jump_levels(node))
        if target is None:
            self.unresolved += 1
            self._edge(n, EXIT_ID, edge_kind)
        else:
            self._route([(n, edge_kind)], _Jump(kind, target))
        return []

    def _goto(self, node, preds: list) -> list:
        n = self._new(NK.STATEMENT, node)
        self._connect(preds, n)
        kind, text = self.h.goto_target(node)
        if kind == "label":
            self.gotos.append((n, text))
            return []
        switch = next((f for f in reversed(self.frames) if isinstance(f, _SwitchFrame)), None)
        if switch is None:
            self.unresolved += 1
            self._edge(n, EXIT_ID, EK.GOTO)
        else:
            switch.case_gotos.append((n, kind, text))
        return []

    def _fallthrough(self, node, preds: list) -> list:
        n = self._new(NK.STATEMENT, node)
        self._connect(preds, n)
        switch = next((f for f in reversed(self.frames) if isinstance(f, _SwitchFrame)), None)
        if switch is None:
            self.unresolved += 1
            self._edge(n, EXIT_ID, EK.FALLTHROUGH)
        else:
            switch.fallthrough.append((n, EK.FALLTHROUGH))
        return []

    def _find_target(self, kind: str, label: str | None, levels: int):
        remaining = max(1, levels)
        for frame in reversed(self.frames):
            if label is not None:
                if label in frame.labels and (kind == "break" or isinstance(frame, _LoopFrame)):
                    return frame
                continue
            if isinstance(frame, _LoopFrame) or (kind == "break" and isinstance(frame, _SwitchFrame)):
                remaining -= 1
                if remaining == 0:
                    return frame
        return None

    def _maybe_throw(self, n: int, expression) -> None:
        if self.try_depth and expression is not None and self.h.may_throw(expression):
            self._route([(n, EK.EXCEPTION)], _Jump("exception"))

    def _route(self, sources: list, jump: _Jump, start: int | None = None) -> None:
        """Send an abrupt exit outward, through every enclosing finally, to its destination."""
        i = len(self.frames) if start is None else start
        while i > 0:
            i -= 1
            frame = self.frames[i]
            if isinstance(frame, _TryFrame):
                if jump.kind in ("throw", "exception") and frame.phase == "body" and frame.handlers:
                    for handler in frame.handlers:
                        self._connect(sources, handler)
                    return
                if frame.finally_node is not None:
                    self._connect(sources, frame.finally_node)
                    if jump not in frame.pending:
                        frame.pending.append(jump)
                    return
                continue
            if jump.target is frame:
                if jump.kind == "continue":
                    self._connect(sources, frame.continue_target)
                else:
                    frame.breaks.extend(s for s in sources if s not in frame.breaks)
                return
        if jump.kind in ("return", "throw"):
            self._connect(sources, EXIT_ID)
        elif jump.kind in ("break", "continue"):
            self.unresolved += 1
            self._connect(sources, EXIT_ID)
        # an implicit exception that escapes every try is not drawn

    def _resolve_gotos(self) -> None:
        for src, text in self.gotos:
            target = self.labels.get(text)
            if target is None:
                self.unresolved += 1
                self._edge(src, EXIT_ID, EK.GOTO)
            else:
                self._edge(src, target, EK.GOTO)
