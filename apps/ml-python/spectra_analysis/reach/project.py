"""Conservative reachability for Python dependencies (Phase 2, WP-2.2, T-P2-REA-01..19).

Question: can any entry point reach a use of a vulnerable library symbol such as "yaml.load"?

  reachable      a path exists; `approximate` when it used name-based method matching
  unknown        no path, but dynamic code near the package could hide one
  not_reachable  no path and nothing that could hide one

Design rule: when in doubt, over-approximate. A wrong "reachable" costs a developer a few minutes;
a wrong "not_reachable" hides a real risk. Fail closed: anything the index cannot follow is either
an approximate edge or a reason to answer "unknown".

This is the starter kit's reach.py (12 unit fixtures, T-P2-REA-01..12) with seven false-negative
fixes (T-P2-REA-13..19):

  13 src/ layouts              modules are named from src/, so src/app/views.py is app.views
  14 function-local imports    `import yaml` inside a function binds for that function
  15 from x import *            an external star import binds any bare name to x.<name>
  16 __init__.py re-exports     `from app import parse` follows app/__init__.py to where parse lives
  17 local aliases              `lib = yaml; lib.load()` and `fn = yaml.load; fn()` resolve to the target
  18 dynamic imports            importlib.import_module("yaml") with a literal name binds yaml; a
                               non-literal one makes the function opaque
  19 chained factory calls     get_loader()(data), handlers[k](data), x = make(); x(data) are opaque

Also closed on the way (same class of gap): a self.method inherited from another module, a chained
method call such as make().run(), a decorator's arguments (@Depends(helper)), class-body code, and
view classes that inherit from another project view class.

Use: Project.from_files({"app/views.py": "..."}).reachability({"yaml.load"}).
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

ENGINE_VERSION = "reach-1.1.0"
PY = Language(tspython.language())

ROUTE_DECORATOR = re.compile(
    r"^@\s*(?:\w+\.)*(?:route|get|post|put|patch|delete|api_route|websocket|before_request|after_request|errorhandler|middleware|api_view|action)\b"
)
TASK_DECORATOR = re.compile(r"^@\s*(?:\w+\.)*(?:task|shared_task|job|command|actor|scheduled_job)\b")
VIEW_BASES = {
    "View", "MethodView", "APIView", "GenericAPIView", "ViewSet", "ModelViewSet", "ReadOnlyModelViewSet", "TemplateView",
    "ListView", "DetailView", "CreateView", "UpdateView", "DeleteView", "FormView", "RedirectView",
}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
DYNAMIC_CALLS = {"getattr", "eval", "exec", "vars", "globals", "locals"}
IMPORT_STATEMENTS = {"import_statement", "import_from_statement"}
IMPORT_CALLS = {"importlib.import_module", "import_module", "__import__"}
DOTTED = re.compile(r"[A-Za-z_][\w.]*")
LITERAL = re.compile(r"""^[rRbBuUfF]*(['"]{1,3})(.*)\1$""", re.S)

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "site-packages", "node_modules", "__pycache__", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", "build", "dist", ".eggs", "htmlcov", "__pypackages__",
}
TEST_DIRS = {"tests", "test", "testing"}
TEST_FILE = re.compile(r"^(?:test_.*|.*_test|conftest)\.py$")

# Statements whose bodies run in the same scope as their parent (not a def, not a class).
COMPOUND = {
    "if_statement", "elif_clause", "else_clause", "try_statement", "except_clause", "except_group_clause", "finally_clause",
    "with_statement", "for_statement", "while_statement", "match_statement", "case_clause", "block",
}


@dataclass
class Function:
    qualname: str                       # module.func, module.Class.method or module.<module>
    module: str
    klass: str | None
    node: Node
    is_entry: bool = False
    http_method: str | None = None      # a method name, for class-based views
    decorators: list[Node] = field(default_factory=list)
    refs: set[str] = field(default_factory=set)            # resolved calls and references
    approx_refs: set[str] = field(default_factory=set)     # refs found by name or through an instance
    unresolved_methods: set[str] = field(default_factory=set)
    dynamic: bool = False               # getattr, eval and friends: matters only when the package is touched
    dynamic_roots: set[str] = field(default_factory=set)  # packages named by a literal dynamic import
    opaque: bool = False                # a call whose target the index cannot name: matters project-wide
    local_imports: dict[str, str] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)  # name -> dotted expression it stands for
    instances: dict[str, str] = field(default_factory=dict)  # name -> callee expression it was assigned from
    wildcards: list[str] = field(default_factory=list)
    # (start_byte, end_byte) of nested def -> (local_imports, wildcards, aliases, instances)
    nested_scopes: dict[tuple[int, int], tuple[dict[str, str], list[str], dict[str, str], dict[str, str]]] = field(default_factory=dict)
    path: str = ""                      # the source file, relative to the project root
    line: int = 0                       # 1-based line of the def (1 for module code)


@dataclass
class Result:
    status: str                         # reachable | unknown | not_reachable
    path: list[str]
    approximate: bool = False
    note: str = ""
    # One per name in `path`: the file and line of a project function, or None for a library symbol.
    locations: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "path": self.path,
            "approximate": self.approximate,
            "note": self.note,
            "locations": self.locations,
        }


def module_name(rel: str) -> tuple[str, bool]:
    """The dotted module a relative path imports as. A leading src/ is a source directory, not a package."""
    if rel.startswith("src/"):
        rel = rel[len("src/"):]
    parts = rel[: -len(".py")].split("/")
    is_package = parts[-1] == "__init__"
    if is_package:
        parts = parts[:-1]
    return ".".join(parts) or "__init__", is_package


def skipped(rel: str) -> bool:
    parts = rel.split("/")
    return any(p in SKIP_DIRS or p.endswith(".egg-info") for p in parts[:-1])


def is_test(rel: str) -> bool:
    parts = rel.split("/")
    return any(p in TEST_DIRS for p in parts[:-1]) or bool(TEST_FILE.match(parts[-1]))


def _scope_statements(node: Node) -> Iterable[Node]:
    """Statements that run in the scope of `node`: descends into if, try, with and loops, never into a def or class."""
    stack = list(reversed(node.named_children))
    while stack:
        stmt = stack.pop()
        yield stmt
        if stmt.type in COMPOUND:
            stack.extend(reversed(stmt.named_children))


def _decorated(stmt: Node) -> tuple[Node | None, list[Node]]:
    if stmt.type == "decorated_definition":
        definition = stmt.child_by_field_name("definition")
        return definition, [c for c in stmt.children if c.type == "decorator"]
    if stmt.type in ("function_definition", "class_definition"):
        return stmt, []
    return None, []


class Project:
    """A set of Python modules, indexed once. Build it from a directory or from in-memory files."""

    def __init__(self, root: Path):
        files: dict[str, bytes] = {}
        for file in sorted(root.rglob("*.py")):
            rel = file.relative_to(root).as_posix()
            if not skipped(rel):
                files[rel] = file.read_bytes()
        self._build(files)

    @classmethod
    def from_files(cls, files: Mapping[str, str | bytes]) -> "Project":
        project = cls.__new__(cls)
        project._build({rel: (data.encode("utf-8") if isinstance(data, str) else data) for rel, data in files.items() if not skipped(rel)})
        return project

    # ------------------------------------------------------------------ index
    def _build(self, files: dict[str, bytes]) -> None:
        self.functions: dict[str, Function] = {}
        self.imports: dict[str, dict[str, str]] = {}      # module -> local name -> target FQN
        self.wildcards: dict[str, list[str]] = {}         # module -> sources of `from x import *`
        self.defs: dict[str, set[str]] = {}               # module -> top-level names
        self.module_aliases: dict[str, dict[str, str]] = {}
        self.module_instances: dict[str, dict[str, str]] = {}
        self.methods_by_name: dict[str, list[str]] = {}
        self.class_bases: dict[str, list[str]] = {}       # class FQN -> base expressions
        self.subclasses: dict[str, set[str]] = {}         # class FQN or simple name -> subclass FQNs
        self.modules: set[str] = set()
        self.project_roots: set[str] = set()              # packages imported or literally named anywhere
        self._src: dict[str, bytes] = {}
        self.paths: dict[str, str] = {}                   # module -> the file it was read from
        self._test_modules: set[str] = set()

        parser = Parser(PY)
        parsed: list[tuple[str, bool, Node, bool]] = []
        for rel, data in sorted(files.items()):
            module, is_package = module_name(rel)
            if module in self.modules:
                continue                                   # foo.py and foo/__init__.py: the first one wins
            self.modules.add(module)
            self._src[module] = data
            self.paths[module] = rel
            if is_test(rel):
                self._test_modules.add(module)
            parsed.append((module, is_package, parser.parse(data).root_node, is_test(rel)))

        for module, is_package, root, test in parsed:
            self._index(module, is_package, root, test)
        self._build_subclasses()
        self._mark_views()
        for fn in list(self.functions.values()):
            self._collect(fn)
        for module in self.imports:
            for target in self.imports[module].values():
                self.project_roots.add(target.split(".")[0])
            for source in self.wildcards.get(module, []):
                self.project_roots.add(source.split(".")[0])
        for fn in self.functions.values():
            for target in fn.local_imports.values():
                self.project_roots.add(target.split(".")[0])
            for source in fn.wildcards:
                self.project_roots.add(source.split(".")[0])
            for li, wc, _, _ in fn.nested_scopes.values():
                for target in li.values():
                    self.project_roots.add(target.split(".")[0])
                for source in wc:
                    self.project_roots.add(source.split(".")[0])

    def _text(self, module: str, node: Node | None) -> str:
        if node is None:
            return ""
        return self._src[module][node.start_byte:node.end_byte].decode("utf-8", "replace")

    def _index(self, module: str, is_package: bool, root: Node, test: bool) -> None:
        self.imports[module], self.defs[module] = {}, set()
        self.wildcards[module], self.module_aliases[module], self.module_instances[module] = [], {}, {}
        self._bindings(module, is_package, _scope_statements(root), self.imports[module], self.wildcards[module], self.module_aliases[module], self.module_instances[module])

        for stmt in root.named_children:
            definition, decorators = _decorated(stmt)
            if definition is None:
                continue
            name = self._text(module, definition.child_by_field_name("name"))
            self.defs[module].add(name)
            if definition.type == "function_definition":
                entry = any(ROUTE_DECORATOR.match(self._text(module, d)) or TASK_DECORATOR.match(self._text(module, d)) for d in decorators)
                self._add(
                    Function(
                        f"{module}.{name}", module, None, definition, is_entry=entry and not test, decorators=decorators,
                        path=self.paths[module], line=definition.start_point[0] + 1,
                    )
                )
            else:
                supers = definition.child_by_field_name("superclasses")
                bases = [self._text(module, b) for b in supers.named_children] if supers else []
                self.class_bases[f"{module}.{name}"] = bases
                for item in definition.child_by_field_name("body").named_children:
                    method, mdecorators = _decorated(item)
                    if method is None or method.type != "function_definition":
                        continue
                    mname = self._text(module, method.child_by_field_name("name"))
                    qual = f"{module}.{name}.{mname}"
                    entry = any(ROUTE_DECORATOR.match(self._text(module, d)) for d in mdecorators)
                    fn = Function(
                        qual, module, name, method, is_entry=entry and not test, decorators=mdecorators,
                        path=self.paths[module], line=method.start_point[0] + 1,
                    )
                    fn.http_method = mname if mname in HTTP_METHODS else None
                    self._add(fn)
                    self.methods_by_name.setdefault(mname, []).append(qual)
        self._add(Function(f"{module}.<module>", module, None, root, is_entry=not test, path=self.paths[module], line=1))

        # Each function's own imports and assignments, for names bound inside it (including nested defs).
        for fn in [f for f in self.functions.values() if f.module == module and f.node.type == "function_definition"]:
            body = fn.node.child_by_field_name("body")
            if body is None:
                continue
            self._bindings(module, is_package, _scope_statements(body), fn.local_imports, fn.wildcards, fn.aliases, fn.instances)
            self._index_nested(module, is_package, body, fn.nested_scopes)

    def _index_nested(
        self,
        module: str,
        is_package: bool,
        body: Node,
        out: dict[tuple[int, int], tuple[dict[str, str], list[str], dict[str, str], dict[str, str]]],
    ) -> None:
        for stmt in _scope_statements(body):
            defn, _ = _decorated(stmt)
            if defn is None or defn.type != "function_definition":
                continue
            inner_body = defn.child_by_field_name("body")
            if inner_body is None:
                continue
            li: dict[str, str] = {}
            wc: list[str] = []
            al: dict[str, str] = {}
            inst: dict[str, str] = {}
            self._bindings(module, is_package, _scope_statements(inner_body), li, wc, al, inst)
            out[(defn.start_byte, defn.end_byte)] = (li, wc, al, inst)
            self._index_nested(module, is_package, inner_body, out)

    def _bindings(self, module: str, is_package: bool, statements: Iterable[Node], imports: dict, wildcards: list, aliases: dict, instances: dict) -> None:
        for stmt in statements:
            if stmt.type == "import_statement":
                for item in stmt.named_children:
                    if item.type == "aliased_import":
                        imports[self._text(module, item.child_by_field_name("alias"))] = self._text(module, item.child_by_field_name("name"))
                    else:
                        head = self._text(module, item).split(".")[0]      # import a.b binds "a"
                        imports[head] = head
            elif stmt.type == "import_from_statement":
                source = self._source(module, is_package, stmt.child_by_field_name("module_name"))
                if any(c.type == "wildcard_import" for c in stmt.named_children):
                    wildcards.append(source)
                    continue
                for item in stmt.children_by_field_name("name"):
                    if item.type == "aliased_import":
                        name = self._text(module, item.child_by_field_name("name"))
                        imports[self._text(module, item.child_by_field_name("alias"))] = f"{source}.{name}"
                    else:
                        name = self._text(module, item)
                        imports[name] = f"{source}.{name}"
            elif stmt.type == "expression_statement" and stmt.named_children and stmt.named_children[0].type == "assignment":
                assign = stmt.named_children[0]
                left, right = assign.child_by_field_name("left"), assign.child_by_field_name("right")
                if left is None or right is None or left.type != "identifier":
                    continue
                name = self._text(module, left)
                if right.type in ("identifier", "attribute"):
                    aliases[name] = self._text(module, right)               # lib = yaml, fn = yaml.load
                    instances.pop(name, None)
                elif right.type == "call":
                    literal = self._literal_import(module, right, (imports, wildcards, aliases, instances))
                    if literal is not None:
                        aliases[name] = literal                             # mod = importlib.import_module("yaml")
                        instances.pop(name, None)
                    else:
                        instances[name] = self._text(module, right.child_by_field_name("function"))  # x = Cls() / make()
                        aliases.pop(name, None)
                else:
                    aliases.pop(name, None)
                    instances.pop(name, None)

    def _source(self, module: str, is_package: bool, node: Node | None) -> str:
        """The module an import names. A relative import is resolved against this module, never above the root."""
        if node is None:
            return ""
        text = self._text(module, node)
        if node.type != "relative_import":
            return text
        dots = len(text) - len(text.lstrip("."))
        base = module.split(".") if is_package else module.split(".")[:-1]
        base = base[: max(0, len(base) - (dots - 1))]
        tail = text.lstrip(".")
        return ".".join([*base, tail] if tail else base)

    def _add(self, fn: Function) -> None:
        self.functions[fn.qualname] = fn

    def _build_subclasses(self) -> None:
        direct: dict[str, set[str]] = {}
        for qual, bases in self.class_bases.items():
            mod = qual.rsplit(".", 1)[0]
            for b in bases:
                head, _, rest = b.partition(".")
                suffix = f".{rest}" if rest else ""
                resolved_base: str | None = None
                if head in self.defs.get(mod, ()):
                    resolved_base = self._canonical(f"{mod}.{b}")
                elif head in self.imports.get(mod, {}):
                    resolved_base = self._canonical(self.imports[mod][head] + suffix)
                if resolved_base and resolved_base in self.class_bases:
                    direct.setdefault(resolved_base, set()).add(qual)
                direct.setdefault(b.split(".")[-1], set()).add(qual)

        def collect_subs(key: str, seen: set[str]) -> None:
            for sub in direct.get(key, ()):
                if sub in seen:
                    continue
                seen.add(sub)
                collect_subs(sub, seen)
                collect_subs(sub.split(".")[-1], seen)

        for qual in self.class_bases:
            subs: set[str] = set()
            collect_subs(qual, subs)
            collect_subs(qual.split(".")[-1], subs)
            if subs:
                self.subclasses[qual] = subs

    def _mark_views(self) -> None:
        """A class is a view when a base is a known view, or is a view class of this project (transitively)."""
        views: set[str] = set()
        changed = True
        while changed:
            changed = False
            for qual, bases in self.class_bases.items():
                simple = qual.split(".")[-1]
                if simple in views:
                    continue
                names = {b.split(".")[-1] for b in bases}
                if names & VIEW_BASES or names & views:
                    views.add(simple)
                    changed = True
        for fn in self.functions.values():
            if fn.klass and fn.klass in views and fn.http_method and not fn.is_entry and fn.module not in self._test_modules:
                fn.is_entry = True

    # ---------------------------------------------------------------- collect
    def _is_import_call(self, module: str, call: Node, scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None) -> bool:
        callee = call.child_by_field_name("function")
        if callee is None:
            return False
        text = self._text(module, callee)
        if text in IMPORT_CALLS:
            return True
        head, _, rest = text.partition(".")
        suffix = f".{rest}" if rest else ""
        candidates: list[str] = []
        if scope is not None:
            li, _, al, _ = scope
            if head in li:
                candidates.append(li[head] + suffix)
            if head in al:
                candidates.append(al[head] + suffix)
        if head in self.imports.get(module, {}):
            candidates.append(self.imports[module][head] + suffix)
        if head in self.module_aliases.get(module, {}):
            candidates.append(self.module_aliases[module][head] + suffix)
        return any(c in {"importlib.import_module", "importlib.__import__", "builtins.__import__", "__import__"} for c in candidates)

    def _literal_import(self, module: str, call: Node, scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None) -> str | None:
        """The module named by importlib.import_module("x") or __import__("x") with a literal name, else None."""
        if not self._is_import_call(module, call, scope):
            return None
        args = call.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        if first is None or first.type != "string" or any(c.type == "interpolation" for c in first.children):
            return None
        m = LITERAL.match(self._text(module, first))
        return m.group(2) if m else None

    def _literal_chain(self, module: str, node: Node, scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None) -> str | None:
        """importlib.import_module("yaml").load: the base is a literal import, so the dotted name is already the module path."""
        base = node
        while base is not None and base.type == "attribute":
            base = base.child_by_field_name("object")
        if base is None or base.type != "call" or self._literal_import(module, base, scope) is None:
            return None
        return self._dotted(module, node, scope)

    def _dotted(self, module: str, node: Node, scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None) -> str | None:
        if node.type == "identifier":
            return self._text(module, node)
        if node.type == "attribute":
            base = self._dotted(module, node.child_by_field_name("object"), scope)
            return None if base is None else f"{base}.{self._text(module, node.child_by_field_name('attribute'))}"
        if node.type == "call":
            return self._literal_import(module, node, scope)
        return None

    def _canonical(self, fqn: str, depth: int = 0) -> str:
        """Follow re-exports: `app.parse` is `app.parsing.parse` when app/__init__.py imports it from there."""
        if depth > 8 or fqn in self.functions or f"{fqn}.__init__" in self.functions:
            return fqn
        parts = fqn.split(".")
        for i in range(len(parts) - 1, 0, -1):
            mod, name = ".".join(parts[:i]), parts[i]
            rest = "." + ".".join(parts[i + 1:]) if i + 1 < len(parts) else ""
            target = self.imports.get(mod, {}).get(name)
            if target is not None and target != fqn:
                return self._canonical(target + rest, depth + 1)
            if mod in self.modules and name not in self.defs.get(mod, set()):
                for src in self.wildcards.get(mod, []):
                    if src not in self.modules:
                        return f"{src}.{name}{rest}"        # from an external package: name by name
                    candidate = self._canonical(f"{src}.{name}", depth + 1)
                    if candidate in self.functions or f"{candidate}.__init__" in self.functions or candidate != f"{src}.{name}":
                        return candidate + rest
        return fqn

    def _resolve(
        self,
        fn: Function,
        dotted: str,
        depth: int = 0,
        scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None,
    ) -> str | None:
        if depth > 8:
            return None
        li, wc, al, inst = scope if scope is not None else (fn.local_imports, fn.wildcards, fn.aliases, fn.instances)
        head, _, rest = dotted.partition(".")
        suffix = f".{rest}" if rest else ""
        if head in ("self", "cls") and fn.klass and rest:
            return f"{fn.module}.{fn.klass}.{rest.split('.')[0]}"
        if head in inst:
            return None                                       # an instance, handled by the caller
        if head in li:
            return self._canonical(li[head] + suffix)
        if head in al:
            base = self._resolve(fn, al[head], depth + 1, scope) or al[head]
            return base + suffix
        if head in self.module_instances.get(fn.module, {}):
            return None
        if head in self.module_aliases.get(fn.module, {}):
            base = self._resolve_module_alias(fn, head, depth, scope)
            return base + suffix
        if head in self.defs.get(fn.module, ()):
            return self._canonical(f"{fn.module}.{head}{suffix}")
        if head in self.imports.get(fn.module, {}):
            return self._canonical(self.imports[fn.module][head] + suffix)
        for src in wc + self.wildcards.get(fn.module, []):
            if src not in self.modules:
                return f"{src}.{head}{suffix}"                # from yaml import * binds load to yaml.load
            candidate = self._canonical(f"{src}.{head}")
            if candidate in self.functions or f"{candidate}.__init__" in self.functions:
                return candidate + suffix
        return None

    def _resolve_module_alias(
        self,
        fn: Function,
        head: str,
        depth: int,
        scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None,
    ) -> str:
        expression = self.module_aliases[fn.module][head]
        return self._resolve(fn, expression, depth + 1, scope) or expression

    @staticmethod
    def _merge_scope(
        parent: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]],
        child: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]],
    ) -> tuple[dict[str, str], list[str], dict[str, str], dict[str, str]]:
        p_li, p_wc, p_al, p_inst = parent
        c_li, c_wc, c_al, c_inst = child
        li = {**p_li, **c_li}
        wc = [*c_wc, *p_wc]
        al = {k: v for k, v in p_al.items() if k not in c_inst and k not in c_li} | c_al
        inst = {k: v for k, v in p_inst.items() if k not in c_al and k not in c_li} | c_inst
        return li, wc, al, inst

    def _collect(self, fn: Function) -> None:
        base_scope = (fn.local_imports, fn.wildcards, fn.aliases, fn.instances)
        if fn.node.type == "module":
            for node in self._module_nodes(fn.node):
                self._visit(fn, node, base_scope)
            return
        # A decorator's arguments belong to the function it decorates: @Depends(helper) calls helper.
        for d in fn.decorators:
            for node in self._walk(d):
                self._visit(fn, node, base_scope, in_decorator=True)
        body = fn.node.child_by_field_name("body")
        if body is not None:
            for node, scope in self._walk_scoped(fn, body, base_scope):
                self._visit(fn, node, scope)

    def _walk(self, node: Node) -> Iterable[Node]:
        stack = [node]
        while stack:
            n = stack.pop()
            yield n
            if n.type in IMPORT_STATEMENTS:
                continue                                       # importing a name is not using it
            stack.extend(n.children)

    def _walk_scoped(
        self,
        fn: Function,
        node: Node,
        scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]],
    ) -> Iterable[tuple[Node, tuple[dict[str, str], list[str], dict[str, str], dict[str, str]]]]:
        stack = [(node, scope)]
        while stack:
            n, current = stack.pop()
            next_scope = current
            if n.type == "function_definition":
                child_scope = fn.nested_scopes.get((n.start_byte, n.end_byte))
                if child_scope is not None:
                    next_scope = self._merge_scope(current, child_scope)
            yield n, next_scope
            if n.type in IMPORT_STATEMENTS:
                continue
            for child in n.children:
                stack.append((child, next_scope))

    def _module_nodes(self, root: Node) -> Iterable[Node]:
        """Code that runs when the module is imported: everything outside function bodies, including
        class bodies and the decorators on defs."""
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "function_definition":
                continue
            if n.type == "decorated_definition":
                stack.extend(c for c in n.children if c.type == "decorator")
                stack.append(n.child_by_field_name("definition"))
                continue
            yield n
            if n.type in IMPORT_STATEMENTS:
                continue
            stack.extend(n.children)

    def _visit(
        self,
        fn: Function,
        node: Node,
        scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None,
        in_decorator: bool = False,
    ) -> None:
        mod = fn.module
        active = scope if scope is not None else (fn.local_imports, fn.wildcards, fn.aliases, fn.instances)
        li, _, _, inst = active
        if node.type in ("import_statement", "import_from_statement"):
            return
        if node.type == "call":
            callee = node.child_by_field_name("function")
            if callee is None:
                return
            text = self._text(mod, callee)
            literal = self._literal_import(mod, node, active)
            if self._is_import_call(mod, node, active):
                if literal is not None:
                    fn.dynamic_roots.add(literal.split(".")[0])
                    self.project_roots.add(literal.split(".")[0])
                else:
                    fn.opaque = True                           # importlib.import_module(name): the module is not known
                return
            if text in DYNAMIC_CALLS:
                fn.dynamic = True
            instance_names = inst.keys() | self.module_instances.get(mod, {}).keys()
            if callee.type == "identifier" and text in instance_names:
                fn.opaque = True                               # x = make(); x(data): the callee is not known
                return
            if callee.type in ("call", "subscript", "parenthesized_expression", "conditional_expression", "lambda", "await"):
                fn.opaque = True                               # make()(data), handlers[k](data)
                return
            if callee.type == "attribute":
                method = self._text(mod, callee.child_by_field_name("attribute"))
                dotted = self._dotted(mod, callee, active)
                if dotted is None:
                    fn.unresolved_methods.add(method)          # make().run(): any method named run, approximately
                    if not in_decorator and self._is_opaque_receiver(fn, callee.child_by_field_name("object"), active):
                        fn.opaque = True                       # project factory/subscript receiver: target unknown
                    return
                head = dotted.split(".")[0]
                if head in instance_names:
                    self._instance_method(fn, head, method, active, in_decorator=in_decorator)    # obj = Cls(); obj.run()
                    return
                resolved = self._literal_chain(mod, callee, active) or self._resolve(fn, dotted, scope=active)
                if resolved is None and "." in dotted:
                    fn.unresolved_methods.add(method)          # obj.run() on a name the index cannot place
                elif head in ("self", "cls") and fn.klass:
                    if resolved and resolved not in self.functions and f"{resolved}.__init__" not in self.functions:
                        fn.unresolved_methods.add(method)      # inherited from another class: approximate
                    class_fqn = f"{fn.module}.{fn.klass}"
                    for sub_fqn in self.subclasses.get(class_fqn, ()):
                        override = f"{sub_fqn}.{method}"
                        if override in self.functions:
                            fn.refs.add(override)
                            fn.approx_refs.add(override)
            return
        if node.type in ("identifier", "attribute"):
            parent = node.parent
            if parent is not None and parent.type == "attribute" and parent.child_by_field_name("attribute") == node:
                return                                         # the .load in yaml.load: handled on its parent
            if parent is not None and parent.type == "keyword_argument" and parent.child_by_field_name("name") == node:
                return
            if parent is not None and parent.type in ("function_definition", "class_definition") and parent.child_by_field_name("name") == node:
                return
            dotted = self._dotted(mod, node, active)
            if dotted is None or not DOTTED.fullmatch(dotted):
                return
            head = dotted.split(".")[0]
            if head in inst or head in self.module_instances.get(mod, {}):
                return
            resolved = self._literal_chain(mod, node, active) or self._resolve(fn, dotted, scope=active)
            if resolved:
                fn.refs.add(resolved)

    def _is_opaque_receiver(
        self,
        fn: Function,
        obj: Node | None,
        scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]],
    ) -> bool:
        if obj is None:
            return False
        if obj.type in ("subscript", "conditional_expression", "lambda", "await"):
            return True
        if obj.type == "call":
            inner = obj.child_by_field_name("function")
            if inner is None:
                return False
            dotted = self._dotted(fn.module, inner, scope)
            if dotted is None:
                return True
            target = self._resolve(fn, dotted, scope=scope)
            if target and target in self.functions and target not in self.class_bases and f"{target}.__init__" not in self.functions:
                return True
        return False

    def _instance_method(
        self,
        fn: Function,
        head: str,
        method: str,
        scope: tuple[dict[str, str], list[str], dict[str, str], dict[str, str]] | None = None,
        in_decorator: bool = False,
    ) -> None:
        """obj.method() where obj = Cls(): conservative (approximate), so the path says so."""
        active = scope if scope is not None else (fn.local_imports, fn.wildcards, fn.aliases, fn.instances)
        _, _, _, inst = active
        expression = inst.get(head) or self.module_instances.get(fn.module, {}).get(head)
        if expression is None:
            return
        cls = self._resolve(fn, expression, scope=active) or expression
        fn.unresolved_methods.add(method)
        if (
            not in_decorator
            and cls in self.functions
            and cls not in self.class_bases
            and f"{cls}.__init__" not in self.functions
        ):
            # Variable assigned from a project factory function (e.g. c = make_cleaner(); c.clean_html()).
            fn.opaque = True
        elif f"{cls}.{method}" not in self.functions:
            fn.refs.add(f"{cls}.{method}")
            fn.approx_refs.add(f"{cls}.{method}")

    # ------------------------------------------------------------------ query
    def _edges(self, fn: Function):
        for ref in sorted(fn.refs):
            if ref in self.functions:
                yield self.functions[ref], ref in fn.approx_refs
            elif f"{ref}.__init__" in self.functions:          # constructor call
                yield self.functions[f"{ref}.__init__"], ref in fn.approx_refs
        for name in sorted(fn.unresolved_methods):              # obj.run(): any method named run
            for qual in self.methods_by_name.get(name, ()):
                yield self.functions[qual], True

    def _suspicious(self, fn: Function, roots: set[str]) -> bool:
        touches = any(r.split(".")[0] in roots for r in fn.refs) or bool(fn.dynamic_roots & roots)
        if fn.dynamic and touches:
            return True
        return fn.opaque and bool(roots & self.project_roots)

    def _locations(self, names: list[str]) -> list[dict]:
        out: list[dict] = []
        for name in names:
            fn = self.functions.get(name)
            if fn is None:
                out.append({"qualname": name, "path": None, "line": None})     # a library symbol, not project code
            else:
                out.append({"qualname": name, "path": fn.path, "line": fn.line})
        return out

    def reachability(self, vulnerable: set[str]) -> Result:
        roots = {s.split(".")[0] for s in vulnerable}
        entries = sorted((f for f in self.functions.values() if f.is_entry), key=lambda f: f.qualname)
        dist: dict[str, int] = {}
        parent: dict[str, tuple[str | None, bool]] = {}
        queue: deque[str] = deque()
        for e in entries:
            dist[e.qualname] = 0
            parent[e.qualname] = (None, False)
            queue.append(e.qualname)
        done: set[str] = set()
        suspicious: list[str] = []
        while queue:
            name = queue.popleft()
            if name in done:
                continue
            done.add(name)
            fn = self.functions[name]
            hit = next((r for r in sorted(fn.refs) if r in vulnerable or any(r.startswith(v + ".") for v in vulnerable)), None)
            if hit is not None:
                path, cursor = [hit], name
                while cursor is not None:
                    path.append(cursor)
                    cursor = parent[cursor][0]
                hops = path[::-1]
                return Result("reachable", hops, dist[name] > 0 or hit in fn.approx_refs, locations=self._locations(hops))
            if self._suspicious(fn, roots):
                suspicious.append(name)
            for callee, approx in self._edges(fn):
                candidate = dist[name] + (1 if approx else 0)
                if callee.qualname not in dist or candidate < dist[callee.qualname]:
                    dist[callee.qualname] = candidate
                    parent[callee.qualname] = (name, approx)
                    if approx:
                        queue.append(callee.qualname)
                    else:
                        queue.appendleft(callee.qualname)
        if suspicious:
            return Result("unknown", suspicious, note="dynamic code near the package: a path may be hidden", locations=self._locations(suspicious))
        return Result("not_reachable", [], note=f"searched {len(dist)} functions from {len(entries)} entry points")

