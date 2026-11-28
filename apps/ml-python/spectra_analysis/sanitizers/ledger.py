"""The ledger: every function of a project that scores as a sanitizer for at least one class.

`infer(root)` walks a project the way the analysis pipeline does (same skip list, same language
detection), parses each file once, harvests the candidate functions, runs the data-flow gate and the
signals, counts where each candidate's result is used across the project, scores, and returns the
ledger. `infer_bytes` does the same for files already in memory, for tests. The CLI writes the
result as JSON for the API to read.

Determinism: files are visited in sorted order, hashes depend only on the function's shape, and no
time or random value enters an entry. The same project twice gives the same ledger.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field

from spectra_analysis import __version__
from spectra_analysis.ast_extract import extract_ast
from spectra_analysis.functions import discover_units
from spectra_analysis.languages.registry import get_spec, hooks_for
from spectra_analysis.parsing import decode_source, looks_binary, looks_minified, parse
from spectra_analysis.pipeline import AnalysisConfig, discover
from spectra_analysis.sanitizers.flow import analyse
from spectra_analysis.sanitizers.model import CLASSES, Candidate, Entry
from spectra_analysis.sanitizers.params import parameters
from spectra_analysis.sanitizers.score import Settings, score
from spectra_analysis.sanitizers.shape import shape_hash
from spectra_analysis.sanitizers.signals import SINKS, anchored_variables, is_validation, mention, read_signals
from spectra_analysis.schema import UnitKind

LEDGER_FORMAT = 1

# A library shipped inside the project is not the project's own code: its functions are not offered.
# Recognised by a well-known file name, a folder that holds third-party code, or the library's own
# name in the licence comment that opens the file (a page that merely loads jQuery is not a library).
_LIBRARY_BANNER = re.compile(r"(?:jQuery|Bootstrap|AngularJS|Lodash|Underscore\.js|Prototype JavaScript|MooTools|Modernizr|moment\.js|colorbox|CKEditor|TinyMCE|Parsedown|js-cookie|Sizzle|Backbone|Ember|Knockout|Dojo|YUI|ExtJS|Highcharts|D3\.js|Chart\.js|Select2|DataTables|FullCalendar|Swiper|Slick|Font Awesome|three\.js|threejs\.org|React|Vue\.js|Zepto|Handlebars|Mustache|Ace Editor|CodeMirror|Leaflet|Mapbox)", re.IGNORECASE)
_LIBRARY_PATH = re.compile(r"(?:^|/)(?:jquery|bootstrap|angular|lodash|underscore|prototype|mootools|modernizr|moment|colorbox|ckeditor|tinymce|parsedown|js\.cookie|sizzle|backbone|select2|datatables|highcharts|d3|chart|three|react|vue|zepto|handlebars|mustache|codemirror|leaflet)[\w.-]*\.(?:js|mjs|php|py)$|\.min\.(?:js|mjs)$|(?:^|/)(?:third[_-]?party|thirdparty|assets/vendor|bower_components|jspm_packages)/", re.IGNORECASE)
_LEADING_COMMENT = re.compile(r"^\s*(?:<\?php\s*)?(?:#![^\n]*\n)?\s*(/\*[\s\S]*?\*/|(?:(?://|#)[^\n]*\n)+)")


def looks_like_a_library(rel_path: str, data: bytes) -> bool:
    if _LIBRARY_PATH.search(rel_path):
        return True
    head = _LEADING_COMMENT.match(data[:1200].decode("utf-8", "replace"))
    return bool(head and _LIBRARY_BANNER.search(head.group(1)))


@dataclass
class Ledger:
    version: str
    settings_version: str
    files: int
    functions: int
    candidates: int
    leaky: int
    entries: list[Entry] = field(default_factory=list)
    failures: list[dict] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "format": LEDGER_FORMAT,
            "analysisVersion": self.version,
            "settingsVersion": self.settings_version,
            "files": self.files,
            "functions": self.functions,
            "candidates": self.candidates,
            "leaky": self.leaky,
            "entries": [e.to_dict() for e in self.entries],
            "failures": self.failures,
            "elapsedMs": round(self.elapsed_ms, 1),
        }


def long_path(path: str) -> str:
    """Windows reads paths over 260 characters only with the extended-length prefix."""
    if os.name == "nt" and len(path) > 240 and not path.startswith("\\\\?\\"):
        return "\\\\?\\" + os.path.abspath(path)
    return path


def _read(path: str) -> bytes:
    with open(long_path(path), "rb") as handle:
        return handle.read()


def _owner(unit, spec, hooks) -> str | None:
    parent = unit.node.parent
    while parent is not None:
        if parent.type in spec.class_types:
            name = parent.child_by_field_name("name")
            return hooks.text(name) if name is not None else None
        parent = parent.parent
    return hooks.qualifier(unit.node)


def _harvest(data: bytes, rel_path: str, language: str, grammar: str, settings: Settings) -> tuple[list, int]:
    """(candidates with their analysis, functions seen) for one file."""
    spec, hooks = get_spec(language), hooks_for(language)
    tree = parse(data, grammar)
    ast = extract_ast(tree, data, spec, "x", named_only=True, text_cap=0)
    units = discover_units(tree.root_node, ast.functions, hooks, spec)
    anchored = anchored_variables(data.decode("utf-8", "replace"))
    out = []
    for unit in units:
        if unit.kind is UnitKind.MODULE or unit.body is None or unit.name.startswith("<anonymous"):
            continue
        params = parameters(unit.node)
        if not params:
            continue
        start, end = unit.node.start_point[0] + 1, unit.node.end_point[0] + 1
        if end - start + 1 > settings.max_function_lines:
            continue
        body_text = unit.body.text.decode("utf-8", "replace")
        if not re.search(r"\breturn\b|=>", unit.node.text.decode("utf-8", "replace")):
            continue  # nothing comes back: not a transformer
        candidate = Candidate(unit.node, unit.body, unit.name, unit.qualified_name, _owner(unit, spec, hooks), language, rel_path, params, start, end)
        flow = analyse(unit.node, unit.body, params, hooks, spec, guard_ok=is_validation)
        if flow.returns == 0 or flow.predicate:
            continue  # nothing comes back, or only yes or no: not a transformer
        # Only a function whose return derives from a parameter is a candidate: a raw return (guarded or
        # not), or a transformed return that mentions the input.
        names = {p.name for p in params}
        derives = bool(flow.raw_returns) or any(mention(n).search(t) for t in flow.transformed_returns for n in names) or any(mention(n).search(body_text) for n in names)
        if not derives:
            continue
        signals = read_signals(unit.name, body_text, names, anchored=anchored, returned=flow.transformed_returns, derived=flow.derived_names)
        fn_hash = shape_hash(unit.node, unit.body, params, frozenset(spec.function_types), unit.name)
        out.append((candidate, flow, signals, fn_hash))
    return out, len(units)


_CALL = re.compile(r"(?<![\w$.])({names})\s*\(")


def _use_ratios(texts: dict[str, str], names: set[str]) -> dict[str, dict[str, tuple[int, int]]]:
    """For each candidate name, per class: (call sites followed by a sink of the class, call sites)."""
    if not names:
        return {}
    pattern = re.compile(_CALL.pattern.format(names="|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))))
    sites: dict[str, list[str]] = {n: [] for n in names}
    for text in texts.values():
        lines = text.split("\n")
        for i, line in enumerate(lines):
            for m in pattern.finditer(line):
                window = "\n".join(lines[i : i + 3])
                sites[m.group(1)].append(window)
    out: dict[str, dict[str, tuple[int, int]]] = {}
    for name, windows in sites.items():
        per_class: dict[str, tuple[int, int]] = {}
        for cls in CLASSES:
            sink = SINKS.get(cls)
            hits = sum(1 for w in windows if sink and sink.search(w)) if windows else 0
            per_class[cls] = (hits, len(windows))
        out[name] = per_class
    return out


def infer_bytes(files: dict[str, bytes], settings: Settings | None = None, config: AnalysisConfig = AnalysisConfig()) -> Ledger:
    """The ledger of files already in memory: {repo-relative path: bytes}."""
    from spectra_analysis.languages.registry import detect_language

    settings = settings or Settings.load()
    started = time.perf_counter()
    texts: dict[str, str] = {}
    harvested: list = []
    functions = 0
    files_seen = 0
    failures: list[dict] = []
    for rel_path in sorted(files):
        detected = detect_language(rel_path)
        if detected is None:
            continue
        language, grammar = detected
        if config.languages and language not in config.languages:
            continue
        raw = files[rel_path]
        if len(raw) > config.max_file_bytes or looks_binary(raw):
            continue
        data = decode_source(raw).data
        if looks_minified(data, config.minified_line_length) or looks_like_a_library(rel_path, data):
            continue
        files_seen += 1
        texts[rel_path] = data.decode("utf-8", "replace")
        try:
            found, units = _harvest(data, rel_path, language, grammar, settings)
        except Exception as exc:  # one bad file never stops the ledger
            failures.append({"path": rel_path, "reason": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        functions += units
        harvested.extend(found)

    # Scored once without the project-wide use count; that count is only gathered for the candidates it
    # could lift over the threshold, so one big search of every file is not paid for every function.
    first = {id(c): score(sig, flow, {}, settings) for c, flow, sig, _ in harvested}
    promising = {
        c.name
        for c, flow, _, _ in harvested
        if not flow.leaky and max((s.score for s in first[id(c)].values()), default=0.0) >= settings.threshold - settings.weights["consistentUse"]
    }
    ratios = _use_ratios(texts, promising)
    entries: list[Entry] = []
    leaky = 0
    for candidate, flow, signals, fn_hash in harvested:
        if flow.leaky:
            leaky += 1
        classes = first[id(candidate)] if candidate.name not in promising else score(signals, flow, ratios.get(candidate.name, {}), settings)
        inferred = {c: s for c, s in classes.items() if s.score >= settings.threshold}
        if not inferred:
            continue
        entries.append(
            Entry(
                fn_hash=fn_hash,
                name=candidate.name,
                qualified_name=candidate.qualified_name,
                owner=candidate.owner,
                arity=len(candidate.params),
                language=candidate.language,
                path=candidate.path,
                line_start=candidate.line_start,
                line_end=candidate.line_end,
                classes=inferred,
                leaky=flow.leaky,
                leak_reason=flow.reason,
            )
        )
    entries.sort(key=lambda e: (e.path, e.line_start, e.name))
    return Ledger(
        version=__version__,
        settings_version=settings.version,
        files=files_seen,
        functions=functions,
        candidates=len(harvested),
        leaky=leaky,
        entries=entries,
        failures=failures,
        elapsed_ms=(time.perf_counter() - started) * 1000.0,
    )


def infer(root: str, settings: Settings | None = None, config: AnalysisConfig = AnalysisConfig()) -> Ledger:
    """The ledger of a project folder."""
    if sys.getrecursionlimit() < 10_000:
        sys.setrecursionlimit(10_000)
    files: dict[str, bytes] = {}
    failures: list[dict] = []
    for src in discover(root, config):
        try:
            files[src.rel_path] = _read(src.abs_path)
        except OSError as exc:
            failures.append({"path": src.rel_path, "reason": f"io_error: {exc}"[:200]})
    ledger = infer_bytes(files, settings, config)
    ledger.failures = failures + ledger.failures
    return ledger


def write(ledger: Ledger, out: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(ledger.to_dict(), handle, indent=1)
        handle.write("\n")
