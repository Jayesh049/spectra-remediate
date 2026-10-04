"""Repository walk, per-file analysis, process isolation with timeouts, and the run manifest."""

from __future__ import annotations

import os
import sys
import time
import uuid
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from hashlib import sha256

from . import __version__
from .ast_extract import extract_ast
from .cfg.analysis import cyclomatic, reachability, validate
from .cfg.builder import CfgBuilder
from .functions import discover_units
from .languages.registry import CPP_EXTENSIONS, SOURCE_EXTENSIONS, detect_language, get_spec, hooks_for
from .parsing import GRAMMARS, core_version, decode_source, grammar_version, looks_binary, looks_minified, parse, sha256_hex
from .schema import (
    AST_SCHEMA,
    CFG_EDGE_SCHEMA,
    CFG_NODE_SCHEMA,
    SCHEMA_VERSION,
    CfgNodeKind,
    ParseStatus,
    UnitKind,
    new_columns,
)

DEFAULT_SKIP_DIRS = frozenset(
    {
        "node_modules", "vendor", ".git", ".hg", ".svn", "dist", "build", "target", "bin", "obj",
        "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", ".next", "coverage",
    }
)


@dataclass(frozen=True)
class AnalysisConfig:
    languages: frozenset | None = None
    max_file_bytes: int = 2_000_000
    timeout_s: float = 30.0
    jobs: int = 1
    named_only: bool = True
    text_cap: int = 256
    minified_line_length: int = 500
    skip_dirs: frozenset = DEFAULT_SKIP_DIRS


@dataclass(frozen=True)
class SourceFile:
    abs_path: str
    rel_path: str
    language: str
    grammar: str


@dataclass
class FileAnalysis:
    file: dict
    ast: dict
    functions: list
    cfg_nodes: dict
    cfg_edges: dict
    timings: dict
    violations: list = field(default_factory=list)


def file_id_for(rel_path: str) -> str:
    return sha256(rel_path.encode("utf-8")).hexdigest()[:16]


# ---- discovery -------------------------------------------------------------------------

def discover(root: str, config: AnalysisConfig = AnalysisConfig()) -> list:
    """Source files under root, sorted by repo-relative POSIX path. Symlinks never lead outside root."""
    root = os.path.realpath(root)
    if os.path.isfile(root):
        base = os.path.dirname(root)
        candidates = [root]
    else:
        base = root
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in config.skip_dirs)
            for name in sorted(filenames):
                if os.path.splitext(name)[1].lower() in SOURCE_EXTENSIONS:
                    candidates.append(os.path.join(dirpath, name))

    has_cpp = any(os.path.splitext(p)[1].lower() in CPP_EXTENSIONS for p in candidates)
    out = []
    for full in candidates:
        if os.path.islink(full):
            real = os.path.realpath(full)
            if os.path.commonpath([real, base]) != base:
                continue
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        detected = detect_language(rel, header_as_cpp=has_cpp)
        if detected is None:
            continue
        language, grammar = detected
        if config.languages and language not in config.languages:
            continue
        out.append(SourceFile(full, rel, language, grammar))
    return sorted(out, key=lambda s: s.rel_path)


# ---- one file --------------------------------------------------------------------------

def _base_row(file_id: str, rel_path: str, language: str, grammar: str) -> dict:
    return {
        "file_id": file_id,
        "path": rel_path,
        "language": language,
        "grammar": grammar,
        "grammar_version": grammar_version(grammar),
        "encoding": None,
        "content_sha256": None,
        "size_bytes": 0,
        "loc": 0,
        "parse_status": ParseStatus.SKIPPED.value,
        "skip_reason": None,
        "error_nodes": 0,
        "missing_nodes": 0,
        "ast_nodes": 0,
        "functions": 0,
    }


def _empty(row: dict, status: ParseStatus, reason: str | None) -> FileAnalysis:
    row["parse_status"] = status.value
    row["skip_reason"] = reason
    return FileAnalysis(
        row,
        new_columns(AST_SCHEMA),
        [],
        new_columns(CFG_NODE_SCHEMA),
        new_columns(CFG_EDGE_SCHEMA),
        {"file_id": row["file_id"], "parse_ms": 0.0, "cfg_ms": 0.0},
    )


def failed_analysis(src: SourceFile, reason: str) -> FileAnalysis:
    return _empty(_base_row(file_id_for(src.rel_path), src.rel_path, src.language, src.grammar), ParseStatus.FAILED, reason)


def analyze_bytes(
    raw: bytes,
    rel_path: str,
    language: str | None = None,
    grammar: str | None = None,
    config: AnalysisConfig = AnalysisConfig(),
) -> FileAnalysis:
    if language is None or grammar is None:
        detected = detect_language(rel_path)
        if detected is None:
            raise ValueError(f"cannot tell the language of {rel_path}")
        language, grammar = detected
    if sys.getrecursionlimit() < 10_000:
        sys.setrecursionlimit(10_000)

    file_id = file_id_for(rel_path)
    row = _base_row(file_id, rel_path, language, grammar)
    row["size_bytes"] = len(raw)
    try:
        if len(raw) > config.max_file_bytes:
            return _empty(row, ParseStatus.SKIPPED, "too_large")
        if looks_binary(raw):
            return _empty(row, ParseStatus.SKIPPED, "binary")
        decoded = decode_source(raw)
        data = decoded.data
        row["encoding"] = decoded.encoding
        row["content_sha256"] = sha256_hex(raw)
        row["loc"] = data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
        if looks_minified(data, config.minified_line_length):
            return _empty(row, ParseStatus.SKIPPED, "minified")

        spec, hooks = get_spec(language), hooks_for(language)
        t0 = time.perf_counter()
        tree = parse(data, grammar)
        ast = extract_ast(tree, data, spec, file_id, named_only=config.named_only, text_cap=config.text_cap)
        t1 = time.perf_counter()

        builder = CfgBuilder(hooks)
        functions, violations = [], []
        cfg_nodes, cfg_edges = new_columns(CFG_NODE_SCHEMA), new_columns(CFG_EDGE_SCHEMA)
        for unit in discover_units(tree.root_node, ast.functions, hooks, spec):
            built = builder.build(unit.node, unit.body, is_module=unit.kind is UnitKind.MODULE)
            ast_node_id = ast.id_of.get(unit.node.id)
            function_id = f"{file_id}:{ast_node_id}"
            reachable = reachability(len(built.nodes), built.edges)
            for index, node in enumerate(built.nodes):
                cfg_nodes["function_id"].append(function_id)
                cfg_nodes["cfg_node_id"].append(index)
                cfg_nodes["kind"].append(node.kind.value)
                cfg_nodes["ast_node_id"].append(ast.id_of.get(node.ast.id) if node.ast is not None else None)
                cfg_nodes["start_line"].append(node.start_line)
                cfg_nodes["end_line"].append(node.end_line)
                cfg_nodes["reachable"].append(reachable[index])
            for src, dst, kind in sorted(built.edges, key=lambda e: (e[0], e[1], e[2].value)):
                cfg_edges["function_id"].append(function_id)
                cfg_edges["src"].append(src)
                cfg_edges["dst"].append(dst)
                cfg_edges["kind"].append(kind.value)
            kinds = [node.kind for node in built.nodes]
            for code, detail in validate(kinds, built.edges, reachable):
                violations.append({"function_id": function_id, "code": code, "detail": detail})
            functions.append(
                {
                    "function_id": function_id,
                    "file_id": file_id,
                    "ast_node_id": ast_node_id,
                    "name": unit.name,
                    "qualified_name": unit.qualified_name,
                    "unit_kind": unit.kind.value,
                    "start_line": unit.node.start_point[0] + 1,
                    "end_line": unit.node.end_point[0] + 1,
                    "cfg_nodes": len(built.nodes),
                    "cfg_edges": len(built.edges),
                    "cyclomatic": cyclomatic(reachable, built.edges),
                    "unreachable_nodes": sum(
                        1 for i, node in enumerate(built.nodes) if not reachable[i] and node.kind not in (CfgNodeKind.ENTRY, CfgNodeKind.EXIT)
                    ),
                    "exit_reachable": reachable[1],
                    "cfg_status": built.status.value,
                }
            )
        t2 = time.perf_counter()

        row.update(
            parse_status=(ParseStatus.PARTIAL if tree.root_node.has_error else ParseStatus.OK).value,
            error_nodes=ast.error_nodes,
            missing_nodes=ast.missing_nodes,
            ast_nodes=ast.count,
            functions=len(functions),
        )
        timings = {"file_id": file_id, "parse_ms": (t1 - t0) * 1000.0, "cfg_ms": (t2 - t1) * 1000.0}
        return FileAnalysis(row, ast.columns, functions, cfg_nodes, cfg_edges, timings, violations)
    except Exception as exc:  # one bad file never stops a run; the reason is recorded
        return _empty(row, ParseStatus.FAILED, f"internal_error: {type(exc).__name__}: {exc}")


def analyze_file(src: SourceFile, config: AnalysisConfig = AnalysisConfig()) -> FileAnalysis:
    try:
        size = os.path.getsize(src.abs_path)
        if size > config.max_file_bytes:
            fa = _empty(_base_row(file_id_for(src.rel_path), src.rel_path, src.language, src.grammar), ParseStatus.SKIPPED, "too_large")
            fa.file["size_bytes"] = size
            return fa
        with open(src.abs_path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        return failed_analysis(src, f"io_error: {exc}")
    return analyze_bytes(raw, src.rel_path, src.language, src.grammar, config)


def _worker(src: SourceFile, config: AnalysisConfig) -> FileAnalysis:
    return analyze_file(src, config)


# ---- many files ------------------------------------------------------------------------

def _kill_pool(pool: ProcessPoolExecutor) -> None:
    for process in list((getattr(pool, "_processes", None) or {}).values()):
        try:
            process.kill()
        except Exception:
            pass
    pool.shutdown(wait=False, cancel_futures=True)


def _iter_pool(files: list, config: AnalysisConfig):
    """Yield analyses in input order.

    A running task cannot be cancelled, so a timeout kills the pool's workers and
    requeues the other in-flight files. A crashed worker (BrokenProcessPool) cannot
    be pinned on one file, so the in-flight files are retried one at a time.
    """
    queue = deque(range(len(files)))
    suspects: deque = deque()
    results: dict = {}
    next_out = 0
    pool = ProcessPoolExecutor(max_workers=config.jobs)
    inflight: dict = {}
    try:
        while queue or suspects or inflight:
            isolating = bool(suspects) or any(is_suspect for _, _, is_suspect in inflight.values())
            limit = 1 if isolating else config.jobs
            source = suspects if suspects else queue
            while source and len(inflight) < limit:
                index = source.popleft()
                future = pool.submit(_worker, files[index], config)
                inflight[future] = (index, time.monotonic(), source is suspects)

            done, _ = wait(list(inflight), timeout=0.2, return_when=FIRST_COMPLETED)
            crashed = timed_out = False
            for future in done:
                index, _, is_suspect = inflight.pop(future)
                try:
                    results[index] = future.result()
                except BrokenProcessPool:
                    crashed = True
                    if is_suspect:
                        results[index] = failed_analysis(files[index], "worker_crashed")
                    else:
                        suspects.append(index)
                except Exception as exc:
                    results[index] = failed_analysis(files[index], f"worker_error: {exc!r}")

            now = time.monotonic()
            for future, (index, started, _) in list(inflight.items()):
                if now - started > config.timeout_s:
                    inflight.pop(future)
                    results[index] = failed_analysis(files[index], f"timeout: over {config.timeout_s}s")
                    timed_out = True

            if crashed or timed_out:
                for index, _, is_suspect in inflight.values():
                    if crashed or is_suspect:
                        suspects.append(index)
                    else:
                        queue.appendleft(index)
                inflight.clear()
                _kill_pool(pool)
                pool = ProcessPoolExecutor(max_workers=config.jobs)

            while next_out in results:
                yield results.pop(next_out)
                next_out += 1
    finally:
        _kill_pool(pool)


def iter_analyses(files: list, config: AnalysisConfig = AnalysisConfig()):
    if config.jobs <= 1:
        for src in files:
            yield analyze_file(src, config)
    else:
        yield from _iter_pool(files, config)


def analyze_path(root: str, config: AnalysisConfig = AnalysisConfig()) -> list:
    """In-memory analysis of a tree; `run` streams to disk instead."""
    return list(iter_analyses(discover(root, config), config))


class RunStats:
    def __init__(self) -> None:
        self.by_status: dict = {}
        self.by_language: dict = {}
        self.functions = self.ast_nodes = self.cfg_nodes = self.cfg_edges = 0
        self.violations: list = []
        self.violation_count = 0
        self.failures: list = []
        self.parse_ms = self.cfg_ms = 0.0

    def add(self, fa: FileAnalysis) -> None:
        status, language = fa.file["parse_status"], fa.file["language"]
        self.by_status[status] = self.by_status.get(status, 0) + 1
        lang = self.by_language.setdefault(
            language, {"files": 0, "loc": 0, "functions": 0, "ok": 0, "partial": 0, "failed": 0, "skipped": 0}
        )
        lang["files"] += 1
        lang["loc"] += fa.file["loc"]
        lang["functions"] += len(fa.functions)
        lang[status] += 1
        self.functions += len(fa.functions)
        self.ast_nodes += fa.file["ast_nodes"]
        self.cfg_nodes += len(fa.cfg_nodes["cfg_node_id"])
        self.cfg_edges += len(fa.cfg_edges["src"])
        self.violation_count += len(fa.violations)
        self.violations.extend(fa.violations[: max(0, 50 - len(self.violations))])
        if status == ParseStatus.FAILED.value and len(self.failures) < 50:
            self.failures.append({"path": fa.file["path"], "reason": fa.file["skip_reason"]})
        self.parse_ms += fa.timings["parse_ms"]
        self.cfg_ms += fa.timings["cfg_ms"]


def _config_dict(config: AnalysisConfig) -> dict:
    out = asdict(config)
    for key, value in out.items():
        if isinstance(value, frozenset):
            out[key] = sorted(value)
    return out


def build_manifest(root: str, config: AnalysisConfig, stats: RunStats, started: datetime, duration_s: float) -> dict:
    return {
        "run_id": uuid.uuid4().hex,
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "tree_sitter_version": core_version(),
        "grammars": {g: grammar_version(g) for g in sorted(GRAMMARS)},
        "input_root": os.path.realpath(root),
        "started_at": started.isoformat(),
        "duration_s": round(duration_s, 3),
        "config": _config_dict(config),
        "totals": {
            "files": sum(stats.by_status.values()),
            "by_status": dict(sorted(stats.by_status.items())),
            "functions": stats.functions,
            "ast_nodes": stats.ast_nodes,
            "cfg_nodes": stats.cfg_nodes,
            "cfg_edges": stats.cfg_edges,
            "invariant_violations": stats.violation_count,
            "parse_ms": round(stats.parse_ms, 1),
            "cfg_ms": round(stats.cfg_ms, 1),
        },
        "by_language": dict(sorted(stats.by_language.items())),
        "violations_sample": stats.violations,
        "failures_sample": stats.failures,
    }


def run(root: str, out_dir: str, config: AnalysisConfig = AnalysisConfig(), fmt: str = "parquet") -> dict:
    """Analyze a tree and stream every table to out_dir, then write manifest.json."""
    import json

    from .export import JsonlRunWriter, ParquetRunWriter

    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    files = discover(root, config)
    writer = ParquetRunWriter(out_dir) if fmt == "parquet" else JsonlRunWriter(out_dir)
    stats = RunStats()
    try:
        for fa in iter_analyses(files, config):
            writer.add(fa)
            stats.add(fa)
    finally:
        writer.close()
    manifest = build_manifest(root, config, stats, started, time.perf_counter() - t0)
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
    return manifest
