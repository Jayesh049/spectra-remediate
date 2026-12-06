"""The checks and the answer behind POST /v1/reach and POST /v1/reach/diff-symbols (Phase 2, WP-2.2).

The API sends the source files of one project snapshot and a list of queries, each a finding's
vulnerable symbols. The project is indexed once for all of them. Anything malformed is refused
before parsing: a path that climbs out of the snapshot, a symbol that is not a dotted name, or a
request too big to be a real project.
"""

from __future__ import annotations

import re

from .diff_symbols import enclosing_symbols
from .project import ENGINE_VERSION, Project

MAX_FILES = 5000
MAX_FILE_CHARS = 1_000_000
MAX_TOTAL_CHARS = 30_000_000
MAX_QUERIES = 500
MAX_SYMBOLS_PER_QUERY = 50
MAX_DIFF_LINES = 5000
MAX_DIFF_SOURCE_CHARS = 2_000_000

# Keep in lockstep with apps/api/src/services/feeds/curated.ts SYMBOL (CR-12).
_SYMBOL = re.compile(r"^[A-Za-z_$][\w$]*(?:(?:\.|/|::)[\w$]+)*$")


class RequestError(ValueError):
    """The request is not one this endpoint answers. `status` is the HTTP status to send."""

    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


def safe_path(path: str) -> str:
    """A relative path inside the snapshot: no drive, no leading slash, no backslash, no '..'."""
    if not path or len(path) > 500 or "\\" in path or path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise RequestError(f"path {path!r} is not a relative path inside the snapshot")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise RequestError(f"path {path!r} is not a relative path inside the snapshot")
    if not path.endswith(".py"):
        raise RequestError(f"path {path!r} is not a Python file")
    return path


def check_files(files: list[tuple[str, str]]) -> dict[str, str]:
    if len(files) > MAX_FILES:
        raise RequestError(f"more than {MAX_FILES} files", 413)
    total = 0
    out: dict[str, str] = {}
    for path, content in files:
        safe = safe_path(path)
        if len(content) > MAX_FILE_CHARS:
            raise RequestError(f"{path} is larger than {MAX_FILE_CHARS} characters", 413)
        total += len(content)
        out[safe] = content
    if total > MAX_TOTAL_CHARS:
        raise RequestError("the snapshot is too large to analyse in one request", 413)
    return out


def check_queries(queries: list[tuple[str, list[str]]]) -> list[tuple[str, set[str]]]:
    if len(queries) > MAX_QUERIES:
        raise RequestError(f"more than {MAX_QUERIES} queries", 413)
    out: list[tuple[str, set[str]]] = []
    for qid, symbols in queries:
        if not 1 <= len(symbols) <= MAX_SYMBOLS_PER_QUERY:
            raise RequestError(f"query {qid} needs 1 to {MAX_SYMBOLS_PER_QUERY} symbols")
        for symbol in symbols:
            if not _SYMBOL.fullmatch(symbol) or len(symbol) > 200:
                raise RequestError(f"symbol {symbol!r} must be a dotted name such as yaml.full_load")
        out.append((qid, set(symbols)))
    return out


def assess(files: dict[str, str], queries: list[tuple[str, set[str]]]) -> dict:
    project = Project.from_files(files)
    results = []
    for qid, symbols in queries:
        results.append({"id": qid, **project.reachability(symbols).to_dict()})
    return {"engine": ENGINE_VERSION, "results": results}


def check_diff(source: str, lines: list[int]) -> None:
    if len(source) > MAX_DIFF_SOURCE_CHARS:
        raise RequestError("the source is too large", 413)
    if len(lines) > MAX_DIFF_LINES:
        raise RequestError(f"more than {MAX_DIFF_LINES} lines", 413)
    if any(line < 1 for line in lines):
        raise RequestError("line numbers start at 1")


def diff_symbols(source: str, lines: list[int]) -> dict:
    return {"engine": ENGINE_VERSION, "results": enclosing_symbols(source.encode("utf-8"), lines)}
