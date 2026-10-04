"""Grammar loading, source decoding and the cheap pre-parse checks."""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
from dataclasses import dataclass
from functools import lru_cache

from tree_sitter import Language, Parser, Tree

# grammar -> (python module, loader function, distribution name for the version pin)
GRAMMARS = {
    "javascript": ("tree_sitter_javascript", "language", "tree-sitter-javascript"),
    "typescript": ("tree_sitter_typescript", "language_typescript", "tree-sitter-typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx", "tree-sitter-typescript"),
    "python": ("tree_sitter_python", "language", "tree-sitter-python"),
    "java": ("tree_sitter_java", "language", "tree-sitter-java"),
    "c_sharp": ("tree_sitter_c_sharp", "language", "tree-sitter-c-sharp"),
    "c": ("tree_sitter_c", "language", "tree-sitter-c"),
    "cpp": ("tree_sitter_cpp", "language", "tree-sitter-cpp"),
    "go": ("tree_sitter_go", "language", "tree-sitter-go"),
    "php": ("tree_sitter_php", "language_php", "tree-sitter-php"),
}

_UTF8_BOM = b"\xef\xbb\xbf"


@lru_cache(maxsize=None)
def get_language(grammar: str) -> Language:
    try:
        module, loader, _ = GRAMMARS[grammar]
    except KeyError:
        raise ValueError(f"unknown grammar: {grammar}") from None
    return Language(getattr(importlib.import_module(module), loader)())


@lru_cache(maxsize=None)
def get_parser(grammar: str) -> Parser:
    # One parser per grammar per process. Parsers are not thread-safe; the pipeline uses processes.
    return Parser(get_language(grammar))


@lru_cache(maxsize=None)
def grammar_version(grammar: str) -> str:
    return importlib.metadata.version(GRAMMARS[grammar][2])


def core_version() -> str:
    return importlib.metadata.version("tree-sitter")


@dataclass(frozen=True)
class Decoded:
    data: bytes  # always UTF-8; every byte offset in the output refers to these bytes
    encoding: str


def decode_source(raw: bytes) -> Decoded:
    """Normalise to UTF-8.

    A UTF-8 BOM is dropped, UTF-16 is transcoded, and bytes that are not valid
    UTF-8 are read as Latin-1. Offsets are relative to the normalised bytes, and
    the encoding column says which rule applied.
    """
    if raw.startswith(_UTF8_BOM):
        return Decoded(raw[len(_UTF8_BOM):], "utf-8-sig")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return Decoded(raw.decode("utf-16").encode("utf-8"), "utf-16")
    try:
        raw.decode("utf-8")
        return Decoded(raw, "utf-8")
    except UnicodeDecodeError:
        return Decoded(raw.decode("latin-1").encode("utf-8"), "latin-1")


def looks_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def looks_minified(data: bytes, max_average_line: int) -> bool:
    if len(data) < 4096:
        return False
    return len(data) / (data.count(b"\n") + 1) > max_average_line


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse(data: bytes, grammar: str) -> Tree:
    return get_parser(grammar).parse(data)
