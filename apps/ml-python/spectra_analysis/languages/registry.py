"""Which language and grammar a file uses, and the spec and hooks for each language."""

from __future__ import annotations

import os
from functools import lru_cache

from .c_cpp import C, CPP
from .csharp import CSHARP
from .go import GO
from .java import JAVA
from .javascript import JAVASCRIPT, TYPESCRIPT
from .php import PHP
from .python import PYTHON
from .spec import Hooks, LanguageSpec

SPECS: dict = {spec.name: spec for spec in (JAVASCRIPT, TYPESCRIPT, PYTHON, JAVA, CSHARP, C, CPP, GO, PHP)}

_EXTENSION_MAP = {
    ".js": ("javascript", "javascript"),
    ".mjs": ("javascript", "javascript"),
    ".cjs": ("javascript", "javascript"),
    ".jsx": ("javascript", "javascript"),
    ".ts": ("typescript", "typescript"),
    ".mts": ("typescript", "typescript"),
    ".cts": ("typescript", "typescript"),
    ".tsx": ("typescript", "tsx"),
    ".py": ("python", "python"),
    ".pyw": ("python", "python"),
    ".java": ("java", "java"),
    ".cs": ("csharp", "c_sharp"),
    ".c": ("c", "c"),
    ".go": ("go", "go"),
    ".php": ("php", "php"),
    ".phtml": ("php", "php"),
}
CPP_EXTENSIONS = frozenset({".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp"})
for _ext in CPP_EXTENSIONS:
    _EXTENSION_MAP[_ext] = ("cpp", "cpp")

SOURCE_EXTENSIONS = frozenset(_EXTENSION_MAP) | {".h"}


def detect_language(path: str, header_as_cpp: bool = False) -> tuple | None:
    """(language, grammar) for a path, or None.

    `.h` is ambiguous: it is read as C++ when the repository also holds C++ sources,
    otherwise as C.
    """
    ext = os.path.splitext(path)[1].lower()
    if ext == ".h":
        return ("cpp", "cpp") if header_as_cpp else ("c", "c")
    return _EXTENSION_MAP.get(ext)


def get_spec(language: str) -> LanguageSpec:
    try:
        return SPECS[language]
    except KeyError:
        raise ValueError(f"unknown language: {language}") from None


@lru_cache(maxsize=None)
def hooks_for(language: str) -> Hooks:
    return get_spec(language).make_hooks()
