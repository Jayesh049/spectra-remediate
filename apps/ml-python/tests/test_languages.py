"""Grammars load, every spec names only real node types, and file detection is right."""

from __future__ import annotations

import importlib.metadata
import re

import pytest
import tree_sitter

from helpers import TESTS
from spectra_analysis.languages import SPECS, detect_language
from spectra_analysis.parsing import GRAMMARS, get_language


@pytest.mark.parametrize("grammar", sorted(GRAMMARS))
def test_grammar_loads_under_pinned_core(grammar):
    language = get_language(grammar)
    assert tree_sitter.MIN_COMPATIBLE_LANGUAGE_VERSION <= language.abi_version <= tree_sitter.LANGUAGE_VERSION
    assert language.node_kind_count > 100


@pytest.mark.parametrize("name", sorted(SPECS))
def test_spec_node_types_exist_in_grammar(name):
    spec = SPECS[name]
    for grammar in spec.grammars:
        language = get_language(grammar)
        missing = sorted(t for t in spec.referenced_types() if language.id_for_node_kind(t, True) is None)
        missing += sorted(t for t in spec.anonymous_tokens if language.id_for_node_kind(t, False) is None)
        assert not missing, f"{name}/{grammar} names node types the grammar does not have: {missing}"


def test_every_language_family_is_covered():
    assert set(SPECS) == {"javascript", "typescript", "python", "java", "csharp", "c", "cpp", "go", "php"}


def test_installed_grammars_match_requirement_pins():
    requirements = (TESTS.parent / "requirements.txt").read_text(encoding="utf-8")
    pins = dict(re.findall(r"^(tree-sitter[\w-]*)==([\w.]+)\s*$", requirements, flags=re.M))
    assert len(pins) == 10
    for dist, version in pins.items():
        assert importlib.metadata.version(dist) == version, dist


@pytest.mark.parametrize(
    "path,has_cpp,expected",
    [
        ("src/app.js", False, ("javascript", "javascript")),
        ("src/App.jsx", False, ("javascript", "javascript")),
        ("lib/index.mjs", False, ("javascript", "javascript")),
        ("src/app.ts", False, ("typescript", "typescript")),
        ("src/View.tsx", False, ("typescript", "tsx")),
        ("pkg/mod.py", False, ("python", "python")),
        ("Main.java", False, ("java", "java")),
        ("Program.cs", False, ("csharp", "c_sharp")),
        ("core.c", False, ("c", "c")),
        ("core.h", False, ("c", "c")),
        ("core.h", True, ("cpp", "cpp")),
        ("engine.cpp", False, ("cpp", "cpp")),
        ("engine.hpp", False, ("cpp", "cpp")),
        ("main.go", False, ("go", "go")),
        ("index.php", False, ("php", "php")),
        ("README.md", False, None),
        ("styles.css", False, None),
    ],
)
def test_detect_language(path, has_cpp, expected):
    assert detect_language(path, header_as_cpp=has_cpp) == expected
