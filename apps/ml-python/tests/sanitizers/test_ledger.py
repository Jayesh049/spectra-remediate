"""T-A2-CLN-01 to 03 (Python side): the ledger says what the code says, the same every time.

The fixtures under tests/sanitizers/fixtures hold, per language, functions that are sanitizers and
functions that look like them but are not: a branch that returns the input raw, a ternary arm, a
trim-and-lowercase, SQL built from the input. The ledger must take the first set and refuse the second.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from spectra_analysis.sanitizers import infer, infer_bytes
from spectra_analysis.sanitizers.model import CLASSES
from spectra_analysis.sanitizers.score import Settings

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ALL = set(CLASSES)

# name -> the classes the ledger must infer, exactly
EXPECTED = {
    "escapeHtml": {"xss"}, "esc": {"xss"}, "assertId": ALL, "requireSlug": ALL, "safeName": {"path"}, "quoteSql": {"sqli"}, "sortDir": ALL,
    "escape_html": {"xss"}, "assert_id": ALL, "quote_arg": {"cmdi"}, "base": {"path"}, "check": ALL,
    "html": {"xss"}, "digits": ALL,
    "Base": {"path"}, "Digits": ALL,
    "esc_out": {"xss"}, "id_or_die": ALL, "shell_arg": {"cmdi"},
    "Html": {"xss"}, "FileName": {"path"},
}
# never in the ledger: a raw return on some path, or nothing made safe
LEAKY_OR_NOTHING = {"cleanName", "maybe", "lower", "whereClause", "clean", "lowered", "leaky", "tail", "Leaky", "Clean.Leaky"}
# A bare numeric coercion (parseInt and a NaN check, int.TryParse and a throw) scores 0.65: on the
# corpora (22 October 2026) every such wrapper in a project was proposed for every class, so a
# coercion alone needs a name, a guard on a raw return or consistent use before sinks to reach 0.8.
COERCION_ALONE = {"id", "Id"}


@pytest.fixture(scope="module")
def ledger():
    return infer(str(FIXTURES), Settings.load())


def test_every_sanitizer_in_the_fixtures_is_inferred_for_its_classes_and_no_other(ledger):
    by_name = {e.name: e for e in ledger.entries}
    for name, classes in EXPECTED.items():
        assert name in by_name, f"{name} is not in the ledger"
        assert set(by_name[name].classes) == classes, f"{name}: inferred {sorted(by_name[name].classes)}, expected {sorted(classes)}"


def test_a_numeric_coercion_alone_stays_under_the_threshold(ledger):
    by_name = {e.name: e for e in ledger.entries}
    for name in COERCION_ALONE:
        assert name not in by_name, f"{name} is a bare coercion wrapper; it needs a name, a guard or consistent use"


def test_T_A2_CLN_01_a_function_with_a_raw_return_path_never_enters_the_ledger(ledger):
    names = {e.name for e in ledger.entries}
    assert not (names & LEAKY_OR_NOTHING), sorted(names & LEAKY_OR_NOTHING)
    assert ledger.leaky >= 7, "the leaky fixtures were seen and refused"


def test_T_A2_CLN_02_an_html_escaper_cleanses_html_only(ledger):
    escaper = next(e for e in ledger.entries if e.name == "escapeHtml")
    assert set(escaper.classes) == {"xss"}
    assert "sqli" not in escaper.classes and "cmdi" not in escaper.classes


def test_T_A2_CLN_03_the_same_project_twice_gives_the_same_ledger(ledger):
    again = infer(str(FIXTURES), Settings.load())
    strip = lambda d: {k: v for k, v in d.items() if k != "elapsedMs"}  # noqa: E731
    assert strip(again.to_dict()) == strip(ledger.to_dict())


def test_T_A2_CLN_03_the_hash_survives_a_rename_a_move_and_reindentation():
    source = (FIXTURES / "js" / "sanitizers.js").read_bytes()
    first = infer_bytes({"src/sanitizers.js": source})
    hash_of = {e.name: e.fn_hash for e in first.entries}
    renamed = source.replace(b"function escapeHtml(s)", b"function encodeForPage(value)").replace(b"he.encode(String(s))", b"he.encode(String(value))")
    moved = infer_bytes({"lib/deep/down/renamed.js": renamed.replace(b"\n  ", b"\n        ")})
    hashes = {e.name: e.fn_hash for e in moved.entries}
    assert "encodeForPage" in hashes
    assert hashes["encodeForPage"] == hash_of["escapeHtml"]
    assert hashes["assertId"] == hash_of["assertId"], "untouched functions keep their hash too"
    changed = infer_bytes({"src/sanitizers.js": source.replace(b"he.encode(String(s))", b"he.encode(String(s)).trim()")})
    assert {e.name: e.fn_hash for e in changed.entries}["escapeHtml"] != hash_of["escapeHtml"], "a changed body is a different function"


def test_a_project_the_sidecar_cannot_parse_gives_an_empty_ledger_not_an_error():
    led = infer_bytes({"app.rb": b"def esc(s)\n  CGI.escapeHTML(s)\nend\n", "notes.txt": b"nothing"})
    assert led.entries == [] and led.files == 0 and led.failures == []


def test_the_cli_writes_the_ledger_as_json(tmp_path):
    out = tmp_path / "ledger.json"
    run = subprocess.run([sys.executable, "-m", "spectra_analysis", "sanitizers", str(FIXTURES), "--out", str(out)], capture_output=True, text=True, cwd=str(Path(__file__).resolve().parents[2]))
    assert run.returncode == 0, run.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["format"] == 1 and data["entries"] and data["settingsVersion"]
    names = {e["name"] for e in data["entries"]}
    assert "escapeHtml" in names and "cleanName" not in names
    summary = json.loads(run.stdout)
    assert summary["entries"] == len(data["entries"])
