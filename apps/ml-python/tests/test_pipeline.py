"""Discovery, skip rules, encodings, exports, determinism, process isolation and the CLI."""

from __future__ import annotations

import hashlib
import json
import os
import shutil

import pyarrow.parquet as pq
import pytest

from helpers import FIXTURES
from spectra_analysis.cli import main
from spectra_analysis.pipeline import AnalysisConfig, analyze_bytes, analyze_path, discover, run
from spectra_analysis.schema import GRAPH_TABLES, TABLES


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    for language in ("javascript", "python", "go"):
        shutil.copytree(FIXTURES / language, repo / language)
    (repo / "node_modules" / "dep").mkdir(parents=True)
    (repo / "node_modules" / "dep" / "index.js").write_text("module.exports = 1;\n")
    (repo / "vendor").mkdir()
    (repo / "vendor" / "lib.php").write_text("<?php echo 1;\n")
    (repo / "notes.md").write_text("# not code\n")
    return repo


def test_discover_skips_vendored_directories_and_non_source(tmp_path):
    repo = make_repo(tmp_path)
    paths = [s.rel_path for s in discover(str(repo))]
    assert paths == sorted(paths)
    assert "javascript/control.js" in paths and "go/control.go" in paths
    assert not any(p.startswith(("node_modules/", "vendor/")) for p in paths)
    assert not any(p.endswith(".md") for p in paths)


def test_language_filter(tmp_path):
    repo = make_repo(tmp_path)
    assert {s.language for s in discover(str(repo), AnalysisConfig(languages=frozenset({"go"})))} == {"go"}


def test_header_is_cpp_only_when_the_repo_has_cpp(tmp_path):
    (tmp_path / "a.h").write_text("int f(void);\n")
    assert discover(str(tmp_path))[0].language == "c"
    (tmp_path / "b.cpp").write_text("int g() { return 1; }\n")
    assert {s.rel_path: s.language for s in discover(str(tmp_path))}["a.h"] == "cpp"


def test_symlink_leaving_the_root_is_ignored(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "inside.py").write_text("y = 2\n")
    try:
        os.symlink(outside, repo / "link.py")
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is not permitted on this machine")
    assert [s.rel_path for s in discover(str(repo))] == ["inside.py"]


def test_skip_rules():
    too_large = analyze_bytes(b"x = 1\n" * 100, "big.py", config=AnalysisConfig(max_file_bytes=50))
    assert (too_large.file["parse_status"], too_large.file["skip_reason"]) == ("skipped", "too_large")
    binary = analyze_bytes(b"\x00\x01\x02binary", "blob.c")
    assert (binary.file["parse_status"], binary.file["skip_reason"]) == ("skipped", "binary")
    minified = analyze_bytes(b"var a=1;" * 2000, "bundle.min.js")
    assert (minified.file["parse_status"], minified.file["skip_reason"]) == ("skipped", "minified")


def test_encodings_are_normalised():
    bom = analyze_bytes(b"\xef\xbb\xbfx = 1\n", "bom.py")
    assert bom.file["encoding"] == "utf-8-sig" and bom.file["parse_status"] == "ok"
    assert bom.ast["start_byte"][bom.ast["type"].index("identifier")] == 0
    latin = analyze_bytes("s = 'caf\xe9'\n".encode("latin-1"), "latin.py")
    assert latin.file["encoding"] == "latin-1" and latin.file["parse_status"] == "ok"


def test_run_writes_every_table_with_its_schema(tmp_path):
    repo = make_repo(tmp_path)
    out = tmp_path / "out"
    manifest = run(str(repo), str(out), AnalysisConfig())
    for name, schema in TABLES.items():
        assert pq.read_table(out / f"{name}.parquet").schema.names == [column for column, _ in schema]
    assert pq.read_table(out / "files.parquet").num_rows == manifest["totals"]["files"]
    assert pq.read_table(out / "functions.parquet").num_rows == manifest["totals"]["functions"]
    assert pq.read_table(out / "cfg_edges.parquet").num_rows == manifest["totals"]["cfg_edges"]
    assert manifest["schema_version"] == "spectra.graph/v1"
    assert manifest["totals"]["invariant_violations"] == 0
    assert set(manifest["grammars"]) == {"c", "c_sharp", "cpp", "go", "java", "javascript", "php", "python", "tsx", "typescript"}
    assert json.loads((out / "manifest.json").read_text(encoding="utf-8"))["run_id"] == manifest["run_id"]


def test_graph_tables_are_byte_identical_across_runs(tmp_path):
    repo = make_repo(tmp_path)
    digests = []
    for attempt in (1, 2):
        out = tmp_path / f"out{attempt}"
        run(str(repo), str(out), AnalysisConfig())
        digests.append({t: hashlib.sha256((out / f"{t}.parquet").read_bytes()).hexdigest() for t in GRAPH_TABLES})
    assert digests[0] == digests[1]


def _graph_only(analyses):
    return [(fa.file, fa.ast, fa.functions, fa.cfg_nodes, fa.cfg_edges, fa.violations) for fa in analyses]


def test_process_pool_matches_in_process(tmp_path):
    repo = make_repo(tmp_path)
    serial = analyze_path(str(repo), AnalysisConfig(jobs=1))
    pooled = analyze_path(str(repo), AnalysisConfig(jobs=2))
    assert _graph_only(serial) == _graph_only(pooled)


def test_timeouts_fail_the_file_and_the_run_still_finishes(tmp_path):
    repo = make_repo(tmp_path)
    expected = len(discover(str(repo)))
    results = analyze_path(str(repo), AnalysisConfig(jobs=2, timeout_s=0.0))
    assert len(results) == expected
    assert {fa.file["parse_status"] for fa in results} <= {"failed", "ok"}
    assert any((fa.file["skip_reason"] or "").startswith("timeout") for fa in results)


def test_cli_cfg_prints_dot(capsys):
    assert main(["cfg", str(FIXTURES / "c" / "control.c"), "--function", "find"]) == 0
    out = capsys.readouterr().out
    assert out.startswith('digraph "find"') and "GOTO" in out


def test_cli_analyze_jsonl(tmp_path, capsys):
    repo = make_repo(tmp_path)
    out = tmp_path / "jsonl"
    assert main(["analyze", str(repo), "--out", str(out), "--format", "jsonl", "--jobs", "1"]) == 0
    rows = (out / "files.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(rows) == len(discover(str(repo)))
    assert json.loads(rows[0])["parse_status"] == "ok"
