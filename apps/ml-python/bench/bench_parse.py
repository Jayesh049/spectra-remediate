"""Benchmark and fidelity report for the multi-language parser + AST/CFG pipeline.

    python bench/bench_parse.py                    # samples/ only
    python bench/bench_parse.py --fetch            # also download the pinned corpus into .tmp/corpus
    python bench/bench_parse.py --update-baseline  # record this machine's throughput as the baseline

Reports, per the Phase 1 plan: the golden CFG pass matrix, structural invariant
violations, parser fidelity against CPython `ast` (Python) and the TypeScript
compiler (JS/TS), robustness (status rates, error-node ratio, truncation fuzz),
performance (files/s, LOC/s, p50/p95 latency, peak RSS, single core and N jobs)
and determinism.
"""

from __future__ import annotations

import argparse
import ast as pyast
import hashlib
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE.parent
REPO = APP.parents[1]
for extra in (APP, APP / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from spectra_analysis import SCHEMA_VERSION, __version__  # noqa: E402
from spectra_analysis.pipeline import AnalysisConfig, analyze_bytes, analyze_file, discover, iter_analyses, run  # noqa: E402
from spectra_analysis.schema import GRAPH_TABLES  # noqa: E402

CORPUS_DIR = REPO / ".tmp" / "corpus"
REPORT_PATH = REPO / ".tmp" / "bench" / "report.json"
BASELINE_PATH = HERE / "baseline.json"

ACCEPTANCE = {
    "golden_pass_rate": 1.0,
    "invariant_violations": 0,
    "python_fidelity": 0.99,
    "js_ts_fidelity": 0.98,
    "hard_failures": 0,
    "regression_tolerance": 0.20,
}


# ---- corpus --------------------------------------------------------------------------------

def load_corpus(path: Path) -> list:
    with open(path, "rb") as handle:
        return tomllib.load(handle)["repo"]


def fetch_corpus(entries: list, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        target = dest / entry["name"]
        marker = target / ".spectra-corpus"
        if marker.exists() and marker.read_text().strip() == entry["commit"]:
            continue
        shutil.rmtree(target, ignore_errors=True)
        url = f"https://codeload.github.com/{entry['repo']}/tar.gz/{entry['commit']}"
        print(f"  fetching {entry['repo']}@{entry['commit'][:10]}", flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "src.tar.gz"
            with urllib.request.urlopen(url, timeout=120) as response, open(archive, "wb") as handle:
                shutil.copyfileobj(response, handle)
            with tarfile.open(archive) as tar:
                tar.extractall(tmp, filter="data")
            top = next(p for p in Path(tmp).iterdir() if p.is_dir())
            shutil.move(str(top), str(target))
        marker.write_text(entry["commit"])


def corpus_roots(entries: list, include_samples: bool) -> list:
    roots = []
    if include_samples:
        roots.append(("samples", REPO / "samples"))
    for entry in entries:
        root = CORPUS_DIR / entry["name"]
        if (root / ".spectra-corpus").exists():
            roots.append((entry["name"], root / entry.get("subdir", "")))
    return roots


# ---- golden matrix -------------------------------------------------------------------------

def golden_matrix() -> dict:
    from helpers import GOLDEN, FIXTURES, function_by_name, graph_of  # tests/helpers.py

    matrix = {}
    for golden in sorted(GOLDEN.glob("*.json")):
        language = golden.stem
        row = matrix.setdefault(language, {"passed": 0, "total": 0, "failures": []})
        for fixture, functions in json.loads(golden.read_text(encoding="utf-8")).items():
            fa = analyze_bytes((FIXTURES / language / fixture).read_bytes(), fixture)
            for qualified, expected in functions.items():
                row["total"] += 1
                try:
                    graph = graph_of(fa, function_by_name(fa, qualified))
                    ok = sorted(graph.edges) == sorted(tuple(e) for e in expected["edges"]) and graph.unreachable == set(
                        expected.get("unreachable", [])
                    )
                except AssertionError:
                    ok = False
                if ok:
                    row["passed"] += 1
                else:
                    row["failures"].append(f"{fixture}::{qualified}")
    return matrix


# ---- per-language serial run in a fresh process (isolates peak RSS) ------------------------

def _peak_rss_mb() -> float | None:
    try:
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024
    except ImportError:
        pass
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        try:
            counters = Counters()
            counters.cb = ctypes.sizeof(Counters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.GetCurrentProcess.argtypes = []
            # Without argtypes ctypes passes the 64-bit process handle as a C int and overflows.
            psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            if not psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
                return None
            return counters.PeakWorkingSetSize / (1024 * 1024)
        except (OSError, AttributeError, ctypes.ArgumentError):
            return None  # a missing metric must never abort the report
    return None


def _serial_language_run(files: list) -> dict:
    config = AnalysisConfig()
    latencies, statuses, violations, failures = [], Counter(), [], []
    loc = functions = ast_nodes = error_nodes = cfg_nodes = 0
    started = time.perf_counter()
    for src in files:
        fa = analyze_file(src, config)
        statuses[fa.file["parse_status"]] += 1
        if fa.file["parse_status"] == "failed":
            failures.append({"path": src.rel_path, "reason": fa.file["skip_reason"]})
        if fa.file["parse_status"] in ("ok", "partial"):
            latencies.append(fa.timings["parse_ms"] + fa.timings["cfg_ms"])
            loc += fa.file["loc"]
        functions += len(fa.functions)
        ast_nodes += fa.file["ast_nodes"]
        error_nodes += fa.file["error_nodes"]
        cfg_nodes += len(fa.cfg_nodes["cfg_node_id"])
        violations.extend({"path": src.rel_path, **v} for v in fa.violations)
    wall = time.perf_counter() - started
    return {
        "files": len(files),
        "status": dict(statuses),
        "loc": loc,
        "functions": functions,
        "ast_nodes": ast_nodes,
        "cfg_nodes": cfg_nodes,
        "error_node_ratio": (error_nodes / ast_nodes) if ast_nodes else 0.0,
        "wall_s": wall,
        "files_per_s": len(files) / wall if wall else None,
        "loc_per_s": loc / wall if wall else None,
        "p50_ms": statistics.median(latencies) if latencies else None,
        "p95_ms": statistics.quantiles(latencies, n=20)[18] if len(latencies) >= 20 else (max(latencies) if latencies else None),
        "peak_rss_mb": _peak_rss_mb(),
        "violations": violations[:20],
        "violation_count": len(violations),
        "failures": failures[:20],
    }


def per_language_runs(by_language: dict) -> dict:
    results = {}
    for language, files in sorted(by_language.items()):
        with ProcessPoolExecutor(max_workers=1) as pool:
            results[language] = pool.submit(_serial_language_run, files).result()
        stats = results[language]
        print(f"  {language:11} {stats['files']:5} files  {stats['loc']:8} LOC  {stats['loc_per_s'] or 0:9.0f} LOC/s", flush=True)
    return results


# ---- fidelity ------------------------------------------------------------------------------

def python_fidelity(files: list) -> dict | None:
    if not files:
        return None
    ours_total = ref_total = matched = end_equal = unparseable = 0
    discrepancies = []
    for src in files:
        raw = Path(src.abs_path).read_bytes()
        try:
            tree = pyast.parse(raw, filename=src.rel_path)
        except (SyntaxError, ValueError):
            unparseable += 1
            continue
        reference, reference_ends = Counter(), defaultdict(list)
        for node in pyast.walk(tree):
            if isinstance(node, (pyast.FunctionDef, pyast.AsyncFunctionDef, pyast.Lambda)):
                key = (node.lineno, "lambda" if isinstance(node, pyast.Lambda) else "def")
                reference[key] += 1
                reference_ends[key].append(node.end_lineno)
        fa = analyze_bytes(raw, src.rel_path, src.language, src.grammar)
        ours, our_ends = Counter(), defaultdict(list)
        for fn in fa.functions:
            if fn["unit_kind"] == "module":
                continue
            key = (fn["start_line"], "lambda" if fn["unit_kind"] == "lambda" else "def")
            ours[key] += 1
            our_ends[key].append(fn["end_line"])
        common = ours & reference
        matched += sum(common.values())
        ours_total += sum(ours.values())
        ref_total += sum(reference.values())
        for key, count in common.items():
            pairs = zip(sorted(our_ends[key])[:count], sorted(reference_ends[key])[:count])
            end_equal += sum(1 for a, b in pairs if a == b)
        if ours != reference and len(discrepancies) < 20:
            discrepancies.append(
                {
                    "file": src.rel_path,
                    "only_ours": sorted((ours - reference).elements())[:5],
                    "only_reference": sorted((reference - ours).elements())[:5],
                }
            )
    return _fidelity_summary(len(files) - unparseable, unparseable, ref_total, ours_total, matched, discrepancies, end_equal)


def js_fidelity(files: list) -> dict | None:
    if not files:
        return None
    if shutil.which("node") is None:
        return {"error": "node is not on PATH"}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
        json.dump([src.abs_path for src in files], handle)
        listing = handle.name
    try:
        proc = subprocess.run(
            ["node", str(HERE / "ts_functions.mjs"), listing], capture_output=True, text=True, encoding="utf-8", timeout=900
        )
    finally:
        os.unlink(listing)
    if proc.returncode != 0:
        return {"error": proc.stderr[-2000:]}
    reference = json.loads(proc.stdout)
    ours_total = ref_total = matched = missing_reference = 0
    discrepancies = []
    for src in files:
        spans = reference.get(src.abs_path)
        if spans is None:
            missing_reference += 1
            continue
        fa = analyze_bytes(Path(src.abs_path).read_bytes(), src.rel_path, src.language, src.grammar)
        ours = Counter((fn["start_line"], fn["end_line"]) for fn in fa.functions if fn["unit_kind"] != "module")
        ours_total += sum(ours.values())
        ref_total += len(spans)
        remaining = Counter(ours)
        unmatched = []
        for start, start_after_decorators, end in spans:
            for key in ((start, end), (start_after_decorators, end)):
                if remaining[key] > 0:
                    remaining[key] -= 1
                    matched += 1
                    break
            else:
                unmatched.append((start, end))
        leftovers = sorted(remaining.elements())
        if (unmatched or leftovers) and len(discrepancies) < 20:
            discrepancies.append({"file": src.rel_path, "only_ours": leftovers[:5], "only_reference": unmatched[:5]})
    return _fidelity_summary(len(files) - missing_reference, missing_reference, ref_total, ours_total, matched, discrepancies)


def _fidelity_summary(files, skipped, ref_total, ours_total, matched, discrepancies, end_equal=None) -> dict:
    precision = matched / ours_total if ours_total else 1.0
    recall = matched / ref_total if ref_total else 1.0
    summary = {
        "files": files,
        "skipped": skipped,
        "reference_functions": ref_total,
        "our_functions": ours_total,
        "matched": matched,
        "precision": round(precision, 5),
        "recall": round(recall, 5),
        "agreement": round(min(precision, recall), 5),
        "discrepancies": discrepancies,
    }
    if end_equal is not None:
        summary["end_line_agreement"] = round(end_equal / matched, 5) if matched else 1.0
    return summary


# ---- robustness, parallelism, determinism ---------------------------------------------------

def truncation_fuzz(by_language: dict, per_language: int = 30, cuts: int = 5) -> dict:
    rng = random.Random(20260914)
    runs = internal_errors = violations = 0
    for files in by_language.values():
        for src in files[:per_language]:
            data = Path(src.abs_path).read_bytes()
            if len(data) < 2 or len(data) > 500_000:
                continue
            for cut in sorted({rng.randrange(1, len(data)) for _ in range(cuts)}):
                fa = analyze_bytes(data[:cut], src.rel_path, src.language, src.grammar)
                runs += 1
                internal_errors += (fa.file["skip_reason"] or "").startswith("internal_error")
                violations += len(fa.violations)
    return {"runs": runs, "internal_errors": internal_errors, "violations": violations}


def parallel_throughput(files: list, jobs: int) -> dict:
    config = AnalysisConfig(jobs=jobs)
    started = time.perf_counter()
    loc = count = 0
    for fa in iter_analyses(files, config):
        count += 1
        loc += fa.file["loc"]
    wall = time.perf_counter() - started
    return {"jobs": jobs, "files": count, "loc": loc, "wall_s": round(wall, 3), "files_per_s": count / wall, "loc_per_s": loc / wall}


def determinism(root: Path) -> dict:
    digests = []
    with tempfile.TemporaryDirectory() as tmp:
        for attempt in (1, 2):
            out = Path(tmp) / f"run{attempt}"
            run(str(root), str(out), AnalysisConfig())
            digests.append({t: hashlib.sha256((out / f"{t}.parquet").read_bytes()).hexdigest() for t in GRAPH_TABLES})
    return {"root": str(root), "identical": digests[0] == digests[1]}


# ---- report --------------------------------------------------------------------------------

def compare_baseline(languages: dict, baseline: dict) -> list:
    regressions = []
    for language, stats in languages.items():
        before = baseline.get("loc_per_s", {}).get(language)
        now = stats.get("loc_per_s")
        if before and now and now < before * (1 - ACCEPTANCE["regression_tolerance"]):
            regressions.append({"language": language, "baseline_loc_per_s": before, "loc_per_s": round(now)})
    return regressions


def verdicts(report: dict) -> dict:
    golden = report["golden"]
    passed = sum(r["passed"] for r in golden.values())
    total = sum(r["total"] for r in golden.values())
    python = report["fidelity"].get("python") or {}
    js = report["fidelity"].get("javascript_typescript") or {}
    failures = sum(s["status"].get("failed", 0) for s in report["languages"].values())
    return {
        "golden_pass_rate": {"value": passed / total, "ok": passed == total},
        "invariant_violations": {"value": sum(s["violation_count"] for s in report["languages"].values()), "ok": None},
        "python_fidelity": {"value": python.get("agreement"), "ok": python.get("agreement", 0) >= ACCEPTANCE["python_fidelity"] if python else None},
        "js_ts_fidelity": {"value": js.get("agreement"), "ok": js.get("agreement", 0) >= ACCEPTANCE["js_ts_fidelity"] if js and "error" not in js else None},
        "hard_failures": {"value": failures + report["fuzz"]["internal_errors"], "ok": failures + report["fuzz"]["internal_errors"] == 0},
        "determinism": {"value": all(d["identical"] for d in report["determinism"]), "ok": all(d["identical"] for d in report["determinism"])},
        "regressions": {"value": report["regressions"], "ok": not report["regressions"]},
    }


def print_summary(report: dict) -> None:
    print("\nGolden CFG matrix")
    for language, row in report["golden"].items():
        print(f"  {language:11} {row['passed']:3}/{row['total']:<3} {'FAIL ' + ', '.join(row['failures']) if row['failures'] else ''}")
    print("\nPer language (single core, fresh process)")
    print(f"  {'language':11} {'files':>6} {'LOC':>8} {'ok':>5} {'part':>5} {'fail':>5} {'skip':>5} {'err%':>6} {'LOC/s':>9} {'p50ms':>7} {'p95ms':>7} {'RSS MB':>7} {'viol':>5}")
    for language, s in report["languages"].items():
        st = s["status"]
        print(
            f"  {language:11} {s['files']:6} {s['loc']:8} {st.get('ok', 0):5} {st.get('partial', 0):5} {st.get('failed', 0):5} {st.get('skipped', 0):5}"
            f" {100 * s['error_node_ratio']:6.2f} {s['loc_per_s'] or 0:9.0f} {s['p50_ms'] or 0:7.2f} {s['p95_ms'] or 0:7.2f}"
            f" {s['peak_rss_mb'] or 0:7.0f} {s['violation_count']:5}"
        )
    print("\nFidelity")
    for name, f in report["fidelity"].items():
        if not f:
            continue
        if "error" in f:
            print(f"  {name}: error {f['error'][:200]}")
            continue
        extra = f"  end-line agreement {f['end_line_agreement']:.4f}" if "end_line_agreement" in f else ""
        print(f"  {name:22} ref {f['reference_functions']:6}  ours {f['our_functions']:6}  precision {f['precision']:.4f}  recall {f['recall']:.4f}{extra}")
    print(f"\nParallel: {json.dumps(report['parallel'])}")
    print(f"Fuzz: {json.dumps(report['fuzz'])}")
    print(f"Determinism: {json.dumps(report['determinism'])}")
    print("\nAcceptance")
    for name, verdict in report["verdicts"].items():
        mark = {True: "PASS", False: "FAIL", None: "n/a "}[verdict["ok"]]
        print(f"  {mark}  {name}: {verdict['value']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", default=str(HERE / "corpus.toml"))
    parser.add_argument("--fetch", action="store_true", help="download the pinned corpus first")
    parser.add_argument("--no-samples", action="store_true")
    parser.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 1))
    parser.add_argument("--out", default=str(REPORT_PATH))
    parser.add_argument("--update-baseline", action="store_true")
    args = parser.parse_args()

    entries = load_corpus(Path(args.corpus))
    if args.fetch:
        print("Fetching corpus")
        fetch_corpus(entries, CORPUS_DIR)
    roots = corpus_roots(entries, include_samples=not args.no_samples)

    by_language: dict = defaultdict(list)
    for name, root in roots:
        for src in discover(str(root)):
            by_language[src.language].append(src)
    all_files = [src for files in by_language.values() for src in files]
    print(f"Corpus: {', '.join(name for name, _ in roots)}  ({len(all_files)} files)")

    report = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "roots": {name: str(root) for name, root in roots},
        "golden": golden_matrix(),
    }
    print("Serial runs")
    report["languages"] = per_language_runs(by_language)
    print("Fidelity")
    report["fidelity"] = {
        "python": python_fidelity(by_language.get("python", [])),
        "javascript_typescript": js_fidelity(by_language.get("javascript", []) + by_language.get("typescript", [])),
    }
    print("Fuzz, parallel, determinism")
    report["fuzz"] = truncation_fuzz(by_language)
    report["parallel"] = parallel_throughput(all_files, args.jobs) if all_files else None
    report["determinism"] = [determinism(root) for _, root in roots[:2]]

    baseline = json.loads(BASELINE_PATH.read_text()) if BASELINE_PATH.exists() else {}
    report["regressions"] = compare_baseline(report["languages"], baseline)
    report["verdicts"] = verdicts(report)
    report["verdicts"]["invariant_violations"]["ok"] = report["verdicts"]["invariant_violations"]["value"] == 0

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    if args.update_baseline:
        BASELINE_PATH.write_text(
            json.dumps(
                {
                    "recorded_with": {"python": report["python"], "cpu_count": report["cpu_count"], "roots": list(report["roots"])},
                    "loc_per_s": {k: round(v["loc_per_s"]) for k, v in report["languages"].items() if v["loc_per_s"]},
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    print_summary(report)
    print(f"\nReport: {args.out}")
    return 0 if all(v["ok"] is not False for v in report["verdicts"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
