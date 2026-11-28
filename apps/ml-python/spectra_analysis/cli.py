"""Command line: analyze a tree, print one file's CFGs, or list grammars."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


def _analyze(args) -> int:
    from .pipeline import AnalysisConfig, run

    config = AnalysisConfig(
        languages=frozenset(x.strip() for x in args.languages.split(",")) if args.languages else None,
        max_file_bytes=args.max_file_bytes,
        timeout_s=args.timeout,
        jobs=args.jobs,
        named_only=not args.include_anonymous,
    )
    out = args.out or os.path.join(".tmp", "analysis", datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    manifest = run(args.root, out, config, fmt=args.format)
    print(json.dumps({"out": out, "totals": manifest["totals"], "by_language": manifest["by_language"]}, indent=2))
    return 2 if manifest["totals"]["by_status"].get("failed") else 0


def _sanitizers(args) -> int:
    from .pipeline import AnalysisConfig
    from .sanitizers.ledger import infer, write
    from .sanitizers.score import Settings

    config = AnalysisConfig(
        languages=frozenset(x.strip() for x in args.languages.split(",")) if args.languages else None,
        max_file_bytes=args.max_file_bytes,
    )
    ledger = infer(args.root, Settings.load(args.settings), config)
    if args.out:
        write(ledger, args.out)
        summary = {k: v for k, v in ledger.to_dict().items() if k != "entries"}
        summary["entries"] = len(ledger.entries)
        summary["out"] = args.out
        print(json.dumps(summary))
    else:
        print(json.dumps(ledger.to_dict(), indent=1))
    # A file that could not be read or parsed is reported, never fatal: the ledger is what was seen.
    return 2 if ledger.failures and not ledger.entries and ledger.files == 0 else 0


def _cfg(args) -> int:
    from .export import file_to_dict, function_to_dot
    from .languages import detect_language
    from .pipeline import AnalysisConfig, analyze_bytes

    path = Path(args.file)
    raw = path.read_bytes()
    detected = (args.language, args.grammar or args.language) if args.language else detect_language(path.name)
    if detected is None:
        print(f"cannot tell the language of {path.name}; pass --language", file=sys.stderr)
        return 1
    fa = analyze_bytes(raw, path.name, detected[0], detected[1], AnalysisConfig())
    chosen = [f for f in fa.functions if not args.function or args.function in (f["name"], f["qualified_name"])]
    if not chosen:
        print(f"no function named {args.function!r}", file=sys.stderr)
        return 1
    if args.format == "json":
        doc = file_to_dict(fa)
        doc["functions"] = [f for f in doc["functions"] if f["function_id"] in {c["function_id"] for c in chosen}]
        print(json.dumps(doc, indent=2))
    else:
        print("\n\n".join(function_to_dot(fa, f["function_id"], raw) for f in chosen))
    return 0


def _languages(_args) -> int:
    from .languages import SPECS
    from .parsing import GRAMMARS, core_version, get_language, grammar_version

    print(f"tree-sitter {core_version()}")
    for grammar in sorted(GRAMMARS):
        users = sorted(name for name, spec in SPECS.items() if grammar in spec.grammars)
        print(f"  {grammar:12} {grammar_version(grammar):8} abi {get_language(grammar).abi_version:<3} {', '.join(users)}")
    return 0


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spectra_analysis", description="SPECTRA multi-language AST/CFG pipeline")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="analyze a directory tree into graph tables")
    analyze.add_argument("root")
    analyze.add_argument("--out")
    analyze.add_argument("--languages", help="comma-separated subset, e.g. python,java")
    analyze.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 1))
    analyze.add_argument("--format", choices=("parquet", "jsonl"), default="parquet")
    analyze.add_argument("--max-file-bytes", type=int, default=2_000_000)
    analyze.add_argument("--timeout", type=float, default=30.0, help="per-file wall clock limit in seconds (jobs > 1)")
    analyze.add_argument("--include-anonymous", action="store_true", help="keep anonymous tokens in ast_nodes")
    analyze.set_defaults(handler=_analyze)

    cfg = sub.add_parser("cfg", help="print the CFGs of one file")
    cfg.add_argument("file")
    cfg.add_argument("--function", help="name or qualified name")
    cfg.add_argument("--format", choices=("dot", "json"), default="dot")
    cfg.add_argument("--language")
    cfg.add_argument("--grammar")
    cfg.set_defaults(handler=_cfg)

    languages = sub.add_parser("languages", help="list grammars and versions")
    languages.set_defaults(handler=_languages)

    sanitizers = sub.add_parser("sanitizers", help="infer which of a project's own functions are sanitizers (01 CLEANSE-INFER)")
    sanitizers.add_argument("root")
    sanitizers.add_argument("--out", help="the ledger JSON to write; stdout when omitted")
    sanitizers.add_argument("--settings", help="data/algorithms/cleanse-infer.yaml by default")
    sanitizers.add_argument("--languages", help="comma-separated subset, e.g. python,java")
    sanitizers.add_argument("--max-file-bytes", type=int, default=2_000_000)
    sanitizers.set_defaults(handler=_sanitizers)

    args = parser.parse_args(argv)
    return args.handler(args)
