#!/usr/bin/env python3
"""Phase 8 licence policy (T-P8-LIC-01…03) + WP-0.2 env gate.

- SPDX License-Expression preferred over classifiers / raw License
- Malformed expressions never allow
- Env scan reuses check_env (installed dist licences + .pth hooks)

Does **not** claim counsel-signed exceptions or release artefact sign-off.
"""
from __future__ import annotations

import argparse
import json
import re
import runpy
import sys
from pathlib import Path

FORBIDDEN = re.compile(r"(?<![A-Za-z0-9-])(AGPL|GPL|SSPL|EUPL)(?:[- ]?\d|\b)", re.IGNORECASE)
PERMISSIVE_HINT = re.compile(
    r"\b(MIT|BSD|Apache|ISC|0BSD|PSF|Python|MPL|Mozilla|Unlicense|CC0)\b",
    re.IGNORECASE,
)
OR_SPLIT = re.compile(r"\s+OR\s+", re.IGNORECASE)
AND_SPLIT = re.compile(r"\s+AND\s+", re.IGNORECASE)


def _balanced(expr: str) -> bool:
    depth = 0
    for ch in expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def evaluate_spdx(expr: str) -> dict:
    """T-P8-LIC-01/02 — decide allow|deny|malformed for an SPDX expression."""
    raw = (expr or "").strip()
    if not raw:
        return {"decision": "malformed", "reason": "empty", "allow": False}
    if not _balanced(raw):
        return {"decision": "malformed", "reason": "unbalanced_parens", "allow": False}
    if re.search(r"[;{}]|WITH\s*$", raw, re.IGNORECASE):
        return {"decision": "malformed", "reason": "unsupported_syntax", "allow": False}

    # Dual-licence with a permissive choice is allow even if a forbidden token appears.
    alternatives = OR_SPLIT.split(raw)
    if len(alternatives) > 1:
        for alt in alternatives:
            alt = alt.strip()
            if not alt or not _balanced(alt):
                return {"decision": "malformed", "reason": "bad_or_clause", "allow": False}
            if FORBIDDEN.search(alt) and not PERMISSIVE_HINT.search(alt):
                # This OR arm is copyleft-only; other arm may still save us.
                continue
            if FORBIDDEN.search(alt) and PERMISSIVE_HINT.search(alt):
                continue
            if not FORBIDDEN.search(alt):
                return {"decision": "allow", "reason": "or_permissive_choice", "allow": True}
        # All OR arms forbidden-only
        if all(FORBIDDEN.search(a) for a in alternatives):
            return {"decision": "deny", "reason": "all_or_arms_copyleft", "allow": False}

    # AND: any forbidden without permissive dual → deny
    parts = AND_SPLIT.split(raw) if " AND " in raw.upper() else [raw]
    for part in parts:
        part = part.strip().strip("()")
        if not part:
            return {"decision": "malformed", "reason": "empty_and_clause", "allow": False}
        if FORBIDDEN.search(part) and not PERMISSIVE_HINT.search(part) and " OR " not in part.upper():
            return {"decision": "deny", "reason": f"copyleft:{part[:64]}", "allow": False}

    if FORBIDDEN.search(raw) and not OR_SPLIT.search(raw):
        return {"decision": "deny", "reason": "copyleft_expression", "allow": False}
    return {"decision": "allow", "reason": "ok", "allow": True}


def decide_fields(
    *,
    license_expression: str | None = None,
    license_raw: str | None = None,
    classifiers: list[str] | None = None,
) -> dict:
    """T-P8-LIC-01 precedence: License-Expression > classifiers > License."""
    if license_expression and license_expression.strip():
        result = evaluate_spdx(license_expression)
        result["source"] = "License-Expression"
        return result
    if classifiers:
        joined = " | ".join(classifiers)
        has_forbidden = any(tag in joined.upper() for tag in ("GPL", "AGPL", "SSPL", "EUPL")) and "LGPL" not in joined.upper()
        has_permissive = any(
            tag in joined for tag in ("MIT", "BSD", "Apache", "ISC", "Mozilla", "Python", "PSF", "Public Domain", "0BSD")
        )
        if has_forbidden and not has_permissive:
            return {"decision": "deny", "reason": "classifier_copyleft", "allow": False, "source": "Classifier"}
        return {"decision": "allow", "reason": "classifier_ok", "allow": True, "source": "Classifier"}
    if license_raw and license_raw.strip():
        first = license_raw.strip().splitlines()[0]
        result = evaluate_spdx(first)
        result["source"] = "License"
        return result
    return {"decision": "malformed", "reason": "no_licence_fields", "allow": False, "source": "none"}


def run_env_gate() -> int:
    target = Path(__file__).with_name("check_env.py")
    try:
        runpy.run_path(str(target), run_name="__main__")
    except SystemExit as exc:
        return int(exc.code or 0)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T-P8-LIC licence policy")
    parser.add_argument("--expr", type=str, help="Evaluate a single SPDX expression")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--env", action="store_true", help="Also run check_env site-packages gate")
    parser.add_argument("--self-test", action="store_true", help="Run LIC-01…03 fixture assertions")
    args = parser.parse_args(argv)

    if args.self_test:
        cases = [
            ("MIT", True, "allow"),
            ("Apache-2.0 OR GPL-3.0", True, "allow"),
            ("GPL-3.0", False, "deny"),
            ("AGPL-3.0", False, "deny"),
            ("((MIT", False, "malformed"),
            ("", False, "malformed"),
        ]
        failures = []
        for expr, allow, decision in cases:
            got = evaluate_spdx(expr)
            if got["allow"] != allow or got["decision"] != decision:
                failures.append({"expr": expr, "expected": (allow, decision), "got": got})
        # Precedence: expression wins over raw GPL
        prec = decide_fields(license_expression="MIT", license_raw="GPL-3.0")
        if not prec["allow"] or prec.get("source") != "License-Expression":
            failures.append({"case": "precedence", "got": prec})
        # Malformed never allow
        mal = evaluate_spdx("GPL-3.0 AND (")
        if mal["allow"] or mal["decision"] != "malformed":
            failures.append({"case": "malformed_and", "got": mal})
        payload = {
            "id": "T-P8-LIC-01…03",
            "pass": len(failures) == 0,
            "failures": failures,
            "note": "Eng SPDX policy stub — counsel exceptions / release artefact sign-off remain diligence-recommended; partnerExitClaim stays false.",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"T-P8-LIC self-test pass={payload['pass']} failures={len(failures)}")
            print(payload["note"])
        return 0 if not failures else 1

    if args.expr is not None:
        result = evaluate_spdx(args.expr)
        result["id"] = "T-P8-LIC-01"
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"{result['decision']} allow={result['allow']} reason={result['reason']}")
        return 0 if result["allow"] else 1

    # Default: env gate (backward compatible with CI calling this module).
    code = run_env_gate() if args.env or True else 0
    if args.json:
        print(
            json.dumps(
                {
                    "id": "T-P8-LIC-env",
                    "exit": code,
                    "note": "Env gate via check_env.py; counsel exceptions remain founder/legal.",
                },
                indent=2,
            )
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
