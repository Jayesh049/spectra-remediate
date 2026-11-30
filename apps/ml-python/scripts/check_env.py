"""CI supply-chain and licence gate for the Python environment (WP-0.2).

Checks two things:
1. No unexpected or executable `.pth` hooks sit in `site-packages` (preventing LiteLLM/TeamPCP-style
   startup execution).
2. Every installed distribution carries a non-copyleft or permissive licence (no GPL/AGPL/SSPL/EUPL
   unless explicitly dual-licensed with a permissive choice).
"""
from __future__ import annotations

import importlib.metadata as metadata
import os
import re
import site
import sys
from pathlib import Path

ALLOWED_PTH_NAMES = {"distutils-precedence.pth", "easy-install.pth", "editable.pth", "_virtualenv.pth"}
FORBIDDEN_SPDX = re.compile(r"(?<![A-Za-z0-9-])(AGPL|GPL|SSPL|EUPL)(?:[- ]?\d|\b)", re.IGNORECASE)
PERMISSIVE_OR = re.compile(r"\bOR\b", re.IGNORECASE)


def check_pth_files() -> list[str]:
    problems: list[str] = []
    seen_dirs: set[Path] = set()
    for raw in [*site.getsitepackages(), site.getusersitepackages()]:
        if not raw:
            continue
        p = Path(raw)
        if not p.is_dir() or p in seen_dirs:
            continue
        seen_dirs.add(p)
        for entry in sorted(p.glob("*.pth")):
            text = entry.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith(("import ", "import\t")) or ";" in stripped or "exec(" in stripped:
                    if entry.name not in ALLOWED_PTH_NAMES:
                        problems.append(f"executable .pth hook in {entry}:{lineno}: {stripped[:120]}")
            if entry.name not in ALLOWED_PTH_NAMES and not entry.name.startswith("spectra"):
                problems.append(f"unexpected .pth file in site-packages: {entry}")
    return problems


def _is_copyleft_only(dist: metadata.Distribution) -> str | None:
    expr = (dist.metadata.get("License-Expression") or "").strip()
    if expr:
        if FORBIDDEN_SPDX.search(expr) and not PERMISSIVE_OR.search(expr):
            return f"License-Expression={expr}"
        return None
    classifiers = [c for c in (dist.metadata.get_all("Classifier") or []) if c.startswith("License ::")]
    if classifiers:
        joined = " | ".join(classifiers)
        has_forbidden = any(tag in joined.upper() for tag in ("GPL", "AGPL", "SSPL", "EUPL")) and "LGPL" not in joined.upper()
        has_permissive = any(tag in joined for tag in ("MIT", "BSD", "Apache", "ISC", "Mozilla", "Python", "PSF", "Public Domain", "0BSD"))
        if has_forbidden and not has_permissive:
            return f"Classifiers={joined}"
        return None
    raw_lic = (dist.metadata.get("License") or "").strip()
    first_line = raw_lic.splitlines()[0] if raw_lic else ""
    if first_line and FORBIDDEN_SPDX.search(first_line) and not PERMISSIVE_OR.search(first_line):
        return f"License={first_line[:80]}"
    return None


def check_licences() -> tuple[int, list[str]]:
    problems: list[str] = []
    count = 0
    for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
        count += 1
        reason = _is_copyleft_only(dist)
        if reason:
            problems.append(f"{dist.metadata.get('Name')} ({dist.version}): forbidden copyleft ({reason})")
    return count, problems


def main() -> int:
    pth_problems = check_pth_files()
    count, lic_problems = check_licences()
    problems = [*pth_problems, *lic_problems]
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    print(f"Python environment OK: {count} packages checked, 0 suspicious .pth hooks, 0 copyleft violations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
