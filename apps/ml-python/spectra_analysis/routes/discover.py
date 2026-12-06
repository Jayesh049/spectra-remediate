"""Heuristic route discovery across Flask, FastAPI, Express, NestJS, and Django sources.

Returns a list of `{method, path, framework, file, line}` dicts. Accuracy target for later waves
is >= 90%; this cut covers common decorator / method-call / urlpattern shapes.
"""
from __future__ import annotations

import re
from typing import Any

_FLASK = re.compile(
    r"""@(?:app|bp|blueprint)\.route\(\s*['"]([^'"]+)['"](?:.*methods\s*=\s*\[([^\]]+)\])?""",
    re.IGNORECASE,
)
_FASTAPI = re.compile(
    r"""@(?:app|router)\.(get|post|put|patch|delete|options|head)\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_EXPRESS = re.compile(
    r"""(?:app|router)\.(get|post|put|patch|delete|options|head|all)\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_NEST_CONTROLLER = re.compile(r"""@Controller\(\s*['"`]([^'"`]*)['"`]\s*\)""")
_NEST_METHOD = re.compile(
    r"""@(Get|Post|Put|Patch|Delete|Options|Head|All)\(\s*['"`]?([^'"`)]*)['"`]?\s*\)""",
    re.IGNORECASE,
)
_DJANGO_PATH = re.compile(r"""\b(?:path|re_path|url)\(\s*r?['"]([^'"]+)['"]""")


def discover_routes(files: dict[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path, content in sorted(files.items()):
        lines = content.splitlines()
        nest_prefix = ""
        for i, line in enumerate(lines, start=1):
            ctrl = _NEST_CONTROLLER.search(line)
            if ctrl:
                raw = ctrl.group(1)
                nest_prefix = raw if raw.startswith("/") else f"/{raw}"

            for m in _NEST_METHOD.finditer(line):
                seg = (m.group(2) or "").strip()
                path_part = ""
                if seg:
                    path_part = seg if seg.startswith("/") else f"/{seg}"
                full = f"{nest_prefix.rstrip('/')}{path_part}" or "/"
                full = re.sub(r"/{2,}", "/", full)
                out.append(
                    {
                        "method": m.group(1).upper(),
                        "path": full,
                        "framework": "nestjs",
                        "file": path,
                        "line": i,
                    }
                )

            for m in _FLASK.finditer(line):
                methods = ["GET"]
                if m.group(2):
                    methods = [x.strip(" '\"") for x in m.group(2).split(",") if x.strip(" '\"")]
                for method in methods:
                    out.append(
                        {
                            "method": method.upper(),
                            "path": m.group(1),
                            "framework": "flask",
                            "file": path,
                            "line": i,
                        }
                    )
            for m in _FASTAPI.finditer(line):
                out.append(
                    {
                        "method": m.group(1).upper(),
                        "path": m.group(2),
                        "framework": "fastapi",
                        "file": path,
                        "line": i,
                    }
                )
            for m in _EXPRESS.finditer(line):
                out.append(
                    {
                        "method": m.group(1).upper(),
                        "path": m.group(2),
                        "framework": "express",
                        "file": path,
                        "line": i,
                    }
                )

            if path.lower().endswith(".py"):
                for m in _DJANGO_PATH.finditer(line):
                    raw = m.group(1)
                    if raw.startswith("^"):
                        raw = raw[1:]
                    if raw.endswith("$"):
                        raw = raw[:-1]
                    route = raw if raw.startswith("/") else f"/{raw}"
                    route = route.rstrip("/") or "/"
                    out.append(
                        {
                            "method": "GET",
                            "path": route,
                            "framework": "django",
                            "file": path,
                            "line": i,
                        }
                    )
    return out
