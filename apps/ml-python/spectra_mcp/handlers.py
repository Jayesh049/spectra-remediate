"""Pure READ tool handlers (no network, no auth — unit-testable in isolation)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from spectra_analysis.gate import redact
from spectra_mcp.auth import SpectraMcpError

MAX_DIFF_BYTES = 200 * 1024
TIER = "READ"

# Lines added in a unified diff (best-effort; ignores ``+++`` file headers).
_ADDED_LINE = re.compile(r"^\+(?!\+\+)(.*)$", re.MULTILINE)

_RISK_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("secret-like", re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[:=]"), "high"),
    ("dangerous-exec", re.compile(r"(?i)\b(eval|exec|os\.system|subprocess)\s*\("), "medium"),
    ("sql-injection-ish", re.compile(r"(?i)(union\s+select|drop\s+table|--\s*$)"), "medium"),
)

_metadata_resolver: Callable[[str, str | None], dict[str, Any]] | None = None


def set_package_metadata_resolver(
    resolver: Callable[[str, str | None], dict[str, Any]] | None,
) -> None:
    """Test hook: supply package metadata without network I/O."""
    global _metadata_resolver
    _metadata_resolver = resolver


def _default_metadata(name: str, version: str | None) -> dict[str, Any]:
    return {
        "name": name,
        "version": version or "unknown",
        "source": "local-summary",
        "notes": "No live registry lookup in READ-only MCP handler.",
    }


def _resolve_metadata(name: str, version: str | None) -> dict[str, Any]:
    if _metadata_resolver is not None:
        return dict(_metadata_resolver(name, version))
    return _default_metadata(name, version)


_SECRET_KEY = re.compile(r"(?i)(api[_-]?key|password|secret|token)$")
_SECRET_ASSIGN = re.compile(
    r"(?i)((?:api[_-]?key|password|secret|token|payment_secret)\s*[=:]\s*)(\S+)"
)


def _sanitize(value: Any, key: str | None = None) -> Any:
    """Remove secret-shaped substrings from structured tool output."""
    if isinstance(value, str):
        if key and _SECRET_KEY.search(key):
            return "[REDACTED]"
        text = redact.redact(value).text
        return _SECRET_ASSIGN.sub(r"\1[REDACTED]", text)
    if isinstance(value, dict):
        return {str(k): _sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_sanitize(v) for v in value)
    return value


def _diff_byte_len(diff_text: str) -> int:
    return len(diff_text.encode("utf-8"))


def scan_diff(diff_text: str, tenant_token: str | None = None) -> dict[str, Any]:
    """Scan a unified diff for risky added lines (READ only). ``tenant_token`` is accepted for MCP symmetry only."""
    _ = tenant_token
    if _diff_byte_len(diff_text) > MAX_DIFF_BYTES:
        raise SpectraMcpError(
            "mcp_size",
            f"diff exceeds {MAX_DIFF_BYTES} UTF-8 bytes",
        )

    findings: list[dict[str, str]] = []
    for match in _ADDED_LINE.finditer(diff_text):
        line = match.group(1)
        for rule_id, pattern, severity in _RISK_PATTERNS:
            if pattern.search(line):
                findings.append(
                    {
                        "rule": rule_id,
                        "severity": severity,
                        "snippet": redact.redact(line[:400]).text,
                    }
                )

    payload = {
        "tier": TIER,
        "bytes": _diff_byte_len(diff_text),
        "finding_count": len(findings),
        "findings": findings,
        "summary": "diff scanned" if not findings else f"{len(findings)} potential issue(s) in added lines",
    }
    return _sanitize(payload)


def check_package(name: str, version: str | None = None) -> dict[str, Any]:
    """Return a package risk summary without exposing secrets (READ only)."""
    name = name.strip()
    if not name:
        raise SpectraMcpError("invalid_params", "package name is required")

    raw_meta = _resolve_metadata(name, version)
    meta = _sanitize(raw_meta)

    risk_score = 0
    risk_flags: list[str] = []

    haystack = " ".join(str(v) for v in meta.values())
    for rule_id, pattern, severity in _RISK_PATTERNS:
        if pattern.search(haystack):
            risk_flags.append(rule_id)
            risk_score += 3 if severity == "high" else 1

    if name.lower() in {"left-pad", "event-stream", "flatmap-stream"}:
        risk_flags.append("known-supply-chain-incident")
        risk_score += 5

    if risk_score >= 5:
        risk_level = "high"
    elif risk_score >= 2:
        risk_level = "medium"
    elif risk_flags:
        risk_level = "low"
    else:
        risk_level = "none"

    payload = {
        "tier": TIER,
        "package": {"name": meta.get("name", name), "version": meta.get("version", version or "unknown")},
        "risk_level": risk_level,
        "risk_flags": risk_flags,
        "metadata": meta,
        "summary": f"risk_level={risk_level}",
    }
    return _sanitize(payload)