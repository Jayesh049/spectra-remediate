"""MCP tenant authentication (env token or Authorization bearer)."""

from __future__ import annotations

import os
import secrets


class SpectraMcpError(Exception):
    """Structured MCP refusal with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


def _expected_token() -> str | None:
    raw = os.environ.get("SPECTRA_MCP_TOKEN")
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped or None


def _token_from_authorization(authorization: str | None) -> str | None:
    if not authorization:
        return None
    value = authorization.strip()
    if value.lower().startswith("bearer "):
        return value[7:].strip() or None
    return value or None


def verify_mcp_auth(
    *,
    authorization: str | None = None,
    tenant_token: str | None = None,
) -> None:
    """Require a caller token matching ``SPECTRA_MCP_TOKEN`` (bearer or explicit tenant token)."""
    expected = _expected_token()
    if not expected:
        raise SpectraMcpError("mcp_auth", "SPECTRA_MCP_TOKEN is not configured")

    presented = _token_from_authorization(authorization) or (
        tenant_token.strip() if tenant_token and tenant_token.strip() else None
    )
    if not presented or not secrets.compare_digest(presented, expected):
        raise SpectraMcpError("mcp_auth", "Authentication required")