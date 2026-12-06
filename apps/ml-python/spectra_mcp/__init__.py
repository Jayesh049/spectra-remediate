"""SPECTRA READ-only MCP surface for partner coding agents (Phase 5 WP-5.7)."""

from spectra_mcp.auth import SpectraMcpError, verify_mcp_auth
from spectra_mcp.handlers import (
    MAX_DIFF_BYTES,
    check_package,
    scan_diff,
    set_package_metadata_resolver,
)
from spectra_mcp.server import READ_TOOL_NAMES, list_read_tools

__all__ = [
    "MAX_DIFF_BYTES",
    "READ_TOOL_NAMES",
    "SpectraMcpError",
    "check_package",
    "list_read_tools",
    "scan_diff",
    "set_package_metadata_resolver",
    "verify_mcp_auth",
]