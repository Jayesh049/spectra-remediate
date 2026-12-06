"""Thin MCP server wiring — READ tools only (scan_diff, check_package)."""

from __future__ import annotations

from typing import Any

from spectra_mcp.auth import SpectraMcpError, verify_mcp_auth
from spectra_mcp.handlers import check_package as check_package_handler
from spectra_mcp.handlers import scan_diff as scan_diff_handler

READ_TOOL_NAMES: tuple[str, ...] = ("scan_diff", "check_package")

# Names that must never appear on the MCP surface (internal agent tiers).
_FORBIDDEN_TOOL_NAMES = frozenset(
    {
        "propose",
        "act",
        "propose_action",
        "execute_action",
        "apply_playbook",
        "seal_act",
    }
)


def list_read_tools() -> list[str]:
    """Stable tool list for contract tests (no network server required)."""
    return list(READ_TOOL_NAMES)


def call_read_tool(
    name: str,
    *,
    authorization: str | None = None,
    tenant_token: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Auth-gated dispatch used by tests and server wrappers."""
    verify_mcp_auth(authorization=authorization, tenant_token=tenant_token)
    if name not in READ_TOOL_NAMES:
        raise SpectraMcpError("method_not_found", f"unknown READ tool: {name}")
    if name == "scan_diff":
        return scan_diff_handler(kwargs.get("diff_text", ""), kwargs.get("tenant_token"))
    if name == "check_package":
        return check_package_handler(kwargs.get("name", ""), kwargs.get("version"))
    raise SpectraMcpError("method_not_found", f"unknown READ tool: {name}")


def create_mcp_server(name: str = "spectra-remediate"):
    """Build an MCPServer (mcp 2.x) with only READ tools registered."""
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError:
        try:
            from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef]
        except ImportError as exc:
            raise RuntimeError("mcp package is not installed") from exc

    server = MCPServer(name)

    @server.tool(name="scan_diff")
    def scan_diff_tool(diff_text: str, tenant_token: str | None = None) -> dict[str, Any]:
        verify_mcp_auth(tenant_token=tenant_token)
        return scan_diff_handler(diff_text, tenant_token)

    @server.tool(name="check_package")
    def check_package_tool(name: str, version: str | None = None) -> dict[str, Any]:
        verify_mcp_auth()
        return check_package_handler(name, version)

    _assert_read_only_surface(server)
    return server


def _assert_read_only_surface(server: Any) -> None:
    """Fail fast in CI if forbidden tiers are ever registered on this server instance."""
    tools = getattr(getattr(server, "_tool_manager", None), "tools", None)
    if tools is None:
        return
    names = {getattr(t, "name", None) for t in tools.values()}
    names.discard(None)
    leaked = names & _FORBIDDEN_TOOL_NAMES
    if leaked:
        raise RuntimeError(f"forbidden MCP tools registered: {sorted(leaked)}")
    extra = names - set(READ_TOOL_NAMES)
    if extra:
        raise RuntimeError(f"unexpected MCP tools registered: {sorted(extra)}")


async def list_mcp_tool_names(server: Any) -> list[str]:
    """List tool names from a live MCPServer instance when the SDK is available."""
    list_tools = getattr(server, "list_tools", None)
    if list_tools is None:
        return list_read_tools()
    result = await list_tools()
    if isinstance(result, list):
        return sorted(t.name for t in result)
    tools = getattr(result, "tools", None)
    if tools is not None:
        return sorted(t.name for t in tools)
    return list_read_tools()


def main() -> None:
    """stdio entrypoint for ``python -m spectra_mcp.server``."""
    server = create_mcp_server()
    run = getattr(server, "run", None)
    if run is None:
        raise RuntimeError("MCPServer.run is not available in this mcp version")
    run()


if __name__ == "__main__":
    main()