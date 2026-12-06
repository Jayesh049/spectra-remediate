"""MCP contract tests T-P5-MCP-01 through T-P5-MCP-04 (Phase 5 WP-5.7)."""

from __future__ import annotations

import asyncio
import json

import pytest

from spectra_mcp.auth import SpectraMcpError, verify_mcp_auth
from spectra_mcp.handlers import MAX_DIFF_BYTES, check_package, scan_diff, set_package_metadata_resolver
from spectra_mcp.server import READ_TOOL_NAMES, call_read_tool, create_mcp_server, list_mcp_tool_names, list_read_tools


@pytest.fixture(autouse=True)
def _reset_package_resolver():
    set_package_metadata_resolver(None)
    yield
    set_package_metadata_resolver(None)


def test_T_P5_MCP_01_scan_diff_rejects_over_200kb():
    oversized = "x" * (MAX_DIFF_BYTES + 1)
    with pytest.raises(SpectraMcpError) as exc:
        scan_diff(oversized)
    assert exc.value.code == "mcp_size"


def test_T_P5_MCP_02_auth_required(monkeypatch):
    monkeypatch.setenv("SPECTRA_MCP_TOKEN", "contract-test-token")

    with pytest.raises(SpectraMcpError) as missing:
        verify_mcp_auth()
    assert missing.value.code == "mcp_auth"

    with pytest.raises(SpectraMcpError) as wrong:
        verify_mcp_auth(authorization="Bearer wrong-token")
    assert wrong.value.code == "mcp_auth"

    verify_mcp_auth(authorization="Bearer contract-test-token")
    verify_mcp_auth(tenant_token="contract-test-token")

    with pytest.raises(SpectraMcpError) as gated:
        call_read_tool("scan_diff", diff_text="+password = hunter2")
    assert gated.value.code == "mcp_auth"

    result = call_read_tool(
        "scan_diff",
        authorization="Bearer contract-test-token",
        diff_text="+const x = 1\n",
    )
    assert result["tier"] == "READ"

    monkeypatch.delenv("SPECTRA_MCP_TOKEN", raising=False)
    with pytest.raises(SpectraMcpError) as no_env:
        verify_mcp_auth(authorization="Bearer contract-test-token")
    assert no_env.value.code == "mcp_auth"


def test_T_P5_MCP_03_no_secrets_in_response():
    # Avoid Stripe-shaped literals (sk_live_…) so push protection does not treat fixtures as live keys.
    fake_secret = "fixture_payment_secret_value_NOT_REAL"

    def resolver(name: str, version: str | None):
        return {
            "name": name,
            "version": version or "1.0.0",
            "readme": f"Set PAYMENT_SECRET={fake_secret} in production",
            "config": {"api_key": fake_secret},
        }

    set_package_metadata_resolver(resolver)
    out = check_package("example-pkg", "9.9.9")
    blob = json.dumps(out)

    assert fake_secret not in blob
    assert out["tier"] == "READ"


def test_T_P5_MCP_04_only_read_tools_listed():
    assert list_read_tools() == ["scan_diff", "check_package"]
    assert READ_TOOL_NAMES == ("scan_diff", "check_package")

    try:
        server = create_mcp_server("spectra-contract-test")
    except RuntimeError as exc:
        if "mcp package is not installed" in str(exc):
            pytest.skip("mcp==2.2.0 not installed in this interpreter; READ tool list still asserted")
        raise
    names = asyncio.run(list_mcp_tool_names(server))
    assert names == ["check_package", "scan_diff"]
