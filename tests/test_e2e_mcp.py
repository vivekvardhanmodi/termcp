"""End-to-end tests for FastMCP HTTP server and run_command tool execution."""

import asyncio
from pathlib import Path
import pytest
from cryptography.fernet import Fernet
import httpx

from mcp_term.audit import read_audit_records
from mcp_term.auth import AllowlistedGoogleProvider
from mcp_term.config import Config, ConfigManager, save_config
from mcp_term.server import create_http_app, create_mcp_server
from mcp_term.shell import StatefulShellManager


@pytest.fixture
def test_environment(tmp_path):
    config_file = tmp_path / "config.toml"
    cfg = Config()
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["ls", "pwd", "echo", "cat"]
    cfg.sandbox.workspace_dir = str(tmp_path / "workspace")
    save_config(cfg, config_file)

    cm = ConfigManager(config_path=config_file)
    sm = StatefulShellManager(config_manager=cm)

    storage_path = tmp_path / "oauth"
    fernet_key = Fernet.generate_key()
    provider = AllowlistedGoogleProvider(
        client_id="test-client-id",
        client_secret="test-secret",
        allowed_email="owner@example.com",
        base_url="https://example.com",
        jwt_signing_key="12345678901234567890123456789012",
        storage_encryption_key=fernet_key,
        storage_path=storage_path,
    )

    audit_path = tmp_path / "audit.jsonl"
    import os

    old_audit = os.environ.get("MCP_TERM_AUDIT_PATH")
    os.environ["MCP_TERM_AUDIT_PATH"] = str(audit_path)

    yield {
        "provider": provider,
        "config_manager": cm,
        "shell_manager": sm,
        "audit_path": audit_path,
        "config_file": config_file,
    }

    if old_audit:
        os.environ["MCP_TERM_AUDIT_PATH"] = old_audit
    else:
        os.environ.pop("MCP_TERM_AUDIT_PATH", None)
    sm.close()


@pytest.mark.asyncio
async def test_oauth_metadata_discovery_and_401(test_environment):
    provider = test_environment["provider"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]

    mcp = create_mcp_server(
        auth_provider=provider,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
    )
    app = create_http_app(mcp, path="/mcp")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://example.com"
    ) as client:
        # 1. Protected resource metadata
        r_prot = await client.get("/.well-known/oauth-protected-resource")
        assert r_prot.status_code == 200
        prot_data = r_prot.json()
        assert "resource" in prot_data
        assert "authorization_servers" in prot_data

        # 2. Authorization server metadata
        r_auth = await client.get("/.well-known/oauth-authorization-server")
        assert r_auth.status_code == 200
        auth_data = r_auth.json()
        assert "S256" in auth_data.get("code_challenge_methods_supported", [])
        assert "registration_endpoint" in auth_data
        assert "authorization_endpoint" in auth_data
        assert "token_endpoint" in auth_data
        assert "revocation_endpoint" in auth_data

        # 3. Unauthenticated POST to /mcp returns 401 with WWW-Authenticate header
        r_mcp = await client.post("/mcp", json={})
        assert r_mcp.status_code == 401
        www_auth = r_mcp.headers.get("www-authenticate", "")
        assert "Bearer" in www_auth
        assert "resource_metadata=" in www_auth


@pytest.mark.asyncio
async def test_run_command_tool_execution_and_audit(test_environment):
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    audit_path = test_environment["audit_path"]

    # Direct server execution without auth proxy layer
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
    )

    # Execute allowed command
    res1 = await mcp.call_tool("run_command", {"command": "echo 'test 123'"})
    data1 = getattr(res1, "structured_content", None) or res1
    assert data1["allowed"] is True
    assert data1["exit_code"] == 0
    assert "test 123" in data1["output"]
    assert data1["error"] is None

    # Execute blocked command
    res2 = await mcp.call_tool("run_command", {"command": "rm -rf /"})
    data2 = getattr(res2, "structured_content", None) or res2
    assert data2["allowed"] is False
    assert data2["exit_code"] is None
    assert data2["error"] is not None

    # Execute reset
    res3 = await mcp.call_tool("run_command", {"command": "", "reset": True})
    data3 = getattr(res3, "structured_content", None) or res3
    assert data3["allowed"] is True
    assert data3["session_reset"] is True

    # Confirm audit records were logged to audit.jsonl
    records = read_audit_records(tail=10, audit_file=audit_path)
    assert len(records) >= 3
    assert any("test 123" in r["command"] for r in records)
    assert any("rm -rf /" in r["command"] and not r["allowed"] for r in records)
