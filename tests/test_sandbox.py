"""Tests for Bubblewrap sandbox isolation and security guarantees (shell.py)."""

import os
from pathlib import Path
import pytest

from mcp_term.config import Config, ConfigManager, save_config
from mcp_term.shell import StatefulShellManager


@pytest.fixture
def sandbox_manager(tmp_path):
    config_file = tmp_path / "config.toml"
    workspace = tmp_path / "sandbox_workspace"
    workspace.mkdir()

    cfg = Config()
    cfg.mode = "sandbox"
    cfg.sandbox.workspace_dir = str(workspace)
    cfg.sandbox.share_net = True
    cfg.shell.default_timeout_seconds = 10
    cfg.shell.max_timeout_seconds = 30
    cfg.shell.max_output_bytes = 32768

    save_config(cfg, config_file)

    cm = ConfigManager(config_path=config_file)
    manager = StatefulShellManager(config_manager=cm)
    yield manager
    manager.close()


@pytest.mark.asyncio
async def test_sandbox_filesystem_isolation(sandbox_manager: StatefulShellManager):
    # Confirm initial working directory is /workspace
    res_pwd = await sandbox_manager.execute("pwd")
    assert res_pwd.exit_code == 0
    assert res_pwd.cwd == "/workspace"

    # Confirm host ~/.ssh does not exist in sandbox
    res_ssh = await sandbox_manager.execute("ls -la ~/.ssh 2>&1")
    assert "No such file or directory" in res_ssh.output or res_ssh.exit_code != 0

    # Confirm ~/.config/mcp-term does not exist in sandbox
    res_mcp = await sandbox_manager.execute("ls -la ~/.config/mcp-term 2>&1")
    assert "No such file or directory" in res_mcp.output or res_mcp.exit_code != 0

    # Confirm file created in /workspace persists in workspace
    await sandbox_manager.execute("echo 'inside sandbox' > test.txt")
    res_cat = await sandbox_manager.execute("cat test.txt")
    assert "inside sandbox" in res_cat.output


@pytest.mark.asyncio
async def test_sandbox_internet_access(sandbox_manager: StatefulShellManager):
    # Verify DNS and TLS network access inside bwrap with share_net=True
    res = await sandbox_manager.execute("curl -sI https://example.com | head -n 1")
    assert res.exit_code == 0
    assert "HTTP/" in res.output or "200" in res.output


@pytest.mark.asyncio
async def test_env_leak_protection(sandbox_manager: StatefulShellManager, monkeypatch):
    # Inject sensitive environment variables into host process
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "super_secret_client_secret_xyz")
    monkeypatch.setenv("JWT_SIGNING_KEY", "super_secret_jwt_key_123")
    monkeypatch.setenv("STORAGE_ENCRYPTION_KEY", "super_secret_storage_key_456")
    monkeypatch.setenv("MY_API_KEY", "super_secret_api_key_789")

    # Spawn fresh shell by resetting
    res = await sandbox_manager.execute("env", reset=True)
    assert res.exit_code == 0

    # None of the secret tokens should appear in child environment
    assert "super_secret_client_secret_xyz" not in res.output
    assert "super_secret_jwt_key_123" not in res.output
    assert "super_secret_storage_key_456" not in res.output
    assert "super_secret_api_key_789" not in res.output
    assert "GOOGLE_CLIENT_SECRET" not in res.output
    assert "JWT_SIGNING_KEY" not in res.output
    assert "STORAGE_ENCRYPTION_KEY" not in res.output


@pytest.mark.asyncio
async def test_output_truncation(sandbox_manager: StatefulShellManager):
    # Generate 50 KB output
    res = await sandbox_manager.execute("python3 -c 'print(\"A\" * 50000)'")
    assert res.exit_code == 0
    assert "[... truncated" in res.output
    assert len(res.output.encode("utf-8")) <= 33000
