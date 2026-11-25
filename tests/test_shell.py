"""Tests for stateful persistent shell management (shell.py)."""

import os
from pathlib import Path
import pytest

from mcp_term.config import Config, ConfigManager
from mcp_term.shell import StatefulShellManager


@pytest.fixture
def shell_manager(tmp_path):
    config_file = tmp_path / "config.toml"
    cfg = Config()
    cfg.mode = "unrestricted"
    cfg.sandbox.workspace_dir = str(tmp_path / "workspace")
    cfg.shell.default_timeout_seconds = 5
    cfg.shell.max_timeout_seconds = 30
    cfg.shell.max_output_bytes = 32768

    from mcp_term.config import save_config

    save_config(cfg, config_file)

    cm = ConfigManager(config_path=config_file)
    manager = StatefulShellManager(config_manager=cm)
    yield manager
    manager.close()


@pytest.mark.asyncio
async def test_stateful_cwd_and_env(shell_manager: StatefulShellManager):
    # Test directory persistence
    res1 = await shell_manager.execute("cd /tmp")
    assert res1.exit_code == 0
    assert res1.cwd == "/tmp"

    res2 = await shell_manager.execute("pwd")
    assert res2.exit_code == 0
    assert "/tmp" in res2.output

    # Test environment variable persistence
    res3 = await shell_manager.execute("export MCP_TEST_VAR=persistent_value")
    assert res3.exit_code == 0

    res4 = await shell_manager.execute("echo $MCP_TEST_VAR")
    assert res4.exit_code == 0
    assert "persistent_value" in res4.output


@pytest.mark.asyncio
async def test_timeout_and_sigint_recovery(shell_manager: StatefulShellManager):
    # sleep 10 with timeout_seconds=1
    res = await shell_manager.execute("sleep 10", timeout_seconds=1)
    assert res.timed_out is True
    assert res.session_reset is False

    # Subsequent command must succeed cleanly without hanging
    res2 = await shell_manager.execute("echo ok", timeout_seconds=3)
    assert res2.exit_code == 0
    assert "ok" in res2.output
    assert res2.timed_out is False


@pytest.mark.asyncio
async def test_reset_flag(shell_manager: StatefulShellManager):
    # Set env var
    await shell_manager.execute("export RESET_TEST=active")
    res1 = await shell_manager.execute("echo $RESET_TEST")
    assert "active" in res1.output

    # Reset session
    res2 = await shell_manager.execute("", reset=True)
    assert res2.session_reset is True

    # Verify previous state is cleared
    res3 = await shell_manager.execute("echo $RESET_TEST")
    assert "active" not in res3.output


@pytest.mark.asyncio
async def test_mode_switch_respawn(shell_manager: StatefulShellManager, tmp_path):
    # Run in unrestricted mode
    res1 = await shell_manager.execute("pwd")
    assert res1.exit_code == 0

    # Switch config to sandbox
    config_file = shell_manager.config_manager.config_path
    from mcp_term.config import load_config, save_config

    cfg = load_config(config_file)
    cfg.mode = "sandbox"
    save_config(cfg, config_file)

    # Next execution must detect mode change, terminate host shell, and spawn bwrap
    res2 = await shell_manager.execute("pwd")
    assert res2.exit_code == 0
    assert res2.cwd == "/workspace"
    assert "/workspace" in res2.output
    assert res2.session_reset is True
