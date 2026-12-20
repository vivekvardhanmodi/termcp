"""Tests for per-tool readOnlyHint overrides and interactive Mode 1 allowlist UI approvals."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_term.approvals import ApprovalManager
from mcp_term.config import (
    DEFAULT_READ_ONLY_TOOLS,
    MCP_TOOL_NAMES,
    Config,
    ConfigManager,
    ToolsConfig,
    load_config,
    save_config,
)
from mcp_term.control_ipc import ControlSocketServer, send_control_request
from mcp_term.policy import inspect_mode1_command
from mcp_term.server import create_mcp_server
from mcp_term.ui_server import create_ui_app
from mcp_term.workspace import WorkspaceManager


def _unwrap(tool_res: Any) -> dict[str, Any]:
    if isinstance(tool_res, dict):
        return tool_res
    sc = getattr(tool_res, "structured_content", None)
    if isinstance(sc, dict):
        return sc
    content = getattr(tool_res, "content", None) or []
    for item in content:
        txt = getattr(item, "text", None)
        if txt:
            return json.loads(txt)
    raise AssertionError(f"Unexpected tool result: {tool_res!r}")


def test_tools_config_validates_tool_names() -> None:
    cfg = ToolsConfig(read_only_overrides={"exec_command": True, "read_file": False})
    assert cfg.read_only_overrides == {"exec_command": True, "read_file": False}

    # Default-matching entries are pruned automatically
    pruned = ToolsConfig(read_only_overrides={"read_file": True, "exec_command": False})
    assert pruned.read_only_overrides == {}

    with pytest.raises(ValueError, match="Unknown MCP tool name"):
        ToolsConfig(read_only_overrides={"not_a_real_tool": True})


@pytest.mark.asyncio
async def test_dynamic_tool_readonly_overrides_hot_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "data" / "audit.jsonl"))

    cfg_path = tmp_path / "config.toml"
    cfg = Config()
    save_config(cfg, cfg_path)
    cm = ConfigManager(cfg_path)
    mcp = create_mcp_server(config_manager=cm)

    # Default annotations
    tools_default = await mcp.list_tools()
    by_name = {t.name: t.annotations.read_only_hint for t in tools_default}
    assert set(by_name.keys()) == set(MCP_TOOL_NAMES)
    for name in MCP_TOOL_NAMES:
        assert by_name[name] is (name in DEFAULT_READ_ONLY_TOOLS)

    # Hot-reload: mark exec_command + create_workspace read-only and read_file read-write
    cfg.tools.read_only_overrides = {
        "exec_command": True,
        "create_workspace": True,
        "read_file": False,
    }
    save_config(cfg, cfg_path)

    tools_updated = await mcp.list_tools()
    by_name_updated = {t.name: t.annotations.read_only_hint for t in tools_updated}
    assert by_name_updated["exec_command"] is True
    assert by_name_updated["create_workspace"] is True
    assert by_name_updated["read_file"] is False
    assert by_name_updated["write_file"] is False
    assert by_name_updated["load_skill"] is True


def test_inspect_mode1_command_classification(tmp_path: Path) -> None:
    cfg = Config()
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["ls", "echo", "cat"]
    cfg.allowlist.allowed_roots = [str(tmp_path)]

    # Unlisted single command -> promptable + Always Allow eligible
    r1 = inspect_mode1_command("python3 -V", cfg, cwd=str(tmp_path))
    assert r1.allowed is False
    assert r1.promptable is True
    assert r1.missing_commands == ("python3",)

    # Unlisted multi-command pipeline -> deduplicated missing_commands
    r2 = inspect_mode1_command("uv run pytest | wc -l && uv --version", cfg, cwd=str(tmp_path))
    assert r2.allowed is False
    assert r2.promptable is True
    assert r2.missing_commands == ("uv", "wc")

    # Disallowed syntax construct -> promptable for Allow Once, NOT Always Allow
    r3 = inspect_mode1_command("echo $HOME", cfg, cwd=str(tmp_path))
    assert r3.allowed is False
    assert r3.promptable is True
    assert r3.missing_commands == ()

    # Explicit path -> promptable for Allow Once, NOT Always Allow
    r4 = inspect_mode1_command("./script.sh", cfg, cwd=str(tmp_path))
    assert r4.allowed is False
    assert r4.promptable is True
    assert r4.missing_commands == ()

    # Quoted/escaped command names -> promptable for Allow Once, NOT Always Allow
    for quoted_cmd in ["'python3' -V", '"python3" -V', "py'th'on3 -V"]:
        rq = inspect_mode1_command(quoted_cmd, cfg, cwd=str(tmp_path))
        assert rq.allowed is False
        assert rq.promptable is True
        assert rq.missing_commands == (), f"Quoted command {quoted_cmd!r} must not be addable"

    # Hard blocks: secrets, sudo, wrapped sudo, allowed_roots escape (incl. quoted cd), syntax error
    for hard_cmd in [
        "cat ~/.config/mcp-term/secrets.env",
        "python3 ~/.config/mcp-term/config.toml",
        "sudo ls",
        "env sudo ls",
        "cd /etc",
        "'cd' /etc",
        '"cd" /etc',
        "cd $ROOT",
        'cd "$HOME/.."',
        "cd $(echo /etc)",
        "ls |",
    ]:
        rh = inspect_mode1_command(hard_cmd, cfg, cwd=str(tmp_path))
        assert rh.allowed is False
        assert rh.promptable is False, f"Expected hard block for {hard_cmd!r}, got {rh}"
        assert rh.missing_commands == ()

    # allow_cd=False still enforces allowed_roots hard-block first
    cfg.allowlist.allow_cd = False
    rcd_disabled_escape = inspect_mode1_command("cd /etc", cfg, cwd=str(tmp_path))
    assert rcd_disabled_escape.allowed is False
    assert rcd_disabled_escape.promptable is False


@pytest.mark.asyncio
async def test_approval_manager_timeout_cleans_up() -> None:
    am = ApprovalManager()
    am.mark_ui_active()
    decision, timed_out = await am.request_approval(
        workspace_id="ws_12345678",
        cwd="/tmp",
        command="python3 -V",
        reason="Command 'python3' is not in the allowlist",
        missing_commands=("python3",),
        timeout_seconds=1.0,
    )
    assert decision == "deny"
    assert timed_out is True
    assert am.list_pending() == []


@pytest.mark.asyncio
async def test_interactive_allowlist_approval_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "cfg"
    cfg_path = cfg_dir / "config.toml"
    data_dir = tmp_path / "data"
    sock_path = data_dir / "control.sock"
    work_dir = tmp_path / "repo"
    work_dir.mkdir()

    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(data_dir / "audit.jsonl"))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))

    cfg = Config()
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["ls", "pwd"]
    cfg.allowlist.prompt_on_deny = True
    cfg.allowlist.approval_timeout_seconds = 30
    save_config(cfg, cfg_path)

    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(config_manager=cm)
    am = ApprovalManager(ui_active_ttl_seconds=10.0)
    mcp = create_mcp_server(config_manager=cm, workspace_manager=wm, approval_manager=am)
    control = ControlSocketServer(
        workspace_manager=wm,
        config_manager=cm,
        approval_manager=am,
        socket_path=sock_path,
    )
    await control.start()
    ui_app = create_ui_app()

    try:
        ws = _unwrap(await mcp.call_tool("create_workspace", {"path": str(work_dir)}))
        assert ws["allowed"] is True, f"create_workspace failed: {ws}"
        ws_id = ws["workspace_id"]
        assert ws["mode"] == "allowlist"

        # 1. No active UI yet -> immediate fail-closed deny without hanging
        r_no_ui = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "echo no_ui", "workspace_id": ws_id}
            )
        )
        assert r_no_ui["allowed"] is False
        assert "not in the allowlist" in (r_no_ui["error"] or "")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=ui_app),
            base_url="http://127.0.0.1:8765",
        ) as client:
            # Mark UI active via /api/overview
            ov = await client.get("/api/overview")
            assert ov.status_code == 200
            ov_data = ov.json()
            assert len(ov_data["tool_metadata"]) == len(MCP_TOOL_NAMES)
            assert ov_data["pending_approvals"] == []

            # Verify PUT /api/config persists tools.read_only_overrides and updates list_tools()
            next_cfg = ov_data["config"]
            next_cfg["tools"] = {"read_only_overrides": {"exec_command": True}}
            put_res = await client.put("/api/config", json={"config": next_cfg})
            assert put_res.status_code == 200
            assert put_res.json()["config"]["tools"]["read_only_overrides"] == {
                "exec_command": True
            }
            listed = await mcp.list_tools()
            exec_tool = next(t for t in listed if t.name == "exec_command")
            assert exec_tool.annotations.read_only_hint is True

            # 2. Hard block (sudo) still fails closed immediately even with UI active
            r_sudo = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": "sudo ls", "workspace_id": ws_id}
                )
            )
            assert r_sudo["allowed"] is False
            assert am.list_pending() == []

            # 3. Deny flow
            task_deny = asyncio.create_task(
                mcp.call_tool(
                    "exec_command", {"command": "echo denied_test", "workspace_id": ws_id}
                )
            )
            for _ in range(30):
                if am.list_pending():
                    break
                await asyncio.sleep(0.02)
            pending = am.list_pending()
            assert len(pending) == 1
            aid = pending[0]["approval_id"]
            assert pending[0]["missing_commands"] == ["echo"]
            assert pending[0]["can_always_allow"] is True

            res_deny = await client.post(
                f"/api/approvals/{aid}/resolve", json={"decision": "deny"}
            )
            assert res_deny.status_code == 200
            out_deny = _unwrap(await task_deny)
            assert out_deny["allowed"] is False
            assert "Denied by user" in (out_deny["error"] or "")
            assert "echo" not in load_config(cfg_path).allowlist.commands

            # 4. Allow Once flow
            task_once = asyncio.create_task(
                mcp.call_tool(
                    "exec_command", {"command": "echo once_ok", "workspace_id": ws_id}
                )
            )
            for _ in range(30):
                if am.list_pending():
                    break
                await asyncio.sleep(0.02)
            aid_once = am.list_pending()[0]["approval_id"]
            res_once = await client.post(
                f"/api/approvals/{aid_once}/resolve", json={"decision": "allow_once"}
            )
            assert res_once.status_code == 200
            out_once = _unwrap(await task_once)
            assert out_once["allowed"] is True
            assert "once_ok" in out_once["output"]
            assert "echo" not in load_config(cfg_path).allowlist.commands

            # 5. Always Allow flow
            task_always = asyncio.create_task(
                mcp.call_tool(
                    "exec_command", {"command": "echo always_ok", "workspace_id": ws_id}
                )
            )
            for _ in range(30):
                if am.list_pending():
                    break
                await asyncio.sleep(0.02)
            aid_always = am.list_pending()[0]["approval_id"]
            res_always = await client.post(
                f"/api/approvals/{aid_always}/resolve", json={"decision": "always_allow"}
            )
            assert res_always.status_code == 200
            assert res_always.json()["added_commands"] == ["echo"]
            out_always = _unwrap(await task_always)
            assert out_always["allowed"] is True
            assert "always_ok" in out_always["output"]
            assert "echo" in load_config(cfg_path).allowlist.commands

            # Subsequent echo runs immediately without prompting
            out_immediate = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": "echo no_prompt", "workspace_id": ws_id}
                )
            )
            assert out_immediate["allowed"] is True
            assert "no_prompt" in out_immediate["output"]
            assert am.list_pending() == []

            # 6. Syntax construct -> Always Allow rejected (400), Allow Once succeeds
            task_syntax = asyncio.create_task(
                mcp.call_tool(
                    "exec_command", {"command": "echo $USER", "workspace_id": ws_id}
                )
            )
            for _ in range(30):
                if am.list_pending():
                    break
                await asyncio.sleep(0.02)
            p_syn = am.list_pending()[0]
            assert p_syn["can_always_allow"] is False
            res_bad = await client.post(
                f"/api/approvals/{p_syn['approval_id']}/resolve",
                json={"decision": "always_allow"},
            )
            assert res_bad.status_code == 400
            res_ok = await client.post(
                f"/api/approvals/{p_syn['approval_id']}/resolve",
                json={"decision": "allow_once"},
            )
            assert res_ok.status_code == 200
            out_syn = _unwrap(await task_syntax)
            assert out_syn["allowed"] is True

            # 7. Expired/unknown approval_id with always_allow must NOT mutate config.toml
            before_cmds = list(load_config(cfg_path).allowlist.commands)
            res_missing = await client.post(
                "/api/approvals/apr_nonexistent/resolve",
                json={"decision": "always_allow"},
            )
            assert res_missing.status_code == 400
            assert load_config(cfg_path).allowlist.commands == before_cmds

            # 8. Quoted 'cd' escaping allowed_roots is hard-blocked even with UI active
            cfg_roots = load_config(cfg_path)
            cfg_roots.allowlist.allowed_roots = [str(work_dir)]
            save_config(cfg_roots, cfg_path)
            r_qcd_blocked = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": "'cd' /etc", "workspace_id": ws_id}
                )
            )
            assert r_qcd_blocked["allowed"] is False
            assert "escapes allowed roots" in (r_qcd_blocked["error"] or "")
            assert am.list_pending() == []

            # 8b. ModeChangedError retry after allow_once resets approval and re-validates
            ws_obj = wm._workspaces[ws_id]
            orig_exec = ws_obj.shell_manager.exec_command
            raised_once = False

            async def _flaky_exec(*args: Any, **kwargs: Any) -> Any:
                nonlocal raised_once
                if not raised_once:
                    raised_once = True
                    from mcp_term.shell import ModeChangedError
                    raise ModeChangedError("simulated mode change")
                return await orig_exec(*args, **kwargs)

            monkeypatch.setattr(ws_obj.shell_manager, "exec_command", _flaky_exec)
            task_retry = asyncio.create_task(
                mcp.call_tool(
                    "exec_command", {"command": "uname -s", "workspace_id": ws_id}
                )
            )
            for _ in range(30):
                if am.list_pending():
                    break
                await asyncio.sleep(0.02)
            aid_r1 = am.list_pending()[0]["approval_id"]
            await client.post(
                f"/api/approvals/{aid_r1}/resolve", json={"decision": "allow_once"}
            )
            # On ModeChangedError retry, approval is reset so a second prompt is required; deny it
            for _ in range(30):
                if am.list_pending():
                    break
                await asyncio.sleep(0.02)
            aid_r2 = am.list_pending()[0]["approval_id"]
            assert aid_r2 != aid_r1
            await client.post(
                f"/api/approvals/{aid_r2}/resolve", json={"decision": "deny"}
            )
            out_retry = _unwrap(await task_retry)
            assert out_retry["allowed"] is False
            monkeypatch.setattr(ws_obj.shell_manager, "exec_command", orig_exec)

            # 9. prompt_on_deny=False -> immediate deny even with UI active
            updated_cfg = load_config(cfg_path)
            updated_cfg.allowlist.prompt_on_deny = False
            save_config(updated_cfg, cfg_path)
            r_disabled = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": "uname -s", "workspace_id": ws_id}
                )
            )
            assert r_disabled["allowed"] is False
            assert am.list_pending() == []
    finally:
        am.cancel_all()
        await control.stop()
        wm.close_all()
