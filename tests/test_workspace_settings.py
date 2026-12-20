"""Behavioral tests for UI workspace creation and per-workspace policy overrides."""

from __future__ import annotations

import asyncio
from pathlib import Path
import time

import pytest
from starlette.testclient import TestClient

from mcp_term.approvals import ApprovalManager
from mcp_term.config import (
    AllowlistOverride,
    Config,
    ConfigManager,
    ModeRule,
    ShellOverride,
    WorkspacePolicyOverride,
    load_config,
    save_config,
)
from mcp_term.control_ipc import ControlSocketServer, send_control_request
from mcp_term.ui_server import create_ui_app
from mcp_term.workspace import WorkspaceManager


def test_mode_rule_overrides_toml_roundtrip(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    ws_dir = tmp_path / "repo_a"
    ws_dir.mkdir()

    cfg = Config(
        mode="unrestricted",
        mode_rules=[
            ModeRule(
                path=str(ws_dir),
                mode="allowlist",
                overrides=WorkspacePolicyOverride(
                    allowlist=AllowlistOverride(
                        commands=["ls", "pwd", "echo"],
                        allow_redirects=True,
                        prompt_on_deny=False,
                        approval_timeout_seconds=25,
                    ),
                    shell=ShellOverride(default_timeout_seconds=15, max_timeout_seconds=45),
                ),
            ),
            ModeRule(
                path=str(tmp_path / "empty_override"),
                mode="allowlist",
                overrides=WorkspacePolicyOverride(allowlist=AllowlistOverride()),
            ),
        ],
    )
    save_config(cfg, cfg_path)
    reloaded = load_config(cfg_path)

    assert reloaded.mode == "unrestricted"
    assert len(reloaded.mode_rules) == 2
    r0 = reloaded.mode_rules[0]
    assert r0.mode == "allowlist"
    assert r0.overrides is not None
    assert r0.overrides.allowlist is not None
    assert r0.overrides.allowlist.commands == ["ls", "pwd", "echo"]
    assert r0.overrides.allowlist.allow_redirects is True
    assert r0.overrides.allowlist.prompt_on_deny is False
    assert r0.overrides.allowlist.approval_timeout_seconds == 25
    assert r0.overrides.shell is not None
    assert r0.overrides.shell.default_timeout_seconds == 15
    assert reloaded.mode_rules[1].overrides is None


def test_per_workspace_precedence_and_isolation(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()

    cfg = Config(
        mode="unrestricted",
        mode_rules=[
            ModeRule(
                path=str(dir_a),
                mode="allowlist",
                overrides=WorkspacePolicyOverride(
                    allowlist=AllowlistOverride(commands=["ls", "pwd"], allow_cd=False)
                ),
            )
        ],
    )
    save_config(cfg, cfg_path)
    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(cm)

    ws_a, _ = wm.create_workspace(str(dir_a))
    ws_b, _ = wm.create_workspace(str(dir_b))

    eff_a = ws_a.effective_config(cfg)
    eff_b = ws_b.effective_config(cfg)
    assert eff_a.mode == "allowlist"
    assert eff_a.allowlist.commands == ["ls", "pwd"]
    assert eff_a.allowlist.allow_cd is False
    assert eff_b.mode == "unrestricted"
    assert eff_b.allowlist.allow_cd is True

    wm.set_workspace_policy_override(
        ws_a.workspace_id,
        policy_override=WorkspacePolicyOverride(
            allowlist=AllowlistOverride(commands=["ls", "pwd", "git"], allow_cd=True)
        ),
        update_policy=True,
    )
    eff_a2 = ws_a.effective_config(cfg)
    assert eff_a2.allowlist.commands == ["ls", "pwd", "git"]
    assert eff_a2.allowlist.allow_cd is True
    assert ws_b.effective_config(cfg).mode == "unrestricted"

    wm.close_all()


@pytest.mark.asyncio
async def test_ipc_create_workspace_and_set_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    cfg_path = tmp_path / "config.toml"
    sock_path = tmp_path / "control.sock"
    dir_a = tmp_path / "proj_a"
    dir_b = tmp_path / "proj_b"
    dir_a.mkdir()
    dir_b.mkdir()

    save_config(Config(mode="unrestricted"), cfg_path)
    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(cm)
    am = ApprovalManager()
    ipc = ControlSocketServer(
        workspace_manager=wm,
        config_manager=cm,
        approval_manager=am,
        socket_path=sock_path,
    )
    await ipc.start()
    try:
        # 1. Create allowlist workspace with custom commands without altering global mode
        r1 = await send_control_request(
            "create_workspace",
            {
                "path": str(dir_a),
                "key": "proj-a",
                "mode": "allowlist",
                "policy_override": {"allowlist": {"commands": ["pwd", "echo"], "prompt_on_deny": True}},
                "save_as_rule": False,
            },
            socket_path=sock_path,
        )
        assert r1["ok"] is True
        ws_a = r1["data"]["workspace"]
        assert ws_a["effective_mode"] == "allowlist"
        assert ws_a["effective_policy"]["allowlist"]["commands"] == ["pwd", "echo"]
        assert load_config(cfg_path).mode == "unrestricted"
        assert load_config(cfg_path).mode_rules == []

        # 2. Create unrestricted workspace B alongside A
        r2 = await send_control_request(
            "create_workspace",
            {"path": str(dir_b), "mode": "unrestricted"},
            socket_path=sock_path,
        )
        assert r2["ok"] is True
        assert r2["data"]["workspace"]["effective_mode"] == "unrestricted"

        # 3. Nonexistent path with save_as_rule=True must NOT pollute config.toml
        r_bad = await send_control_request(
            "create_workspace",
            {
                "path": str(tmp_path / "does_not_exist"),
                "mode": "allowlist",
                "save_as_rule": True,
            },
            socket_path=sock_path,
        )
        assert r_bad["ok"] is False
        assert load_config(cfg_path).mode_rules == []

        # 4. Persist workspace A policy as a path rule via set_workspace_policy
        r_save = await send_control_request(
            "set_workspace_policy",
            {
                "workspace_id": ws_a["workspace_id"],
                "mode": "allowlist",
                "policy_override": {"allowlist": {"commands": ["pwd", "echo", "date"]}},
                "save_as_rule": True,
            },
            socket_path=sock_path,
        )
        assert r_save["ok"] is True
        saved_ws_a = r_save["data"]["workspace"]
        assert saved_ws_a["mode_override"] is None
        assert saved_ws_a["policy_override"] is None
        assert saved_ws_a["rule_overrides"]["allowlist"]["commands"] == ["pwd", "echo", "date"]
        disk_cfg = load_config(cfg_path)
        assert len(disk_cfg.mode_rules) == 1
        assert disk_cfg.mode_rules[0].mode == "allowlist"
        assert disk_cfg.mode_rules[0].overrides is not None
        assert disk_cfg.mode_rules[0].overrides.allowlist is not None
        assert disk_cfg.mode_rules[0].overrides.allowlist.commands == ["pwd", "echo", "date"]
    finally:
        await ipc.stop()
        wm.close_all()


@pytest.mark.asyncio
async def test_always_allow_updates_workspace_or_rule_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    cfg_path = tmp_path / "config.toml"
    sock_path = tmp_path / "control.sock"
    dir_live = tmp_path / "live_ws"
    dir_rule = tmp_path / "rule_ws"
    dir_live.mkdir()
    dir_rule.mkdir()

    save_config(
        Config(
            mode="allowlist",
            mode_rules=[
                ModeRule(
                    path=str(dir_rule),
                    mode="allowlist",
                    overrides=WorkspacePolicyOverride(
                        allowlist=AllowlistOverride(commands=["pwd"])
                    ),
                )
            ],
        ),
        cfg_path,
    )
    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(cm)
    am = ApprovalManager()
    ipc = ControlSocketServer(
        workspace_manager=wm,
        config_manager=cm,
        approval_manager=am,
        socket_path=sock_path,
    )
    await ipc.start()
    try:
        ws_live, _ = wm.create_workspace(str(dir_live))
        wm.set_workspace_policy_override(
            ws_live.workspace_id,
            policy_override=WorkspacePolicyOverride(
                allowlist=AllowlistOverride(commands=["pwd"])
            ),
            update_policy=True,
        )
        ws_rule, _ = wm.create_workspace(str(dir_rule))

        # Case 1: allow_workspace updates live workspace only and never writes config.toml
        ws_inherited, _ = wm.create_workspace(str(dir_live))
        task1 = asyncio.create_task(
            am.request_approval(
                workspace_id=ws_inherited.workspace_id,
                cwd=str(dir_live),
                command="uname -a",
                reason="not in allowlist",
                missing_commands=("uname",),
                timeout_seconds=10,
            )
        )
        await asyncio.sleep(0.05)
        aid1 = am.list_pending()[0]["approval_id"]
        resp1 = await send_control_request(
            "resolve_approval",
            {"approval_id": aid1, "decision": "allow_workspace"},
            socket_path=sock_path,
        )
        assert resp1["ok"] is True
        assert resp1["data"]["added_commands"] == ["uname"]
        assert await task1 == ("allow_workspace", False)
        assert "uname" in ws_inherited.effective_config(load_config(cfg_path)).allowlist.commands
        assert "uname" not in load_config(cfg_path).allowlist.commands
        assert "uname" not in ws_live.effective_config(load_config(cfg_path)).allowlist.commands

        # Case 2: always_allow with a live custom workspace list persists to global AND syncs live list
        task1b = asyncio.create_task(
            am.request_approval(
                workspace_id=ws_live.workspace_id,
                cwd=str(dir_live),
                command="date",
                reason="not in allowlist",
                missing_commands=("date",),
                timeout_seconds=10,
            )
        )
        await asyncio.sleep(0.05)
        aid1b = am.list_pending()[0]["approval_id"]
        resp1b = await send_control_request(
            "resolve_approval",
            {"approval_id": aid1b, "decision": "always_allow"},
            socket_path=sock_path,
        )
        assert resp1b["ok"] is True
        assert resp1b["data"]["added_commands"] == ["date"]
        assert await task1b == ("always_allow", False)
        disk_after_live = load_config(cfg_path)
        assert "date" in disk_after_live.allowlist.commands
        assert "date" in ws_live.effective_config(disk_after_live).allowlist.commands
        assert "date" not in ws_inherited.effective_config(disk_after_live).allowlist.commands

        # Case 2b: always_allow for a command already in global config but missing from narrower live list
        task1c = asyncio.create_task(
            am.request_approval(
                workspace_id=ws_live.workspace_id,
                cwd=str(dir_live),
                command="ls -la",
                reason="not in allowlist",
                missing_commands=("ls",),
                timeout_seconds=10,
            )
        )
        await asyncio.sleep(0.05)
        aid1c = am.list_pending()[0]["approval_id"]
        resp1c = await send_control_request(
            "resolve_approval",
            {"approval_id": aid1c, "decision": "always_allow"},
            socket_path=sock_path,
        )
        assert resp1c["ok"] is True
        assert resp1c["data"]["added_commands"] == ["ls"]
        assert await task1c == ("always_allow", False)
        assert "ls" in ws_live.effective_config(load_config(cfg_path)).allowlist.commands

        # Case 3: ModeRule override commands -> always_allow updates that ModeRule in config.toml
        task2 = asyncio.create_task(
            am.request_approval(
                workspace_id=ws_rule.workspace_id,
                cwd=str(dir_rule),
                command="whoami",
                reason="not in allowlist",
                missing_commands=("whoami",),
                timeout_seconds=10,
            )
        )
        await asyncio.sleep(0.05)
        aid2 = am.list_pending()[0]["approval_id"]
        resp2 = await send_control_request(
            "resolve_approval",
            {"approval_id": aid2, "decision": "always_allow"},
            socket_path=sock_path,
        )
        assert resp2["ok"] is True
        assert resp2["data"]["added_commands"] == ["whoami"]
        assert await task2 == ("always_allow", False)
        disk_cfg = load_config(cfg_path)
        assert "whoami" not in disk_cfg.allowlist.commands
        assert disk_cfg.mode_rules[0].overrides is not None
        assert disk_cfg.mode_rules[0].overrides.allowlist is not None
        assert "whoami" in (disk_cfg.mode_rules[0].overrides.allowlist.commands or [])
    finally:
        await ipc.stop()
        wm.close_all()


@pytest.mark.asyncio
async def test_create_workspace_respects_temporary_mode_and_allowed_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    cfg_path = cfg_dir / "config.toml"
    sock_path = tmp_path / "control.sock"
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    cfg = Config(mode="allowlist")
    cfg.allowlist.allowed_roots = [str(allowed_dir)]
    save_config(cfg, cfg_path)

    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(cm)
    am = ApprovalManager()
    ipc = ControlSocketServer(
        workspace_manager=wm,
        config_manager=cm,
        approval_manager=am,
        socket_path=sock_path,
    )
    await ipc.start()
    try:
        # Temporary unrestricted workspace outside global allowed_roots must succeed
        r_unr = await send_control_request(
            "create_workspace",
            {"path": str(outside_dir), "mode": "unrestricted", "save_as_rule": False},
            socket_path=sock_path,
        )
        assert r_unr["ok"] is True
        assert r_unr["data"]["workspace"]["effective_mode"] == "unrestricted"

        # Temporary allowlist workspace with custom allowed_roots outside global roots must succeed
        r_al = await send_control_request(
            "create_workspace",
            {
                "path": str(outside_dir),
                "mode": "allowlist",
                "policy_override": {"allowlist": {"allowed_roots": [str(outside_dir)]}},
                "save_as_rule": False,
            },
            socket_path=sock_path,
        )
        assert r_al["ok"] is True
        assert r_al["data"]["workspace"]["effective_mode"] == "allowlist"
    finally:
        await ipc.stop()
        wm.close_all()


@pytest.mark.asyncio
async def test_approval_manager_notifier_respects_notify_flag() -> None:
    notified: list[str] = []

    def fake_notifier(pending) -> None:
        notified.append(pending.command)

    am = ApprovalManager(notifier=fake_notifier)

    t1 = asyncio.create_task(
        am.request_approval(
            workspace_id="ws_1",
            cwd="/tmp",
            command="uname -a",
            reason="not allowed",
            missing_commands=("uname",),
            timeout_seconds=10,
            notify=True,
        )
    )
    await asyncio.sleep(0.05)
    assert notified == ["uname -a"]
    aid1 = am.list_pending()[0]["approval_id"]
    am.resolve(aid1, "deny")
    assert await t1 == ("deny", False)

    t2 = asyncio.create_task(
        am.request_approval(
            workspace_id="ws_1",
            cwd="/tmp",
            command="whoami",
            reason="not allowed",
            missing_commands=("whoami",),
            timeout_seconds=10,
            notify=False,
        )
    )
    await asyncio.sleep(0.05)
    assert notified == ["uname -a"]
    aid2 = am.list_pending()[0]["approval_id"]
    am.resolve(aid2, "allow_once")
    assert await t2 == ("allow_once", False)


def test_ui_index_no_cache_and_build_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(tmp_path / "config.toml"))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")

    app = create_ui_app(static_dir=static_dir)
    client = TestClient(app, base_url="http://127.0.0.1:8765")

    r_html = client.get("/")
    assert r_html.status_code == 200
    assert r_html.headers.get("cache-control") == "no-cache"

    r_ov = client.get("/api/overview")
    assert r_ov.status_code == 200
    body = r_ov.json()
    assert isinstance(body.get("ui_build_id"), str)
    assert body["ui_build_id"] != "none"


def test_ui_list_dirs_behavior_and_security(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_dir.mkdir()
    data_dir.mkdir()
    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_dir / "config.toml"))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))

    root = tmp_path / "browse"
    root.mkdir()
    (root / "Beta").mkdir()
    (root / "alpha").mkdir()
    (root / ".hidden_dir").mkdir()
    (root / "plain_file.txt").write_text("hi", encoding="utf-8")
    (root / "link_to_cfg").symlink_to(cfg_dir)

    app = create_ui_app(static_dir=tmp_path / "static")
    client = TestClient(app, base_url="http://127.0.0.1:8765")

    # Default omitted path returns home listing
    r_home = client.get("/api/fs/dirs")
    assert r_home.status_code == 200
    assert r_home.json()["home"] == r_home.json()["path"]

    # Normal listing: dirs only, sorted case-insensitively, hidden & protected symlink excluded
    r_list = client.get("/api/fs/dirs", params={"path": str(root)})
    assert r_list.status_code == 200
    data = r_list.json()
    assert [e["name"] for e in data["entries"]] == ["alpha", "Beta"]
    assert data["parent"] == str(tmp_path.resolve())
    assert data["truncated"] is False

    # Hidden toggle includes dotfiles
    r_hidden = client.get("/api/fs/dirs", params={"path": str(root), "show_hidden": "1"})
    assert r_hidden.status_code == 200
    assert [e["name"] for e in r_hidden.json()["entries"]] == [".hidden_dir", "alpha", "Beta"]

    # Direct access to protected host dirs (and symlinks to them) is blocked
    assert client.get("/api/fs/dirs", params={"path": str(cfg_dir)}).status_code == 403
    assert client.get("/api/fs/dirs", params={"path": str(data_dir)}).status_code == 403
    assert client.get("/api/fs/dirs", params={"path": str(root / "link_to_cfg")}).status_code == 403

    # Relative path, file path, nonexistent path, and cross-site fetch
    assert client.get("/api/fs/dirs", params={"path": "relative/dir"}).status_code == 400
    assert client.get("/api/fs/dirs", params={"path": str(root / "plain_file.txt")}).status_code == 400
    assert client.get("/api/fs/dirs", params={"path": str(root / "missing")}).status_code == 404
    assert (
        client.get(
            "/api/fs/dirs",
            params={"path": str(root)},
            headers={"Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )
