"""Tests for per-workspace Mode Rules, live Mode Overrides, Unix control socket, and Control Plane API."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import stat
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from mcp_term.audit import log_audit
from mcp_term.cli import app as cli_app
from mcp_term.config import Config, ConfigManager, ModeRule, resolve_mode_rule, save_config
from mcp_term.control_ipc import ControlSocketServer, send_control_request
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


def test_resolve_mode_rule_longest_prefix(tmp_path: Path) -> None:
    proj = tmp_path / "Projects"
    app = proj / "trusted-app"
    scratch = tmp_path / "scratch"
    proj.mkdir()
    app.mkdir()
    scratch.mkdir()

    cfg = Config(
        mode="allowlist",
        mode_rules=[
            ModeRule(path=str(proj), mode="allowlist"),
            ModeRule(path=str(app), mode="unrestricted"),
            ModeRule(path=str(scratch), mode="sandbox"),
        ],
    )

    assert resolve_mode_rule(tmp_path / "other", cfg) == ("allowlist", None)
    assert resolve_mode_rule(proj / "sub", cfg) == ("allowlist", None)
    assert resolve_mode_rule(app / "src", cfg) == ("unrestricted", None)
    assert resolve_mode_rule(scratch / "nested", cfg) == ("sandbox", str(scratch.resolve()))


@pytest.mark.asyncio
async def test_per_workspace_modes_pinned_sandbox_and_live_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "data" / "audit.jsonl"))

    allow_dir = tmp_path / "allow_dir"
    unrest_dir = tmp_path / "unrest_dir"
    pinned_sb = tmp_path / "pinned_sb"
    global_sb = tmp_path / "global_sb"
    allow_dir.mkdir()
    unrest_dir.mkdir()
    pinned_sb.mkdir()
    global_sb.mkdir()
    (pinned_sb / "marker.txt").write_text("pinned-only", encoding="utf-8")

    cfg_path = tmp_path / "config.toml"
    cfg = Config(
        mode="allowlist",
        mode_rules=[
            ModeRule(path=str(unrest_dir), mode="unrestricted"),
            ModeRule(path=str(pinned_sb), mode="sandbox"),
        ],
    )
    cfg.sandbox.workspace_dir = str(global_sb)
    save_config(cfg, cfg_path)

    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(config_manager=cm)
    mcp = create_mcp_server(config_manager=cm, workspace_manager=wm)

    try:
        ws_allow = _unwrap(await mcp.call_tool("create_workspace", {"path": str(allow_dir)}))
        ws_unrest = _unwrap(await mcp.call_tool("create_workspace", {"path": str(unrest_dir)}))
        ws_sb = _unwrap(await mcp.call_tool("create_workspace", {"path": str(pinned_sb)}))

        assert ws_allow["mode"] == "allowlist"
        assert ws_unrest["mode"] == "unrestricted"
        assert ws_sb["mode"] == "sandbox"
        assert ws_sb["cwd"] == "/workspace"

        # Allowlist blocks python3; unrestricted permits it; sandbox isolates pinned folder as /workspace
        r_allow_blocked = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "python3 -c 'print(1)'", "workspace_id": ws_allow["workspace_id"]},
            )
        )
        assert r_allow_blocked["allowed"] is False

        r_unrest_ok = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "echo free_mode", "workspace_id": ws_unrest["workspace_id"]},
            )
        )
        assert r_unrest_ok["allowed"] is True
        assert "free_mode" in r_unrest_ok["output"]

        r_sb_cat = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "cat /workspace/marker.txt", "workspace_id": ws_sb["workspace_id"]},
            )
        )
        assert r_sb_cat["allowed"] is True
        assert "pinned-only" in r_sb_cat["output"]

        # Operator live ModeOverride flips ws_allow -> unrestricted without closing it
        wm.set_workspace_mode_override(ws_allow["workspace_id"], "unrestricted")
        r_allow_promoted = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "echo promoted", "workspace_id": ws_allow["workspace_id"]},
            )
        )
        assert r_allow_promoted["allowed"] is True
        assert r_allow_promoted["mode"] == "unrestricted"
        assert "promoted" in r_allow_promoted["output"]

        # Sandbox workspace rejects mid-flight ModeOverride
        with pytest.raises(ValueError, match="Cannot switch a sandbox workspace"):
            wm.set_workspace_mode_override(ws_sb["workspace_id"], "unrestricted")
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_control_socket_and_ui_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_path = cfg_dir / "config.toml"
    secrets_path = cfg_dir / "secrets.env"
    audit_path = data_dir / "audit.jsonl"
    sock_path = data_dir / "control.sock"

    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_SECRETS_PATH", str(secrets_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    save_config(Config(mode="unrestricted"), cfg_path)

    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(config_manager=cm)
    mcp = create_mcp_server(config_manager=cm, workspace_manager=wm)
    ctl = ControlSocketServer(workspace_manager=wm, config_manager=cm, socket_path=sock_path)
    await ctl.start()

    try:
        # Control socket has 0600 permissions
        sock_mode = stat.S_IMODE(sock_path.stat().st_mode)
        assert sock_mode == 0o600

        ws_res = _unwrap(await mcp.call_tool("create_workspace", {"path": str(work_dir)}))
        ws_id = ws_res["workspace_id"]
        yield_res = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 30", "workspace_id": ws_id, "yield_time_ms": 200},
            )
        )
        assert yield_res["running"] is True
        sess_id = yield_res["session_id"]

        log_audit(
            command="echo hello",
            mode="unrestricted",
            allowed=True,
            workspace_id=ws_id,
            session_id=sess_id,
            duration_ms=12.5,
            output="hello\n",
            exit_code=0,
            cwd=str(work_dir),
            tool="exec_command",
        )

        app = create_ui_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8765"
        ) as client:
            # 1. Cross-origin / DNS-rebinding guards
            bad_host = await client.get("/api/overview", headers={"Host": "evil.example"})
            assert bad_host.status_code == 403

            bad_origin = await client.post(
                "/api/init",
                headers={"Origin": "https://evil.example"},
            )
            assert bad_origin.status_code == 403

            bad_fetch = await client.post(
                "/api/init",
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert bad_fetch.status_code == 403

            # 2. Built SPA static index served
            idx = await client.get("/")
            assert idx.status_code == 200
            assert "mcp-term" in idx.text

            # 3. Overview & live workspaces via Unix control socket
            ov = await client.get("/api/overview")
            assert ov.status_code == 200
            ov_data = ov.json()
            assert ov_data["ipc_connected"] is True
            assert len(ov_data["workspaces"]) == 1
            assert ov_data["workspaces"][0]["workspace_id"] == ws_id
            assert isinstance(ov_data["workspaces"][0]["age_seconds"], (int, float))
            assert ov_data["workspaces"][0]["age_seconds"] >= 0
            assert any(
                s["session_id"] == sess_id
                and s["running"]
                and isinstance(s["age_seconds"], (int, float))
                and s["age_seconds"] >= 0
                for s in ov_data["workspaces"][0]["sessions"]
            )
            audit_summary = ov_data["audit_summary"]
            assert audit_summary["total_commands"] >= 2
            assert audit_summary["commands_last_hour"] >= 2
            assert audit_summary["commands_per_minute_1h"] > 0
            assert len(audit_summary["commands_per_minute_buckets"]) == 60
            assert audit_summary["workspace_command_counts"][ws_id] >= 2

            # 4. Mode override + kill PTY session + close workspace via Control Plane API
            ov_mode = await client.post(
                f"/api/workspaces/{ws_id}/mode",
                json={"mode": "allowlist"},
            )
            assert ov_mode.status_code == 200
            assert ov_mode.json()["workspace"]["effective_mode"] == "allowlist"

            kill_resp = await client.post(
                f"/api/workspaces/{ws_id}/sessions/{sess_id}/kill",
                json={"signal": "SIGKILL"},
            )
            assert kill_resp.status_code == 200
            assert kill_resp.json()["killed_session_id"] == sess_id

            close_resp = await client.post(f"/api/workspaces/{ws_id}/close")
            assert close_resp.status_code == 200
            assert close_resp.json()["closed"] is True

            # 5. Config update + ModeRule resolution test
            new_cfg = ov_data["config"]
            new_cfg["allowlist"]["commands"].append("python3")
            new_cfg["mode_rules"] = [{"path": str(work_dir), "mode": "sandbox"}]
            put_cfg = await client.put("/api/config", json={"config": new_cfg})
            assert put_cfg.status_code == 200
            assert any("python3" in w for w in put_cfg.json()["warnings"])

            res_path = await client.post(
                "/api/config/resolve-path", json={"path": str(work_dir / "nested")}
            )
            assert res_path.status_code == 200
            assert res_path.json()["effective_mode"] == "sandbox"
            assert res_path.json()["source"] == "mode_rule"

            # 6. Init & masked secrets.env updates (never leaks secret values!)
            init_resp = await client.post("/api/init")
            assert init_resp.status_code == 200
            assert secrets_path.exists()
            assert stat.S_IMODE(secrets_path.stat().st_mode) == 0o600

            sec_put = await client.put(
                "/api/secrets",
                json={
                    "google_client_id": "cid-secret-123",
                    "google_client_secret": "super-secret-xyz",
                    "allowed_email": "me@example.com",
                    "base_url": "https://node.tailnet.ts.net",
                },
            )
            assert sec_put.status_code == 200
            sec_json = sec_put.json()["secrets"]
            assert sec_json["google_client_id_set"] is True
            assert sec_json["google_client_secret_set"] is True
            assert sec_json["allowed_email"] == "me@example.com"
            assert "super-secret-xyz" not in json.dumps(sec_json)
            assert "cid-secret-123" not in json.dumps(sec_json)

            # 7. Audit filter query
            aud = await client.get("/api/audit?mode=unrestricted&allowed=true&q=hello")
            assert aud.status_code == 200
            assert aud.json()["total_matching"] >= 1

        # Also verify direct send_control_request reset_all_workspaces
        ping = await send_control_request("ping", socket_path=sock_path)
        assert ping["ok"] is True
    finally:
        await ctl.stop()
        wm.close_all()


def test_cli_ui_refuses_non_loopback() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["ui", "--host", "0.0.0.0", "--no-open"])
    assert res.exit_code == 1
    assert "SECURITY ERROR" in res.output


@pytest.mark.asyncio
async def test_detached_serve_lifecycle_via_ui_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_path = cfg_dir / "config.toml"
    secrets_path = cfg_dir / "secrets.env"
    audit_path = data_dir / "audit.jsonl"
    sock_path = data_dir / "control.sock"

    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_SECRETS_PATH", str(secrets_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))

    save_config(Config(mode="allowlist"), cfg_path)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    app = create_ui_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://127.0.0.1:8765"
    ) as client:
        try:
            start_resp = await client.post(
                "/api/serve/start", json={"host": "127.0.0.1", "port": port}
            )
            assert start_resp.status_code == 200
            serve_info = start_resp.json()["serve"]
            assert serve_info["running"] is True
            assert serve_info["control_socket_connected"] is True
            assert serve_info["port"] == port

            logs_resp = await client.get("/api/serve/logs?tail=50")
            assert logs_resp.status_code == 200
            assert Path(logs_resp.json()["log_path"]).exists()
        finally:
            stop_resp = await client.post("/api/serve/stop")
            assert stop_resp.status_code == 200
            assert stop_resp.json()["serve"]["running"] is False


@pytest.mark.asyncio
async def test_adversarial_symlink_escape_mode_override_preservation_and_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "data" / "audit.jsonl"))

    pinned_sb = tmp_path / "pinned_sb"
    outside = tmp_path / "outside"
    host_ws = tmp_path / "host_ws"
    sub_dir = host_ws / "sub"
    pinned_sb.mkdir()
    outside.mkdir()
    sub_dir.mkdir(parents=True)
    (outside / "secret.txt").write_text("do-not-read", encoding="utf-8")

    # Symlink inside sandbox-pinned directory pointing outside
    (pinned_sb / "escape").symlink_to(outside)

    cfg_path = tmp_path / "config.toml"
    cfg = Config(
        mode="allowlist",
        mode_rules=[ModeRule(path=str(pinned_sb), mode="sandbox")],
    )
    save_config(cfg, cfg_path)

    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(config_manager=cm)
    mcp = create_mcp_server(config_manager=cm, workspace_manager=wm)

    try:
        # 1. Symlink inside sandbox-pinned ModeRule MUST be blocked before host fallback
        esc_res = _unwrap(
            await mcp.call_tool("create_workspace", {"path": str(pinned_sb / "escape")})
        )
        assert esc_res["allowed"] is False
        assert esc_res["mode"] == "sandbox"
        assert "escapes" in esc_res["error"]

        # 2. Shell state (cd + env) survives live ModeOverride allowlist <-> unrestricted,
        # and editing sandbox.share_net does NOT reset host workspaces.
        ws_res = _unwrap(await mcp.call_tool("create_workspace", {"path": str(host_ws)}))
        ws_id = ws_res["workspace_id"]

        r1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "cd sub", "workspace_id": ws_id},
            )
        )
        assert r1["allowed"] is True
        assert r1["cwd"] == str(sub_dir)

        wm.set_workspace_mode_override(ws_id, "unrestricted")
        r2 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "export KEEPVAR=xyz && pwd", "workspace_id": ws_id},
            )
        )
        assert r2["allowed"] is True
        assert r2["mode"] == "unrestricted"
        assert r2["session_reset"] is False
        assert str(sub_dir) in r2["output"]

        # Edit sandbox.share_net in config.toml; host workspace must NOT respawn
        updated_cfg = Config(
            mode="allowlist",
            mode_rules=[ModeRule(path=str(pinned_sb), mode="sandbox")],
        )
        updated_cfg.sandbox.share_net = False
        save_config(updated_cfg, cfg_path)

        wm.set_workspace_mode_override(ws_id, "allowlist")
        # In allowlist mode, read_file/write_file/apply_patch/pty=False follow effective mode
        r3 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "pwd", "workspace_id": ws_id, "pty": False},
            )
        )
        assert r3["allowed"] is True
        assert r3["mode"] == "allowlist"
        assert str(sub_dir) in r3["output"]

        # write_file and apply_patch work under unrestricted override while global mode is allowlist
        wm.set_workspace_mode_override(ws_id, "unrestricted")
        wf = _unwrap(
            await mcp.call_tool(
                "write_file",
                {"path": "hello.txt", "content": "one\n", "workspace_id": ws_id},
            )
        )
        assert wf["allowed"] is True
        assert wf["mode"] == "unrestricted"

        pf_fail = _unwrap(
            await mcp.call_tool(
                "apply_patch",
                {
                    "patch": "*** Begin Patch\n*** Update File: hello.txt\n@@\n-MISSING\n+two\n*** End Patch",
                    "workspace_id": ws_id,
                },
            )
        )
        assert pf_fail["applied"] is False
        assert pf_fail["mode"] == "unrestricted"

        # 3. Newly added sandbox ModeRule overrides stale ModeOverride on host_ws
        sb_rule_cfg = Config(
            mode="allowlist",
            mode_rules=[
                ModeRule(path=str(pinned_sb), mode="sandbox"),
                ModeRule(path=str(host_ws), mode="sandbox"),
            ],
        )
        save_config(sb_rule_cfg, cfg_path)
        rejected = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "pwd", "workspace_id": ws_id},
            )
        )
        assert rejected["allowed"] is False
        assert rejected["mode"] == "sandbox"
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_adversarial_ui_guards_secrets_roundtrip_and_sse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_term.config import load_secrets

    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_path = cfg_dir / "config.toml"
    secrets_path = cfg_dir / "secrets.env"
    audit_path = data_dir / "audit.jsonl"
    sock_path = data_dir / "control.sock"

    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_SECRETS_PATH", str(secrets_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))

    save_config(Config(mode="allowlist"), cfg_path)

    app = create_ui_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://127.0.0.1:8765"
    ) as client:
        # Cross-port localhost CSRF & malformed Host / Content-Type rejections
        assert (
            await client.get("/api/overview", headers={"Host": ":8765"})
        ).status_code == 403
        assert (
            await client.post(
                "/api/init", headers={"Sec-Fetch-Site": "same-site"}
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/init",
                headers={"Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:3000"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/init",
                headers={"Content-Type": "text/plain"},
                content=b"{}",
            )
        ).status_code == 415

        # Invalid ports & empty config return 400 (never 500)
        assert (
            await client.post("/api/serve/start", json={"port": "abc"})
        ).status_code == 400
        assert (
            await client.post("/api/tunnel/up", json={"port": 99999})
        ).status_code == 400
        assert (await client.put("/api/config", json={})).status_code == 400
        assert (
            await client.put(
                "/api/config",
                json={"config": {"mode": "allowlist", "mode_rules": [{"path": "relative/path", "mode": "sandbox"}]}},
            )
        ).status_code == 400

        # Secrets round-trip preserves quotes & backslashes and strips CR injection
        await client.post("/api/init")
        tricky_secret = 'a\\b"c'
        sec_resp = await client.put(
            "/api/secrets",
            json={
                "google_client_secret": tricky_secret,
                "allowed_email": "me@example.com\rEVIL=injected",
            },
        )
        assert sec_resp.status_code == 200
        loaded = load_secrets(secrets_path)
        assert loaded["GOOGLE_CLIENT_SECRET"] == tricky_secret
        assert "EVIL" not in loaded
        assert loaded["ALLOWED_EMAIL"] == "me@example.comEVIL=injected"

        # Mocked tunnel up/down & panic kill
        monkeypatch.setattr(
            "mcp_term.ui_server.tunnel_up",
            lambda port: {
                "dns_name": "box.tail.ts.net",
                "base_url": "https://box.tail.ts.net",
                "mcp_url": "https://box.tail.ts.net/mcp",
                "callback_url": "https://box.tail.ts.net/auth/callback",
                "status": {"available": True, "active": True, "dns_name": "box.tail.ts.net", "raw": "ok", "mcp_url": "https://box.tail.ts.net/mcp", "callback_url": "https://box.tail.ts.net/auth/callback"},
            },
        )
        monkeypatch.setattr(
            "mcp_term.ui_server.tunnel_down",
            lambda: {"stopped": True, "status": {"available": True, "active": False, "dns_name": "box.tail.ts.net", "raw": "off", "mcp_url": "https://box.tail.ts.net/mcp", "callback_url": "https://box.tail.ts.net/auth/callback"}},
        )
        tup = await client.post("/api/tunnel/up", json={"port": 8000})
        assert tup.status_code == 200
        assert tup.json()["status"]["active"] is True
        tdown = await client.post("/api/tunnel/down")
        assert tdown.status_code == 200
        assert tdown.json()["stopped"] is True

        # SSE stream emits initial snapshot event cleanly over real HTTP
        import socket
        import uvicorn

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sse_port = sock.getsockname()[1]

        uv_cfg = uvicorn.Config(
            app, host="127.0.0.1", port=sse_port, log_level="error", access_log=False
        )
        uv_server = uvicorn.Server(uv_cfg)
        serve_task = asyncio.create_task(uv_server.serve())
        try:
            while not uv_server.started:
                await asyncio.sleep(0.05)

            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{sse_port}", timeout=5.0
            ) as http_client:
                async with http_client.stream("GET", "/api/events") as sse:
                    assert sse.status_code == 200
                    lines: list[str] = []
                    async for line in sse.aiter_lines():
                        lines.append(line)
                        if line.startswith("data: "):
                            break
                    assert any(l == "event: snapshot" for l in lines)
                    data_line = next(l for l in lines if l.startswith("data: "))
                    snap = json.loads(data_line[len("data: "):])
                    assert "serve" in snap and "config" in snap
        finally:
            uv_server.should_exit = True
            await asyncio.wait_for(serve_task, timeout=5.0)


@pytest.mark.asyncio
async def test_port_collision_false_readiness_and_fast_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket
    import time

    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_path = cfg_dir / "config.toml"
    secrets_path = cfg_dir / "secrets.env"
    audit_path = data_dir / "audit.jsonl"
    sock_path = data_dir / "control.sock"

    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_SECRETS_PATH", str(secrets_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))
    save_config(Config(mode="allowlist"), cfg_path)

    # 1. UI-port collision returns HTTP 409 on both start and restart
    ui_app = create_ui_app(bound_host="127.0.0.1", bound_port=8765)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ui_app), base_url="http://127.0.0.1:8765"
    ) as ui_client:
        r_start = await ui_client.post(
            "/api/serve/start", json={"host": "127.0.0.1", "port": 8765}
        )
        assert r_start.status_code == 409
        assert "detail" in r_start.json() and "error" in r_start.json()

        r_start_lh = await ui_client.post(
            "/api/serve/start", json={"host": "localhost", "port": 8765}
        )
        assert r_start_lh.status_code == 409

        r_restart = await ui_client.post(
            "/api/serve/restart", json={"host": "127.0.0.1", "port": 8765}
        )
        assert r_restart.status_code == 409

        # Unknown /api/* GET routes return 404 JSON instead of SPA index.html
        not_found = await ui_client.get("/api/does-not-exist")
        assert not_found.status_code == 404
        assert "detail" in not_found.json()

    # 2. External occupied port returns 409, and even without pre-check uvicorn bind failure raises
    app = create_ui_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
    ) as client:
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        busy_port = blocker.getsockname()[1]
        try:
            res_busy = await client.post(
                "/api/serve/start", json={"host": "127.0.0.1", "port": busy_port}
            )
            assert res_busy.status_code == 409
            ov = await client.get("/api/overview")
            assert ov.json()["serve"]["running"] is False
            assert ov.json()["serve"]["control_socket_connected"] is False

            # Bypass pre-check to verify server.py does not expose control.sock before HTTP bind
            with monkeypatch.context() as mp:
                mp.setattr("mcp_term.lifecycle._ensure_port_available", lambda h, p: None)
                res_child_fail = await client.post(
                    "/api/serve/start", json={"host": "127.0.0.1", "port": busy_port}
                )
            assert res_child_fail.status_code == 400
            assert not sock_path.exists()
            assert not (data_dir / "serve.pid").exists()
        finally:
            blocker.close()

    # 3. Start -> start-different-port rejected -> restart-to-busy-port preserves running -> fast restart & stop
    from mcp_term.lifecycle import find_serve_pids
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1, socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as s2:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        port_a = s1.getsockname()[1]
        port_b = s2.getsockname()[1]

    app2 = create_ui_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app2), base_url="http://127.0.0.1:8765"
    ) as client:
        try:
            r1 = await client.post(
                "/api/serve/start", json={"host": "127.0.0.1", "port": port_a}
            )
            assert r1.status_code == 200
            pid_a = r1.json()["serve"]["pid"]
            assert pid_a is not None

            # Starting on a different port while running must fail with 409
            r_diff = await client.post(
                "/api/serve/start", json={"host": "127.0.0.1", "port": port_b}
            )
            assert r_diff.status_code == 409

            # Restarting onto an occupied port must fail 409 WITHOUT killing port_a server
            blocker2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocker2.bind(("127.0.0.1", port_b))
            blocker2.listen(1)
            try:
                r_bad_restart = await client.post(
                    "/api/serve/restart", json={"host": "127.0.0.1", "port": port_b}
                )
                assert r_bad_restart.status_code == 409
                ov_still = await client.get("/api/overview")
                assert ov_still.json()["serve"]["running"] is True
                assert ov_still.json()["serve"]["pid"] == pid_a
            finally:
                blocker2.close()

            # Removing serve.pid under MCP_TERM_DATA_DIR still finds the running serve PID via /proc
            (data_dir / "serve.pid").unlink()
            assert pid_a in find_serve_pids()

            # Restart to free port_b must complete without the 5s SIGTERM hang
            t0 = time.monotonic()
            r2 = await client.post(
                "/api/serve/restart", json={"host": "127.0.0.1", "port": port_b}
            )
            restart_elapsed = time.monotonic() - t0
            assert r2.status_code == 200
            assert r2.json()["serve"]["port"] == port_b
            assert r2.json()["serve"]["pid"] != pid_a
            assert restart_elapsed < 4.5

            # Restart with omitted port inherits port_b
            r3 = await client.post("/api/serve/restart", json={})
            assert r3.status_code == 200
            assert r3.json()["serve"]["port"] == port_b
        finally:
            await client.post("/api/serve/stop")


@pytest.mark.asyncio
async def test_panic_kill_without_tailscale_config_bounds_and_log_tail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket
    from mcp_term.lifecycle import read_serve_logs

    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_path = cfg_dir / "config.toml"
    secrets_path = cfg_dir / "secrets.env"
    audit_path = data_dir / "audit.jsonl"
    sock_path = data_dir / "control.sock"

    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_SECRETS_PATH", str(secrets_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))
    save_config(Config(mode="allowlist"), cfg_path)

    # 1. Config bounds validation rejects invalid shell/workspace limits
    app = create_ui_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
    ) as client:
        base_cfg = (await client.get("/api/config")).json()["config"]

        bad_bytes = json.loads(json.dumps(base_cfg))
        bad_bytes["shell"]["max_output_bytes"] = 64
        assert (await client.put("/api/config", json={"config": bad_bytes})).status_code == 400

        bad_timeout = json.loads(json.dumps(base_cfg))
        bad_timeout["shell"]["default_timeout_seconds"] = 300
        bad_timeout["shell"]["max_timeout_seconds"] = 60
        assert (await client.put("/api/config", json={"config": bad_timeout})).status_code == 400

        bad_ws = json.loads(json.dumps(base_cfg))
        bad_ws["workspace"]["max_workspaces"] = 0
        assert (await client.put("/api/config", json={"config": bad_ws})).status_code == 400

        bad_ttl = json.loads(json.dumps(base_cfg))
        bad_ttl["workspace"]["idle_ttl_seconds"] = -5
        assert (await client.put("/api/config", json={"config": bad_ttl})).status_code == 400

        # 2. read_serve_logs tail-seeking returns exact tail on >100 KiB log
        log_path = data_dir / "serve.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_lines = [f"line-{i:04d} " + ("x" * 100) for i in range(1200)]
        log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        assert read_serve_logs(tail=5) == log_lines[-5:]

        # 3. panic_kill still terminates serve when tailscale CLI is missing
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        st = await client.post("/api/serve/start", json={"host": "127.0.0.1", "port": port})
        assert st.status_code == 200

        def _no_tailscale(*_args: Any, **_kwargs: Any) -> Any:
            raise FileNotFoundError("tailscale")

        monkeypatch.setattr("mcp_term.lifecycle.subprocess.run", _no_tailscale)
        td = await client.post("/api/tunnel/down")
        assert td.status_code == 400

        pk = await client.post("/api/kill")
        assert pk.status_code == 200
        pk_json = pk.json()
        assert pk_json["killed_count"] >= 1
        assert pk_json["serve"]["running"] is False
        assert pk_json["tunnel_error"]


@pytest.mark.asyncio
async def test_dynamic_allowed_emails_and_sandbox_rule_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_term.auth import AllowlistedGoogleTokenVerifier, parse_allowed_emails

    cfg_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    cfg_path = cfg_dir / "config.toml"
    audit_path = data_dir / "audit.jsonl"
    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))

    # 1. Dynamic allowed_emails hot-reload (including cache invalidation on removal)
    save_config(Config(mode="allowlist", allowed_emails=[]), cfg_path)
    cm = ConfigManager(cfg_path)

    class _FakeResp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self.status_code = 200
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        is_closed = False

        async def get(self, url: str, headers: dict[str, str] | None = None) -> _FakeResp:
            if "tokeninfo" in url:
                return _FakeResp(
                    {
                        "aud": "cid",
                        "sub": "sub-2",
                        "scope": "openid email",
                        "expires_in": 3600,
                        "email": "second@example.com",
                        "email_verified": True,
                    }
                )
            return _FakeResp({"email": "second@example.com", "verified_email": True})

        async def aclose(self) -> None:
            pass

    verifier = AllowlistedGoogleTokenVerifier(
        allowed_email="primary@example.com",
        audience="cid",
        http_client=_FakeClient(),  # type: ignore[arg-type]
        allowed_emails_provider=lambda: (
            frozenset({"primary@example.com"})
            | parse_allowed_emails(cm.get_config()[0].allowed_emails)
        ),
    )

    assert await verifier.verify_token("tok-second") is None
    save_config(Config(mode="allowlist", allowed_emails=["second@example.com"]), cfg_path)
    tok = await verifier.verify_token("tok-second")
    assert tok is not None and tok.claims["email"] == "second@example.com"
    # Removing from config.toml must reject even cached tokens
    save_config(Config(mode="allowlist", allowed_emails=[]), cfg_path)
    assert await verifier.verify_token("tok-second") is None

    # 2. /api/config/resolve-path matches lexical sandbox check & override/rule deletion guards
    pinned_sb = tmp_path / "pinned_sb"
    unrest_dir = tmp_path / "unrest_dir"
    global_sb = tmp_path / "global_sb"
    host_dir = tmp_path / "host_dir"
    pinned_sb.mkdir()
    unrest_dir.mkdir()
    global_sb.mkdir()
    host_dir.mkdir()
    (pinned_sb / "escape").symlink_to(unrest_dir)

    cfg = Config(
        mode="sandbox",
        mode_rules=[
            ModeRule(path=str(pinned_sb), mode="sandbox"),
            ModeRule(path=str(unrest_dir), mode="unrestricted"),
            ModeRule(path=str(host_dir), mode="allowlist"),
        ],
    )
    cfg.sandbox.workspace_dir = str(global_sb)
    save_config(cfg, cfg_path)

    app = create_ui_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
    ) as client:
        res_sym = await client.post(
            "/api/config/resolve-path", json={"path": str(pinned_sb / "escape" / "sub")}
        )
        assert res_sym.status_code == 200
        assert res_sym.json()["effective_mode"] == "sandbox"

    wm = WorkspaceManager(config_manager=cm)
    mcp = create_mcp_server(config_manager=cm, workspace_manager=wm)
    try:
        ws_sb = _unwrap(await mcp.call_tool("create_workspace", {"path": str(pinned_sb)}))
        ws_host = _unwrap(await mcp.call_tool("create_workspace", {"path": str(host_dir)}))

        # Deleting the pinning sandbox ModeRule while global mode=sandbox must invalidate ws_sb
        cfg_no_pin = Config(
            mode="sandbox",
            mode_rules=[ModeRule(path=str(host_dir), mode="sandbox")],
        )
        cfg_no_pin.sandbox.workspace_dir = str(global_sb)
        save_config(cfg_no_pin, cfg_path)

        sb_after_del = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "pwd", "workspace_id": ws_sb["workspace_id"]},
            )
        )
        assert sb_after_del["allowed"] is False
        assert "Sandbox Root configuration changed" in (sb_after_del["error"] or "")

        # Host workspace now shadowed by a sandbox ModeRule must reject ModeOverride
        with pytest.raises(ValueError, match="sandbox"):
            wm.set_workspace_mode_override(ws_host["workspace_id"], "unrestricted")
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_control_ipc_reset_all_drains_and_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_term.audit import read_audit_records

    cfg_path = tmp_path / "cfg" / "config.toml"
    data_dir = tmp_path / "data"
    audit_path = data_dir / "audit.jsonl"
    sock_path = data_dir / "control.sock"
    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("MCP_TERM_CONTROL_SOCKET", str(sock_path))

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    save_config(Config(mode="allowlist"), cfg_path)

    cm = ConfigManager(cfg_path)
    wm = WorkspaceManager(config_manager=cm)
    ctl = ControlSocketServer(workspace_manager=wm, config_manager=cm, socket_path=sock_path)
    await ctl.start()
    try:
        ws, _ = wm.create_workspace(str(work_dir))
        spill_file = ws.spillover_dir / "out_keep.txt"
        spill_file.write_text("keep", encoding="utf-8")

        with wm.use_workspace(ws.workspace_id):
            res = await send_control_request("reset_all_workspaces", socket_path=sock_path)
            assert res["ok"] is True
            assert res["data"]["closed_count"] == 1
            assert spill_file.exists()

        assert not spill_file.exists()
        records = read_audit_records(tail=10, audit_file=audit_path)
        assert any(
            r.get("tool") == "control_plane"
            and r.get("command") == "<control:reset_all_workspaces>"
            for r in records
        )
    finally:
        await ctl.stop()
        wm.close_all()




