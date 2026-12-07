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
            assert any(s["session_id"] == sess_id and s["running"] for s in ov_data["workspaces"][0]["sessions"])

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


