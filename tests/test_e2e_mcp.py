"""End-to-end tests for FastMCP HTTP server and v2 Codex-inspired tools."""

import asyncio
import os
from pathlib import Path
import pytest
from cryptography.fernet import Fernet
import httpx

from mcp_term.audit import read_audit_records
from mcp_term.auth import AllowlistedGoogleProvider
from mcp_term.config import Config, ConfigManager, save_config
from mcp_term.context import ContextHarness
from mcp_term.server import create_http_app, create_mcp_server
from mcp_term.shell import StatefulShellManager
from mcp_term.workspace import WorkspaceManager


def _unwrap(res):
    return getattr(res, "structured_content", None) or res


async def _create_ws(mcp, path: Path | str) -> dict:
    res = await mcp.call_tool("create_workspace", {"path": str(path)})
    data = _unwrap(res)
    assert data["allowed"] is True, f"create_workspace failed: {data}"
    return data


@pytest.fixture
def test_environment(tmp_path: Path):
    config_file = tmp_path / "config.toml"
    cfg = Config()
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["ls", "pwd", "echo", "cat", "sleep", "apply_patch"]
    cfg.sandbox.workspace_dir = str(tmp_path / "workspace")
    save_config(cfg, config_file)

    cm = ConfigManager(config_path=config_file)

    # Isolated global agents dir for deterministic tests
    global_agents = tmp_path / "global_agents"
    skill_dir = global_agents / "skills" / "demo-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo-skill\ndescription: Demo skill for testing\n---\n# Demo\nDo demo.\n",
        encoding="utf-8",
    )
    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )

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
    old_audit = os.environ.get("MCP_TERM_AUDIT_PATH")
    os.environ["MCP_TERM_AUDIT_PATH"] = str(audit_path)

    yield {
        "provider": provider,
        "config_manager": cm,
        "context_harness": ch,
        "audit_path": audit_path,
        "config_file": config_file,
        "tmp_path": tmp_path,
    }

    if old_audit:
        os.environ["MCP_TERM_AUDIT_PATH"] = old_audit
    else:
        os.environ.pop("MCP_TERM_AUDIT_PATH", None)


@pytest.mark.asyncio
async def test_oauth_metadata_discovery_and_401(test_environment):
    provider = test_environment["provider"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]

    mcp = create_mcp_server(
        auth_provider=provider,
        config_manager=cm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )
    app = create_http_app(mcp, path="/mcp")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://example.com"
    ) as client:
        r_prot = await client.get("/.well-known/oauth-protected-resource")
        assert r_prot.status_code == 200
        prot_data = r_prot.json()
        assert "resource" in prot_data
        assert "authorization_servers" in prot_data

        r_auth = await client.get("/.well-known/oauth-authorization-server")
        assert r_auth.status_code == 200
        auth_data = r_auth.json()
        assert "S256" in auth_data.get("code_challenge_methods_supported", [])
        assert "registration_endpoint" in auth_data
        assert "authorization_endpoint" in auth_data
        assert "token_endpoint" in auth_data
        assert "revocation_endpoint" in auth_data

        r_mcp = await client.post("/mcp", json={})
        assert r_mcp.status_code == 401
        www_auth = r_mcp.headers.get("www-authenticate", "")
        assert "Bearer" in www_auth
        assert "resource_metadata=" in www_auth


@pytest.mark.asyncio
async def test_exec_command_delta_context_and_audit(test_environment):
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    audit_path = test_environment["audit_path"]
    tmp_path = test_environment["tmp_path"]

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/feat-v2\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("Always write tests first.", encoding="utf-8")

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        # 1. create_workspace in repo emits project_rules + available_skills + git_branch
        ws_data = await _create_ws(mcp, repo)
        ws_id = ws_data["workspace_id"]
        assert ws_data["cwd"] == str(repo.resolve())
        assert ws_data["git_branch"] == "feat-v2"
        assert any("Always write tests first." in r["content"] for r in ws_data["project_rules"])
        assert any(s["name"] == "demo-skill" for s in ws_data["available_skills"])

        # 2. First exec_command in same repo omits unchanged project_rules and available_skills
        data1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "echo 'test 123'", "workspace_id": ws_id},
            )
        )
        assert data1["allowed"] is True
        assert data1["running"] is False
        assert data1["exit_code"] == 0
        assert "test 123" in data1["output"]
        assert "project_rules" not in data1
        assert "available_skills" not in data1

        # 3. Blocked command in allowlist mode
        data3 = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "rm -rf /", "workspace_id": ws_id}
            )
        )
        assert data3["allowed"] is False
        assert data3["exit_code"] is None
        assert data3["error"] is not None

        # 4. Reset clears context hashes, returns to workspace root path, and re-emits catalog
        data4 = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "", "reset": True, "workspace_id": ws_id}
            )
        )
        assert data4["session_reset"] is True
        assert data4["cwd"] == str(repo.resolve())
        assert "available_skills" in data4

        records = read_audit_records(tail=10, audit_file=audit_path)
        assert len(records) >= 4
        assert any("test 123" in r["command"] and r.get("workspace_id") == ws_id for r in records)
        assert any("rm -rf /" in r["command"] and not r["allowed"] for r in records)
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_exec_command_yield_write_stdin_and_max_output(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    # Switch to unrestricted for interactive read & python output test
    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, tmp_path))["workspace_id"]

        # Start a command that waits for stdin, yield quickly after 300ms
        data1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "echo 'PROMPT:'; read -r ans; echo \"GOT:$ans\"",
                    "yield_time_ms": 300,
                    "workspace_id": ws_id,
                },
            )
        )
        assert data1["running"] is True
        assert data1["exit_code"] is None
        assert "PROMPT:" in data1["output"]
        sid = data1["session_id"]

        # Send interactive input via write_stdin and wait for completion
        data2 = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": sid,
                    "workspace_id": ws_id,
                    "chars": "hello-codex\n",
                    "yield_time_ms": 5000,
                },
            )
        )
        assert data2["running"] is False
        assert data2["exit_code"] == 0
        assert "GOT:hello-codex" in data2["output"]

        # Per-call max_output_bytes truncation
        data3 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "python3 -c \"print('A' * 5000)\"",
                    "max_output_bytes": 512,
                    "workspace_id": ws_id,
                },
            )
        )
        assert data3["exit_code"] == 0
        assert "truncated" in data3["output"]
        assert len(data3["output"]) < 1000
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_apply_patch_and_load_skill_e2e(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, tmp_path))["workspace_id"]

        # apply_patch immediately resolves relative paths against create_workspace path (no prior exec_command needed)
        patch1 = """*** Begin Patch
*** Add File: sample.py
+def greet():
+    return "hi"
*** End Patch"""
        p_data = _unwrap(
            await mcp.call_tool(
                "apply_patch", {"patch": patch1, "workspace_id": ws_id}
            )
        )
        assert p_data["applied"] is True
        assert p_data["added"] == ["sample.py"]
        assert p_data["cwd"] == str(tmp_path.resolve())
        assert (tmp_path / "sample.py").exists()

        # load_skill first call -> loaded; second call -> already_loaded; force=True -> loaded
        d1 = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "demo-skill", "workspace_id": ws_id}
            )
        )
        assert d1["status"] == "loaded"
        assert "Do demo." in d1["content"]

        d2 = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "demo-skill", "workspace_id": ws_id}
            )
        )
        assert d2["status"] == "already_loaded"
        assert "in this workspace" in d2["note"]

        d3 = _unwrap(
            await mcp.call_tool(
                "load_skill",
                {"name": "demo-skill", "force": True, "workspace_id": ws_id},
            )
        )
        assert d3["status"] == "loaded"
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_mode1_sigint_write_stdin_cannot_bypass_allowlist(test_environment):
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, tmp_path))["workspace_id"]

        # Start an allowlisted command that yields
        d1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 10", "yield_time_ms": 200, "workspace_id": ws_id},
            )
        )
        assert d1["running"] is True
        sid = d1["session_id"]

        # Send Ctrl+C via write_stdin: must terminate command and mark running=False
        d2 = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": sid,
                    "workspace_id": ws_id,
                    "chars": "\x03",
                    "yield_time_ms": 2000,
                },
            )
        )
        assert d2["running"] is False

        # Subsequent write_stdin trying to inject an unvalidated shell command MUST fail
        d3 = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": sid,
                    "workspace_id": ws_id,
                    "chars": "echo BYPASSED\n",
                    "yield_time_ms": 1000,
                },
            )
        )
        assert d3["error"] is not None
        assert "BYPASSED" not in d3["output"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_ast_block_sudo_bypasses_blocked(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    cfg.unrestricted.block_sudo = True
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, tmp_path))["workspace_id"]
        for cmd in [
            "true && sudo ls",
            "echo hi; /usr/bin/sudo id",
            "env FOO=1 sudo id",
            "command sudo id",
            "'sudo' ls",
            r"\sudo ls",
        ]:
            data = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": cmd, "workspace_id": ws_id}
                )
            )
            assert data["allowed"] is False, f"Expected block_sudo to reject: {cmd}"
            assert "Privilege escalation" in (data["error"] or "")
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_mode1_workdir_reset_dash_and_precedence(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    dash_dir = allowed_dir / "-dashdir"
    dash_dir.mkdir()

    cfg = cm.get_config()[0]
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["echo", "pwd"]
    cfg.allowlist.allowed_roots = [str(allowed_dir)]
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, allowed_dir))["workspace_id"]

        # 1. Entering -dashdir inside allowed_dir works
        d_ok = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "pwd", "workdir": str(dash_dir), "workspace_id": ws_id},
            )
        )
        assert d_ok["allowed"] is True
        assert d_ok["exit_code"] == 0

        # 2. Passing reset=True resets to allowed_dir, so workdir='..' escapes allowed_roots
        d_reset = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "pwd",
                    "workdir": "..",
                    "reset": True,
                    "workspace_id": ws_id,
                },
            )
        )
        assert d_reset["allowed"] is False
        assert "Directory boundary violation" in (d_reset["error"] or "")

        # 3. Failed cd with chained '; echo LEAKED' must NOT execute 'echo LEAKED'
        missing = allowed_dir / "does-not-exist"
        d_chain = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "echo first; echo LEAKED",
                    "workdir": str(missing),
                    "workspace_id": ws_id,
                },
            )
        )
        assert d_chain["exit_code"] != 0
        assert "LEAKED" not in d_chain["output"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_dead_pty_literal_marker_and_truncate_math(test_environment):
    from mcp_term.shell import truncate_output

    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        proj = tmp_path / "proj_respawn"
        proj.mkdir()
        ws_id = (await _create_ws(mcp, proj))["workspace_id"]

        # 1. Dead PTY (exit 7) in exec_command returns running=False and respawns in workspace's initial path
        d_exit = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "exit 7", "workspace_id": ws_id}
            )
        )
        assert d_exit["running"] is False
        assert d_exit["exit_code"] == 7
        assert d_exit["session_reset"] is True
        assert d_exit["cwd"] == str(proj.resolve())

        # 2. Literal __MCP_DONE_ printed by a yielded command does not stall output
        d_lit = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "echo '__MCP_DONE_fake'; sleep 0.6; echo 'AFTER'",
                    "yield_time_ms": 250,
                    "workspace_id": ws_id,
                },
            )
        )
        assert "__MCP_DONE_fake" in d_lit["output"]
        if d_lit["running"]:
            d_lit2 = _unwrap(
                await mcp.call_tool(
                    "write_stdin",
                    {
                        "session_id": d_lit["session_id"],
                        "workspace_id": ws_id,
                        "yield_time_ms": 3000,
                    },
                )
            )
            assert d_lit2["running"] is False
            assert "AFTER" in d_lit2["output"]

        # 3. truncate_output strictly fits within max_bytes=32768 and preserves tail-heavy ratio
        big = b"H" * 10000 + b"M" * 40000 + b"T" * 30000
        capped = truncate_output(big, max_bytes=32768)
        assert len(capped) <= 32768
        assert b"truncated" in capped
        assert capped.startswith(b"H" * 4000)
        assert capped.endswith(b"T" * 15000)
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_auth_fail_closed_when_provider_configured(test_environment):
    provider = test_environment["provider"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    mcp = create_mcp_server(
        auth_provider=provider,
        config_manager=cm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    with pytest.raises(Exception, match="Access denied: missing OAuth"):
        await mcp.call_tool("create_workspace", {"path": str(tmp_path)})

    with pytest.raises(Exception, match="Access denied: missing OAuth"):
        await mcp.call_tool(
            "exec_command", {"command": "echo hi", "workspace_id": "ws_12345678"}
        )


@pytest.mark.asyncio
async def test_diff_review_hardening_regressions(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    # 1. FIFO / named pipe in sandbox workspace does NOT block event loop
    ws_fifo = tmp_path / "fifo_ws"
    ws_fifo.mkdir()
    os.mkfifo(ws_fifo / "AGENTS.md")
    fifo_ch = ContextHarness(
        global_agents_dir=tmp_path / "empty_global",
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )
    delta = fifo_ch.get_delta_context(
        cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws_fifo)
    )
    assert "project_rules" not in delta

    # 2. Mode 1: cd -- - and workdir="-" blocked when allowed_roots is set
    allowed_dir = tmp_path / "roots_dir"
    allowed_dir.mkdir()
    cfg = cm.get_config()[0]
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["pwd", "sleep", "echo"]
    cfg.allowlist.allowed_roots = [str(allowed_dir)]
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, allowed_dir))["workspace_id"]
        for args in [
            {"command": "cd -- -", "workspace_id": ws_id},
            {"command": "pwd", "workdir": "-", "workspace_id": ws_id},
        ]:
            d = _unwrap(await mcp.call_tool("exec_command", args))
            assert d["allowed"] is False, f"Expected cd -- - / workdir='-' blocked: {args}"

        # 3. Mode 1: write_stdin blocks trailing chars with Ctrl+C and arbitrary stdin
        cfg.allowlist.allowed_roots = []
        save_config(cfg, config_file)
        d_y = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 5", "yield_time_ms": 200, "workspace_id": ws_id},
            )
        )
        assert d_y["running"] is True
        sid = d_y["session_id"]

        d_inj = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": sid,
                    "workspace_id": ws_id,
                    "chars": "\x03\necho PWNED\n",
                    "yield_time_ms": 500,
                },
            )
        )
        assert d_inj["allowed"] is False
        assert "PWNED" not in d_inj["output"]

        # Clean interrupt with exact \x03 works
        d_int = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": sid,
                    "workspace_id": ws_id,
                    "chars": "\x03",
                    "yield_time_ms": 1500,
                },
            )
        )
        assert d_int["running"] is False

        # 4. Unrestricted: write_stdin drains finished command before writing + blocks trailing chars on \x03
        cfg.mode = "unrestricted"
        cfg.unrestricted.block_sudo = True
        save_config(cfg, config_file)

        d_short = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "sleep 0.35; echo DONE_NAT",
                    "yield_time_ms": 150,
                    "workspace_id": ws_id,
                },
            )
        )
        if d_short["running"]:
            await asyncio.sleep(0.5)
            d_drain = _unwrap(
                await mcp.call_tool(
                    "write_stdin",
                    {
                        "session_id": d_short["session_id"],
                        "workspace_id": ws_id,
                        "chars": "echo SHOULD_NOT_RUN\n",
                        "yield_time_ms": 1000,
                    },
                )
            )
            assert d_drain["running"] is False
            assert "DONE_NAT" in d_drain["output"]
            assert "SHOULD_NOT_RUN" not in d_drain["output"]

        # 5. AST block_sudo catches wrapper flags, chained wrappers, and timeout/stdbuf
        for cmd in [
            "nice -n 10 sudo id",
            "env -u FOO sudo id",
            "nohup env FOO=1 sudo id",
            "timeout 5 sudo id",
            "stdbuf -o0 sudo id",
        ]:
            d_s = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": cmd, "workspace_id": ws_id}
                )
            )
            assert d_s["allowed"] is False, f"Expected wrapper sudo blocked: {cmd}"
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_final_review_quote_concat_env_s_and_benign_wrappers(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    allowed_dir = tmp_path / "safe_root"
    allowed_dir.mkdir()
    cfg = cm.get_config()[0]
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["pwd", "echo"]
    cfg.allowlist.allowed_roots = [str(allowed_dir)]
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, allowed_dir))["workspace_id"]

        # 1. Quote-concatenation bypasses of cd - and allowed_roots must be blocked
        for cmd in ["cd ''-", 'cd ""-', "cd '/'etc", "echo ~/.config/'mcp-term'/secrets.env"]:
            d = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": cmd, "workspace_id": ws_id}
                )
            )
            assert d["allowed"] is False, f"Expected quote-concat cd blocked: {cmd}"

        # 2. Unrestricted: env -S 'sudo id' blocked, while benign `timeout 5 grep sudo /dev/null` allowed
        cfg.mode = "unrestricted"
        cfg.unrestricted.block_sudo = True
        save_config(cfg, config_file)

        for blocked_cmd in [
            "env -S 'sudo id'",
            "env --split-string='FOO=1 sudo id'",
            "env -S'sudo id'",
        ]:
            d_b = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": blocked_cmd, "workspace_id": ws_id}
                )
            )
            assert d_b["allowed"] is False, f"Expected env -S sudo blocked: {blocked_cmd}"

        d_ok = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "timeout 5 grep sudo /dev/null", "workspace_id": ws_id},
            )
        )
        assert d_ok["allowed"] is True

        # 3. Unrestricted: write_stdin with \x03 + trailing chars returns allowed=False
        d_y = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 5", "yield_time_ms": 150, "workspace_id": ws_id},
            )
        )
        if d_y["running"]:
            d_bad = _unwrap(
                await mcp.call_tool(
                    "write_stdin",
                    {
                        "session_id": d_y["session_id"],
                        "workspace_id": ws_id,
                        "chars": "\x03\necho x\n",
                        "yield_time_ms": 500,
                    },
                )
            )
            assert d_bad["allowed"] is False
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": d_y["session_id"],
                    "workspace_id": ws_id,
                    "chars": "\x03",
                    "yield_time_ms": 1500,
                },
            )
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_multi_workspace_isolation_cwd_skills_rules_reset_and_stdin(test_environment):
    """Verifies isolated cwd, relative apply_patch, load_skill dedup, project_rules deltas,
    scoped reset=True back to workspace root, and write_stdin cross-workspace blocking."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    dir_a = tmp_path / "repo_a"
    dir_b = tmp_path / "repo_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "AGENTS.md").write_text("# Repo A Rules\nAlways use alpha.\n", encoding="utf-8")
    (dir_b / "AGENTS.md").write_text("# Repo B Rules\nAlways use beta.\n", encoding="utf-8")

    now = [1000.0]
    wm = WorkspaceManager(
        config_manager=cm,
        default_context_harness=ch,
        clock=lambda: now[0],
    )
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        # 1. Create two isolated workspaces in dir_a and dir_b
        d_cwa = await _create_ws(mcp, dir_a)
        ws_a = d_cwa["workspace_id"]
        assert ws_a.startswith("ws_") and len(ws_a) == 11
        assert d_cwa["cwd"] == str(dir_a.resolve())
        assert any("Always use alpha." in r["content"] for r in d_cwa.get("project_rules", []))

        d_cwb = await _create_ws(mcp, dir_b)
        ws_b = d_cwb["workspace_id"]
        assert ws_b.startswith("ws_") and ws_b != ws_a
        assert d_cwb["cwd"] == str(dir_b.resolve())
        assert any("Always use beta." in r["content"] for r in d_cwb.get("project_rules", []))

        # Set different env tags in each workspace and verify no cross-talk
        d_a1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "export WS_TAG=alpha && pwd", "workspace_id": ws_a},
            )
        )
        assert d_a1["cwd"] == str(dir_a.resolve())
        assert "project_rules" not in d_a1  # already emitted by create_workspace

        d_b1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "export WS_TAG=beta && cd /tmp && pwd", "workspace_id": ws_b},
            )
        )
        assert d_b1["cwd"] == "/tmp"

        d_a2 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "echo $WS_TAG && pwd", "workspace_id": ws_a},
            )
        )
        assert d_a2["cwd"] == str(dir_a.resolve())
        assert "alpha" in d_a2["output"]

        # Relative apply_patch resolves against Workspace A's cwd, not Workspace B's
        patch_a = "*** Begin Patch\n*** Add File: note.txt\n+from A\n*** End Patch"
        d_pa = _unwrap(
            await mcp.call_tool(
                "apply_patch", {"patch": patch_a, "workspace_id": ws_a}
            )
        )
        assert d_pa["applied"] is True
        assert d_pa["workspace_id"] == ws_a
        assert (dir_a / "note.txt").read_text(encoding="utf-8").strip() == "from A"
        assert not (dir_b / "note.txt").exists()

        # 2. Independent load_skill deduplication per workspace
        d_sa1 = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "demo-skill", "workspace_id": ws_a}
            )
        )
        assert d_sa1["status"] == "loaded"
        assert d_sa1["workspace_id"] == ws_a

        d_sa2 = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "demo-skill", "workspace_id": ws_a}
            )
        )
        assert d_sa2["status"] == "already_loaded"

        d_sb1 = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "demo-skill", "workspace_id": ws_b}
            )
        )
        assert d_sb1["status"] == "loaded"
        assert d_sb1["workspace_id"] == ws_b

        # 3. Scoped reset=True resets Workspace A back to dir_a (and clears env), leaving Workspace B intact
        _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "cd /tmp", "workspace_id": ws_a}
            )
        )
        d_reset = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "", "reset": True, "workspace_id": ws_a},
            )
        )
        assert d_reset["session_reset"] is True
        assert d_reset["workspace_id"] == ws_a
        assert d_reset["cwd"] == str(dir_a.resolve())

        d_a3 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "echo TAG=${WS_TAG:-empty}", "workspace_id": ws_a},
            )
        )
        assert "TAG=empty" in d_a3["output"]

        d_b3 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "echo TAG=${WS_TAG:-empty}", "workspace_id": ws_b},
            )
        )
        assert "TAG=beta" in d_b3["output"]
        assert d_b3["cwd"] == "/tmp"

        # 4. write_stdin cross-workspace blocking & KeyError formatting without outer quotes
        d_int = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "python3 -u -c \"val = input('PROMPT:'); print('GOT:' + val)\"",
                    "yield_time_ms": 500,
                    "workspace_id": ws_a,
                },
            )
        )
        assert d_int["running"] is True
        pty_sess_a = d_int["session_id"]

        ws_b_last_used_before = wm._workspaces[ws_b].last_used
        now[0] += 50.0

        # Mismatched workspace_id must be refused and must NOT refresh target ws_b.last_used
        d_cross = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": pty_sess_a,
                    "chars": "hijack\n",
                    "yield_time_ms": 500,
                    "workspace_id": ws_b,
                },
            )
        )
        assert d_cross["allowed"] is False
        assert "does not belong to workspace" in d_cross["error"]
        assert wm._workspaces[ws_b].last_used == ws_b_last_used_before

        # Unknown session_id in valid workspace returns clean error without KeyError outer quotes
        d_bad_sid = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {"session_id": "sess_missing", "workspace_id": ws_a},
            )
        )
        assert not d_bad_sid["error"].startswith('"') and not d_bad_sid["error"].startswith("'")

        # Valid workspace_id succeeds
        d_ok = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": pty_sess_a,
                    "workspace_id": ws_a,
                    "chars": "hello_ws\n",
                    "yield_time_ms": 3000,
                },
            )
        )
        assert d_ok["allowed"] is True
        assert d_ok["running"] is False
        assert d_ok["workspace_id"] == ws_a
        assert "GOT:hello_ws" in d_ok["output"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_schema_required_params_expiry_eviction_and_close_called(
    test_environment, monkeypatch
):
    """Verifies schema requires workspace_id/path, rejects unknown/empty workspace_id without
    echoing it, evicts oldest idle workspace while sparing running PTYs, and calls .close()."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    closed_ids: list[str] = []
    orig_close = StatefulShellManager.close

    def tracked_close(self):
        closed_ids.append(self.session_id)
        return orig_close(self)

    monkeypatch.setattr(StatefulShellManager, "close", tracked_close)

    now = [1000.0]
    wm = WorkspaceManager(
        config_manager=cm,
        default_context_harness=ch,
        idle_ttl_seconds=60.0,
        max_workspaces=2,
        clock=lambda: now[0],
    )
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        # 1. Schema enforcement: omitting path or workspace_id fails validation immediately
        with pytest.raises(Exception):
            await mcp.call_tool("create_workspace", {})
        with pytest.raises(Exception):
            await mcp.call_tool("exec_command", {"command": "pwd"})
        with pytest.raises(Exception):
            await mcp.call_tool("write_stdin", {"session_id": "sess_123"})
        with pytest.raises(Exception):
            await mcp.call_tool("apply_patch", {"patch": "*** Begin Patch\n*** End Patch"})
        with pytest.raises(Exception):
            await mcp.call_tool("load_skill", {"name": "demo-skill"})

        # 2. Unknown & empty/whitespace workspace_id rejected across all 4 tools with workspace_id=None
        for bad_id, expected_msg in [
            ("ws_deadbeef", "Unknown or expired workspace_id"),
            ("", "Invalid empty workspace_id"),
            ("   ", "Invalid empty workspace_id"),
        ]:
            d_exec = _unwrap(
                await mcp.call_tool(
                    "exec_command", {"command": "pwd", "workspace_id": bad_id}
                )
            )
            assert d_exec["allowed"] is False
            assert d_exec["workspace_id"] is None
            assert expected_msg in d_exec["error"]

            d_patch = _unwrap(
                await mcp.call_tool(
                    "apply_patch",
                    {"patch": "*** Begin Patch\n*** End Patch", "workspace_id": bad_id},
                )
            )
            assert d_patch["allowed"] is False
            assert d_patch["applied"] is False
            assert d_patch["workspace_id"] is None

            d_skill = _unwrap(
                await mcp.call_tool(
                    "load_skill", {"name": "demo-skill", "workspace_id": bad_id}
                )
            )
            assert d_skill["status"] == "error"
            assert d_skill["workspace_id"] is None

            d_stdin = _unwrap(
                await mcp.call_tool(
                    "write_stdin", {"session_id": "sess_nope", "workspace_id": bad_id}
                )
            )
            assert d_stdin["allowed"] is False
            assert d_stdin["workspace_id"] is None

        # 3. Cap=2 eviction prefers idle workspace over workspace with running PTY and calls .close()
        ws_1 = (await _create_ws(mcp, tmp_path))["workspace_id"]
        now[0] += 5.0
        ws_2 = (await _create_ws(mcp, tmp_path))["workspace_id"]
        now[0] += 5.0

        d_run = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 5", "yield_time_ms": 150, "workspace_id": ws_1},
            )
        )
        assert d_run["running"] is True
        # Make ws_1 older than ws_2 to prove running PTY is spared over newer idle ws_2
        wm._workspaces[ws_1].last_used = 900.0
        closed_before = len(closed_ids)

        ws_3 = (await _create_ws(mcp, tmp_path))["workspace_id"]
        assert ws_1 in wm.workspace_ids
        assert ws_2 not in wm.workspace_ids
        assert ws_3 in wm.workspace_ids
        assert len(closed_ids) == closed_before + 1

        # Evicted ws_2 is rejected
        d_evicted = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "pwd", "workspace_id": ws_2}
            )
        )
        assert d_evicted["allowed"] is False
        assert "Unknown or expired workspace_id" in d_evicted["error"]

        # 4. TTL expiry skips active running PTY (ws_1) and reaps idle ws_3
        now[0] += 61.0
        d_exp = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "pwd", "workspace_id": ws_3}
            )
        )
        assert d_exp["allowed"] is False
        assert "Unknown or expired workspace_id" in d_exp["error"]
        assert ws_3 not in wm.workspace_ids
        assert ws_1 in wm.workspace_ids
    finally:
        closed_before_shutdown = len(closed_ids)
        remaining_count = len(wm.workspace_ids)
        wm.close_all()
        assert len(closed_ids) == closed_before_shutdown + remaining_count


@pytest.mark.asyncio
async def test_create_workspace_validation_modes_sandbox_and_inflight(
    test_environment, monkeypatch
):
    """Verifies create_workspace path validation across modes, sandbox Option 1 path mapping,
    protected dir blocking, and in_flight protection against premature reaping."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    protected_dir = tmp_path / "protected_mcp_cfg"
    protected_dir.mkdir()
    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(protected_dir / "config.toml"))

    # 1. Unrestricted validation checks: empty, relative, missing, file, protected dir
    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    now = [1000.0]
    wm = WorkspaceManager(
        config_manager=cm,
        default_context_harness=ch,
        idle_ttl_seconds=30.0,
        max_workspaces=4,
        clock=lambda: now[0],
    )
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        sample_file = tmp_path / "not_a_dir.txt"
        sample_file.write_text("hi", encoding="utf-8")

        loop_link = tmp_path / "symlink_loop"
        loop_link.symlink_to(loop_link)

        for bad_path in [
            "",
            "   ",
            "relative/dir",
            ".",
            f"{tmp_path}/bad\x00path",
            str(loop_link),
            str(tmp_path / "does_not_exist"),
            str(sample_file),
            str(protected_dir),
        ]:
            d = _unwrap(await mcp.call_tool("create_workspace", {"path": bad_path}))
            assert d["allowed"] is False, f"Expected create_workspace to reject: {bad_path!r}"
            assert d["workspace_id"] is None
            assert d["error"]

        # 2. Mode 1 allowed_roots enforcement on create_workspace
        allowed_root = tmp_path / "allowed_ws"
        allowed_root.mkdir()
        outside_dir = tmp_path / "outside_ws"
        outside_dir.mkdir()

        cfg.mode = "allowlist"
        cfg.allowlist.allowed_roots = [str(allowed_root)]
        save_config(cfg, config_file)

        d_out = _unwrap(await mcp.call_tool("create_workspace", {"path": str(outside_dir)}))
        assert d_out["allowed"] is False
        assert "allowed_roots" in d_out["error"]

        d_in = await _create_ws(mcp, allowed_root)
        assert d_in["cwd"] == str(allowed_root.resolve())

        # 3. Mode 2 sandbox Option 1: /workspace, /workspace/sub, host path inside sandbox.workspace_dir
        sb_dir = tmp_path / "sandbox_root"
        sb_sub = sb_dir / "proj_sub"
        sb_sub.mkdir(parents=True)
        cfg.mode = "sandbox"
        cfg.sandbox.workspace_dir = str(sb_dir)
        save_config(cfg, config_file)

        # Outside sandbox rejected without disclosing host ws_root path
        d_sb_out = _unwrap(await mcp.call_tool("create_workspace", {"path": str(outside_dir)}))
        assert d_sb_out["allowed"] is False
        assert "sandbox workspace" in d_sb_out["error"]
        assert str(sb_dir) not in d_sb_out["error"]

        # Symlink probe inside sandbox cannot oracle host file existence or type
        probe_link = sb_dir / "probe"
        probe_link.symlink_to("/")
        d_probe_exist = _unwrap(
            await mcp.call_tool("create_workspace", {"path": "/workspace/probe/etc/passwd"})
        )
        d_probe_missing = _unwrap(
            await mcp.call_tool(
                "create_workspace", {"path": "/workspace/probe/definitely_missing_xyz_999"}
            )
        )
        assert d_probe_exist["allowed"] is False
        assert d_probe_missing["allowed"] is False
        assert "escapes sandbox workspace" in d_probe_exist["error"]
        assert "escapes sandbox workspace" in d_probe_missing["error"]
        probe_link.unlink()

        # Missing /workspace/missing rejected
        d_sb_miss = _unwrap(await mcp.call_tool("create_workspace", {"path": "/workspace/missing"}))
        assert d_sb_miss["allowed"] is False

        # Traversal /workspace/../etc rejected
        d_sb_esc = _unwrap(await mcp.call_tool("create_workspace", {"path": "/workspace/../etc"}))
        assert d_sb_esc["allowed"] is False

        # /workspace works and apply_patch reports cwd="/workspace" (no host $HOME leak)
        d_sb_root = await _create_ws(mcp, "/workspace")
        assert d_sb_root["cwd"] == "/workspace"
        d_sb_patch = _unwrap(
            await mcp.call_tool(
                "apply_patch",
                {
                    "patch": "*** Begin Patch\n*** Add File: sb.txt\n+ok\n*** End Patch",
                    "workspace_id": d_sb_root["workspace_id"],
                },
            )
        )
        assert d_sb_patch["applied"] is True
        assert d_sb_patch["cwd"] == "/workspace"
        assert (sb_dir / "sb.txt").read_text(encoding="utf-8").strip() == "ok"

        # /workspace//proj_sub normalizes cleanly, and host path inside sandbox.workspace_dir normalizes too
        d_sb_slash = await _create_ws(mcp, "/workspace//proj_sub")
        assert d_sb_slash["cwd"] == "/workspace/proj_sub"
        d_sb_host = await _create_ws(mcp, sb_sub)
        assert d_sb_host["cwd"] == "/workspace/proj_sub"

        # 4. Hot-reload mode changes reject stale virtual /workspace and out-of-bounds allowed_roots
        cfg.mode = "unrestricted"
        save_config(cfg, config_file)
        d_stale_sb = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "pwd", "workspace_id": d_sb_root["workspace_id"]},
            )
        )
        assert d_stale_sb["allowed"] is False
        assert "sandbox mode" in d_stale_sb["error"]

        ws_out = (await _create_ws(mcp, outside_dir))["workspace_id"]
        cfg.mode = "allowlist"
        cfg.allowlist.commands = ["pwd", "echo"]
        cfg.allowlist.allowed_roots = [str(allowed_root)]
        save_config(cfg, config_file)
        d_hot_allow = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "pwd", "workspace_id": ws_out}
            )
        )
        assert d_hot_allow["allowed"] is False
        assert "outside allowed_roots" in d_hot_allow["error"]

        cfg.mode = "sandbox"
        save_config(cfg, config_file)
        d_hot_into_sb = _unwrap(
            await mcp.call_tool(
                "apply_patch",
                {
                    "patch": "*** Begin Patch\n*** Add File: nope.txt\n+x\n*** End Patch",
                    "workspace_id": ws_out,
                },
            )
        )
        assert d_hot_into_sb["allowed"] is False
        assert "switching to sandbox mode" in d_hot_into_sb["error"]

        # 5. in_flight protection prevents reaping while a call is active
        ws_active_id = d_sb_host["workspace_id"]
        wm._workspaces[ws_active_id].in_flight = 1
        now[0] += 120.0
        reaped = wm.reap_expired()
        assert ws_active_id not in reaped
        assert ws_active_id in wm.workspace_ids
        wm._workspaces[ws_active_id].in_flight = 0
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_gemini_rules_plugins_and_disable_model_invocation_e2e(test_environment):
    cm = test_environment["config_manager"]
    tmp_path = test_environment["tmp_path"]

    global_agents = tmp_path / "isolated_agents"
    manual_skill = global_agents / "skills" / "manual-deploy"
    manual_skill.mkdir(parents=True)
    (manual_skill / "SKILL.md").write_text(
        "---\nname: manual-deploy\ndescription: Manual deploy\ndisable-model-invocation: true\n---\nDeploy steps.\n",
        encoding="utf-8",
    )

    gemini_dir = tmp_path / "gemini_dir"
    (gemini_dir / "config" / "plugins" / "active-plugin" / "rules").mkdir(parents=True)
    (gemini_dir / "GEMINI.md").write_text("Gemini global rule", encoding="utf-8")
    (
        gemini_dir / "config" / "plugins" / "active-plugin" / "rules" / "plugin-only.md"
    ).write_text("Ignored plugin rule", encoding="utf-8")

    active_skill = gemini_dir / "config" / "plugins" / "active-plugin" / "skills" / "plugin-active"
    active_skill.mkdir(parents=True)
    (active_skill / "SKILL.md").write_text(
        "---\nname: plugin-active\ndescription: Active plugin skill\n---\nActive skill body.\n",
        encoding="utf-8",
    )

    off_skill = gemini_dir / "config" / "plugins" / "off-plugin" / "skills" / "plugin-off"
    off_skill.mkdir(parents=True)
    (off_skill / "SKILL.md").write_text(
        "---\nname: plugin-off\ndescription: Disabled plugin skill\n---\nDisabled skill body.\n",
        encoding="utf-8",
    )
    (gemini_dir / "config" / "config.json").write_text(
        '{"plugins": {"off-plugin": {"enabled": false}}}',
        encoding="utf-8",
    )

    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=gemini_dir,
    )
    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    proj = tmp_path / "proj"
    proj.mkdir()
    try:
        ws = await _create_ws(mcp, proj)
        ws_id = ws["workspace_id"]

        assert [r["content"] for r in ws["project_rules"]] == ["Gemini global rule"]
        assert [s["name"] for s in ws["available_skills"]] == ["plugin-active"]
        assert "skills_note" in ws
        assert "load_skill" in ws["skills_note"]

        # Verify SERVER_INSTRUCTIONS fits under client truncation ceiling and tool summaries stay intact
        from mcp_term.server import SERVER_INSTRUCTIONS

        assert len(SERVER_INSTRUCTIONS) < 1500
        assert "disable-model-invocation" in SERVER_INSTRUCTIONS
        tools = await mcp.list_tools()
        by_name = {t.name: t for t in tools}
        load_first_sentence = (by_name["load_skill"].description or "").split(".")[0]
        assert "disable-model-invocation" in load_first_sentence
        assert "available_skills" in load_first_sentence
        assert "load_skill" in (by_name["create_workspace"].description or "")
        assert "omitted from available_skills" in (by_name["exec_command"].description or "")

        manual_res = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "manual-deploy", "workspace_id": ws_id}
            )
        )
        assert manual_res["status"] == "loaded"
        assert "Deploy steps." in manual_res["content"]

        manual_dup = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "manual-deploy", "workspace_id": ws_id}
            )
        )
        assert manual_dup["status"] == "already_loaded"

        manual_force = _unwrap(
            await mcp.call_tool(
                "load_skill",
                {"name": "manual-deploy", "workspace_id": ws_id, "force": True},
            )
        )
        assert manual_force["status"] == "loaded"

        off_res = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "plugin-off", "workspace_id": ws_id}
            )
        )
        assert off_res["status"] == "loaded"
        assert "Disabled skill body." in off_res["content"]

        not_found = _unwrap(
            await mcp.call_tool(
                "load_skill", {"name": "unknown-skill", "workspace_id": ws_id}
            )
        )
        assert not_found["status"] == "not_found"
        assert not_found["available_skill_names"] == ["plugin-active"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_stateless_http_json_response_round_trip(test_environment):
    """Verifies create_http_app uses stateless_http=True and json_response=True over ASGI."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )
    app = create_http_app(mcp, path="/mcp")
    headers = {"Accept": "application/json, text/event-stream"}

    try:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                r_init = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "e2e-test", "version": "1.0"},
                        },
                    },
                    headers=headers,
                )
                assert r_init.status_code == 200
                assert "application/json" in r_init.headers.get("content-type", "")
                assert r_init.headers.get("mcp-session-id") is None

                # Direct tools/call without Mcp-Session-Id must succeed (no session-id 404)
                r_ws = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "create_workspace",
                            "arguments": {"path": str(tmp_path)},
                        },
                    },
                    headers=headers,
                )
                assert r_ws.status_code == 200
                assert "application/json" in r_ws.headers.get("content-type", "")
                ws_res = r_ws.json()["result"]["structuredContent"]
                assert ws_res["allowed"] is True
                ws_id = ws_res["workspace_id"]

                r_exec = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_command",
                            "arguments": {
                                "command": "echo stateless_ok",
                                "workspace_id": ws_id,
                            },
                        },
                    },
                    headers=headers,
                )
                assert r_exec.status_code == 200
                exec_res = r_exec.json()["result"]["structuredContent"]
                assert exec_res["exit_code"] == 0
                assert "stateless_ok" in exec_res["output"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_workspace_reattach_and_close_workspace_e2e(test_environment):
    """Verifies create_workspace key/reuse_existing reattach and close_workspace cleanup."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    proj = tmp_path / "reattach_proj"
    proj.mkdir()
    other_proj = tmp_path / "other_proj"
    other_proj.mkdir()
    (proj / "GEMINI.md").write_text("Always use typed Python.\n", encoding="utf-8")
    skill_dir = proj / ".agents" / "skills" / "reattach-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: reattach-skill\ndescription: Skill for reattach delta check.\n---\nBody\n",
        encoding="utf-8",
    )

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        # 1. Create with key -> reattached=False, emits initial rules & skills
        w1 = _unwrap(
            await mcp.call_tool(
                "create_workspace", {"path": str(proj), "key": "conv-1"}
            )
        )
        assert w1["allowed"] is True
        assert w1["reattached"] is False
        assert any(
            "Always use typed Python." in r.get("content", "")
            for r in w1.get("project_rules", [])
        )
        assert any(s["name"] == "reattach-skill" for s in w1.get("available_skills", []))
        ws_id = w1["workspace_id"]

        # Mutate shell env in ws_id
        _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "export REATTACH_VAR=yes", "workspace_id": ws_id}
            )
        )

        # 2. Reattach with same key -> same workspace_id, reattached=True, unchanged rules/skills omitted
        w2 = _unwrap(
            await mcp.call_tool(
                "create_workspace", {"path": str(proj), "key": "conv-1"}
            )
        )
        assert w2["reattached"] is True
        assert w2["workspace_id"] == ws_id
        assert "available_skills" not in w2
        assert "project_rules" not in w2

        # 2b. Reusing same key for a different path must fail closed
        w_mismatch = _unwrap(
            await mcp.call_tool(
                "create_workspace", {"path": str(other_proj), "key": "conv-1"}
            )
        )
        assert w_mismatch["allowed"] is False
        assert w_mismatch["workspace_id"] is None
        assert "already bound" in w_mismatch["error"]

        # 3. reuse_existing=True without key also reattaches
        w3 = _unwrap(
            await mcp.call_tool(
                "create_workspace", {"path": str(proj), "reuse_existing": True}
            )
        )
        assert w3["reattached"] is True
        assert w3["workspace_id"] == ws_id

        # State survived reattach
        d_env = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "echo $REATTACH_VAR", "workspace_id": ws_id}
            )
        )
        assert "yes" in d_env["output"]

        # 4. close_workspace is NOT exposed as an MCP tool (managed via Control Plane / TTL)
        tools = await mcp.list_tools()
        tool_names = {t.name for t in tools}
        assert "close_workspace" not in tool_names

        # Internal / Control Plane close_workspace still closes it and cleans up spillover_dir
        spill_dir = wm._workspaces[ws_id].spillover_dir
        assert spill_dir is not None and spill_dir.exists()

        assert wm.close_workspace(ws_id) is True
        assert not spill_dir.exists()

        # Idempotent close on already-closed workspace returns False
        assert wm.close_workspace(ws_id) is False

        # Further tool calls on closed workspace fail cleanly
        after = _unwrap(
            await mcp.call_tool(
                "exec_command", {"command": "pwd", "workspace_id": ws_id}
            )
        )
        assert after["allowed"] is False
        assert "Unknown or expired workspace_id" in after["error"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_fs_tools_fuzzy_patch_and_parallel_executor_e2e(
    test_environment, monkeypatch
):
    """Verifies read_file, write_file, fuzzy apply_patch diagnostics,
    and parallel apply_patch + exec_command cwd safety."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    audit_path = test_environment["audit_path"]
    tmp_path = test_environment["tmp_path"]

    proj = tmp_path / "fs_proj"
    proj.mkdir()

    # Allowlist mode: read_file works WITHOUT apply_patch in allowlist.commands,
    # while write_file requires write_file or apply_patch.
    cfg = cm.get_config()[0]
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["pwd", "sleep"]
    cfg.allowlist.allowed_roots = [str(proj)]
    save_config(cfg, config_file)

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        ws_id = (await _create_ws(mcp, proj))["workspace_id"]
        (proj / "alpha.py").write_text(
            "def compute_total(x):\n    return x + 1\n# needle_token\n",
            encoding="utf-8",
        )
        (proj / "sub").mkdir()
        (proj / "sub" / "beta.txt").write_text("hello needle_token\n", encoding="utf-8")

        # 1. Mode 1: write_file blocked without 'write_file' or 'apply_patch' in allowlist
        w_blk = _unwrap(
            await mcp.call_tool(
                "write_file",
                {"path": "new.txt", "content": "hi", "workspace_id": ws_id},
            )
        )
        assert w_blk["allowed"] is False
        assert "Blocked:" in w_blk["error"]

        # 2. Mode 1: read_file allowed inside allowed_roots
        r_ok = _unwrap(
            await mcp.call_tool(
                "read_file",
                {"path": "alpha.py", "start_line": 1, "end_line": 2, "workspace_id": ws_id},
            )
        )
        assert r_ok["allowed"] is True
        assert "1: def compute_total(x):" in r_ok["content"]
        assert r_ok["total_lines"] == 3

        # Outside allowed_roots blocked
        r_out = _unwrap(
            await mcp.call_tool(
                "read_file", {"path": "/etc/hosts", "workspace_id": ws_id}
            )
        )
        assert r_out["allowed"] is False

        # 3. Unrestricted: write_file overwrite=False / overwrite=True + protected dir block
        cfg.mode = "unrestricted"
        save_config(cfg, config_file)

        w1 = _unwrap(
            await mcp.call_tool(
                "write_file",
                {"path": "sub/new.txt", "content": "v1\n", "workspace_id": ws_id},
            )
        )
        assert w1["allowed"] is True
        assert w1["bytes_written"] == 3

        w_dup = _unwrap(
            await mcp.call_tool(
                "write_file",
                {"path": "sub/new.txt", "content": "v2\n", "workspace_id": ws_id},
            )
        )
        assert w_dup["error"] is not None
        assert (proj / "sub" / "new.txt").read_text(encoding="utf-8") == "v1\n"

        w_ov = _unwrap(
            await mcp.call_tool(
                "write_file",
                {
                    "path": "sub/new.txt",
                    "content": "v2\n",
                    "overwrite": True,
                    "workspace_id": ws_id,
                },
            )
        )
        assert w_ov["error"] is None
        assert (proj / "sub" / "new.txt").read_text(encoding="utf-8") == "v2\n"

        # 4. Fuzzy apply_patch mismatch includes closest-match line diagnostics
        bad_patch = (
            "*** Begin Patch\n"
            "*** Update File: alpha.py\n"
            "@@\n"
            " def compute_total(x):\n"
            "-    return x + 999\n"
            "+    return x + 2\n"
            "*** End Patch"
        )
        p_err = _unwrap(
            await mcp.call_tool(
                "apply_patch", {"patch": bad_patch, "workspace_id": ws_id}
            )
        )
        assert p_err["applied"] is False
        assert "Closest match" in p_err["error"] or "line" in p_err["error"].lower()
        assert "return x + 1" in p_err["error"]

        # 5. Parallel exec_command + apply_patch doesn't block or race on cwd
        t_exec = asyncio.create_task(
            mcp.call_tool(
                "exec_command",
                {"command": "sleep 0.4 && echo DONE_PAR", "workspace_id": ws_id},
            )
        )
        t_patch = asyncio.create_task(
            mcp.call_tool(
                "apply_patch",
                {
                    "patch": "*** Begin Patch\n*** Add File: par.txt\n+ok\n*** End Patch",
                    "workspace_id": ws_id,
                },
            )
        )
        res_exec_raw, res_patch_raw = await asyncio.gather(t_exec, t_patch)
        assert _unwrap(res_exec_raw)["exit_code"] == 0
        assert _unwrap(res_patch_raw)["applied"] is True
        assert (proj / "par.txt").read_text(encoding="utf-8").strip() == "ok"

        # 6. Structured tool telemetry logged to audit.jsonl
        records = read_audit_records(tail=20, audit_file=audit_path)
        tools_logged = {r.get("tool") for r in records}
        assert {"create_workspace", "read_file", "write_file", "apply_patch", "exec_command"} <= tools_logged
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_kill_session_spillover_pty_false_raw_pty_and_skipped_items_e2e(
    test_environment,
):
    """Verifies kill_session, streaming spillover + read_file(spillover_id=...), pty=False,
    raw_pty=False vs True, and confirms skipped items (skill preload/catalog) are absent."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    audit_path = test_environment["audit_path"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    proj = tmp_path / "shell_e2e"
    proj.mkdir()

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        # 0. Verify removed/skipped tools/options remain absent
        tools = await mcp.list_tools()
        tool_map = {t.name: t for t in tools}
        assert "read_image" in tool_map
        assert "search_code" not in tool_map
        assert "find_files" not in tool_map
        assert "fd" not in Config().allowlist.commands
        cw_props = set(tool_map["create_workspace"].parameters.get("properties", {}).keys())
        assert not (cw_props & {"preload_skills", "skill_catalog", "skills_mode", "preload"})

        ws_id = (await _create_ws(mcp, proj))["workspace_id"]
        ws_other = (await _create_ws(mcp, tmp_path))["workspace_id"]

        # 1. Streaming spillover + read_file(spillover_id=...)
        d_sp = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "python3 -c \"for i in range(1, 201): print(f'LINE_{i:03d}_PAYLOAD')\"",
                    "max_output_bytes": 512,
                    "workspace_id": ws_id,
                },
            )
        )
        assert d_sp["exit_code"] == 0
        assert d_sp["truncated"] is True
        assert d_sp["total_bytes"] > d_sp["shown_bytes"]
        assert d_sp["total_lines"] >= 200
        sp_id = d_sp["spillover_id"]
        assert sp_id and sp_id.startswith("out_")

        # Read middle lines from spillover_id via read_file
        d_rf_sp = _unwrap(
            await mcp.call_tool(
                "read_file",
                {
                    "spillover_id": sp_id,
                    "start_line": 100,
                    "end_line": 102,
                    "workspace_id": ws_id,
                },
            )
        )
        assert d_rf_sp["allowed"] is True
        assert "LINE_100_PAYLOAD" in d_rf_sp["content"]
        assert "LINE_102_PAYLOAD" in d_rf_sp["content"]

        # Spillover is workspace-scoped: ws_other cannot read ws_id's spillover_id
        d_rf_cross = _unwrap(
            await mcp.call_tool(
                "read_file",
                {"spillover_id": sp_id, "workspace_id": ws_other},
            )
        )
        assert d_rf_cross["error"] is not None

        # Audit recorded spillover telemetry
        records = read_audit_records(tail=10, audit_file=audit_path)
        assert any(
            r.get("tool") == "exec_command"
            and r.get("truncated") is True
            and r.get("spillover_id") == sp_id
            for r in records
        )

        # 2. pty=False stateless subprocess (cd & env do not persist)
        d_sub1 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "cd /tmp && export SUB_ONLY=1 && pwd",
                    "pty": False,
                    "workspace_id": ws_id,
                },
            )
        )
        assert d_sub1["exit_code"] == 0
        assert d_sub1["session_id"] == ""
        assert d_sub1["running"] is False
        assert "/tmp" in d_sub1["output"]

        d_sub2 = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "pwd && echo VAL=${SUB_ONLY:-unset}", "pty": False, "workspace_id": ws_id},
            )
        )
        assert str(proj.resolve()) in d_sub2["output"]
        assert "VAL=unset" in d_sub2["output"]

        # 3. raw_pty=False strips ANSI/CRLF vs raw_pty=True preserves ANSI
        d_clean = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "printf '\\033[31mRED_TEXT\\033[0m\\r\\n'",
                    "raw_pty": False,
                    "workspace_id": ws_id,
                },
            )
        )
        assert "RED_TEXT" in d_clean["output"]
        assert "\x1b[" not in d_clean["output"]
        assert "\r" not in d_clean["output"]

        d_raw = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "printf '\\033[31mRAW_TEXT\\033[0m\\r\\n'",
                    "raw_pty": True,
                    "workspace_id": ws_id,
                },
            )
        )
        assert "RAW_TEXT" in d_raw["output"]
        assert "\x1b[31m" in d_raw["output"]

        # 4. Surgical kill_session: yield primary, yield secondary, kill primary -> primary respawns, secondary stays alive
        d_pri = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 10", "yield_time_ms": 150, "workspace_id": ws_id},
            )
        )
        assert d_pri["running"] is True
        pri_sid = d_pri["session_id"]

        d_sec = _unwrap(
            await mcp.call_tool(
                "exec_command",
                {
                    "command": "sleep 0.5; echo SEC_SURVIVED",
                    "yield_time_ms": 150,
                    "workspace_id": ws_id,
                },
            )
        )
        assert d_sec["running"] is True
        sec_sid = d_sec["session_id"]
        assert sec_sid != pri_sid

        # Cross-workspace kill_session blocked
        d_k_cross = _unwrap(
            await mcp.call_tool(
                "kill_session",
                {"session_id": pri_sid, "workspace_id": ws_other},
            )
        )
        assert d_k_cross["allowed"] is False
        assert d_k_cross["killed"] is False

        # Invalid signal rejected
        d_k_sig = _unwrap(
            await mcp.call_tool(
                "kill_session",
                {"session_id": pri_sid, "workspace_id": ws_id, "signal": "SIGFOO"},
            )
        )
        assert d_k_sig["allowed"] is False
        assert d_k_sig["killed"] is False

        # Kill primary session surgically
        d_k_ok = _unwrap(
            await mcp.call_tool(
                "kill_session",
                {"session_id": pri_sid, "workspace_id": ws_id, "signal": "SIGKILL"},
            )
        )
        assert d_k_ok["killed"] is True
        assert d_k_ok["was_primary"] is True
        assert d_k_ok["respawned_session_id"] and d_k_ok["respawned_session_id"] != pri_sid

        # Secondary session still finishes cleanly via write_stdin
        d_sec_done = _unwrap(
            await mcp.call_tool(
                "write_stdin",
                {
                    "session_id": sec_sid,
                    "workspace_id": ws_id,
                    "chars": "",
                    "yield_time_ms": 3000,
                },
            )
        )
        assert d_sec_done["running"] is False
        assert "SEC_SURVIVED" in d_sec_done["output"]
    finally:
        wm.close_all()
