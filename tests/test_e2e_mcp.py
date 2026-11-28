"""End-to-end tests for FastMCP HTTP server and v2 Codex-inspired tools."""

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


@pytest.fixture
def test_environment(tmp_path: Path):
    config_file = tmp_path / "config.toml"
    cfg = Config()
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["ls", "pwd", "echo", "cat", "sleep", "apply_patch"]
    cfg.sandbox.workspace_dir = str(tmp_path / "workspace")
    save_config(cfg, config_file)

    cm = ConfigManager(config_path=config_file)
    sm = StatefulShellManager(config_manager=cm)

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
        "shell_manager": sm,
        "context_harness": ch,
        "audit_path": audit_path,
        "config_file": config_file,
        "tmp_path": tmp_path,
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
    ch = test_environment["context_harness"]

    mcp = create_mcp_server(
        auth_provider=provider,
        config_manager=cm,
        shell_manager=sm,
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
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]
    audit_path = test_environment["audit_path"]
    tmp_path = test_environment["tmp_path"]

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/feat-v2\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("Always write tests first.", encoding="utf-8")

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # 1. Execute allowed command in repo: emits project_rules + available_skills + git_branch
    res1 = await mcp.call_tool(
        "exec_command", {"command": "echo 'test 123'", "workdir": str(repo)}
    )
    data1 = getattr(res1, "structured_content", None) or res1
    assert data1["allowed"] is True
    assert data1["running"] is False
    assert data1["exit_code"] == 0
    assert "test 123" in data1["output"]
    assert data1["git_branch"] == "feat-v2"
    assert any("Always write tests first." in r["content"] for r in data1["project_rules"])
    assert any(s["name"] == "demo-skill" for s in data1["available_skills"])

    # 2. Second command in same repo omits project_rules and available_skills
    res2 = await mcp.call_tool("exec_command", {"command": "pwd"})
    data2 = getattr(res2, "structured_content", None) or res2
    assert "project_rules" not in data2
    assert "available_skills" not in data2

    # 3. Blocked command in allowlist mode
    res3 = await mcp.call_tool("exec_command", {"command": "rm -rf /"})
    data3 = getattr(res3, "structured_content", None) or res3
    assert data3["allowed"] is False
    assert data3["exit_code"] is None
    assert data3["error"] is not None

    # 4. Reset clears context hashes and re-emits catalog
    res4 = await mcp.call_tool("exec_command", {"command": "", "reset": True})
    data4 = getattr(res4, "structured_content", None) or res4
    assert data4["session_reset"] is True
    assert "available_skills" in data4

    records = read_audit_records(tail=10, audit_file=audit_path)
    assert len(records) >= 4
    assert any("test 123" in r["command"] for r in records)
    assert any("rm -rf /" in r["command"] and not r["allowed"] for r in records)


@pytest.mark.asyncio
async def test_exec_command_yield_write_stdin_and_max_output(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]

    # Switch to unrestricted for interactive read & python output test
    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # Start a command that waits for stdin, yield quickly after 300ms
    res1 = await mcp.call_tool(
        "exec_command",
        {
            "command": "echo 'PROMPT:'; read -r ans; echo \"GOT:$ans\"",
            "yield_time_ms": 300,
        },
    )
    data1 = getattr(res1, "structured_content", None) or res1
    assert data1["running"] is True
    assert data1["exit_code"] is None
    assert "PROMPT:" in data1["output"]
    sid = data1["session_id"]

    # Send interactive input via write_stdin and wait for completion
    res2 = await mcp.call_tool(
        "write_stdin",
        {"session_id": sid, "chars": "hello-codex\n", "yield_time_ms": 5000},
    )
    data2 = getattr(res2, "structured_content", None) or res2
    assert data2["running"] is False
    assert data2["exit_code"] == 0
    assert "GOT:hello-codex" in data2["output"]

    # Per-call max_output_bytes truncation
    res3 = await mcp.call_tool(
        "exec_command",
        {
            "command": "python3 -c \"print('A' * 5000)\"",
            "max_output_bytes": 512,
        },
    )
    data3 = getattr(res3, "structured_content", None) or res3
    assert data3["exit_code"] == 0
    assert "truncated" in data3["output"]
    assert len(data3["output"]) < 1000


@pytest.mark.asyncio
async def test_apply_patch_and_load_skill_e2e(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # cd into tmp_path first
    await mcp.call_tool("exec_command", {"command": "pwd", "workdir": str(tmp_path)})

    # apply_patch adds and updates a file
    patch1 = """*** Begin Patch
*** Add File: sample.py
+def greet():
+    return "hi"
*** End Patch"""
    p_res = await mcp.call_tool("apply_patch", {"patch": patch1})
    p_data = getattr(p_res, "structured_content", None) or p_res
    assert p_data["applied"] is True
    assert p_data["added"] == ["sample.py"]
    assert (tmp_path / "sample.py").exists()

    # load_skill first call -> loaded; second call -> already_loaded; force=True -> loaded
    s1 = await mcp.call_tool("load_skill", {"name": "demo-skill"})
    d1 = getattr(s1, "structured_content", None) or s1
    assert d1["status"] == "loaded"
    assert "Do demo." in d1["content"]

    s2 = await mcp.call_tool("load_skill", {"name": "demo-skill"})
    d2 = getattr(s2, "structured_content", None) or s2
    assert d2["status"] == "already_loaded"

    s3 = await mcp.call_tool("load_skill", {"name": "demo-skill", "force": True})
    d3 = getattr(s3, "structured_content", None) or s3
    assert d3["status"] == "loaded"


@pytest.mark.asyncio
async def test_mode1_sigint_write_stdin_cannot_bypass_allowlist(test_environment):
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # Start an allowlisted command that yields
    r1 = await mcp.call_tool(
        "exec_command", {"command": "sleep 10", "yield_time_ms": 200}
    )
    d1 = getattr(r1, "structured_content", None) or r1
    assert d1["running"] is True
    sid = d1["session_id"]

    # Send Ctrl+C via write_stdin: must terminate command and mark running=False
    r2 = await mcp.call_tool(
        "write_stdin", {"session_id": sid, "chars": "\x03", "yield_time_ms": 2000}
    )
    d2 = getattr(r2, "structured_content", None) or r2
    assert d2["running"] is False

    # Subsequent write_stdin trying to inject an unvalidated shell command MUST fail
    r3 = await mcp.call_tool(
        "write_stdin",
        {"session_id": sid, "chars": "echo BYPASSED\n", "yield_time_ms": 1000},
    )
    d3 = getattr(r3, "structured_content", None) or r3
    assert d3["error"] is not None
    assert "BYPASSED" not in d3["output"]


@pytest.mark.asyncio
async def test_ast_block_sudo_bypasses_blocked(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    cfg.unrestricted.block_sudo = True
    save_config(cfg, config_file)

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    for cmd in [
        "true && sudo ls",
        "echo hi; /usr/bin/sudo id",
        "env FOO=1 sudo id",
        "command sudo id",
        "'sudo' ls",
        r"\sudo ls",
    ]:
        res = await mcp.call_tool("exec_command", {"command": cmd})
        data = getattr(res, "structured_content", None) or res
        assert data["allowed"] is False, f"Expected block_sudo to reject: {cmd}"
        assert "Privilege escalation" in (data["error"] or "")


@pytest.mark.asyncio
async def test_mode1_workdir_reset_dash_and_precedence(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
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

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # 1. Entering allowed_dir and then -dashdir works
    r_ok = await mcp.call_tool(
        "exec_command", {"command": "pwd", "workdir": str(dash_dir)}
    )
    d_ok = getattr(r_ok, "structured_content", None) or r_ok
    assert d_ok["allowed"] is True
    assert d_ok["exit_code"] == 0

    # 2. Passing reset=True with relative workdir '.' must validate against $HOME (outside allowed_roots)
    r_reset = await mcp.call_tool(
        "exec_command", {"command": "pwd", "workdir": ".", "reset": True}
    )
    d_reset = getattr(r_reset, "structured_content", None) or r_reset
    assert d_reset["allowed"] is False
    assert "Directory boundary violation" in (d_reset["error"] or "")

    # 3. Failed cd with chained '; echo LEAKED' must NOT execute 'echo LEAKED'
    missing = allowed_dir / "does-not-exist"
    r_chain = await mcp.call_tool(
        "exec_command",
        {"command": "echo first; echo LEAKED", "workdir": str(missing)},
    )
    d_chain = getattr(r_chain, "structured_content", None) or r_chain
    assert d_chain["exit_code"] != 0
    assert "LEAKED" not in d_chain["output"]


@pytest.mark.asyncio
async def test_dead_pty_literal_marker_and_truncate_math(test_environment):
    from mcp_term.shell import truncate_output

    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # 1. Dead PTY (exit 7) in exec_command returns running=False and respawns cleanly
    r_exit = await mcp.call_tool("exec_command", {"command": "exit 7"})
    d_exit = getattr(r_exit, "structured_content", None) or r_exit
    assert d_exit["running"] is False
    assert d_exit["exit_code"] == 7
    assert d_exit["session_reset"] is True

    # 2. Literal __MCP_DONE_ printed by a yielded command does not stall output
    r_lit = await mcp.call_tool(
        "exec_command",
        {
            "command": "echo '__MCP_DONE_fake'; sleep 0.6; echo 'AFTER'",
            "yield_time_ms": 250,
        },
    )
    d_lit = getattr(r_lit, "structured_content", None) or r_lit
    assert "__MCP_DONE_fake" in d_lit["output"]
    if d_lit["running"]:
        r_lit2 = await mcp.call_tool(
            "write_stdin", {"session_id": d_lit["session_id"], "yield_time_ms": 3000}
        )
        d_lit2 = getattr(r_lit2, "structured_content", None) or r_lit2
        assert d_lit2["running"] is False
        assert "AFTER" in d_lit2["output"]

    # 3. truncate_output strictly fits within max_bytes=32768 and preserves tail-heavy ratio
    big = b"H" * 10000 + b"M" * 40000 + b"T" * 30000
    capped = truncate_output(big, max_bytes=32768)
    assert len(capped) <= 32768
    assert b"truncated" in capped
    assert capped.startswith(b"H" * 4000)
    assert capped.endswith(b"T" * 15000)


@pytest.mark.asyncio
async def test_auth_fail_closed_when_provider_configured(test_environment):
    provider = test_environment["provider"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]

    mcp = create_mcp_server(
        auth_provider=provider,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    with pytest.raises(Exception, match="Access denied: missing OAuth"):
        await mcp.call_tool("exec_command", {"command": "echo hi"})


@pytest.mark.asyncio
async def test_diff_review_hardening_regressions(test_environment):
    import os
    from mcp_term.context import ContextHarness

    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    # 1. FIFO / named pipe in sandbox workspace does NOT block event loop
    ws = tmp_path / "fifo_ws"
    ws.mkdir()
    os.mkfifo(ws / "AGENTS.md")
    fifo_ch = ContextHarness(
        global_agents_dir=tmp_path / "empty_global",
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
    )
    delta = fifo_ch.get_delta_context(
        cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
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

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )
    for args in [
        {"command": "cd -- -"},
        {"command": "pwd", "workdir": "-"},
    ]:
        r = await mcp.call_tool("exec_command", args)
        d = getattr(r, "structured_content", None) or r
        assert d["allowed"] is False, f"Expected cd -- - / workdir='-' blocked: {args}"

    # 3. Mode 1: write_stdin blocks trailing chars with Ctrl+C and arbitrary stdin
    cfg.allowlist.allowed_roots = []
    save_config(cfg, config_file)
    r_y = await mcp.call_tool("exec_command", {"command": "sleep 5", "yield_time_ms": 200})
    d_y = getattr(r_y, "structured_content", None) or r_y
    assert d_y["running"] is True
    sid = d_y["session_id"]

    r_inj = await mcp.call_tool(
        "write_stdin", {"session_id": sid, "chars": "\x03\necho PWNED\n", "yield_time_ms": 500}
    )
    d_inj = getattr(r_inj, "structured_content", None) or r_inj
    assert d_inj["allowed"] is False
    assert "PWNED" not in d_inj["output"]

    # Clean interrupt with exact \x03 works
    r_int = await mcp.call_tool(
        "write_stdin", {"session_id": sid, "chars": "\x03", "yield_time_ms": 1500}
    )
    d_int = getattr(r_int, "structured_content", None) or r_int
    assert d_int["running"] is False

    # 4. Unrestricted: write_stdin drains finished command before writing + blocks trailing chars on \x03
    cfg.mode = "unrestricted"
    cfg.unrestricted.block_sudo = True
    save_config(cfg, config_file)

    r_short = await mcp.call_tool(
        "exec_command", {"command": "sleep 0.35; echo DONE_NAT", "yield_time_ms": 150}
    )
    d_short = getattr(r_short, "structured_content", None) or r_short
    if d_short["running"]:
        import asyncio
        await asyncio.sleep(0.5)  # let command finish naturally before write_stdin
        r_drain = await mcp.call_tool(
            "write_stdin",
            {"session_id": d_short["session_id"], "chars": "echo SHOULD_NOT_RUN\n", "yield_time_ms": 1000},
        )
        d_drain = getattr(r_drain, "structured_content", None) or r_drain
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
        r_s = await mcp.call_tool("exec_command", {"command": cmd})
        d_s = getattr(r_s, "structured_content", None) or r_s
        assert d_s["allowed"] is False, f"Expected wrapper sudo blocked: {cmd}"


@pytest.mark.asyncio
async def test_final_review_quote_concat_env_s_and_benign_wrappers(test_environment):
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    sm = test_environment["shell_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    allowed_dir = tmp_path / "safe_root"
    allowed_dir.mkdir()
    cfg = cm.get_config()[0]
    cfg.mode = "allowlist"
    cfg.allowlist.commands = ["pwd", "echo"]
    cfg.allowlist.allowed_roots = [str(allowed_dir)]
    save_config(cfg, config_file)

    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        shell_manager=sm,
        allowed_email="owner@example.com",
        context_harness=ch,
    )

    # 1. Quote-concatenation bypasses of cd - and allowed_roots must be blocked
    for cmd in ["cd ''-", 'cd ""-', "cd '/'etc", "echo ~/.config/'mcp-term'/secrets.env"]:
        r = await mcp.call_tool("exec_command", {"command": cmd})
        d = getattr(r, "structured_content", None) or r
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
        r_b = await mcp.call_tool("exec_command", {"command": blocked_cmd})
        d_b = getattr(r_b, "structured_content", None) or r_b
        assert d_b["allowed"] is False, f"Expected env -S sudo blocked: {blocked_cmd}"

    r_ok = await mcp.call_tool("exec_command", {"command": "timeout 5 grep sudo /dev/null"})
    d_ok = getattr(r_ok, "structured_content", None) or r_ok
    assert d_ok["allowed"] is True

    # 3. Unrestricted: write_stdin with \x03 + trailing chars returns allowed=False
    r_y = await mcp.call_tool("exec_command", {"command": "sleep 5", "yield_time_ms": 150})
    d_y = getattr(r_y, "structured_content", None) or r_y
    if d_y["running"]:
        r_bad = await mcp.call_tool(
            "write_stdin",
            {"session_id": d_y["session_id"], "chars": "\x03\necho x\n", "yield_time_ms": 500},
        )
        d_bad = getattr(r_bad, "structured_content", None) or r_bad
        assert d_bad["allowed"] is False
        await mcp.call_tool(
            "write_stdin",
            {"session_id": d_y["session_id"], "chars": "\x03", "yield_time_ms": 1500},
        )
