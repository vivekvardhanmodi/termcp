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
from mcp_term.workspace import WorkspaceManager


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


@pytest.mark.asyncio
async def test_multi_workspace_isolation_cwd_skills_rules_reset_and_stdin(test_environment):
    """Verifies separate cwd, relative apply_patch, load_skill dedup, project_rules deltas,
    scoped reset=True, and write_stdin routing + cross-workspace blocking."""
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

    wm = WorkspaceManager(config_manager=cm, default_context_harness=ch)
    mcp = create_mcp_server(
        auth_provider=None,
        config_manager=cm,
        allowed_email="owner@example.com",
        workspace_manager=wm,
    )

    try:
        # 1. Lazy mint two isolated workspaces in different directories
        r_a1 = await mcp.call_tool(
            "exec_command",
            {"command": "export WS_TAG=alpha && pwd", "workdir": str(dir_a)},
        )
        d_a1 = getattr(r_a1, "structured_content", None) or r_a1
        ws_a = d_a1["workspace_id"]
        assert ws_a.startswith("ws_") and len(ws_a) == 11
        assert d_a1["cwd"] == str(dir_a.resolve())
        assert any("Always use alpha." in r["content"] for r in d_a1.get("project_rules", []))

        r_b1 = await mcp.call_tool(
            "exec_command",
            {"command": "export WS_TAG=beta && pwd", "workdir": str(dir_a)},
        )
        d_b1 = getattr(r_b1, "structured_content", None) or r_b1
        ws_b = d_b1["workspace_id"]
        assert ws_b.startswith("ws_") and ws_b != ws_a
        # Workspace B entering the same repo still receives Repo A's project_rules independently
        assert any("Always use alpha." in r["content"] for r in d_b1.get("project_rules", []))

        # Move Workspace B to dir_b; verify Workspace A's cwd & rules don't thrash
        r_b2 = await mcp.call_tool(
            "exec_command",
            {"command": "pwd", "workdir": str(dir_b), "workspace_id": ws_b},
        )
        d_b2 = getattr(r_b2, "structured_content", None) or r_b2
        assert d_b2["workspace_id"] == ws_b
        assert d_b2["cwd"] == str(dir_b.resolve())
        assert any("Always use beta." in r["content"] for r in d_b2.get("project_rules", []))

        r_a2 = await mcp.call_tool(
            "exec_command",
            {"command": "echo $WS_TAG && pwd", "workspace_id": ws_a},
        )
        d_a2 = getattr(r_a2, "structured_content", None) or r_a2
        assert d_a2["workspace_id"] == ws_a
        assert d_a2["cwd"] == str(dir_a.resolve())
        assert "alpha" in d_a2["output"]
        assert "project_rules" not in d_a2  # unchanged for Workspace A

        # Relative apply_patch resolves against Workspace A's cwd, not Workspace B's
        patch_a = "*** Begin Patch\n*** Add File: note.txt\n+from A\n*** End Patch"
        r_pa = await mcp.call_tool("apply_patch", {"patch": patch_a, "workspace_id": ws_a})
        d_pa = getattr(r_pa, "structured_content", None) or r_pa
        assert d_pa["applied"] is True
        assert d_pa["workspace_id"] == ws_a
        assert (dir_a / "note.txt").read_text(encoding="utf-8").strip() == "from A"
        assert not (dir_b / "note.txt").exists()

        # 2. Independent load_skill deduplication per workspace
        r_sa1 = await mcp.call_tool("load_skill", {"name": "demo-skill", "workspace_id": ws_a})
        d_sa1 = getattr(r_sa1, "structured_content", None) or r_sa1
        assert d_sa1["status"] == "loaded"
        assert d_sa1["workspace_id"] == ws_a

        r_sa2 = await mcp.call_tool("load_skill", {"name": "demo-skill", "workspace_id": ws_a})
        d_sa2 = getattr(r_sa2, "structured_content", None) or r_sa2
        assert d_sa2["status"] == "already_loaded"

        r_sb1 = await mcp.call_tool("load_skill", {"name": "demo-skill", "workspace_id": ws_b})
        d_sb1 = getattr(r_sb1, "structured_content", None) or r_sb1
        assert d_sb1["status"] == "loaded"
        assert d_sb1["workspace_id"] == ws_b

        # 3. Scoped reset=True only resets Workspace A, leaving Workspace B's env and cwd intact
        r_reset = await mcp.call_tool(
            "exec_command",
            {"command": "", "reset": True, "workspace_id": ws_a},
        )
        d_reset = getattr(r_reset, "structured_content", None) or r_reset
        assert d_reset["session_reset"] is True
        assert d_reset["workspace_id"] == ws_a

        r_a3 = await mcp.call_tool(
            "exec_command",
            {"command": "echo TAG=${WS_TAG:-empty}", "workspace_id": ws_a},
        )
        d_a3 = getattr(r_a3, "structured_content", None) or r_a3
        assert "TAG=empty" in d_a3["output"]

        r_b3 = await mcp.call_tool(
            "exec_command",
            {"command": "echo TAG=${WS_TAG:-empty}", "workspace_id": ws_b},
        )
        d_b3 = getattr(r_b3, "structured_content", None) or r_b3
        assert "TAG=beta" in d_b3["output"]
        assert d_b3["cwd"] == str(dir_b.resolve())

        # 4. write_stdin routing by session_id & cross-workspace blocking
        r_int = await mcp.call_tool(
            "exec_command",
            {
                "command": "python3 -u -c \"val = input('PROMPT:'); print('GOT:' + val)\"",
                "yield_time_ms": 500,
                "workspace_id": ws_a,
            },
        )
        d_int = getattr(r_int, "structured_content", None) or r_int
        assert d_int["running"] is True
        pty_sess_a = d_int["session_id"]

        # Mismatched workspace_id must be refused
        r_cross = await mcp.call_tool(
            "write_stdin",
            {
                "session_id": pty_sess_a,
                "chars": "hijack\n",
                "yield_time_ms": 500,
                "workspace_id": ws_b,
            },
        )
        d_cross = getattr(r_cross, "structured_content", None) or r_cross
        assert d_cross["allowed"] is False
        assert "does not belong to workspace" in d_cross["error"]

        # Omitted workspace_id routes directly to owning workspace A
        r_ok = await mcp.call_tool(
            "write_stdin",
            {
                "session_id": pty_sess_a,
                "chars": "hello_ws\n",
                "yield_time_ms": 3000,
            },
        )
        d_ok = getattr(r_ok, "structured_content", None) or r_ok
        assert d_ok["allowed"] is True
        assert d_ok["running"] is False
        assert d_ok["workspace_id"] == ws_a
        assert "GOT:hello_ws" in d_ok["output"]
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_workspace_expiry_eviction_and_unknown_rejection(test_environment):
    """Verifies fail-safe rejection of unknown/expired workspace_id and oldest-idle eviction cap."""
    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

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
        # Unknown workspace_id is rejected across all 4 tools without spawning a shell
        r_unk_exec = await mcp.call_tool(
            "exec_command", {"command": "pwd", "workspace_id": "ws_deadbeef"}
        )
        d_unk_exec = getattr(r_unk_exec, "structured_content", None) or r_unk_exec
        assert d_unk_exec["allowed"] is False
        assert "Unknown or expired workspace_id" in d_unk_exec["error"]

        r_unk_patch = await mcp.call_tool(
            "apply_patch",
            {"patch": "*** Begin Patch\n*** End Patch", "workspace_id": "ws_deadbeef"},
        )
        d_unk_patch = getattr(r_unk_patch, "structured_content", None) or r_unk_patch
        assert d_unk_patch["allowed"] is False
        assert d_unk_patch["applied"] is False

        r_unk_skill = await mcp.call_tool(
            "load_skill", {"name": "demo-skill", "workspace_id": "ws_deadbeef"}
        )
        d_unk_skill = getattr(r_unk_skill, "structured_content", None) or r_unk_skill
        assert d_unk_skill["status"] == "error"

        r_unk_stdin = await mcp.call_tool(
            "write_stdin", {"session_id": "sess_nope", "workspace_id": "ws_deadbeef"}
        )
        d_unk_stdin = getattr(r_unk_stdin, "structured_content", None) or r_unk_stdin
        assert d_unk_stdin["allowed"] is False

        # Mint 2 workspaces (cap=2), then mint a 3rd -> oldest idle (ws_1) is evicted
        d1 = (await mcp.call_tool("exec_command", {"command": "echo 1"})).structured_content
        ws_1 = d1["workspace_id"]
        now[0] += 10.0
        d2 = (await mcp.call_tool("exec_command", {"command": "echo 2"})).structured_content
        ws_2 = d2["workspace_id"]
        now[0] += 10.0
        d3 = (await mcp.call_tool("exec_command", {"command": "echo 3"})).structured_content
        ws_3 = d3["workspace_id"]

        assert ws_1 not in wm.workspace_ids
        assert ws_2 in wm.workspace_ids and ws_3 in wm.workspace_ids

        r_evicted = await mcp.call_tool(
            "exec_command", {"command": "pwd", "workspace_id": ws_1}
        )
        d_evicted = getattr(r_evicted, "structured_content", None) or r_evicted
        assert d_evicted["allowed"] is False
        assert "Unknown or expired workspace_id" in d_evicted["error"]

        # Advance clock past TTL (60s) -> ws_2 and ws_3 expire and are rejected
        now[0] += 61.0
        r_exp = await mcp.call_tool(
            "exec_command", {"command": "pwd", "workspace_id": ws_2}
        )
        d_exp = getattr(r_exp, "structured_content", None) or r_exp
        assert d_exp["allowed"] is False
        assert "Unknown or expired workspace_id" in d_exp["error"]
        assert wm.workspace_ids == []
    finally:
        wm.close_all()


@pytest.mark.asyncio
async def test_omitted_workspace_id_always_mints_and_empty_rejected_and_close_called(
    test_environment, monkeypatch
):
    """Verifies omitting workspace_id always mints a fresh workspace, empty/whitespace
    workspace_id is rejected, and .close() / close_all() runs on eviction and shutdown."""
    from mcp_term.shell import StatefulShellManager

    config_file = test_environment["config_file"]
    cm = test_environment["config_manager"]
    ch = test_environment["context_harness"]
    tmp_path = test_environment["tmp_path"]

    cfg = cm.get_config()[0]
    cfg.mode = "unrestricted"
    save_config(cfg, config_file)

    dir_a = tmp_path / "mint_dir_a"
    dir_a.mkdir()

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
        # 1. Omitting workspace_id on consecutive calls always mints distinct workspaces
        d1 = (
            await mcp.call_tool("exec_command", {"command": "pwd", "workdir": str(dir_a)})
        ).structured_content
        ws_1 = d1["workspace_id"]
        assert d1["cwd"] == str(dir_a.resolve())

        now[0] += 1.0
        d2 = (await mcp.call_tool("exec_command", {"command": "pwd"})).structured_content
        ws_2 = d2["workspace_id"]
        assert ws_2 != ws_1
        assert d2["cwd"] != str(dir_a.resolve())

        # Passing ws_1 returns to dir_a
        now[0] += 1.0
        d3 = (
            await mcp.call_tool("exec_command", {"command": "pwd", "workspace_id": ws_1})
        ).structured_content
        assert d3["workspace_id"] == ws_1
        assert d3["cwd"] == str(dir_a.resolve())

        # 2. Empty and whitespace-only workspace_id are rejected across tools (not treated as omitted)
        for bad_id in ("", "   "):
            r_exec = (
                await mcp.call_tool("exec_command", {"command": "pwd", "workspace_id": bad_id})
            ).structured_content
            assert r_exec["allowed"] is False
            assert "Invalid empty workspace_id" in r_exec["error"]

            r_patch = (
                await mcp.call_tool(
                    "apply_patch",
                    {"patch": "*** Begin Patch\n*** End Patch", "workspace_id": bad_id},
                )
            ).structured_content
            assert r_patch["allowed"] is False
            assert r_patch["applied"] is False

            r_skill = (
                await mcp.call_tool(
                    "load_skill", {"name": "demo-skill", "workspace_id": bad_id}
                )
            ).structured_content
            assert r_skill["status"] == "error"

            r_stdin = (
                await mcp.call_tool(
                    "write_stdin", {"session_id": "sess_nope", "workspace_id": bad_id}
                )
            ).structured_content
            assert r_stdin["allowed"] is False

        # 3. Cap eviction prefers idle workspace (ws_2) over workspace with a running PTY (ws_1)
        #    and invokes .close() on the evicted workspace's shell_manager
        r_run = (
            await mcp.call_tool(
                "exec_command",
                {"command": "sleep 5", "yield_time_ms": 150, "workspace_id": ws_1},
            )
        ).structured_content
        assert r_run["running"] is True
        now[0] += 1.0
        # Mint ws_3 while ws_1 is older or newer? Make ws_1 older than ws_2 so idle preference is tested
        wm._workspaces[ws_1].last_used = 900.0
        closed_before = len(closed_ids)
        d4 = (await mcp.call_tool("exec_command", {"command": "echo 3"})).structured_content
        ws_3 = d4["workspace_id"]
        assert ws_1 in wm.workspace_ids  # active running PTY spared
        assert ws_2 not in wm.workspace_ids  # idle workspace evicted
        assert ws_3 in wm.workspace_ids
        assert len(closed_ids) == closed_before + 1
    finally:
        closed_before_shutdown = len(closed_ids)
        wm.close_all()
        # Both remaining workspaces (ws_1 and ws_3) had .close() invoked
        assert len(closed_ids) == closed_before_shutdown + 2
