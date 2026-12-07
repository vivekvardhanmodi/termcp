"""Tests for stateful persistent shell management (shell.py)."""

import asyncio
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


def test_get_sanitized_env(monkeypatch):
    from mcp_term.shell import get_sanitized_env

    # Pre-existing color forcing and secret variables
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("CLICOLOR_FORCE", "1")
    monkeypatch.setenv("COLORTERM", "truecolor")
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("NO_COLOR", "0")
    monkeypatch.setenv("CLICOLOR", "1")
    monkeypatch.setenv("MY_SECRET_KEY", "super_secret")
    monkeypatch.setenv("USER_TOKEN", "bearer_token")
    monkeypatch.setenv("NORMAL_VAR", "visible")

    env = get_sanitized_env()
    assert "FORCE_COLOR" not in env
    assert "CLICOLOR_FORCE" not in env
    assert "COLORTERM" not in env
    assert "MY_SECRET_KEY" not in env
    assert "USER_TOKEN" not in env
    assert env.get("NORMAL_VAR") == "visible"
    assert env.get("NO_COLOR") == "1"
    assert env.get("CLICOLOR") == "0"
    assert env.get("TERM") == "dumb"


@pytest.mark.asyncio
async def test_env_color_and_term_in_spawned_shell(shell_manager: StatefulShellManager):
    res = await shell_manager.execute("echo \"$NO_COLOR $CLICOLOR $TERM\"")
    assert res.exit_code == 0
    assert "1 0 dumb" in res.output


@pytest.mark.asyncio
async def test_large_multiline_and_singleline_commands(
    shell_manager: StatefulShellManager, tmp_path
):
    # ~25 KB multiline heredoc (previously hung at ~11 KB due to non-blocking PTY short write)
    target = tmp_path / "large.txt"
    body = "\n".join(f"line_{i:04d}_" + "x" * 40 for i in range(500))
    cmd_multi = f"cat << 'EOF' > {target}\n{body}\nEOF\nwc -c < {target}"
    assert len(cmd_multi) > 24000
    res1 = await shell_manager.execute(cmd_multi, timeout_seconds=5)
    assert res1.timed_out is False
    assert res1.exit_code == 0
    assert str(len(body) + 1) in res1.output

    # ~16 KB single-line command
    cmd_single = f'python3 -c "print(len(\'{"a" * 16000}\'))"'
    assert len(cmd_single) > 16000
    res2 = await shell_manager.execute(cmd_single, timeout_seconds=5)
    assert res2.timed_out is False
    assert res2.exit_code == 0
    assert "16000" in res2.output


def test_non_paging_env_and_bwrap_args(monkeypatch, tmp_path):
    from mcp_term.config import ConfigManager, save_config
    from mcp_term.shell import NON_PAGING_ENV, get_sanitized_env

    for k in NON_PAGING_ENV:
        monkeypatch.setenv(k, "less")

    env = get_sanitized_env()
    assert env["PAGER"] == "cat"
    assert env["GIT_PAGER"] == "cat"
    assert env["MANPAGER"] == "cat"
    assert env["SYSTEMD_PAGER"] == "cat"
    assert env["DELTA_PAGER"] == "cat"
    assert env["BAT_PAGER"] == "cat"
    assert env["LESS"] == "-FRX"
    assert env["GIT_TERMINAL_PROMPT"] == "0"

    cfg = Config()
    cfg.mode = "sandbox"
    cfg.sandbox.workspace_dir = str(tmp_path / "ws")
    cfg_path = tmp_path / "cfg.toml"
    save_config(cfg, cfg_path)
    mgr = StatefulShellManager(config_manager=ConfigManager(config_path=cfg_path))
    try:
        bwrap_cmd = mgr._build_bwrap_command(cfg.sandbox.workspace_dir, True)
        for k, v in NON_PAGING_ENV.items():
            idx = bwrap_cmd.index(k)
            assert bwrap_cmd[idx - 1] == "--setenv"
            assert bwrap_cmd[idx + 1] == v
    finally:
        mgr.close()


@pytest.mark.asyncio
async def test_pty_non_paging_env_winsize_and_no_onlcr(shell_manager: StatefulShellManager):
    res = await shell_manager.exec_command(
        'echo "$PAGER|$GIT_PAGER|$MANPAGER|$SYSTEMD_PAGER|$DELTA_PAGER|$BAT_PAGER|$LESS|$GIT_TERMINAL_PROMPT"; '
        "stty size; stty -a"
    )
    assert res.exit_code == 0
    assert "cat|cat|cat|cat|cat|cat|-FRX|0" in res.output
    assert "40 120" in res.output
    assert "-onlcr" in res.output


@pytest.mark.asyncio
async def test_raw_pty_vs_clean_line_endings_and_ansi(shell_manager: StatefulShellManager):
    cmd = "printf '\\x1b[31mRED\\x1b[0m\\x1b]0;TITLE\\x07\\r\\nLINE2\\r\\n'"

    clean_res = await shell_manager.exec_command(cmd)
    assert clean_res.exit_code == 0
    assert "\x1b" not in clean_res.output
    assert "\r\n" not in clean_res.output
    assert clean_res.output == "RED\nLINE2\n"

    raw_res = await shell_manager.exec_command(cmd, raw_pty=True)
    assert raw_res.exit_code == 0
    assert "\x1b[31mRED\x1b[0m" in raw_res.output
    assert "\r\n" in raw_res.output

    # Also verify raw_pty=False vs True in write_stdin
    y_clean = await shell_manager.exec_command(
        "read -r line; printf '\\x1b[32m%s\\x1b[0m\\r\\n' \"$line\"",
        yield_time_ms=100,
    )
    assert y_clean.running is True
    done_clean = await shell_manager.write_stdin(
        y_clean.session_id, chars="hello\n", raw_pty=False
    )
    assert done_clean.running is False
    assert "\x1b" not in done_clean.output
    assert "\r\n" not in done_clean.output
    assert "hello" in done_clean.output

    y_raw = await shell_manager.exec_command(
        "read -r line; printf '\\x1b[32m%s\\x1b[0m\\r\\n' \"$line\"",
        yield_time_ms=100,
    )
    assert y_raw.running is True
    done_raw = await shell_manager.write_stdin(
        y_raw.session_id, chars="hello\n", raw_pty=True
    )
    assert done_raw.running is False
    assert "\x1b[32mhello\x1b[0m\r\n" in done_raw.output


@pytest.mark.asyncio
async def test_surgical_kill_session(shell_manager: StatefulShellManager, tmp_path):
    target_dir = tmp_path / "subdir"
    target_dir.mkdir()
    r1 = await shell_manager.exec_command(f"cd {target_dir} && export KEEP_ENV=yes")
    assert r1.exit_code == 0
    assert r1.cwd == str(target_dir)

    # Start primary running sleep 20 (yields)
    r_prim = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert r_prim.running is True
    prim_id = r_prim.session_id

    # Secondary session starts because primary is busy
    r_sec = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert r_sec.running is True
    sec_id = r_sec.session_id
    assert sec_id != prim_id
    assert shell_manager.has_session(prim_id)
    assert shell_manager.has_session(sec_id)

    # Kill secondary with SIGTERM; primary must remain intact
    kill_sec = await shell_manager.kill_session(sec_id, sig="SIGTERM")
    assert kill_sec["killed_session_id"] == sec_id
    assert kill_sec["signal"] == "SIGTERM"
    assert kill_sec["was_primary"] is False
    assert kill_sec["respawned_session_id"] is None
    assert not shell_manager.has_session(sec_id)
    assert shell_manager.has_session(prim_id)

    # Start another secondary, then surgically kill primary; secondary must stay alive
    r_sec2 = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert r_sec2.running is True
    sec2_id = r_sec2.session_id

    kill_prim = await shell_manager.kill_session(prim_id, sig="SIGKILL")
    assert kill_prim["killed_session_id"] == prim_id
    assert kill_prim["was_primary"] is True
    new_prim_id = kill_prim["respawned_session_id"]
    assert new_prim_id is not None and new_prim_id != prim_id
    assert kill_prim["cwd"] == str(target_dir)
    assert not shell_manager.has_session(prim_id)
    assert shell_manager.has_session(new_prim_id)
    assert shell_manager.has_session(sec2_id)

    # New primary is usable at self.cwd
    r_pwd = await shell_manager.exec_command("pwd")
    assert r_pwd.exit_code == 0
    assert r_pwd.cwd == str(target_dir)
    assert str(target_dir) in r_pwd.output
    assert r_pwd.session_id == new_prim_id

    # Secondary sec2 is still alive and killable with SIGINT
    kill_sec2 = await shell_manager.kill_session(sec2_id, sig="SIGINT")
    assert kill_sec2["signal"] == "SIGINT"
    assert not shell_manager.has_session(sec2_id)

    with pytest.raises(KeyError):
        await shell_manager.kill_session("sess_nonexistent")
    with pytest.raises(ValueError):
        await shell_manager.kill_session(new_prim_id, sig="SIGUSR1")


@pytest.mark.asyncio
async def test_streaming_spillover_no_dropped_bytes_and_metadata(tmp_path):
    from mcp_term.config import ConfigManager, save_config
    from mcp_term.shell import _OutputAccumulator, SPILLOVER_ID_RE

    config_file = tmp_path / "config.toml"
    cfg = Config()
    cfg.mode = "unrestricted"
    cfg.shell.max_output_bytes = 32768
    save_config(cfg, config_file)

    spill_dir = tmp_path / "spillover" / "ws_test"
    mgr = StatefulShellManager(
        config_manager=ConfigManager(config_path=config_file),
        spillover_dir=spill_dir,
    )
    try:
        # Small output: not truncated, no spillover file created
        small = await mgr.exec_command("printf 'a\\nb\\n'")
        assert small.truncated is False
        assert small.spillover_id is None
        assert small.total_bytes == small.shown_bytes == 4
        assert small.total_lines == 2

        # Large output (> 180 KB, well past inflight_limit): must stream ALL lines to spillover
        res = await mgr.exec_command(
            "python3 -c 'for i in range(3000): print(f\"LINE_{i:04d}_\" + \"x\" * 50)'",
            max_output_bytes=1024,
        )
        assert res.exit_code == 0
        assert res.truncated is True
        assert res.spillover_id is not None
        assert SPILLOVER_ID_RE.match(res.spillover_id)
        assert res.shown_bytes <= 1024
        assert res.shown_bytes == len(res.output.encode("utf-8"))
        assert res.total_lines == 3000
        assert res.total_bytes > 180000
        assert "[... truncated" in res.output

        spill_file = spill_dir / f"{res.spillover_id}.txt"
        assert spill_file.exists()
        assert (spill_file.stat().st_mode & 0o777) == 0o600
        full_text = spill_file.read_text(encoding="utf-8")
        lines = full_text.splitlines()
        assert len(lines) == 3000
        assert lines[0].startswith("LINE_0000_")
        assert lines[1500].startswith("LINE_1500_")
        assert lines[2999].startswith("LINE_2999_")

        # Disk cap enforcement test on _OutputAccumulator
        acc = _OutputAccumulator(
            output_cap=256,
            raw_pty=False,
            spillover_dir_provider=lambda: spill_dir,
            max_disk_bytes=1024,
        )
        big_buf = bytearray(
            b"".join(
                (f"row_{i:04d}_" + "y" * 40 + "\n").encode("utf-8")
                for i in range(2000)
            )
        )
        acc.flush_from_buffer(big_buf)
        capped_out = acc.finalize(bytes(big_buf), strip_synthetic_nl=False)
        assert capped_out.truncated is True
        assert capped_out.spillover_id is not None
        assert (spill_dir / f"{capped_out.spillover_id}.txt").stat().st_size == 1024
        assert capped_out.total_lines == 2000
    finally:
        mgr.close()


@pytest.mark.asyncio
async def test_non_interactive_subprocess_mode(shell_manager: StatefulShellManager, tmp_path):
    # Establish initial cwd and env in primary PTY
    init_dir = tmp_path / "base"
    init_dir.mkdir()
    await shell_manager.exec_command(f"cd {init_dir} && export PTY_ONLY=from_pty")

    # pty=False must be stateless wrt cd/env, clean CRLF, and close stdin (DEVNULL)
    sub1 = await shell_manager.exec_command(
        "cd /tmp && export PTY_ONLY=from_sub && printf 'sub\\r\\nok\\n' && cat",
        pty=False,
    )
    assert sub1.exit_code == 0
    assert sub1.running is False
    assert sub1.session_id == ""
    assert sub1.cwd == str(init_dir)
    assert sub1.output == "sub\nok\n"

    # Primary PTY cwd & env must remain unaffected
    pty_check = await shell_manager.exec_command('pwd; echo "$PTY_ONLY"')
    assert pty_check.cwd == str(init_dir)
    assert "from_pty" in pty_check.output
    assert "from_sub" not in pty_check.output

    # Timeout support in pty=False
    sub_to = await shell_manager.exec_command(
        "echo start; sleep 10", yield_time_ms=200, pty=False
    )
    assert sub_to.timed_out is True
    assert sub_to.exit_code is None
    assert sub_to.running is False
    assert "start" in sub_to.output

    # Spillover works in pty=False
    sub_spill = await shell_manager.exec_command(
        "python3 -c 'for i in range(2500): print(f\"SUB_{i:04d}_\" + \"z\" * 40)'",
        max_output_bytes=512,
        pty=False,
    )
    assert sub_spill.exit_code == 0
    assert sub_spill.truncated is True
    assert sub_spill.spillover_id is not None
    assert sub_spill.total_lines == 2500
    assert sub_spill.shown_bytes <= 512


@pytest.mark.asyncio
async def test_pty_false_in_sandbox_and_utf8_spillover(tmp_path):
    from mcp_term.config import ConfigManager, save_config

    config_file = tmp_path / "sb_config.toml"
    ws_dir = tmp_path / "sb_ws"
    ws_dir.mkdir()
    (ws_dir / "hello.txt").write_text("sandbox-sub-ok\n", encoding="utf-8")

    cfg = Config()
    cfg.mode = "sandbox"
    cfg.sandbox.workspace_dir = str(ws_dir)
    save_config(cfg, config_file)

    mgr = StatefulShellManager(
        config_manager=ConfigManager(config_path=config_file),
        initial_cwd="/workspace",
        spillover_dir=tmp_path / "sb_spill",
    )
    try:
        res = await mgr.exec_command("pwd; cat /workspace/hello.txt", pty=False)
        assert res.exit_code == 0
        assert "/workspace" in res.output
        assert "sandbox-sub-ok" in res.output

        # Multi-byte UTF-8 across truncation & spillover boundaries
        utf8_res = await mgr.exec_command(
            "python3 -c 'print((\"αβγδεζηθ\" * 3000))'",
            max_output_bytes=512,
            pty=False,
        )
        assert utf8_res.exit_code == 0
        assert utf8_res.truncated is True
        assert utf8_res.spillover_id is not None
        assert "\ufffd" not in utf8_res.output
        assert utf8_res.shown_bytes <= 512
    finally:
        mgr.close()


@pytest.mark.asyncio
async def test_concurrent_kill_session_while_exec_reading_no_fd_race(shell_manager: StatefulShellManager):
    """Calls kill_session while exec_command is actively reading PTY output, verifying no FD-reuse race or deadlock."""
    r1 = await shell_manager.exec_command("echo READY")
    assert r1.exit_code == 0
    prim_id = r1.session_id

    async def _run_streaming():
        return await shell_manager.exec_command(
            "python3 -c 'import time, sys\nfor i in range(50):\n print(f\"STREAM_{i}\", flush=True)\n time.sleep(0.03)'",
            yield_time_ms=5000,
        )

    read_task = asyncio.create_task(_run_streaming())
    await asyncio.sleep(0.12)
    kill_res = await shell_manager.kill_session(prim_id, sig="SIGKILL")
    assert kill_res["was_primary"] is True
    new_prim_id = kill_res["respawned_session_id"]
    assert new_prim_id and new_prim_id != prim_id

    exec_res = await read_task
    assert exec_res.running is False
    assert exec_res.session_reset is True
    assert exec_res.session_id == new_prim_id
    assert exec_res.exit_code is not None

    # New primary PTY must work cleanly without cross-talk
    r_after = await shell_manager.exec_command("echo CLEAN_AFTER_KILL")
    assert r_after.exit_code == 0
    assert "CLEAN_AFTER_KILL" in r_after.output
    assert "STREAM_" not in r_after.output


def test_output_accumulator_sets_spillover_truncated_flag(tmp_path):
    from mcp_term.shell import _OutputAccumulator

    spill_dir = tmp_path / "spill_cap"
    acc = _OutputAccumulator(
        output_cap=256,
        raw_pty=True,
        spillover_dir_provider=lambda: spill_dir,
        max_disk_bytes=512,
    )
    chunk = (b"X" * 63 + b"\n") * 20  # 1280 bytes > 512 max_disk_bytes
    buf = bytearray(chunk)
    acc.flush_from_buffer(buf)
    res = acc.finalize(bytes(buf), strip_synthetic_nl=False)
    assert res.truncated is True
    assert res.spillover_truncated is True
    assert res.spillover_id is not None
    assert (spill_dir / f"{res.spillover_id}.txt").stat().st_size == 512


@pytest.mark.asyncio
async def test_kill_secondary_session_does_not_mark_session_reset(shell_manager: StatefulShellManager):
    """Killing a secondary session during exec_command or write_stdin must not report session_reset=True."""
    prim = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert prim.running is True
    prim_id = prim.session_id

    orig_wait = shell_manager._write_and_read_until_done

    # 1. Kill secondary deterministically while exec_command is awaiting _write_and_read_until_done
    sec_entered = asyncio.Event()

    async def _hook_sec_exec(session, *args, **kwargs):
        if session.session_id != prim_id:
            sec_entered.set()
        return await orig_wait(session, *args, **kwargs)

    shell_manager._write_and_read_until_done = _hook_sec_exec  # type: ignore[method-assign]
    sec_task = asyncio.create_task(
        shell_manager.exec_command(
            "python3 -c 'import time\nfor i in range(50):\n print(f\"SEC_{i}\", flush=True)\n time.sleep(0.03)'",
            yield_time_ms=5000,
        )
    )
    await asyncio.wait_for(sec_entered.wait(), timeout=5.0)
    sec_ids = [sid for sid in shell_manager.sessions if sid != prim_id]
    assert len(sec_ids) == 1
    sec_id = sec_ids[0]

    kill_sec = await shell_manager.kill_session(sec_id, sig="SIGKILL")
    assert kill_sec["was_primary"] is False
    sec_res = await sec_task
    assert sec_res.running is False
    assert sec_res.session_reset is False
    assert sec_res.session_id == sec_id
    assert shell_manager.primary_session is not None
    assert shell_manager.primary_session.session_id == prim_id

    # 2. Kill another secondary deterministically while write_stdin is actively polling
    shell_manager._write_and_read_until_done = orig_wait  # type: ignore[method-assign]
    sec2 = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert sec2.running is True
    sec2_id = sec2.session_id
    assert sec2_id != prim_id

    poll_entered = asyncio.Event()

    async def _hook_sec2_poll(session, *args, **kwargs):
        if session.session_id == sec2_id:
            poll_entered.set()
        return await orig_wait(session, *args, **kwargs)

    shell_manager._write_and_read_until_done = _hook_sec2_poll  # type: ignore[method-assign]
    poll_task = asyncio.create_task(
        shell_manager.write_stdin(sec2_id, chars="", yield_time_ms=5000)
    )
    await asyncio.wait_for(poll_entered.wait(), timeout=5.0)
    await shell_manager.kill_session(sec2_id, sig="SIGKILL")
    poll_res = await poll_task
    assert poll_res.running is False
    assert poll_res.session_reset is False
    assert poll_res.session_id == sec2_id
    assert shell_manager.primary_session.session_id == prim_id

    shell_manager._write_and_read_until_done = orig_wait  # type: ignore[method-assign]
    await shell_manager.kill_session(prim_id, sig="SIGKILL")


@pytest.mark.asyncio
async def test_write_stdin_ctrl_c_race_with_kill_session(shell_manager: StatefulShellManager):
    """If kill_session kills primary during Ctrl+C recovery probe, write_stdin returns session_reset=True."""
    prim = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert prim.running is True
    prim_id = prim.session_id

    orig_probe = shell_manager._probe_shell_alive
    probe_entered = asyncio.Event()
    probe_release = asyncio.Event()

    async def _hooked_probe(session, *args, **kwargs):
        probe_entered.set()
        await probe_release.wait()
        return await orig_probe(session, *args, **kwargs)

    shell_manager._probe_shell_alive = _hooked_probe  # type: ignore[method-assign]
    ctrl_c_task = asyncio.create_task(
        shell_manager.write_stdin(prim_id, chars="\x03", yield_time_ms=100)
    )
    await asyncio.wait_for(probe_entered.wait(), timeout=5.0)
    kill_res = await shell_manager.kill_session(prim_id, sig="SIGKILL")
    assert kill_res["was_primary"] is True
    new_prim_id = kill_res["respawned_session_id"]
    probe_release.set()

    ws_res = await ctrl_c_task
    assert ws_res.running is False
    assert ws_res.session_reset is True
    assert ws_res.session_id == new_prim_id


@pytest.mark.asyncio
async def test_exec_command_raises_when_closed_concurrently(shell_manager: StatefulShellManager):
    """If close() terminates an active session while exec_command is reading, exec_command raises RuntimeError."""
    orig_wait = shell_manager._write_and_read_until_done
    wait_entered = asyncio.Event()

    async def _hook_wait(session, *args, **kwargs):
        wait_entered.set()
        return await orig_wait(session, *args, **kwargs)

    shell_manager._write_and_read_until_done = _hook_wait  # type: ignore[method-assign]
    exec_task = asyncio.create_task(
        shell_manager.exec_command("sleep 20", yield_time_ms=5000)
    )
    await asyncio.wait_for(wait_entered.wait(), timeout=5.0)
    shell_manager.close()

    with pytest.raises(RuntimeError, match="closed"):
        await exec_task


@pytest.mark.asyncio
async def test_kill_session_respects_close_during_respawn(shell_manager: StatefulShellManager):
    """kill_session must abort and clean up if shell_manager.close() runs while respawning primary."""
    prim = await shell_manager.exec_command("sleep 20", yield_time_ms=150)
    assert prim.running is True
    prim_id = prim.session_id

    orig_create = shell_manager._create_pty_session
    created_sessions = []

    def _create_then_close(config, *, is_primary: bool, start_cwd: str | None = None):
        sess = orig_create(config, is_primary=is_primary, start_cwd=start_cwd)
        created_sessions.append(sess)
        # Simulate WorkspaceManager.close_all() calling close() on the event loop right as executor finishes
        shell_manager._closed = True
        return sess

    shell_manager._create_pty_session = _create_then_close  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="closed"):
        await shell_manager.kill_session(prim_id, sig="SIGKILL")

    assert shell_manager.primary_session is None
    assert len(created_sessions) == 1
    assert created_sessions[0].closed is True
    assert created_sessions[0].session_id not in shell_manager.sessions




