"""Unit tests for workspace lifecycle (reattach, close, capacity, spillover) and audit telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import stat
import pytest
from typer.testing import CliRunner

from mcp_term.audit import log_audit, read_audit_records, summarize_audit_records
from mcp_term.cli import app
from mcp_term.config import Config, ConfigManager, load_config, save_config
from mcp_term.shell import StatefulShellManager
from mcp_term.workspace import (
    MAX_WORKSPACES,
    WorkspaceCapacityError,
    WorkspaceKeyConflictError,
    WorkspaceManager,
    WorkspaceNotFoundError,
    cleanup_orphaned_spillover_dirs,
)


def _make_cm(tmp_path: Path, **workspace_overrides) -> tuple[ConfigManager, Path]:
    cfg_path = tmp_path / "config.toml"
    cfg = Config()
    cfg.mode = "unrestricted"
    for k, v in workspace_overrides.items():
        setattr(cfg.workspace, k, v)
    save_config(cfg, cfg_path)
    return ConfigManager(config_path=cfg_path), cfg_path


def test_config_backward_compatibility_and_workspace_defaults(tmp_path: Path):
    legacy_toml = tmp_path / "legacy.toml"
    legacy_toml.write_text(
        'mode = "allowlist"\n\n[shell]\ndefault_timeout_seconds = 45\n',
        encoding="utf-8",
    )
    cfg = load_config(legacy_toml)
    assert cfg.mode == "allowlist"
    assert cfg.shell.default_timeout_seconds == 45
    assert cfg.workspace.max_workspaces == 64
    assert cfg.workspace.idle_ttl_seconds == 3600.0
    assert MAX_WORKSPACES == 64

    custom_toml = tmp_path / "custom.toml"
    custom_toml.write_text(
        'mode = "sandbox"\n\n[workspace]\nmax_workspaces = 12\nidle_ttl_seconds = 120.5\n',
        encoding="utf-8",
    )
    cfg2 = load_config(custom_toml)
    assert cfg2.workspace.max_workspaces == 12
    assert cfg2.workspace.idle_ttl_seconds == 120.5


def test_workspace_manager_honors_config_capacity_and_hot_reload(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    cm, cfg_path = _make_cm(tmp_path, max_workspaces=2, idle_ttl_seconds=30.0)
    now = [100.0]
    wm = WorkspaceManager(config_manager=cm, clock=lambda: now[0])

    try:
        assert wm.max_workspaces == 2
        assert wm.idle_ttl_seconds == 30.0

        d1 = tmp_path / "d1"
        d2 = tmp_path / "d2"
        d3 = tmp_path / "d3"
        for d in (d1, d2, d3):
            d.mkdir()

        ws1, r1 = wm.create_workspace(str(d1))
        assert r1 is False
        now[0] += 5.0
        ws2, r2 = wm.create_workspace(str(d2))
        assert r2 is False
        now[0] += 5.0

        # Cap=2 evicts oldest (ws1)
        ws3, r3 = wm.create_workspace(str(d3))
        assert r3 is False
        assert ws1.workspace_id not in wm.workspace_ids
        assert ws2.workspace_id in wm.workspace_ids
        assert ws3.workspace_id in wm.workspace_ids

        # Hot-reload max_workspaces to 3 and idle_ttl_seconds to 10.0
        cfg = load_config(cfg_path)
        cfg.workspace.max_workspaces = 3
        cfg.workspace.idle_ttl_seconds = 10.0
        save_config(cfg, cfg_path)
        # Ensure mtime advances on filesystems with coarse timestamp resolution
        st = cfg_path.stat()
        os.utime(cfg_path, (st.st_atime, st.st_mtime + 2.0))

        assert wm.max_workspaces == 3
        assert wm.idle_ttl_seconds == 10.0

        ws4, _ = wm.create_workspace(str(d1))
        assert len(wm.workspace_ids) == 3
        assert ws4.workspace_id in wm.workspace_ids

        # Advance clock past 10s TTL -> ws2 & ws3 expired, ws4 still fresh
        now[0] += 11.0
        reaped = wm.reap_expired()
        assert set(reaped) == {ws2.workspace_id, ws3.workspace_id, ws4.workspace_id}

        # Capacity error when all slots are in_flight
        cfg.workspace.max_workspaces = 1
        save_config(cfg, cfg_path)
        st = cfg_path.stat()
        os.utime(cfg_path, (st.st_atime, st.st_mtime + 2.0))

        ws_busy, _ = wm.create_workspace(str(d1))
        with wm.use_workspace(ws_busy.workspace_id):
            try:
                wm.create_workspace(str(d2))
                raise AssertionError("Expected WorkspaceCapacityError")
            except WorkspaceCapacityError:
                pass
    finally:
        wm.close_all()


def test_workspace_reattach_by_key_and_reuse_existing(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    cm, _ = _make_cm(tmp_path, max_workspaces=2, idle_ttl_seconds=60.0)
    now = [1000.0]
    wm = WorkspaceManager(config_manager=cm, clock=lambda: now[0])

    try:
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        dir_a.mkdir()
        dir_b.mkdir()

        # Keyed creation & reattach
        ws1, r1 = wm.create_workspace(str(dir_a), key="conv-1")
        assert r1 is False
        assert ws1.key == "conv-1"

        now[0] += 10.0
        ws1_again, r1_again = wm.create_workspace(str(dir_a), key="  conv-1  ")
        assert r1_again is True
        assert ws1_again.workspace_id == ws1.workspace_id
        assert ws1_again.last_used == 1010.0
        assert len(wm.workspace_ids) == 1

        # Distinct workspace when reuse_existing=False and no matching key
        ws2, r2 = wm.create_workspace(str(dir_a), key=None, reuse_existing=False)
        assert r2 is False
        assert ws2.workspace_id != ws1.workspace_id
        assert len(wm.workspace_ids) == 2

        # At capacity (2/2), reattaching by key must NOT evict ws2
        now[0] += 5.0
        ws1_reattach, r1_cap = wm.create_workspace(str(dir_a), key="conv-1")
        assert r1_cap is True
        assert ws1_reattach.workspace_id == ws1.workspace_id
        assert set(wm.workspace_ids) == {ws1.workspace_id, ws2.workspace_id}

        # reuse_existing=True matches same root_path (prefers unkeyed ws2)
        now[0] += 5.0
        ws_reused, r_reused = wm.create_workspace(str(dir_a), reuse_existing=True)
        assert r_reused is True
        assert ws_reused.workspace_id == ws2.workspace_id
        assert ws_reused.last_used == 1020.0

        # reuse_existing=True with new key attaches to unkeyed ws2, does NOT steal conv-1
        ws_rekeyed, r_rekeyed = wm.create_workspace(
            str(dir_a), key="conv-2", reuse_existing=True
        )
        assert r_rekeyed is True
        assert ws_rekeyed.workspace_id == ws2.workspace_id
        assert ws_rekeyed.key == "conv-2"

        # Different root_path with reuse_existing=True does not match dir_a workspaces
        ws3, r3 = wm.create_workspace(str(dir_b), reuse_existing=True)
        assert r3 is False
        assert ws3.root_path == str(dir_b)

        # Expired keyed workspace is reaped, not reattached
        now[0] += 100.0
        ws_fresh, r_fresh = wm.create_workspace(str(dir_b), key="conv-2")
        assert r_fresh is False
        assert ws_fresh.workspace_id != ws2.workspace_id
    finally:
        wm.close_all()


def test_close_workspace_and_spillover_dir_cleanup(
    tmp_path: Path, monkeypatch
):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    cm, _ = _make_cm(tmp_path, max_workspaces=2, idle_ttl_seconds=20.0)
    now = [500.0]
    wm = WorkspaceManager(config_manager=cm, clock=lambda: now[0])

    closed_sessions: list[str] = []
    orig_close = StatefulShellManager.close

    def tracked_close(self):
        closed_sessions.append(self.session_id)
        return orig_close(self)

    monkeypatch.setattr(StatefulShellManager, "close", tracked_close)

    try:
        proj = tmp_path / "proj"
        proj.mkdir()

        ws1, _ = wm.create_workspace(str(proj))
        ws2, _ = wm.create_workspace(str(proj))

        assert ws1.spillover_dir == data_dir.resolve() / "spillover" / ws1.workspace_id
        assert ws1.spillover_dir.is_dir()
        assert stat.S_IMODE(ws1.spillover_dir.stat().st_mode) == 0o700

        spill1 = ws1.spillover_dir / "out_abc123.txt"
        spill1.write_text("big output 1", encoding="utf-8")
        spill2 = ws2.spillover_dir / "out_def456.txt"
        spill2.write_text("big output 2", encoding="utf-8")

        # 1. Explicit close_workspace removes ws1 + its spillover_dir, leaves ws2 intact
        assert wm.close_workspace(ws1.workspace_id) is True
        assert ws1.workspace_id not in wm.workspace_ids
        assert not ws1.spillover_dir.exists()
        assert spill2.exists()
        assert ws1.shell_manager.session_id in closed_sessions

        # Closing again or unknown/empty returns False
        assert wm.close_workspace(ws1.workspace_id) is False
        assert wm.close_workspace("ws_doesnotexist") is False
        assert wm.close_workspace("   ") is False

        # 2. Eviction cleans victim's spillover_dir
        now[0] += 5.0
        ws3, _ = wm.create_workspace(str(proj))
        spill3 = ws3.spillover_dir / "out_ghi789.txt"
        spill3.write_text("big output 3", encoding="utf-8")
        now[0] += 5.0
        ws4, _ = wm.create_workspace(str(proj))  # cap=2 evicts ws2
        assert ws2.workspace_id not in wm.workspace_ids
        assert not ws2.spillover_dir.exists()
        assert spill3.exists()

        # 3. TTL reap cleans expired spillover_dir
        now[0] += 25.0
        reaped = wm.reap_expired()
        assert set(reaped) == {ws3.workspace_id, ws4.workspace_id}
        assert not ws3.spillover_dir.exists()
        assert not ws4.spillover_dir.exists()
    finally:
        wm.close_all()


def test_close_workspace_drains_in_flight_and_rejects_key_mismatch(
    tmp_path: Path, monkeypatch
):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    cm, _ = _make_cm(tmp_path, max_workspaces=4, idle_ttl_seconds=60.0)
    wm = WorkspaceManager(config_manager=cm)

    try:
        dir_a = tmp_path / "dir_a"
        dir_b = tmp_path / "dir_b"
        dir_a.mkdir()
        dir_b.mkdir()

        ws_a, _ = wm.create_workspace(str(dir_a), key="orch")
        spill_file = ws_a.spillover_dir / "out_inflight.txt"
        spill_file.write_text("keep until done", encoding="utf-8")

        # Key mismatch must fail closed with WorkspaceKeyConflictError
        try:
            wm.create_workspace(str(dir_b), key="orch")
            raise AssertionError("Expected WorkspaceKeyConflictError")
        except WorkspaceKeyConflictError:
            pass

        # Closing while in_flight > 0 marks workspace closing without pulling the rug out
        with wm.use_workspace(ws_a.workspace_id):
            assert wm.close_workspace(ws_a.workspace_id) is True
            assert ws_a.workspace_id not in wm.workspace_ids
            assert spill_file.exists()

            # New callers and second close_workspace see it as already closed
            assert wm.close_workspace(ws_a.workspace_id) is False
            try:
                wm.resolve(ws_a.workspace_id)
                raise AssertionError("Expected WorkspaceNotFoundError")
            except WorkspaceNotFoundError:
                pass

            # Freed key can now be bound to dir_b while ws_a drains
            ws_b, re_b = wm.create_workspace(str(dir_b), key="orch")
            assert re_b is False
            assert ws_b.workspace_id != ws_a.workspace_id

        # Once the in-flight context exits, ws_a is finally closed & cleaned up
        assert not ws_a.spillover_dir.exists()
    finally:
        wm.close_all()


def test_cleanup_orphaned_spillover_dirs(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))
    spill_root = data_dir / "spillover"
    (spill_root / "ws_deadbeef").mkdir(parents=True)
    (spill_root / "ws_deadbeef" / "out_1.txt").write_text("orphan", encoding="utf-8")
    (spill_root / "keep_other").mkdir(parents=True)
    outside_dir = tmp_path / "outside_target"
    outside_dir.mkdir(parents=True)
    (outside_dir / "keep.txt").write_text("safe", encoding="utf-8")
    (spill_root / "ws_symlink").symlink_to(outside_dir, target_is_directory=True)

    removed = cleanup_orphaned_spillover_dirs()
    assert removed == 1
    assert not (spill_root / "ws_deadbeef").exists()
    assert (spill_root / "keep_other").is_dir()
    assert (spill_root / "ws_symlink").is_symlink()
    assert (outside_dir / "keep.txt").read_text(encoding="utf-8") == "safe"


def test_audit_extended_fields_and_summary_cli(tmp_path: Path, monkeypatch):
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))

    # 1. Backward compatible call without new kwargs
    rec_legacy = log_audit(
        command="ls -la",
        mode="allowlist",
        allowed=True,
        session_id="sess_111",
        workspace_id="ws_aaaa1111",
        duration_ms=10.0,
        exit_code=0,
        cwd=str(tmp_path),
    )
    assert rec_legacy["tool"] is None
    assert rec_legacy["total_bytes"] is None
    assert rec_legacy["truncated"] is False
    assert rec_legacy["spillover_id"] is None
    assert rec_legacy["running"] is False

    # 2. Structured telemetry calls
    log_audit(
        tool="exec_command",
        command="pytest -q",
        mode="sandbox",
        allowed=True,
        session_id="sess_111",
        workspace_id="ws_aaaa1111",
        duration_ms=20.0,
        exit_code=0,
        total_bytes=65536,
        truncated=True,
        spillover_id="out_1234abcd",
        running=False,
    )
    log_audit(
        tool="exec_command",
        command="sleep 30",
        mode="sandbox",
        allowed=True,
        session_id="sess_111",
        workspace_id="ws_aaaa1111",
        duration_ms=30.0,
        exit_code=None,
        running=True,
    )
    log_audit(
        tool="read_file",
        command="<read_file:src/app.py>",
        mode="allowlist",
        allowed=False,
        session_id="sess_222",
        workspace_id="ws_bbbb2222",
        duration_ms=40.0,
        error="Blocked: outside allowed_roots",
    )
    log_audit(
        command="<apply_patch>",
        mode="allowlist",
        allowed=True,
        session_id="sess_222",
        workspace_id="ws_bbbb2222",
        duration_ms=100.0,
        exit_code=1,
        session_reset=True,
        timed_out=True,
        error="Patch mismatch",
    )

    all_records = read_audit_records(tail=None, audit_file=audit_path)
    assert len(all_records) == 5

    summary = summarize_audit_records(all_records)
    assert summary["total_records"] == 5
    assert summary["allowed"] == 4
    assert summary["blocked"] == 1
    assert summary["errors"] == 2
    assert summary["nonzero_exits"] == 1
    assert summary["timed_out"] == 1
    assert summary["drops_resets"] == 1
    assert summary["truncations"] == 1
    assert summary["yields"] == 1
    # sorted durations: [10.0, 20.0, 30.0, 40.0, 100.0] -> p50=30.0, p95=88.0
    assert summary["p50_duration_ms"] == 30.0
    assert summary["p95_duration_ms"] == 88.0
    assert summary["tool_counts"] == {
        "exec_command": 3,
        "apply_patch": 1,
        "read_file": 1,
    }

    # 3. CLI `mcp-term audit --summary`
    runner = CliRunner()
    res = runner.invoke(app, ["audit", "--summary"])
    assert res.exit_code == 0, res.output
    normalized = " ".join(res.output.split())
    assert "Audit Telemetry Summary" in normalized
    assert "30.0 ms" in normalized
    assert "88.0 ms" in normalized
    assert "exec_command" in normalized
    assert "read_file" in normalized
    assert "apply_patch" in normalized

    # Session filter with --summary
    res_sess = runner.invoke(app, ["audit", "--summary", "--session", "sess_222"])
    assert res_sess.exit_code == 0, res_sess.output
    assert "read_file" in res_sess.output
    assert "exec_command" not in res_sess.output

    # Empty audit log with --summary does not crash
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "missing_audit.jsonl"))
    res_empty = runner.invoke(app, ["audit", "--summary"])
    assert res_empty.exit_code == 0, res_empty.output
    assert "No matching records" in res_empty.output


def test_audit_summary_does_not_double_count_spillover_reads():
    records = [
        {
            "tool": "exec_command",
            "command": "cat big.log",
            "allowed": True,
            "truncated": True,
            "spillover_id": "out_1234abcd",
            "output": "[... truncated ...]",
            "duration_ms": 12.0,
        },
        {
            "tool": "read_file",
            "command": "<read_file:out_1234abcd>",
            "allowed": True,
            "truncated": False,
            "spillover_id": "out_1234abcd",
            "output": "lines=1-20/200",
            "duration_ms": 3.0,
        },
        {
            "command": "<read_file:out_1234abcd>",
            "allowed": True,
            "truncated": False,
            "spillover_id": "out_1234abcd",
            "output": "lines=1-10/200",
            "duration_ms": 2.0,
        },
        {
            "tool": "read_file",
            "command": "<read_file:out_1234abcd>",
            "allowed": True,
            "truncated": True,
            "spillover_id": "out_1234abcd",
            "output": "lines=21-50/200",
            "duration_ms": 4.0,
        },
    ]
    summary = summarize_audit_records(records)
    # 1 from exec_command + 1 from the read_file call that was itself truncated;
    # the non-truncated spillover read (truncated=False) must NOT increment truncations.
    assert summary["truncations"] == 2


def test_audit_summary_command_rates_and_workspace_counts():
    now = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)
    records = [
        # 15 seconds ago in ws_alpha (allowed)
        {
            "timestamp": "2026-12-13T09:59:45+00:00",
            "workspace_id": "ws_alpha",
            "tool": "exec_command",
            "command": "pytest -q",
            "allowed": True,
            "cwd": "/srv/alpha",
            "duration_ms": 20.0,
        },
        # 45 seconds ago in ws_alpha (blocked)
        {
            "timestamp": "2026-12-13T09:59:15Z",
            "workspace_id": "ws_alpha",
            "tool": "exec_command",
            "command": "rm -rf /",
            "allowed": False,
            "cwd": "/srv/alpha",
            "duration_ms": 2.0,
        },
        # 3 minutes ago in ws_beta
        {
            "timestamp": "2026-12-13T09:57:00+00:00",
            "workspace_id": "ws_beta",
            "tool": "exec_command",
            "command": "git status",
            "allowed": True,
            "cwd": "/srv/beta",
            "duration_ms": 15.0,
        },
        # 40 minutes ago in ws_alpha (legacy record without explicit tool)
        {
            "timestamp": "2026-12-13T09:20:00+00:00",
            "workspace_id": "ws_alpha",
            "command": "ls -la",
            "allowed": True,
            "cwd": "/srv/alpha/old",
            "duration_ms": 5.0,
        },
        # 75 minutes ago in ws_alpha (outside 1h window)
        {
            "timestamp": "2026-12-13T08:45:00+00:00",
            "workspace_id": "ws_alpha",
            "tool": "exec_command",
            "command": "echo stale",
            "allowed": True,
            "cwd": "/srv/alpha",
            "duration_ms": 4.0,
        },
        # Unassigned workspace_id (e.g. failed before workspace resolution)
        {
            "timestamp": "2026-12-13T09:59:50+00:00",
            "workspace_id": None,
            "tool": "exec_command",
            "command": "pwd",
            "allowed": False,
            "cwd": "",
            "duration_ms": 1.0,
        },
        # Non-command tool calls must not inflate command counters
        {
            "timestamp": "2026-12-13T09:59:55+00:00",
            "workspace_id": "ws_alpha",
            "tool": "read_file",
            "command": "<read_file:README.md>",
            "allowed": True,
            "cwd": "/srv/alpha",
            "duration_ms": 3.0,
        },
        {
            "timestamp": "not-a-timestamp",
            "workspace_id": "ws_beta",
            "tool": "exec_command",
            "command": "echo bad-ts",
            "allowed": True,
            "cwd": "/srv/beta",
            "duration_ms": 3.0,
        },
    ]

    summary = summarize_audit_records(records, now=now)
    assert summary["total_records"] == 8
    assert summary["total_commands"] == 7
    assert summary["commands_last_hour"] == 5
    assert summary["commands_last_5m"] == 4
    assert summary["commands_last_minute"] == 3
    assert summary["commands_per_minute"] == 0.08
    assert summary["commands_per_minute_1h"] == 0.08
    assert summary["commands_per_minute_5m"] == 0.8

    buckets = summary["commands_per_minute_buckets"]
    assert len(buckets) == 60
    assert sum(buckets) == 5
    assert buckets[59] == 3  # 09:59:00..10:00:00
    assert buckets[56] == 1  # 09:57:00
    assert buckets[19] == 1  # 09:20:00

    assert summary["workspace_command_counts"] == {
        "ws_alpha": 4,
        "ws_beta": 2,
        "(unassigned)": 1,
    }
    by_ws = {entry["workspace_id"]: entry for entry in summary["workspace_command_stats"]}
    assert by_ws["ws_alpha"]["total_commands"] == 4
    assert by_ws["ws_alpha"]["allowed_commands"] == 3
    assert by_ws["ws_alpha"]["blocked_commands"] == 1
    assert by_ws["ws_alpha"]["commands_last_hour"] == 3
    assert by_ws["ws_alpha"]["commands_last_minute"] == 2
    assert by_ws["ws_alpha"]["last_cwd"] == "/srv/alpha"
    assert by_ws["ws_beta"]["total_commands"] == 2
    assert by_ws["ws_beta"]["commands_last_hour"] == 1
    assert by_ws["(unassigned)"]["blocked_commands"] == 1


@pytest.mark.asyncio
async def test_workspace_and_session_age_seconds(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(tmp_path / "data"))
    cm, _ = _make_cm(tmp_path, max_workspaces=4, idle_ttl_seconds=300.0)
    now = [1000.0]
    wm = WorkspaceManager(config_manager=cm, clock=lambda: now[0])

    try:
        proj = tmp_path / "proj"
        proj.mkdir()

        ws, reattached = wm.create_workspace(str(proj), key="age-test")
        assert reattached is False

        now[0] += 12.5
        res = await ws.shell_manager.execute("echo hi")
        assert res.exit_code == 0

        now[0] += 30.0
        # Re-attaching refreshes last_used (idle_seconds) but preserves workspace created_at (age_seconds)
        _, reattached2 = wm.create_workspace(str(proj), key="age-test")
        assert reattached2 is True

        now[0] += 7.5
        listed = await wm.list_workspaces()
        assert len(listed) == 1
        ws_snap = listed[0]
        assert ws_snap["age_seconds"] == 50.0
        assert ws_snap["idle_seconds"] == 7.5
        assert len(ws_snap["sessions"]) == 1
        assert ws_snap["sessions"][0]["age_seconds"] == 37.5
    finally:
        wm.close_all()
