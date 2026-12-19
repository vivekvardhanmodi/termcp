"""Regression tests verifying correctness and security invariants of performance optimizations."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import time

import pytest
from starlette.testclient import TestClient

from mcp_term.audit import log_audit, read_audit_records, summarize_audit_records
from mcp_term.config import Config, ConfigManager
from mcp_term.context import ContextHarness, _INOTIFY
from mcp_term.fs import read_file
from mcp_term.shell import StatefulShellManager
from mcp_term.ui_server import create_ui_app


def test_context_inotify_detects_rapid_in_place_rule_and_skill_edits(tmp_path: Path) -> None:
    """Inotify + stat caching must detect immediate in-place edits, creations, and deletions."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    rules_file = repo / "AGENTS.md"
    rules_file.write_text("rule v1", encoding="utf-8")

    skill_dir = repo / ".agents" / "skills" / "my-skill"
    skill_dir.mkdir(parents=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text("---\nname: my-skill\ndescription: v1\n---\nbody v1\n", encoding="utf-8")

    # Sleep past the 20ms racy window (os.utime would bump ctime_ns to now!)
    time.sleep(0.04)

    ch = ContextHarness(
        global_agents_dir=tmp_path / "empty_global",
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )
    d1 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d1["git_branch"] == "main"
    assert d1["project_rules"][0]["content"] == "rule v1"
    assert d1["available_skills"][0]["description"] == "v1"
    if sys.platform == "linux":
        assert _INOTIFY.enabled
        assert ch._rules_inotify_snap is not None
        assert ch._skills_inotify_snap is not None
        assert _INOTIFY.is_clean(ch._rules_inotify_snap)
        assert _INOTIFY.is_clean(ch._skills_inotify_snap)

    # Warm hit: unchanged
    d2 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d2 == {"git_branch": "main"}

    # Immediate same-size in-place edit of rule file
    rules_file.write_text("rule v2", encoding="utf-8")
    d3 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d3["project_rules"][0]["content"] == "rule v2"

    # Immediate git branch switch
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/perf-branch\n", encoding="utf-8")
    d4 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d4["git_branch"] == "perf-branch"

    # Immediate in-place edit of SKILL.md
    skill_file.write_text("---\nname: my-skill\ndescription: v2\n---\nbody v2\n", encoding="utf-8")
    d5 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d5["available_skills"][0]["description"] == "v2"

    # Immediate deletion of SKILL.md
    skill_file.unlink()
    d6 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d6["available_skills"] == []


def test_context_inotify_dir_replace_alias_and_nested_git_and_symlink_skills(tmp_path: Path) -> None:
    """Regression tests for inotify dir replace/alias, nested .git skills, and symlink skill fallback names."""
    # 1. Alias/rename + delete + recreate must not reuse a dead wd
    if sys.platform == "linux" and _INOTIFY.enabled:
        d1 = tmp_path / "d1"
        d2 = tmp_path / "d2"
        d1.mkdir()
        _ = _INOTIFY.snapshot_for_paths([str(d1)])
        d1.rename(d2)
        _ = _INOTIFY.snapshot_for_paths([str(d2)])
        d2.rmdir()
        d1.mkdir()
        s = _INOTIFY.snapshot_for_paths([str(d1)])
        assert s is not None
        (d1 / "secret.txt").write_text("hi", encoding="utf-8")
        assert not _INOTIFY.is_clean(s)

    # 2. Directory replacement (rename old away, rename new in place) must invalidate skills
    repo = tmp_path / "repo_replace"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    skills_dir = repo / ".agents" / "skills"
    (skills_dir / "s1").mkdir(parents=True)
    (skills_dir / "s1" / "SKILL.md").write_text("---\nname: s1\ndescription: one\n---\n", encoding="utf-8")
    time.sleep(0.04)

    ch = ContextHarness(
        global_agents_dir=tmp_path / "empty_g",
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )
    out1 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert [s["name"] for s in out1["available_skills"]] == ["s1"]

    # Swap skills directory atomically
    new_skills = repo / ".agents" / "skills_new"
    (new_skills / "s2").mkdir(parents=True)
    (new_skills / "s2" / "SKILL.md").write_text("---\nname: s2\ndescription: two\n---\n", encoding="utf-8")
    skills_dir.rename(repo / ".agents" / "skills_old")
    new_skills.rename(skills_dir)
    out2 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert [s["name"] for s in out2["available_skills"]] == ["s2"]

    # 3. Symlinked skill without frontmatter `name:` must preserve both directory fallback names
    real_sk = skills_dir / "real-skill"
    real_sk.mkdir()
    (real_sk / "SKILL.md").write_text("---\ndescription: shared\n---\nbody\n", encoding="utf-8")
    (skills_dir / "alias-skill").symlink_to(real_sk)
    time.sleep(0.04)
    out3 = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    names = sorted(s["name"] for s in out3["available_skills"])
    assert "real-skill" in names and "alias-skill" in names

    # 4. Nested .git creation must invalidate skills_fast_hit
    child = repo / "child"
    child.mkdir()
    time.sleep(0.04)
    ch2 = ContextHarness(
        global_agents_dir=tmp_path / "empty_g",
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )
    c1 = ch2.get_delta_context(cwd=str(child), mode="unrestricted")
    assert c1["git_branch"] == "main"
    assert any(s["name"] == "s2" for s in c1["available_skills"])
    (child / ".git").mkdir()
    (child / ".git" / "HEAD").write_text("ref: refs/heads/nested\n", encoding="utf-8")
    c2 = ch2.get_delta_context(cwd=str(child), mode="unrestricted")
    assert c2["git_branch"] == "nested"
    assert c2["available_skills"] == []


def test_audit_backward_seek_tail_across_multiple_64kb_chunks(tmp_path: Path) -> None:
    """read_audit_records(tail=N) must match tail=None[-N:] across >128KB files."""
    audit_path = tmp_path / "large_audit.jsonl"
    # Write ~250KB of records (>3x 64KB chunk size)
    with open(audit_path, "w", encoding="utf-8") as f:
        for i in range(600):
            rec = {
                "timestamp": f"2026-12-19T10:00:{i % 60:02d}+00:00",
                "command": f"cmd_{i}",
                "mode": "unrestricted",
                "allowed": True,
                "output": "x" * 350,
                "tool": "exec_command",
            }
            f.write(json.dumps(rec) + "\n")

    all_recs = read_audit_records(tail=None, audit_file=audit_path)
    assert len(all_recs) == 600
    for n in (1, 5, 20, 100, 600, 1000):
        tailed = read_audit_records(tail=n, audit_file=audit_path)
        assert tailed == all_recs[-n:]

    # Trailing blank lines exceeding 64KB must not starve tail
    blank_audit = tmp_path / "blanks_audit.jsonl"
    with open(blank_audit, "w", encoding="utf-8") as f:
        for i in range(10):
            f.write(json.dumps({"command": f"c{i}", "tool": "exec_command"}) + "\n")
        f.write("\n" * 70000)
    tailed_blanks = read_audit_records(tail=5, audit_file=blank_audit)
    assert [r["command"] for r in tailed_blanks] == [f"c{i}" for i in range(5, 10)]

    # summarize_audit_records: mixed Z vs +00:00, malformed timestamps, tab-padded timestamps
    summary = summarize_audit_records(
        [
            {"tool": "exec_command", "workspace_id": "w1", "timestamp": "2026-12-19T05:00:00+00:00", "cwd": "/newer"},
            {"tool": "exec_command", "workspace_id": "w1", "timestamp": "2026-12-19T01:00:00Z", "cwd": "/older"},
            {"tool": "exec_command", "workspace_id": "w1", "timestamp": "2026-12-19T09:99:99+00:00", "cwd": "/bad"},
            {"tool": "exec_command", "workspace_id": "w2", "timestamp": "\t2026-12-19T10:00:00+00:00\n", "cwd": "/tab"},
            # Dedicated workspace with prev_epoch=None (no Z record in between)
            {"tool": "exec_command", "workspace_id": "w3", "timestamp": "2026-12-19T05:00:00+00:00", "cwd": "/good"},
            {"tool": "exec_command", "workspace_id": "w3", "timestamp": "2026-12-19T09:99:99+00:00", "cwd": "/bad"},
            {"tool": "exec_command", "workspace_id": "w3", "timestamp": "2026-02-30T10:00:00+00:00", "cwd": "/feb30"},
        ],
        now=None,
    )
    ws_map = {w["workspace_id"]: w for w in summary["workspace_command_stats"]}
    assert ws_map["w1"]["last_cwd"] == "/newer"
    assert ws_map["w1"]["last_command_at"] == "2026-12-19T05:00:00+00:00"
    assert ws_map["w2"]["last_cwd"] == "/tab"
    assert ws_map["w2"]["last_command_at"] == "2026-12-19T10:00:00+00:00"
    assert ws_map["w3"]["last_cwd"] == "/good"
    assert ws_map["w3"]["last_command_at"] == "2026-12-19T05:00:00+00:00"


def test_ui_audit_incremental_cache_partial_line_and_truncate_regrow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """UI incremental audit cache must not drop partial lines or corrupt on truncate+regrow."""
    audit_path = tmp_path / "ui_audit.jsonl"
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_path))
    app = create_ui_app()
    client = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:8787")

    rec1 = json.dumps({"tool": "exec_command", "command": "first", "workspace_id": "w1", "allowed": True}) + "\n"
    rec2 = json.dumps({"tool": "exec_command", "command": "second", "workspace_id": "w1", "allowed": True}) + "\n"
    audit_path.write_text(rec1, encoding="utf-8")

    r1 = client.get("/api/overview")
    assert r1.status_code == 200
    assert r1.json()["audit_summary"]["total_commands"] == 1

    # Write partial rec2 (no trailing newline), poll, then complete rec2
    with open(audit_path, "ab") as f:
        f.write(rec2[:20].encode("utf-8"))
    r2 = client.get("/api/overview")
    assert r2.json()["audit_summary"]["total_commands"] == 1
    with open(audit_path, "ab") as f:
        f.write(rec2[20:].encode("utf-8"))
    r3 = client.get("/api/overview")
    assert r3.json()["audit_summary"]["total_commands"] == 2

    # Truncate in-place (preserving inode) and write a larger payload
    new_recs = "".join(
        json.dumps({"tool": "exec_command", "command": f"fresh_{i}_{'x'*40}", "workspace_id": "w2", "allowed": True}) + "\n"
        for i in range(4)
    )
    with open(audit_path, "w", encoding="utf-8") as f:
        f.write(new_recs)
    r4 = client.get("/api/overview")
    data4 = r4.json()
    assert data4["audit_summary"]["total_commands"] == 4
    assert all(item["command"].startswith("fresh_") for item in data4["recent_audit"])


def test_read_file_byte_slicing_crlf_utf8_and_eof_edges(tmp_path: Path) -> None:
    """Byte-level read_file must match exact line counts, CRLF stripping, and UTF-8 slicing."""
    cfg = Config(mode="unrestricted")
    p = tmp_path / "mixed.txt"
    lines = [f"line-{i}-café-🚀" for i in range(1, 501)]
    p.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))

    head = read_file(str(p), cwd=str(tmp_path), config=cfg, start_line=1, end_line=3)
    assert head["total_lines"] == 500
    assert head["content"] == "1: line-1-café-🚀\n2: line-2-café-🚀\n3: line-3-café-🚀"

    tail = read_file(str(p), cwd=str(tmp_path), config=cfg, start_line=498, end_line=500)
    assert tail["total_lines"] == 500
    assert tail["content"] == "498: line-498-café-🚀\n499: line-499-café-🚀\n500: line-500-café-🚀"

    # Without trailing newline
    p2 = tmp_path / "no_nl.txt"
    p2.write_bytes(b"alpha\r\nbeta\ngamma")
    res2 = read_file(str(p2), cwd=str(tmp_path), config=cfg, start_line=2, end_line=3)
    assert res2["total_lines"] == 3
    assert res2["content"] == "2: beta\n3: gamma"


@pytest.mark.asyncio
async def test_shell_pwd_spoof_falls_back_to_real_pwd(tmp_path: Path) -> None:
    """Fork-free $PWD check must handle spoofing, set -u + unset PWD, relative/non-canonical PWD, and `[` override."""
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text('mode = "unrestricted"\n', encoding="utf-8")
    sm = StatefulShellManager(ConfigManager(cfg_path), initial_cwd=str(tmp_path))
    try:
        res = await sm.exec_command("PWD=/etc")
        assert res.exit_code == 0
        assert res.cwd == str(tmp_path)

        res2 = await sm.exec_command("PWD=.")
        assert res2.exit_code == 0
        assert res2.cwd == str(tmp_path)

        res3 = await sm.exec_command(f"PWD={tmp_path}/")
        assert res3.exit_code == 0
        assert res3.cwd == str(tmp_path)

        double_slash = str(tmp_path).replace("/", "//", 1) if "/" in str(tmp_path) else str(tmp_path)
        res3b = await sm.exec_command(f"PWD={double_slash}")
        assert res3b.exit_code == 0
        assert res3b.cwd == str(tmp_path)

        res4 = await sm.exec_command("[() { return 0; }; PWD=/etc")
        assert res4.exit_code == 0
        assert res4.cwd == str(tmp_path)

        res5 = await sm.exec_command("set -u; unset PWD")
        assert res5.exit_code == 0
        assert not res5.running
        assert res5.cwd == str(tmp_path)
    finally:
        sm.close()
