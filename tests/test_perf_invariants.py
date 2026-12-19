"""Regression tests verifying correctness and security invariants of performance optimizations."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time

import pytest

from mcp_term.audit import log_audit, read_audit_records, summarize_audit_records
from mcp_term.config import Config, ConfigManager
from mcp_term.context import ContextHarness
from mcp_term.fs import read_file
from mcp_term.shell import StatefulShellManager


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

    # Age mtime slightly past the 20ms racy window so the inotify fast-path activates
    past = time.time() - 5.0
    for p in (repo, repo / ".git", repo / ".git" / "HEAD", rules_file, skill_dir, skill_file):
        try:
            import os
            os.utime(p, (past, past))
        except OSError:
            pass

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
    """Fork-free $PWD check must still detect spoofed PWD env var via `[ $PWD -ef . ]`."""
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text('mode = "unrestricted"\n', encoding="utf-8")
    sm = StatefulShellManager(ConfigManager(cfg_path), initial_cwd=str(tmp_path))
    try:
        res = await sm.exec_command("PWD=/etc")
        assert res.exit_code == 0
        assert res.cwd == str(tmp_path)
    finally:
        sm.close()
