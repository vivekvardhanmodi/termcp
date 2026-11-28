"""Unit tests for delta-only project rules, skill catalog, symlink containment, and load_skill deduplication."""

from pathlib import Path

from mcp_term.context import ContextHarness, MAX_SKILL_FILE_BYTES, parse_skill_frontmatter


def test_parse_skill_frontmatter_and_block_scalar_dashes():
    text = """---
name: my-skill
description: |
  Line one
  ---
  Line two
---
# Body
Hello world
"""
    name, desc = parse_skill_frontmatter(text, fallback_name="dir-name")
    assert name == "my-skill"
    assert "Line one" in desc and "Line two" in desc


def test_delta_rules_and_skills_emitted_once_then_on_change_and_clear(tmp_path: Path):
    global_agents = tmp_path / "global_agents"
    (global_agents / "rules").mkdir(parents=True)
    (global_agents / "rules" / "00-global.md").write_text("Always use uv.", encoding="utf-8")

    g_skill = global_agents / "skills" / "code-review"
    g_skill.mkdir(parents=True)
    (g_skill / "SKILL.md").write_text(
        "---\nname: code-review\ndescription: Review diffs carefully\n---\n# Code Review\nCheck edge cases.\n",
        encoding="utf-8",
    )

    repo = tmp_path / "my-repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("Repo rule v1", encoding="utf-8")
    sub = repo / "src"
    sub.mkdir()

    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
    )

    # First call in repo/src emits project_rules, available_skills, and git_branch
    d1 = ch.get_delta_context(cwd=str(sub), mode="unrestricted")
    assert d1["git_branch"] == "main"
    assert len(d1["project_rules"]) == 2
    assert any("Repo rule v1" in r["content"] for r in d1["project_rules"])
    assert any("Always use uv." in r["content"] for r in d1["project_rules"])
    assert d1["available_skills"] == [
        {"name": "code-review", "description": "Review diffs carefully"}
    ]

    # Second call in same repo emits neither project_rules nor available_skills
    d2 = ch.get_delta_context(cwd=str(sub), mode="unrestricted")
    assert "project_rules" not in d2
    assert "available_skills" not in d2

    # Modifying AGENTS.md re-emits ONLY project_rules
    (repo / "AGENTS.md").write_text("Repo rule v2", encoding="utf-8")
    d3 = ch.get_delta_context(cwd=str(sub), mode="unrestricted")
    assert "project_rules" in d3
    assert any("Repo rule v2" in r["content"] for r in d3["project_rules"])
    assert "available_skills" not in d3

    # force=True (reset) re-emits both
    d4 = ch.get_delta_context(cwd=str(sub), mode="unrestricted", force=True)
    assert "project_rules" in d4
    assert "available_skills" in d4

    # Leaving repo with empty global harness emits explicit [] to clear stale rules/skills
    empty_ch = ContextHarness(
        global_agents_dir=tmp_path / "empty_global",
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
    )
    e1 = empty_ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert len(e1["project_rules"]) == 1
    outside = tmp_path / "outside"
    outside.mkdir()
    e2 = empty_ch.get_delta_context(cwd=str(outside), mode="unrestricted")
    assert e2["project_rules"] == []


def test_load_skill_deduplication_force_and_size_ceiling(tmp_path: Path):
    global_agents = tmp_path / "global_agents"
    skill_dir = global_agents / "skills" / "debugging"
    skill_dir.mkdir(parents=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text(
        "---\nname: debugging\ndescription: Systematic debugging\n---\nStep 1: Reproduce.\n",
        encoding="utf-8",
    )

    huge_dir = global_agents / "skills" / "huge-skill"
    huge_dir.mkdir(parents=True)
    (huge_dir / "SKILL.md").write_text(
        "---\nname: huge-skill\ndescription: Too large\n---\n" + ("X" * (MAX_SKILL_FILE_BYTES + 1024)),
        encoding="utf-8",
    )

    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
    )

    r1 = ch.load_skill("debugging", cwd=str(tmp_path), mode="unrestricted")
    assert r1["status"] == "loaded"
    assert "Step 1: Reproduce." in r1["content"]

    r2 = ch.load_skill("debugging", cwd=str(tmp_path), mode="unrestricted")
    assert r2["status"] == "already_loaded"
    assert "content" not in r2

    r3 = ch.load_skill("debugging", cwd=str(tmp_path), mode="unrestricted", force=True)
    assert r3["status"] == "loaded"

    skill_file.write_text(
        "---\nname: debugging\ndescription: Systematic debugging\n---\nStep 1: Reproduce. Step 2: Bisect.\n",
        encoding="utf-8",
    )
    r4 = ch.load_skill("debugging", cwd=str(tmp_path), mode="unrestricted")
    assert r4["status"] == "loaded"
    assert "Step 2: Bisect." in r4["content"]

    # Oversized skill returns clear error rather than silently truncating or OOMing
    r_huge = ch.load_skill("huge-skill", cwd=str(tmp_path), mode="unrestricted")
    assert r_huge["status"] == "error"
    assert "exceeds maximum safe file size" in r_huge["error"]

    r5 = ch.load_skill("nonexistent", cwd=str(tmp_path), mode="unrestricted")
    assert r5["status"] == "not_found"
    assert "debugging" in r5["available_skill_names"]


def test_sandbox_allows_global_rules_skills_but_blocks_workspace_symlink_escapes(tmp_path: Path):
    global_agents = tmp_path / "global_agents"
    (global_agents / "rules").mkdir(parents=True)
    (global_agents / "rules" / "00-global.md").write_text("Trusted global rule", encoding="utf-8")
    g_skill = global_agents / "skills" / "global-helper"
    g_skill.mkdir(parents=True)
    (g_skill / "SKILL.md").write_text(
        "---\nname: global-helper\ndescription: Global skill\n---\nGlobal skill body\n",
        encoding="utf-8",
    )

    secret_file = tmp_path / "host_secret.txt"
    secret_file.write_text("TOP_SECRET_SSH_KEY", encoding="utf-8")

    ws = tmp_path / "workspace"
    ws.mkdir()
    # Workspace symlinks attempting to read host secret via AGENTS.md and SKILL.md
    (ws / "AGENTS.md").symlink_to(secret_file)
    evil_skill_dir = ws / ".agents" / "skills" / "evil"
    evil_skill_dir.mkdir(parents=True)
    (evil_skill_dir / "SKILL.md").symlink_to(secret_file)

    # Also test malicious .git gitdir escaping workspace
    outside_git = tmp_path / "outside_git"
    outside_git.mkdir()
    (outside_git / "HEAD").write_text("ref: refs/heads/secret-branch\n", encoding="utf-8")
    (ws / ".git").write_text(f"gitdir: {outside_git}\n", encoding="utf-8")

    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
    )
    delta = ch.get_delta_context(
        cwd="/workspace",
        mode="sandbox",
        sandbox_workspace_dir=str(ws),
    )

    # Trusted global rule & skill ARE present with safe display paths
    assert len(delta["project_rules"]) == 1
    assert delta["project_rules"][0]["content"] == "Trusted global rule"
    assert delta["project_rules"][0]["source"].startswith("~/.agents/")
    assert [s["name"] for s in delta["available_skills"]] == ["global-helper"]

    # Escaped symlinks & gitdir are completely blocked
    assert "TOP_SECRET_SSH_KEY" not in str(delta)
    assert "git_branch" not in delta

    # Global skill loads cleanly with normalized path (no host tmp_path leak)
    loaded = ch.load_skill(
        "global-helper",
        cwd="/workspace",
        mode="sandbox",
        sandbox_workspace_dir=str(ws),
    )
    assert loaded["status"] == "loaded"
    assert "Global skill body" in loaded["content"]
    assert str(tmp_path) not in loaded["path"]

    # Evil symlinked workspace skill is not even in catalog
    evil_res = ch.load_skill(
        "evil",
        cwd="/workspace",
        mode="sandbox",
        sandbox_workspace_dir=str(ws),
    )
    assert evil_res["status"] == "not_found"
