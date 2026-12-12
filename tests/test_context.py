"""Unit tests for delta-only project rules, skill catalog, symlink containment, and load_skill deduplication."""

import logging
from pathlib import Path

from mcp_term.context import (
    ContextHarness,
    MAX_SKILL_FILE_BYTES,
    SkillMetadata,
    parse_skill_frontmatter,
)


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
    meta = parse_skill_frontmatter(text, fallback_name="dir-name")
    assert meta == SkillMetadata(
        name="my-skill",
        description="Line one\n---\nLine two",
        disable_model_invocation=False,
    )

    folded = "---\nname: folded\ndescription: >\n  Line one\n  ---\n  Line two\n---\n"
    assert parse_skill_frontmatter(folded, fallback_name="dir-name") == SkillMetadata(
        name="folded",
        description="Line one --- Line two",
        disable_model_invocation=False,
    )

    escaped = '---\nname: quoted\ndescription: "Escaped \\"quotes\\" work"\n---\n'
    assert parse_skill_frontmatter(escaped, fallback_name="dir-name") == SkillMetadata(
        name="quoted",
        description='Escaped "quotes" work',
        disable_model_invocation=False,
    )

    for raw_flag, expected in [
        ("disable-model-invocation: true", True),
        ('disable-model-invocation: "TRUE"', True),
        ("disable-model-invocation: 'Yes'", True),
        ("disable_model_invocation: yes", True),
        ("disable-model-invocation: false", False),
        ("disable-model-invocation: no", False),
    ]:
        fm = f"---\nname: s\ndescription: d\n{raw_flag}\n---\nbody\n"
        parsed = parse_skill_frontmatter(fm, fallback_name="fallback")
        assert parsed.disable_model_invocation is expected


def test_parse_skill_frontmatter_errors_log_and_fallback_safely(tmp_path: Path, caplog):
    with caplog.at_level(logging.WARNING, logger="mcp_term.context"):
        # Invalid YAML syntax
        bad = "---\nname: broken\ndescription: [unclosed\n---\nbody\n"
        assert parse_skill_frontmatter(bad, fallback_name="bad-skill", source="bad/SKILL.md") == SkillMetadata(
            name="bad-skill", description=""
        )
        # Unterminated frontmatter
        unterminated = "---\nname: oops\ndescription: missing end\n"
        assert parse_skill_frontmatter(unterminated, fallback_name="unterm") == SkillMetadata(
            name="unterm", description=""
        )
        # Non-mapping YAML document
        non_map = "---\n- item1\n- item2\n---\n"
        assert parse_skill_frontmatter(non_map, fallback_name="list-fm") == SkillMetadata(
            name="list-fm", description=""
        )
        # Wrong field types
        bad_types = "---\nname: [a, b]\ndescription: {nested: true}\ndisable-model-invocation: 42\n---\n"
        assert parse_skill_frontmatter(bad_types, fallback_name="bad-types") == SkillMetadata(
            name="bad-types", description=""
        )

    msgs = [r.getMessage() for r in caplog.records]
    assert any("Failed to parse YAML frontmatter for skill 'bad-skill' (bad/SKILL.md)" in m for m in msgs)
    assert any("Unterminated YAML frontmatter for skill 'unterm'" in m for m in msgs)
    assert any("expected mapping, got list" in m for m in msgs)
    assert any("Ignoring non-scalar 'name'" in m for m in msgs)
    assert any("Ignoring non-scalar 'description'" in m for m in msgs)
    assert any("Ignoring non-boolean 'disable-model-invocation'" in m for m in msgs)

    # Empty frontmatter and plain markdown without frontmatter should not log warnings
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="mcp_term.context"):
        assert parse_skill_frontmatter("---\n---\nbody\n", fallback_name="empty") == SkillMetadata(
            name="empty", description=""
        )
        assert parse_skill_frontmatter("# Plain Markdown\n", fallback_name="plain") == SkillMetadata(
            name="plain", description=""
        )
    assert caplog.records == []

    # Broken SKILL.md on disk does not crash skill catalog scan or load_skill
    global_agents = tmp_path / "global_agents"
    broken_skill = global_agents / "skills" / "broken-yaml"
    broken_skill.mkdir(parents=True)
    (broken_skill / "SKILL.md").write_text(
        "---\nname: broken\ndescription: Use when: unquoted colon breaks YAML\n---\nFallback body.\n",
        encoding="utf-8",
    )
    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )
    with caplog.at_level(logging.WARNING, logger="mcp_term.context"):
        delta = ch.get_delta_context(cwd=str(tmp_path), mode="unrestricted")
    assert delta["available_skills"] == [{"name": "broken-yaml", "description": ""}]
    assert any("broken-yaml" in r.getMessage() for r in caplog.records)
    loaded = ch.load_skill("broken-yaml", cwd=str(tmp_path), mode="unrestricted")
    assert loaded["status"] == "loaded"
    assert "Fallback body." in loaded["content"]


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
        gemini_dir=None,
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
        gemini_dir=None,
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
        gemini_dir=None,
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
        gemini_dir=None,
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


def test_disable_model_invocation_hidden_from_catalog_and_hash_but_loadable(tmp_path: Path):
    global_agents = tmp_path / "global_agents"
    visible = global_agents / "skills" / "visible-skill"
    visible.mkdir(parents=True)
    (visible / "SKILL.md").write_text(
        "---\nname: visible-skill\ndescription: Shown in catalog\n---\nVisible body.\n",
        encoding="utf-8",
    )

    hidden = global_agents / "skills" / "manual-only"
    hidden.mkdir(parents=True)
    hidden_file = hidden / "SKILL.md"
    hidden_file.write_text(
        "---\nname: manual-only\ndescription: Hidden v1\ndisable-model-invocation: true\n---\nManual v1.\n",
        encoding="utf-8",
    )

    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[],
        gemini_dir=None,
    )

    d1 = ch.get_delta_context(cwd=str(tmp_path), mode="unrestricted")
    assert d1["available_skills"] == [
        {"name": "visible-skill", "description": "Shown in catalog"}
    ]
    assert "skills_note" in d1
    assert "load_skill" in d1["skills_note"]

    hidden_file.write_text(
        '---\nname: manual-only\ndescription: "Hidden v2" # inline comment\ndisable-model-invocation: "yes" # manual only\n---\nManual v2.\n',
        encoding="utf-8",
    )
    d2 = ch.get_delta_context(cwd=str(tmp_path), mode="unrestricted")
    assert "available_skills" not in d2
    assert "skills_note" not in d2

    # Transitioning last visible skill to hidden clears available_skills to []
    (visible / "SKILL.md").write_text(
        "---\nname: visible-skill\ndescription: Now hidden\ndisable-model-invocation: true # comment\n---\nVisible body.\n",
        encoding="utf-8",
    )
    d_clear = ch.get_delta_context(cwd=str(tmp_path), mode="unrestricted")
    assert d_clear["available_skills"] == []
    assert "skills_note" in d_clear

    missing = ch.load_skill("does-not-exist", cwd=str(tmp_path), mode="unrestricted")
    assert missing["status"] == "not_found"
    assert missing["available_skill_names"] == []

    # Higher-precedence repo skill with disable-model-invocation hides a lower-precedence visible skill
    repo = tmp_path / "shadow_repo"
    repo_hidden = repo / ".agents" / "skills" / "visible-skill"
    repo_hidden.mkdir(parents=True)
    (repo_hidden / "SKILL.md").write_text(
        "---\nname: visible-skill\ndescription: Repo override\ndisable-model-invocation: true\n---\nRepo hidden.\n",
        encoding="utf-8",
    )
    (visible / "SKILL.md").write_text(
        "---\nname: visible-skill\ndescription: Shown in catalog\n---\nVisible body.\n",
        encoding="utf-8",
    )
    d_restored = ch.get_delta_context(cwd=str(tmp_path), mode="unrestricted")
    assert [s["name"] for s in d_restored["available_skills"]] == ["visible-skill"]
    d_repo = ch.get_delta_context(cwd=str(repo), mode="unrestricted")
    assert d_repo["available_skills"] == []
    assert "Repo hidden." in ch.load_skill("visible-skill", cwd=str(repo), mode="unrestricted")["content"]

    loaded1 = ch.load_skill("manual-only", cwd=str(tmp_path), mode="unrestricted")
    assert loaded1["status"] == "loaded"
    assert "Manual v2." in loaded1["content"]

    loaded2 = ch.load_skill("manual-only", cwd=str(tmp_path), mode="unrestricted")
    assert loaded2["status"] == "already_loaded"

    loaded3 = ch.load_skill(
        "manual-only", cwd=str(tmp_path), mode="unrestricted", force=True
    )
    assert loaded3["status"] == "loaded"
    assert "Manual v2." in loaded3["content"]


def test_gemini_rules_plugins_precedence_and_symlink_containment(tmp_path: Path):
    global_agents = tmp_path / "global_agents"
    agents_override = global_agents / "skills" / "agents-override"
    agents_override.mkdir(parents=True)
    (agents_override / "SKILL.md").write_text(
        "---\nname: agents-override\ndescription: From agents\n---\nagents body\n",
        encoding="utf-8",
    )

    codex_dir = tmp_path / "codex_skills"
    codex_override = codex_dir / "codex-override"
    codex_override.mkdir(parents=True)
    (codex_override / "SKILL.md").write_text(
        "---\nname: codex-override\ndescription: From codex\n---\ncodex body\n",
        encoding="utf-8",
    )

    gemini_dir = tmp_path / "gemini_home"
    (gemini_dir / "GEMINI.md").parent.mkdir(parents=True)
    (gemini_dir / "GEMINI.md").write_text("Global Gemini Rule", encoding="utf-8")

    plugins_dir = gemini_dir / "config" / "plugins"
    # Alphabetically first disabled plugin should still lose to later enabled plugin on collision
    disabled_plugin = plugins_dir / "a-disabled"
    (disabled_plugin / "rules").mkdir(parents=True)
    (disabled_plugin / "rules" / "ignored.md").write_text(
        "Should never load plugin rules", encoding="utf-8"
    )
    for skill_name, body in [
        ("shared-skill", "disabled version"),
        ("disabled-only", "disabled only body"),
    ]:
        sdir = disabled_plugin / "skills" / skill_name
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {skill_name}\ndescription: {body}\n---\n{body}\n",
            encoding="utf-8",
        )

    enabled_plugin = plugins_dir / "z-enabled"
    for skill_name, body in [
        ("shared-skill", "enabled version"),
        ("agents-override", "plugin agents shadow"),
        ("codex-override", "plugin codex shadow"),
        ("enabled-only", "enabled only body"),
    ]:
        sdir = enabled_plugin / "skills" / skill_name
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {skill_name}\ndescription: {body}\n---\n{body}\n",
            encoding="utf-8",
        )

    hidden_plugin = plugins_dir / ".hidden-plugin" / "skills" / "hidden-plugin-skill"
    hidden_plugin.mkdir(parents=True)
    (hidden_plugin / "SKILL.md").write_text(
        "---\nname: hidden-plugin-skill\ndescription: Hidden dir\n---\nhidden\n",
        encoding="utf-8",
    )

    host_secret = tmp_path / "host_secret.txt"
    host_secret.write_text("SECRET_OUTSIDE_PLUGIN", encoding="utf-8")

    external_plugin = tmp_path / "external_plugin_store" / "understand-anything"
    safe_skill = external_plugin / "skills" / "graph-walk"
    safe_skill.mkdir(parents=True)
    (safe_skill / "SKILL.md").write_text(
        "---\nname: graph-walk\ndescription: Symlinked plugin skill\n---\nGraph body\n",
        encoding="utf-8",
    )
    escaped_skill = external_plugin / "skills" / "escaped-skill"
    escaped_skill.mkdir(parents=True)
    (escaped_skill / "SKILL.md").symlink_to(host_secret)
    (plugins_dir / "understand-anything-plugin").symlink_to(external_plugin)

    (gemini_dir / "config" / "config.json").write_text(
        '{"plugins": {"a-disabled": {"enabled": false}, "z-enabled": {"enabled": true}}}',
        encoding="utf-8",
    )

    ws = tmp_path / "ws"
    ws.mkdir()

    ch = ContextHarness(
        global_agents_dir=global_agents,
        extra_global_rule_files=[],
        extra_global_skill_dirs=[codex_dir],
        gemini_dir=gemini_dir,
    )
    delta = ch.get_delta_context(
        cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )

    assert delta["project_rules"] == [
        {
            "scope": "global",
            "source": "~/.gemini/GEMINI.md",
            "content": "Global Gemini Rule",
        }
    ]
    assert [s["name"] for s in delta["available_skills"]] == [
        "agents-override",
        "codex-override",
        "enabled-only",
        "graph-walk",
        "shared-skill",
    ]

    assert "agents body" in ch.load_skill(
        "agents-override", cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )["content"]
    assert "codex body" in ch.load_skill(
        "codex-override", cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )["content"]
    assert "enabled version" in ch.load_skill(
        "shared-skill", cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )["content"]

    graph_res = ch.load_skill(
        "graph-walk", cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )
    assert graph_res["status"] == "loaded"
    assert "Graph body" in graph_res["content"]
    assert str(tmp_path) not in graph_res["path"]

    disabled_res = ch.load_skill(
        "disabled-only", cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )
    assert disabled_res["status"] == "loaded"
    assert "disabled only body" in disabled_res["content"]

    escaped_res = ch.load_skill(
        "escaped-skill", cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )
    assert escaped_res["status"] == "not_found"
    assert "disabled-only" not in escaped_res["available_skill_names"]
    assert "hidden-plugin-skill" not in escaped_res["available_skill_names"]

    # Invalid JSON config defaults to empty disabled set
    (gemini_dir / "config" / "config.json").write_text("{not-json", encoding="utf-8")
    delta_bad_cfg = ch.get_delta_context(
        cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )
    assert any(s["name"] == "disabled-only" for s in delta_bad_cfg["available_skills"])

    # Symlink loops in plugins/skills/GEMINI.md and escaped GEMINI.md symlink are ignored without crashing
    loop_plugin = plugins_dir / "loop-plugin"
    loop_plugin.symlink_to(loop_plugin)
    loop_skill_dir = enabled_plugin / "skills" / "loop-skill"
    loop_skill_dir.symlink_to(loop_skill_dir)
    (gemini_dir / "GEMINI.md").unlink()
    (gemini_dir / "GEMINI.md").symlink_to(host_secret)
    delta_safe = ch.get_delta_context(
        cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws)
    )
    assert delta_safe["project_rules"] == []
    (gemini_dir / "GEMINI.md").unlink()
    (gemini_dir / "GEMINI.md").symlink_to(gemini_dir / "GEMINI.md")
    delta_loop_md = ch.get_delta_context(
        cwd="/workspace", mode="sandbox", sandbox_workspace_dir=str(ws), force=True
    )
    assert "project_rules" not in delta_loop_md
    assert any(s["name"] == "enabled-only" for s in delta_loop_md["available_skills"])
