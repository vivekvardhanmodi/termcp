"""Context-injecting harness: delta-only project rules, skill catalog, and lazy skill loading."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
from pathlib import Path
import stat
from typing import Any

import yaml

logger = logging.getLogger("mcp_term.context")

RULE_FILENAMES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")
MAX_RULE_FILE_BYTES = 64 * 1024  # 64 KB cap per rule file
MAX_SKILL_FILE_BYTES = 512 * 1024  # 512 KB safety ceiling for load_skill (rejects oversized/non-regular files)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


@dataclass(frozen=True)
class SkillMetadata:
    name: str
    description: str
    disable_model_invocation: bool = False


@dataclass(frozen=True)
class SkillEntry:
    name: str
    description: str
    path: Path
    source: str  # "repo" | "global"
    root_boundary: Path  # Trusted root that path must remain contained within
    model_invocable: bool = True

    def to_catalog_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "description": self.description,
        }


def parse_skill_frontmatter(
    text: str, fallback_name: str, *, source: Path | str | None = None
) -> SkillMetadata:
    """Parses YAML frontmatter (name, description, disable-model-invocation) from SKILL.md."""
    fallback = SkillMetadata(name=fallback_name, description="")
    loc = f" ({source})" if source is not None else ""
    lines = text.splitlines()
    if not lines or lines[0].rstrip() != "---":
        return fallback
    end = next(
        (
            i
            for i in range(1, len(lines))
            # Require column-0 delimiter so indented '---' inside block scalars don't terminate frontmatter
            if lines[i].rstrip() == "---" and not lines[i].startswith((" ", "\t"))
        ),
        None,
    )
    if end is None:
        logger.warning("Unterminated YAML frontmatter for skill '%s'%s; using defaults.", fallback_name, loc)
        return fallback
    try:
        data = yaml.safe_load("\n".join(lines[1:end]))
    except (yaml.YAMLError, RecursionError) as exc:
        logger.warning("Failed to parse YAML frontmatter for skill '%s'%s: %s", fallback_name, loc, exc)
        return fallback
    if not isinstance(data, dict):
        if data is not None:
            logger.warning("Invalid YAML frontmatter for skill '%s'%s: expected mapping, got %s.", fallback_name, loc, type(data).__name__)
        return fallback

    def _scalar(key: str) -> str:
        val = data.get(key)
        if val is None or (isinstance(val, (str, int, float)) and not isinstance(val, bool)):
            return "" if val is None else str(val).strip()
        logger.warning("Ignoring non-scalar '%s' (%s) in skill '%s'%s.", key, type(val).__name__, fallback_name, loc)
        return ""

    raw_flag = data.get("disable-model-invocation", data.get("disable_model_invocation"))
    if raw_flag is not None and not isinstance(raw_flag, (bool, str)):
        logger.warning("Ignoring non-boolean 'disable-model-invocation' (%s) in skill '%s'%s.", type(raw_flag).__name__, fallback_name, loc)
    disabled = raw_flag if isinstance(raw_flag, bool) else isinstance(raw_flag, str) and raw_flag.strip().lower() in ("true", "yes")
    return SkillMetadata(name=_scalar("name") or fallback_name, description=_scalar("description"), disable_model_invocation=disabled)


def find_git_root(directory: Path, boundary: Path | None = None) -> Path | None:
    """Walks upward from directory to find the nearest .git directory/file, respecting boundary."""
    current = _safe_resolve(directory)
    if current is None:
        return None
    bound = _safe_resolve(boundary) if boundary is not None else None
    if boundary is not None and bound is None:
        return None

    for candidate in (current, *current.parents):
        if bound is not None and not _is_within(candidate, bound):
            break
        if (candidate / ".git").exists():
            return candidate
        if bound is not None and candidate == bound:
            break
    return None


def _read_regular_bounded(
    path: Path,
    *,
    max_bytes: int,
    boundary: Path | None = None,
) -> tuple[bytes | None, bool]:
    """Reads up to max_bytes from a regular file after verifying boundary containment.

    Returns (raw_bytes_or_None, exceeded_limit).
    """
    resolved = _safe_resolve(path)
    if resolved is None:
        return None, False
    if boundary is not None:
        resolved_boundary = _safe_resolve(boundary)
        if resolved_boundary is None or not _is_within(resolved, resolved_boundary):
            return None, False
    try:
        fd = os.open(resolved, os.O_RDONLY | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, False
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > max_bytes:
                return raw[:max_bytes], True
            return raw, False
        finally:
            os.close(fd)
    except OSError:
        return None, False


def read_git_branch(git_root: Path | None, boundary: Path | None = None) -> str | None:
    """Reads the current git branch from .git/HEAD without spawning a subprocess, enforcing boundary."""
    if git_root is None:
        return None
    resolved_bound = _safe_resolve(boundary) if boundary is not None else None
    if boundary is not None and resolved_bound is None:
        return None

    resolved_git = _safe_resolve(git_root / ".git")
    if resolved_git is None:
        return None
    if resolved_bound is not None and not _is_within(resolved_git, resolved_bound):
        return None

    try:
        if resolved_git.is_file():
            raw, _ = _read_regular_bounded(resolved_git, max_bytes=4096, boundary=boundary)
            if raw is None:
                return None
            content = raw.decode("utf-8", errors="replace").strip()
            if content.startswith("gitdir:"):
                raw_dir = content.split(":", 1)[1].strip()
                resolved_git = _safe_resolve(git_root / raw_dir)
                if resolved_git is None:
                    return None
                if resolved_bound is not None and not _is_within(resolved_git, resolved_bound):
                    return None

        head_file = resolved_git / "HEAD"
        raw_head, _ = _read_regular_bounded(head_file, max_bytes=1024, boundary=boundary)
        if raw_head is None:
            return None
        head = raw_head.decode("utf-8", errors="replace").strip()
        if head.startswith("ref: refs/heads/"):
            return head[len("ref: refs/heads/") :]
        if head.startswith("ref: "):
            return head[len("ref: ") :]
        return head[:12] if head else None
    except OSError:
        return None


def _read_text_capped(
    path: Path,
    *,
    max_bytes: int = MAX_RULE_FILE_BYTES,
    boundary: Path | None = None,
) -> str | None:
    raw, exceeded = _read_regular_bounded(path, max_bytes=max_bytes, boundary=boundary)
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace")
    if exceeded:
        return text + f"\n[... truncated to {max_bytes} bytes ...]"
    return text


def _scan_skill_dir(
    skills_dir: Path,
    source: str,
    *,
    boundary: Path,
    plugin_enabled: bool = True,
) -> list[SkillEntry]:
    entries: list[SkillEntry] = []
    resolved_dir = _safe_resolve(skills_dir)
    resolved_boundary = _safe_resolve(boundary)
    if (
        resolved_dir is None
        or resolved_boundary is None
        or not _is_within(resolved_dir, resolved_boundary)
        or not resolved_dir.is_dir()
    ):
        return entries
    try:
        children = sorted(resolved_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return entries

    for child in children:
        if child.name.startswith("."):
            continue
        resolved_child = _safe_resolve(child)
        if (
            resolved_child is None
            or not _is_within(resolved_child, resolved_boundary)
            or not resolved_child.is_dir()
        ):
            continue

        resolved_skill = _safe_resolve(resolved_child / "SKILL.md")
        if resolved_skill is None or not _is_within(resolved_skill, resolved_boundary):
            continue

        raw, _ = _read_regular_bounded(
            resolved_skill, max_bytes=4096, boundary=resolved_boundary
        )
        if raw is None:
            continue
        meta = parse_skill_frontmatter(
            raw.decode("utf-8", errors="replace"),
            fallback_name=child.name,
            source=resolved_skill,
        )
        entries.append(
            SkillEntry(
                name=meta.name,
                description=meta.description,
                path=resolved_skill,
                source=source,
                root_boundary=resolved_boundary,
                model_invocable=plugin_enabled and (not meta.disable_model_invocation),
            )
        )
    return entries


def _read_disabled_gemini_plugins(gemini_dir: Path) -> set[str]:
    """Reads disabled Gemini plugin names from config/config.json, defaulting to empty set on errors."""
    config_path = gemini_dir / "config" / "config.json"
    raw, exceeded = _read_regular_bounded(
        config_path, max_bytes=MAX_SKILL_FILE_BYTES, boundary=gemini_dir
    )
    if raw is None or exceeded:
        return set()
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return set()
    if not isinstance(data, dict):
        return set()
    plugins = data.get("plugins")
    if not isinstance(plugins, dict):
        return set()
    disabled: set[str] = set()
    for name, cfg in plugins.items():
        if isinstance(name, str) and isinstance(cfg, dict) and cfg.get("enabled") is False:
            disabled.add(name)
    return disabled


def _sha256_str(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


HIDDEN_SKILLS_NOTE = (
    "User-only (disable-model-invocation) and disabled-plugin skills are omitted from "
    "available_skills; if the user explicitly names a skill not listed here, call "
    "load_skill(name, workspace_id=...) directly."
)


@dataclass
class ContextHarness:
    """Tracks per-session delta-only project rules, skill catalog, and loaded skill deduplication."""

    global_agents_dir: Path = field(default_factory=lambda: Path.home() / ".agents")
    extra_global_rule_files: list[Path] = field(
        default_factory=lambda: [
            Path.home() / ".agents" / "AGENTS.md",
        ]
    )
    extra_global_skill_dirs: list[Path] = field(
        default_factory=lambda: [
            Path.home() / ".codex" / "skills",
        ]
    )
    gemini_dir: Path | None = field(default_factory=lambda: Path.home() / ".gemini")

    _last_rules_hash: str | None = field(default=None, init=False)
    _last_skills_hash: str | None = field(default=None, init=False)
    _had_rules: bool = field(default=False, init=False)
    _had_skills: bool = field(default=False, init=False)
    _last_has_hidden_skills: bool = field(default=False, init=False)
    _loaded_skills: dict[str, str] = field(default_factory=dict, init=False)
    _catalog_by_name: dict[str, SkillEntry] = field(default_factory=dict, init=False)

    def clone(self) -> ContextHarness:
        """Creates an independent ContextHarness copying this template's directory configuration."""
        return ContextHarness(
            global_agents_dir=self.global_agents_dir,
            extra_global_rule_files=list(self.extra_global_rule_files),
            extra_global_skill_dirs=list(self.extra_global_skill_dirs),
            gemini_dir=self.gemini_dir,
        )

    def reset(self) -> None:
        """Clears session-level hashes and loaded skill deduplication state."""
        self._last_rules_hash = None
        self._last_skills_hash = None
        self._had_rules = False
        self._had_skills = False
        self._last_has_hidden_skills = False
        self._loaded_skills.clear()

    def _resolve_host_cwd(
        self, cwd: str, mode: str, sandbox_workspace_dir: str | None = None
    ) -> tuple[Path | None, Path | None]:
        """Returns (host_cwd, workspace_boundary). Global rules/skills are always allowed from trusted host dirs."""
        if mode == "sandbox":
            if not sandbox_workspace_dir:
                return None, None
            ws_root = _safe_resolve(Path(sandbox_workspace_dir).expanduser())
            if ws_root is None:
                return None, None
            if cwd == "/workspace":
                return ws_root, ws_root
            if cwd.startswith("/workspace/"):
                rel = cwd[len("/workspace/") :]
                candidate = _safe_resolve(ws_root / rel)
                if candidate is not None and _is_within(candidate, ws_root):
                    return candidate, ws_root
            return ws_root, ws_root

        host_path = _safe_resolve(Path(cwd).expanduser())
        if host_path is None:
            return None, None
        return host_path, None

    def _format_display_path(
        self, path: Path, scope: str, mode: str, boundary: Path | None
    ) -> str:
        if mode == "sandbox":
            if scope == "global":
                agents_root = _safe_resolve(self.global_agents_dir)
                if agents_root is not None and _is_within(path, agents_root):
                    return f"~/.agents/{path.relative_to(agents_root).as_posix()}"
                if self.gemini_dir is not None:
                    gemini_root = _safe_resolve(self.gemini_dir)
                    if gemini_root is not None and _is_within(path, gemini_root):
                        return f"~/.gemini/{path.relative_to(gemini_root).as_posix()}"
                return f"global:{path.name}"
            if boundary is not None:
                resolved_boundary = _safe_resolve(boundary)
                if resolved_boundary is not None and _is_within(path, resolved_boundary):
                    return f"/workspace/{path.relative_to(resolved_boundary).as_posix()}"
                return f"/workspace/{path.name}"
        return str(path)

    def collect_rules(
        self, cwd: str, mode: str, sandbox_workspace_dir: str | None = None
    ) -> tuple[str, list[dict[str, str]], str | None]:
        """Collects applicable global and project rules with strict per-root containment."""
        host_cwd, boundary = self._resolve_host_cwd(cwd, mode, sandbox_workspace_dir)
        rule_files: list[tuple[str, Path, Path | None]] = []
        seen_paths: set[Path] = set()

        def _add_file(scope: str, p: Path, file_boundary: Path | None) -> None:
            resolved = _safe_resolve(p)
            if resolved is None:
                return
            if file_boundary is not None:
                resolved_bound = _safe_resolve(file_boundary)
                if resolved_bound is None or not _is_within(resolved, resolved_bound):
                    return
            if resolved in seen_paths or not resolved.is_file():
                return
            seen_paths.add(resolved)
            rule_files.append((scope, resolved, file_boundary))

        # Trusted global host rules (enabled in all modes including sandbox, confined to their own roots)
        global_root = _safe_resolve(self.global_agents_dir)
        for extra in self.extra_global_rule_files:
            _add_file("global", extra, extra.parent)
        if global_root is not None:
            global_rules_dir = global_root / "rules"
            if global_rules_dir.is_dir():
                for md in sorted(global_rules_dir.glob("*.md")):
                    _add_file("global", md, global_root)
        if self.gemini_dir is not None:
            _add_file("global", self.gemini_dir / "GEMINI.md", self.gemini_dir)

        git_root = find_git_root(host_cwd, boundary=boundary) if host_cwd else None
        git_branch = read_git_branch(git_root, boundary=boundary)

        search_roots: list[Path] = []
        if git_root is not None:
            search_roots.append(git_root)
        if host_cwd is not None and (git_root is None or host_cwd != git_root):
            search_roots.append(host_cwd)

        for root in search_roots:
            for fname in RULE_FILENAMES:
                _add_file("project", root / fname, boundary)
            proj_rules_dir = root / ".agents" / "rules"
            if proj_rules_dir.is_dir():
                for md in sorted(proj_rules_dir.glob("*.md")):
                    _add_file("project", md, boundary)

        rules_payload: list[dict[str, str]] = []
        hasher = hashlib.sha256()
        for scope, path, file_boundary in rule_files:
            content = _read_text_capped(path, boundary=file_boundary)
            if content is None or not content.strip():
                continue
            label = self._format_display_path(path, scope, mode, boundary)
            rules_payload.append(
                {
                    "scope": scope,
                    "source": label,
                    "content": content.strip(),
                }
            )
            hasher.update(f"{scope}:{label}\n".encode("utf-8"))
            hasher.update(content.encode("utf-8"))
            hasher.update(b"\x00")

        return hasher.hexdigest(), rules_payload, git_branch

    def collect_skills(
        self, cwd: str, mode: str, sandbox_workspace_dir: str | None = None
    ) -> tuple[str, dict[str, SkillEntry]]:
        """Scans global and repo skill directories with strict per-root containment."""
        host_cwd, boundary = self._resolve_host_cwd(cwd, mode, sandbox_workspace_dir)
        catalog: dict[str, SkillEntry] = {}

        # Trusted global host skills (enabled in all modes including sandbox, confined to their own roots)
        global_skills_dir = self.global_agents_dir / "skills"
        for entry in _scan_skill_dir(
            global_skills_dir, "global", boundary=self.global_agents_dir
        ):
            catalog[entry.name] = entry
        for extra_dir in self.extra_global_skill_dirs:
            for entry in _scan_skill_dir(extra_dir, "global", boundary=extra_dir):
                catalog.setdefault(entry.name, entry)

        if self.gemini_dir is not None:
            disabled_plugins = _read_disabled_gemini_plugins(self.gemini_dir)
            plugins_dir = self.gemini_dir / "config" / "plugins"
            try:
                plugin_children = (
                    sorted(plugins_dir.iterdir(), key=lambda p: p.name)
                    if plugins_dir.is_dir()
                    else []
                )
            except OSError:
                plugin_children = []

            enabled_plugin_entries: list[SkillEntry] = []
            disabled_plugin_entries: list[SkillEntry] = []
            for plugin_dir in plugin_children:
                if plugin_dir.name.startswith("."):
                    continue
                resolved_plugin = _safe_resolve(plugin_dir)
                if resolved_plugin is None or not resolved_plugin.is_dir():
                    continue
                plugin_enabled = plugin_dir.name not in disabled_plugins
                entries = _scan_skill_dir(
                    resolved_plugin / "skills",
                    "global",
                    boundary=resolved_plugin,
                    plugin_enabled=plugin_enabled,
                )
                if plugin_enabled:
                    enabled_plugin_entries.extend(entries)
                else:
                    disabled_plugin_entries.extend(entries)

            for entry in enabled_plugin_entries:
                catalog.setdefault(entry.name, entry)
            for entry in disabled_plugin_entries:
                catalog.setdefault(entry.name, entry)

        git_root = find_git_root(host_cwd, boundary=boundary) if host_cwd else None
        repo_roots: list[Path] = []
        if git_root is not None:
            repo_roots.append(git_root)
        if host_cwd is not None and (git_root is None or host_cwd != git_root):
            repo_roots.append(host_cwd)

        for root in repo_roots:
            repo_boundary = boundary if boundary is not None else root
            for rel_dir in (".agents/skills", ".codex/skills"):
                for entry in _scan_skill_dir(
                    root / rel_dir, "repo", boundary=repo_boundary
                ):
                    catalog[entry.name] = entry

        ordered = [catalog[k] for k in sorted(catalog.keys())]
        snapshot = json.dumps(
            [
                {
                    "name": e.name,
                    "description": e.description,
                    "path": str(e.path),
                    "source": e.source,
                }
                for e in ordered
                if e.model_invocable
            ],
            sort_keys=True,
        )
        return _sha256_str(snapshot), {e.name: e for e in ordered}

    def get_delta_context(
        self,
        cwd: str,
        mode: str,
        sandbox_workspace_dir: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Returns only changed context fields (project_rules, available_skills) for the tool payload."""
        if force:
            self.reset()

        delta: dict[str, Any] = {}

        rules_hash, rules_payload, git_branch = self.collect_rules(
            cwd, mode, sandbox_workspace_dir
        )
        if git_branch:
            delta["git_branch"] = git_branch

        if rules_hash != self._last_rules_hash:
            self._last_rules_hash = rules_hash
            if rules_payload or self._had_rules:
                delta["project_rules"] = rules_payload
            self._had_rules = bool(rules_payload)

        skills_hash, catalog = self.collect_skills(cwd, mode, sandbox_workspace_dir)
        self._catalog_by_name = catalog
        has_hidden_skills = any(not e.model_invocable for e in catalog.values())
        skills_changed = skills_hash != self._last_skills_hash
        if skills_changed:
            self._last_skills_hash = skills_hash
            skill_list = [
                catalog[k].to_catalog_dict()
                for k in sorted(catalog.keys())
                if catalog[k].model_invocable
            ]
            if skill_list or self._had_skills:
                delta["available_skills"] = skill_list
            self._had_skills = bool(skill_list)

        if has_hidden_skills and (skills_changed or not self._last_has_hidden_skills):
            delta["skills_note"] = HIDDEN_SKILLS_NOTE
        self._last_has_hidden_skills = has_hidden_skills

        return delta

    def load_skill(
        self,
        name: str,
        *,
        cwd: str,
        mode: str,
        sandbox_workspace_dir: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Loads a skill's full SKILL.md body lazily with SHA-256 deduplication and containment checks."""
        _, catalog = self.collect_skills(cwd, mode, sandbox_workspace_dir)
        self._catalog_by_name = catalog

        entry = catalog.get(name)
        if entry is None:
            lower_target = name.strip().lower()
            for k, v in catalog.items():
                if k.lower() == lower_target:
                    entry = v
                    break

        if entry is None:
            return {
                "name": name,
                "status": "not_found",
                "error": f"Skill '{name}' not found in available skills.",
                "available_skill_names": sorted(
                    k for k, v in catalog.items() if v.model_invocable
                ),
            }

        raw, exceeded = _read_regular_bounded(
            entry.path,
            max_bytes=MAX_SKILL_FILE_BYTES,
            boundary=entry.root_boundary,
        )
        if raw is None:
            return {
                "name": entry.name,
                "status": "error",
                "error": f"Skill '{entry.name}' could not be read safely (outside allowed root or non-regular file).",
            }
        if exceeded:
            return {
                "name": entry.name,
                "status": "error",
                "error": (
                    f"Skill '{entry.name}' exceeds maximum safe file size "
                    f"({MAX_SKILL_FILE_BYTES} bytes) and was not loaded."
                ),
            }

        content = raw.decode("utf-8", errors="replace")
        digest = _sha256_str(content)
        prev_digest = self._loaded_skills.get(entry.name)
        if not force and prev_digest == digest:
            return {
                "name": entry.name,
                "status": "already_loaded",
                "sha256": digest,
                "note": (
                    f"Skill '{entry.name}' is unchanged and already loaded in this workspace. "
                    "Pass force=True to reload full instructions."
                ),
            }

        self._loaded_skills[entry.name] = digest
        _, boundary = self._resolve_host_cwd(cwd, mode, sandbox_workspace_dir)
        display_path = self._format_display_path(
            entry.path, entry.source, mode, boundary
        )
        return {
            "name": entry.name,
            "status": "loaded",
            "source": entry.source,
            "sha256": digest,
            "path": display_path,
            "content": content,
        }
