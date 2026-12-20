"""Configuration schema, atomic persistence, and mtime-based hot-reloading for mcp-term."""

from __future__ import annotations

import os
from pathlib import Path
import re
import tempfile
import tomllib
from typing import Literal, NamedTuple

from pydantic import BaseModel, Field, field_validator, model_validator
import tomli_w

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "mcp-term"
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.toml"
DEFAULT_SECRETS_PATH = DEFAULT_CONFIG_DIR / "secrets.env"
DEFAULT_DATA_DIR = Path.home() / ".local" / "share" / "mcp-term"
DEFAULT_WORKSPACE_DIR = Path.home() / "mcp-workspace"


def get_config_path() -> Path:
    override = os.environ.get("MCP_TERM_CONFIG_PATH")
    if override:
        return Path(override).expanduser().resolve()
    return DEFAULT_CONFIG_PATH


def get_secrets_path() -> Path:
    override = os.environ.get("MCP_TERM_SECRETS_PATH")
    if override:
        return Path(override).expanduser().resolve()
    return DEFAULT_SECRETS_PATH


def get_data_dir() -> Path:
    override = os.environ.get("MCP_TERM_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return DEFAULT_DATA_DIR


ModeName = Literal["allowlist", "sandbox", "unrestricted"]


MCP_TOOL_DEFINITIONS: tuple[dict[str, object], ...] = (
    {"name": "create_workspace", "default_read_only": False, "category": "workspace"},
    {"name": "exec_command", "default_read_only": False, "category": "shell"},
    {"name": "write_stdin", "default_read_only": False, "category": "shell"},
    {"name": "kill_session", "default_read_only": False, "category": "shell"},
    {"name": "write_file", "default_read_only": False, "category": "filesystem"},
    {"name": "apply_patch", "default_read_only": False, "category": "filesystem"},
    {"name": "read_file", "default_read_only": True, "category": "filesystem"},
    {"name": "read_image", "default_read_only": True, "category": "filesystem"},
    {"name": "load_skill", "default_read_only": True, "category": "context"},
)

MCP_TOOL_NAMES: tuple[str, ...] = tuple(str(d["name"]) for d in MCP_TOOL_DEFINITIONS)
DEFAULT_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    str(d["name"]) for d in MCP_TOOL_DEFINITIONS if d["default_read_only"]
)


def get_tool_metadata() -> list[dict[str, object]]:
    """Returns canonical metadata for all MCP tools exposed by mcp-term."""
    return [dict(item) for item in MCP_TOOL_DEFINITIONS]


def effective_tool_read_only(tool_name: str, overrides: dict[str, bool]) -> bool:
    """Returns the effective readOnlyHint for a tool given config overrides."""
    if tool_name in overrides:
        return bool(overrides[tool_name])
    return tool_name in DEFAULT_READ_ONLY_TOOLS


class ModeRule(BaseModel):
    path: str
    mode: ModeName

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or not (
            cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")
        ):
            raise ValueError(
                "ModeRule path must be an absolute path or start with '~/'."
            )
        return cleaned


class AllowlistConfig(BaseModel):
    commands: list[str] = Field(
        default_factory=lambda: [
            "ls",
            "pwd",
            "cat",
            "head",
            "tail",
            "grep",
            "rg",
            "git",
            "cd",
        ]
    )
    allow_cd: bool = True
    allow_redirects: bool = False
    allowed_roots: list[str] = Field(default_factory=list)
    block_sudo: bool = True
    prompt_on_deny: bool = True
    approval_timeout_seconds: int = Field(default=60, ge=5, le=300)


class SandboxConfig(BaseModel):
    workspace_dir: str = Field(default_factory=lambda: str(DEFAULT_WORKSPACE_DIR))
    share_net: bool = True
    block_sudo: bool = True


class UnrestrictedConfig(BaseModel):
    block_sudo: bool = True


class ShellConfig(BaseModel):
    default_timeout_seconds: int = Field(default=30, ge=1, le=86400)
    max_timeout_seconds: int = Field(default=120, ge=1, le=86400)
    max_output_bytes: int = Field(default=32768, ge=256)

    @model_validator(mode="after")
    def _validate_timeouts(self) -> "ShellConfig":
        if self.default_timeout_seconds > self.max_timeout_seconds:
            raise ValueError(
                "shell.default_timeout_seconds must be <= shell.max_timeout_seconds."
            )
        return self


class WorkspaceConfig(BaseModel):
    max_workspaces: int = Field(default=64, ge=1)
    idle_ttl_seconds: float = Field(default=3600.0, ge=0.0, allow_inf_nan=False)


class ToolsConfig(BaseModel):
    read_only_overrides: dict[str, bool] = Field(default_factory=dict)

    @field_validator("read_only_overrides")
    @classmethod
    def _validate_overrides(cls, value: dict[str, bool]) -> dict[str, bool]:
        valid = set(MCP_TOOL_NAMES)
        cleaned: dict[str, bool] = {}
        for key, flag in value.items():
            name = str(key).strip()
            if name not in valid:
                raise ValueError(f"Unknown MCP tool name '{name}' in tools.read_only_overrides.")
            if bool(flag) != (name in DEFAULT_READ_ONLY_TOOLS):
                cleaned[name] = bool(flag)
        return cleaned


class Config(BaseModel):
    mode: ModeName = "allowlist"
    mode_rules: list[ModeRule] = Field(default_factory=list)
    allowed_emails: list[str] = Field(default_factory=list)
    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    unrestricted: UnrestrictedConfig = Field(default_factory=UnrestrictedConfig)
    shell: ShellConfig = Field(default_factory=ShellConfig)
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)


class ModeRuleMatch(NamedTuple):
    mode: ModeName
    matched_rule_root: str | None
    sandbox_root: str | None


def safe_resolve_path(
    raw: str | Path, *, follow_symlinks: bool = True
) -> Path | None:
    """Normalizes or resolves a path, returning None on OS errors, loops, or null bytes."""
    try:
        expanded = Path(raw).expanduser()
        if follow_symlinks:
            return expanded.resolve()
        return Path(os.path.normpath(str(expanded)))
    except (OSError, RuntimeError, ValueError):
        if follow_symlinks:
            try:
                return Path(os.path.normpath(str(Path(raw).expanduser())))
            except (OSError, ValueError):
                return None
        return None


def match_mode_rule(
    path: str | Path, config: Config, *, follow_symlinks: bool = True
) -> ModeRuleMatch:
    """Matches a path against ModeRules (longest prefix wins), returning ModeRuleMatch."""
    target = safe_resolve_path(path, follow_symlinks=follow_symlinks)
    if target is None or not config.mode_rules:
        return ModeRuleMatch(mode=config.mode, matched_rule_root=None, sandbox_root=None)

    best_rule: ModeRule | None = None
    best_root: Path | None = None
    best_score: tuple[int, int] = (-1, -1)

    for rule in config.mode_rules:
        cleaned = rule.path.strip()
        if not cleaned or not (
            cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")
        ):
            continue
        rule_root = safe_resolve_path(cleaned, follow_symlinks=follow_symlinks)
        if rule_root is None:
            continue
        if target == rule_root or target.is_relative_to(rule_root):
            score = (len(rule_root.parts), len(str(rule_root)))
            if score > best_score:
                best_score = score
                best_rule = rule
                best_root = rule_root

    if best_rule is None or best_root is None:
        return ModeRuleMatch(mode=config.mode, matched_rule_root=None, sandbox_root=None)
    best_root_str = str(best_root)
    return ModeRuleMatch(
        mode=best_rule.mode,
        matched_rule_root=best_root_str,
        sandbox_root=best_root_str if best_rule.mode == "sandbox" else None,
    )


def resolve_mode_rule(
    path: str | Path, config: Config
) -> tuple[ModeName, str | None]:
    """Resolves (mode, sandbox_root_or_None) for a host path via longest-prefix ModeRule match."""
    matched = match_mode_rule(path, config)
    return matched.mode, matched.sandbox_root


def config_for_workspace(
    config: Config,
    *,
    mode: ModeName,
    sandbox_root: str | None = None,
) -> Config:
    """Returns a Config view adjusted for a single workspace's effective mode and sandbox root."""
    sandbox_changed = sandbox_root is not None and config.sandbox.workspace_dir != sandbox_root
    if config.mode == mode and not sandbox_changed:
        return config
    updates: dict[str, object] = {"mode": mode}
    if sandbox_changed and sandbox_root is not None:
        updates["sandbox"] = config.sandbox.model_copy(
            update={"workspace_dir": sandbox_root}
        )
    return config.model_copy(update=updates)


def load_config(path: Path | None = None) -> Config:
    config_file = path or get_config_path()
    if not config_file.exists():
        return Config()

    content = config_file.read_text(encoding="utf-8")
    data = tomllib.loads(content)
    return Config.model_validate(data)


def save_config(config: Config, path: Path | None = None) -> Path:
    config_file = path or get_config_path()
    config_dir = config_file.parent
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(config_dir, 0o700)
    except OSError:
        pass

    data = config.model_dump()
    toml_bytes = tomli_w.dumps(data).encode("utf-8")

    # Atomic write via temporary file in the same directory
    with tempfile.NamedTemporaryFile(
        mode="wb", dir=config_dir, delete=False, prefix=".config_tmp_"
    ) as tmp:
        tmp.write(toml_bytes)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp_name = tmp.name

    os.chmod(tmp_name, 0o600)
    os.replace(tmp_name, config_file)
    try:
        os.chmod(config_file, 0o600)
    except OSError:
        pass
    return config_file


def load_secrets(path: Path | None = None) -> dict[str, str]:
    secrets_file = path or get_secrets_path()
    if not secrets_file.exists():
        return {}

    secrets: dict[str, str] = {}
    for line in secrets_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                val = re.sub(r'\\(["\\])', r"\1", val[1:-1])
            elif val.startswith("'") and val.endswith("'") and len(val) >= 2:
                val = val[1:-1]
            secrets[key] = val
    return secrets


class ConfigManager:
    """Tracks config.toml mtime and hot-reloads when the file is modified."""

    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or get_config_path()
        self._cached_config: Config | None = None
        self._last_mtime: float | None = None

    def get_config(self, force_reload: bool = False) -> tuple[Config, bool]:
        """Returns (config, reloaded). reloaded is True if a fresh load occurred."""
        if not self.config_path.exists():
            if self._cached_config is None:
                self._cached_config = Config()
                self._last_mtime = None
                return self._cached_config, True
            return self._cached_config, False

        try:
            current_mtime = self.config_path.stat().st_mtime
        except OSError:
            current_mtime = None

        if (
            force_reload
            or self._cached_config is None
            or self._last_mtime != current_mtime
        ):
            self._cached_config = load_config(self.config_path)
            self._last_mtime = current_mtime
            return self._cached_config, True

        return self._cached_config, False
