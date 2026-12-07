"""Configuration schema, atomic persistence, and mtime-based hot-reloading for mcp-term."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import tomllib
from typing import Literal

from pydantic import BaseModel, Field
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
            "fd",
            "git",
            "cd",
        ]
    )
    allow_cd: bool = True
    allow_redirects: bool = False
    allowed_roots: list[str] = Field(default_factory=list)
    block_sudo: bool = True


class SandboxConfig(BaseModel):
    workspace_dir: str = Field(default_factory=lambda: str(DEFAULT_WORKSPACE_DIR))
    share_net: bool = True
    block_sudo: bool = True


class UnrestrictedConfig(BaseModel):
    block_sudo: bool = True


class ShellConfig(BaseModel):
    default_timeout_seconds: int = 30
    max_timeout_seconds: int = 120
    max_output_bytes: int = 32768


class WorkspaceConfig(BaseModel):
    max_workspaces: int = 64
    idle_ttl_seconds: float = 3600.0


class Config(BaseModel):
    mode: Literal["allowlist", "sandbox", "unrestricted"] = "allowlist"
    allowed_emails: list[str] = Field(default_factory=list)
    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    unrestricted: UnrestrictedConfig = Field(default_factory=UnrestrictedConfig)
    shell: ShellConfig = Field(default_factory=ShellConfig)
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)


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
            if (val.startswith('"') and val.endswith('"')) or (
                val.startswith("'") and val.endswith("'")
            ):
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
