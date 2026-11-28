"""Multi-workspace isolation manager: per-workspace shell, context harness, and TTL reaping."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import secrets
import time
from typing import Callable, Iterator

from mcp_term.config import (
    Config,
    ConfigManager,
    DEFAULT_CONFIG_DIR,
    DEFAULT_DATA_DIR,
    get_config_path,
    get_data_dir,
    get_secrets_path,
)
from mcp_term.context import ContextHarness
from mcp_term.shell import StatefulShellManager

logger = logging.getLogger("mcp_term.workspace")

DEFAULT_IDLE_TTL_SECONDS: float = 3600.0  # 60 minutes
MAX_WORKSPACES: int = 16


class WorkspaceError(Exception):
    """Base error for workspace resolution and isolation violations."""


class WorkspaceNotFoundError(WorkspaceError):
    """Raised when a caller passes an unknown, expired, or empty workspace_id."""


class CrossWorkspaceError(WorkspaceError):
    """Raised when a caller attempts to access a PTY session belonging to another workspace."""


class WorkspaceCapacityError(WorkspaceError):
    """Raised when all workspace slots are busy in-flight and none can be evicted."""


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _protected_host_dirs() -> list[Path]:
    return list(
        {
            DEFAULT_CONFIG_DIR.resolve(),
            DEFAULT_DATA_DIR.resolve(),
            get_config_path().parent.resolve(),
            get_secrets_path().parent.resolve(),
            get_data_dir().resolve(),
        }
    )


def _safe_resolve(path: Path) -> Path | None:
    """Resolves path, returning None on OS errors, symlink loops (RuntimeError), or null bytes (ValueError)."""
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _is_protected_host_path(candidate: Path) -> bool:
    resolved = _safe_resolve(candidate)
    if resolved is None:
        return False
    return any(_is_within(resolved, protected) for protected in _protected_host_dirs())


def _resolve_allowed_roots(raw_roots: list[str]) -> list[Path]:
    roots: list[Path] = []
    for raw in raw_roots:
        resolved = _safe_resolve(Path(raw).expanduser())
        if resolved is not None:
            roots.append(resolved)
    return roots


def _validate_sandbox_candidate(
    raw_candidate: Path,
    ws_root: Path,
    cleaned: str,
) -> tuple[bool, str | None, str | None]:
    """Resolves a candidate path inside sandbox ws_root before touching exists/is_dir (prevents host probing)."""
    try:
        lexical = Path(os.path.normpath(str(raw_candidate)))
    except ValueError:
        return False, None, f"Invalid workspace path: '{cleaned}'."
    if not _is_within(lexical, ws_root):
        return (
            False,
            None,
            f"Blocked: path '{cleaned}' escapes sandbox workspace '/workspace'.",
        )
    resolved = _safe_resolve(lexical)
    if resolved is None:
        return False, None, f"Invalid workspace path: '{cleaned}'."

    if not _is_within(resolved, ws_root):
        return (
            False,
            None,
            f"Blocked: path '{cleaned}' escapes sandbox workspace '/workspace'.",
        )
    if _is_protected_host_path(resolved):
        return (
            False,
            None,
            f"Blocked: access to mcp-term configuration or data directory '{cleaned}' is forbidden.",
        )

    if resolved == ws_root:
        if resolved.exists() and not resolved.is_dir():
            return False, None, f"Sandbox workspace path is not a directory: '{cleaned}'."
        try:
            ws_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            return False, None, f"Cannot initialize sandbox workspace directory: {exc}"
        return True, "/workspace", None

    if not resolved.exists():
        return False, None, f"Directory does not exist inside sandbox: '{cleaned}'."
    if not resolved.is_dir():
        return False, None, f"Path is not a directory: '{cleaned}'."

    rel_posix = resolved.relative_to(ws_root).as_posix()
    return True, "/workspace" if rel_posix == "." else f"/workspace/{rel_posix}", None


def validate_workspace_path(
    raw_path: str, config: Config
) -> tuple[bool, str | None, str | None]:
    """Validates and normalizes a workspace path for create_workspace().

    Returns (allowed, normalized_cwd_or_None, error_message_or_None).
    """
    cleaned = raw_path.strip() if isinstance(raw_path, str) else ""
    if not cleaned:
        return (
            False,
            None,
            "Invalid empty workspace path. Provide an absolute directory path (or '/workspace' in sandbox mode).",
        )
    if "\x00" in cleaned:
        return False, None, "Invalid workspace path: contains null byte."

    if config.mode == "sandbox":
        ws_root = _safe_resolve(Path(config.sandbox.workspace_dir).expanduser())
        if ws_root is None:
            return False, None, "Invalid sandbox workspace configuration."

        if cleaned == "/workspace" or cleaned.startswith("/workspace/"):
            rel = "" if cleaned == "/workspace" else cleaned[len("/workspace/") :].lstrip("/")
            raw_candidate = ws_root / rel if rel else ws_root
            return _validate_sandbox_candidate(raw_candidate, ws_root, cleaned)

        if not (cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")):
            return (
                False,
                None,
                "Invalid relative workspace path. In sandbox mode, provide '/workspace' or an absolute path inside the configured sandbox.workspace_dir.",
            )

        lexical = Path(os.path.normpath(str(Path(cleaned).expanduser())))
        if not _is_within(lexical, ws_root):
            return (
                False,
                None,
                f"Blocked: path '{cleaned}' is outside sandbox workspace. In sandbox mode, provide '/workspace' or a path inside the configured sandbox.workspace_dir.",
            )
        return _validate_sandbox_candidate(lexical, ws_root, cleaned)

    # Mode 1 (allowlist) & Mode 3 (unrestricted): resolve & check boundaries BEFORE exists/is_dir
    if not (cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")):
        return (
            False,
            None,
            "Invalid relative workspace path. Provide an absolute directory path (e.g. '/home/user/project').",
        )

    resolved = _safe_resolve(Path(cleaned).expanduser())
    if resolved is None:
        return False, None, f"Invalid workspace path: '{cleaned}'."

    if _is_protected_host_path(resolved):
        return (
            False,
            None,
            f"Blocked: access to mcp-term configuration or data directory '{cleaned}' is forbidden.",
        )

    if config.mode == "allowlist" and config.allowlist.allowed_roots:
        canonical_roots = _resolve_allowed_roots(config.allowlist.allowed_roots)
        if not any(_is_within(resolved, root) for root in canonical_roots):
            return (
                False,
                None,
                f"Blocked: Directory boundary violation: '{cleaned}' is outside allowed_roots.",
            )

    if not resolved.exists():
        return False, None, f"Directory does not exist: '{cleaned}'."
    if not resolved.is_dir():
        return False, None, f"Path is not a directory: '{cleaned}'."

    return True, str(resolved), None


def validate_active_workspace_cwd(
    cwd: str, root_path: str, config: Config
) -> tuple[bool, str | None]:
    """Re-verifies an existing workspace's cwd/root_path against the current active config after hot-reload."""
    is_virtual_sandbox = (
        root_path == "/workspace"
        or root_path.startswith("/workspace/")
        or cwd == "/workspace"
        or cwd.startswith("/workspace/")
    )
    if config.mode == "sandbox":
        if not is_virtual_sandbox:
            return (
                False,
                "Workspace was created outside sandbox mode, which is not valid after switching to sandbox mode. "
                "Call create_workspace(path='/workspace') to create a sandbox workspace.",
            )
        return True, None

    if is_virtual_sandbox:
        return (
            False,
            "Workspace was created in sandbox mode ('/workspace'), which is not valid after switching modes. "
            "Call create_workspace(path=...) to create a new workspace.",
        )

    if config.mode == "allowlist":
        resolved = _safe_resolve(Path(cwd).expanduser())
        if resolved is None:
            return False, f"Invalid workspace cwd '{cwd}'."
        if _is_protected_host_path(resolved):
            return (
                False,
                f"Blocked: workspace cwd '{cwd}' is inside a protected mcp-term directory.",
            )
        if config.allowlist.allowed_roots:
            canonical_roots = _resolve_allowed_roots(config.allowlist.allowed_roots)
            if not any(_is_within(resolved, root) for root in canonical_roots):
                return (
                    False,
                    f"Blocked: Directory boundary violation: workspace cwd '{cwd}' is outside allowed_roots.",
                )

    return True, None


@dataclass
class Workspace:
    """Isolated runtime state for a single client conversation/tab."""

    workspace_id: str
    root_path: str
    shell_manager: StatefulShellManager
    context_harness: ContextHarness
    last_used: float
    in_flight: int = 0

    def has_running_sessions(self) -> bool:
        return self.shell_manager.has_running_sessions()

    def close(self) -> None:
        try:
            self.shell_manager.close()
        except Exception:
            logger.exception(
                "Error closing shell_manager for workspace %s", self.workspace_id
            )


class WorkspaceManager:
    """Manages isolated (StatefulShellManager, ContextHarness) pairs keyed by workspace_id.

    Supports:
    - Explicit workspace creation via create_workspace(initial_cwd) (no default workspace).
    - Fail-safe rejection of missing, unknown, expired, or empty workspace_id values.
    - Cross-workspace PTY write blocking for write_stdin.
    - In-flight call protection against premature TTL reaping or cap eviction.
    - Idle TTL reaping, max workspace cap with oldest-idle eviction, and clean shutdown.
    """

    def __init__(
        self,
        config_manager: ConfigManager,
        *,
        default_context_harness: ContextHarness | None = None,
        idle_ttl_seconds: float = DEFAULT_IDLE_TTL_SECONDS,
        max_workspaces: int = MAX_WORKSPACES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config_manager = config_manager
        self._context_template = default_context_harness
        self.idle_ttl_seconds = idle_ttl_seconds
        self.max_workspaces = max(1, max_workspaces)
        self._clock = clock
        self._workspaces: dict[str, Workspace] = {}

    def _generate_id(self) -> str:
        while True:
            candidate = f"ws_{secrets.token_hex(4)}"
            if candidate not in self._workspaces:
                return candidate

    def _clone_context_harness(self) -> ContextHarness:
        if self._context_template is None:
            return ContextHarness()
        return self._context_template.clone()

    def _remove_workspace(self, workspace_id: str) -> None:
        ws = self._workspaces.pop(workspace_id, None)
        if ws is None:
            return
        ws.close()

    def reap_expired(self) -> list[str]:
        """Evicts and closes idle workspaces that have exceeded idle_ttl_seconds."""
        now = self._clock()
        expired_ids = [
            wid
            for wid, ws in self._workspaces.items()
            if ws.in_flight == 0
            and not ws.has_running_sessions()
            and (now - ws.last_used) > self.idle_ttl_seconds
        ]
        for wid in expired_ids:
            logger.info("Reaping expired workspace %s", wid)
            self._remove_workspace(wid)
        return expired_ids

    def _evict_if_full(self) -> None:
        if len(self._workspaces) < self.max_workspaces:
            return
        self.reap_expired()
        while len(self._workspaces) >= self.max_workspaces:
            non_inflight = [
                ws for ws in self._workspaces.values() if ws.in_flight == 0
            ]
            if not non_inflight:
                raise WorkspaceCapacityError(
                    f"Maximum workspaces ({self.max_workspaces}) reached and all are currently busy."
                )
            idle_candidates = [
                ws for ws in non_inflight if not ws.has_running_sessions()
            ]
            pool = idle_candidates or non_inflight
            victim = min(pool, key=lambda ws: ws.last_used)
            logger.info(
                "Evicting oldest workspace %s (cap=%d)",
                victim.workspace_id,
                self.max_workspaces,
            )
            self._remove_workspace(victim.workspace_id)

    def create_workspace(self, initial_cwd: str) -> Workspace:
        """Creates and registers a new isolated workspace anchored at initial_cwd."""
        self.reap_expired()
        self._evict_if_full()
        ws_id = self._generate_id()
        ws = Workspace(
            workspace_id=ws_id,
            root_path=initial_cwd,
            shell_manager=StatefulShellManager(
                config_manager=self._config_manager,
                initial_cwd=initial_cwd,
            ),
            context_harness=self._clone_context_harness(),
            last_used=self._clock(),
        )
        self._workspaces[ws_id] = ws
        return ws

    def _get_explicit_workspace(self, workspace_id: str) -> Workspace:
        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else ""
        if not cleaned_id:
            raise WorkspaceNotFoundError(
                "Invalid empty workspace_id. Call create_workspace(path=...) first to create a workspace."
            )
        ws = self._workspaces.get(cleaned_id)
        if ws is None:
            raise WorkspaceNotFoundError(
                f"Unknown or expired workspace_id '{cleaned_id}'. "
                "Call create_workspace(path=...) to create a new workspace."
            )
        return ws

    def find_workspace_by_pty_session(self, session_id: str) -> Workspace | None:
        """Finds the active workspace that currently owns a PTY session_id."""
        for ws in self._workspaces.values():
            if ws.shell_manager.has_session(session_id):
                return ws
        return None

    def resolve(self, workspace_id: str) -> Workspace:
        """Resolves a required explicit workspace_id, raising WorkspaceNotFoundError if invalid."""
        self.reap_expired()
        ws = self._get_explicit_workspace(workspace_id)
        ws.last_used = self._clock()
        return ws

    def resolve_for_stdin(self, session_id: str, workspace_id: str) -> Workspace:
        """Resolves a required workspace_id for write_stdin, blocking cross-workspace writes."""
        self.reap_expired()
        ws = self._get_explicit_workspace(workspace_id)
        owner_ws = self.find_workspace_by_pty_session(session_id)
        if owner_ws is not None and owner_ws.workspace_id != ws.workspace_id:
            raise CrossWorkspaceError(
                f"Blocked: PTY session '{session_id}' does not belong to workspace '{ws.workspace_id}'."
            )
        ws.last_used = self._clock()
        return ws

    @contextmanager
    def use_workspace(self, workspace_id: str) -> Iterator[Workspace]:
        """Resolves workspace_id and guards it as in-flight for the duration of a tool call."""
        ws = self.resolve(workspace_id)
        ws.in_flight += 1
        try:
            yield ws
        finally:
            ws.in_flight = max(0, ws.in_flight - 1)
            ws.last_used = self._clock()

    @contextmanager
    def use_workspace_for_stdin(
        self, session_id: str, workspace_id: str
    ) -> Iterator[Workspace]:
        """Resolves workspace_id for write_stdin and guards it as in-flight for the duration."""
        ws = self.resolve_for_stdin(session_id, workspace_id)
        ws.in_flight += 1
        try:
            yield ws
        finally:
            ws.in_flight = max(0, ws.in_flight - 1)
            ws.last_used = self._clock()

    @property
    def workspace_ids(self) -> list[str]:
        return list(self._workspaces.keys())

    def close_all(self) -> None:
        """Closes all managed workspaces."""
        for wid in list(self._workspaces.keys()):
            self._remove_workspace(wid)
