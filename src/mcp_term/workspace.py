"""Multi-workspace isolation manager: per-workspace shell, context harness, and TTL reaping."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import secrets
import shutil
import time
from typing import Any, Callable, Iterator, Literal

from mcp_term.config import (
    Config,
    ConfigManager,
    DEFAULT_CONFIG_DIR,
    DEFAULT_DATA_DIR,
    ModeName,
    ModeRuleMatch,
    WorkspacePolicyOverride,
    config_for_workspace,
    get_config_path,
    get_data_dir,
    get_secrets_path,
    match_mode_rule,
    safe_resolve_path,
)
from mcp_term.context import ContextHarness
from mcp_term.shell import StatefulShellManager

logger = logging.getLogger("mcp_term.workspace")

DEFAULT_IDLE_TTL_SECONDS: float = 3600.0  # 60 minutes
MAX_WORKSPACES: int = 64


class WorkspaceError(Exception):
    """Base error for workspace resolution and isolation violations."""


class WorkspaceNotFoundError(WorkspaceError):
    """Raised when a caller passes an unknown, expired, or empty workspace_id."""


class CrossWorkspaceError(WorkspaceError):
    """Raised when a caller attempts to access a PTY session belonging to another workspace."""


class WorkspaceCapacityError(WorkspaceError):
    """Raised when all workspace slots are busy in-flight and none can be evicted."""


class WorkspaceKeyConflictError(WorkspaceError):
    """Raised when create_workspace attempts to reuse a key already bound to a different path."""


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
    return safe_resolve_path(path, follow_symlinks=True)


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


@dataclass(frozen=True)
class WorkspacePathResolution:
    """Result of validating and resolving a workspace creation path against config and ModeRules."""

    allowed: bool
    resolved_cwd: str | None
    error: str | None
    effective_mode: ModeName
    host_root_path: str | None = None
    sandbox_root: str | None = None
    is_sandbox: bool = False
    pinned_sandbox_rule: bool = False


def resolve_workspace_path(
    raw_path: str, config: Config
) -> WorkspacePathResolution:
    """Validates and normalizes a workspace path for create_workspace(), honoring ModeRules."""
    cleaned = raw_path.strip() if isinstance(raw_path, str) else ""
    if not cleaned:
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error="Invalid empty workspace path. Provide an absolute directory path (or '/workspace' in sandbox mode).",
            effective_mode=config.mode,
        )
    if "\x00" in cleaned:
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error="Invalid workspace path: contains null byte.",
            effective_mode=config.mode,
        )

    def _enter_sandbox_root(
        candidate: Path,
        raw_sb_root: str,
        *,
        pinned_rule: bool,
        lexical_check: Path | None = None,
        lexical_root: Path | None = None,
    ) -> WorkspacePathResolution:
        ws_root = _safe_resolve(Path(raw_sb_root).expanduser())
        if ws_root is None or _is_protected_host_path(ws_root):
            return WorkspacePathResolution(
                allowed=False,
                resolved_cwd=None,
                error="Invalid sandbox workspace configuration.",
                effective_mode="sandbox",
            )
        target_candidate = candidate
        if lexical_check is not None:
            lex_base = lexical_root or ws_root
            if not _is_within(lexical_check, lex_base):
                return WorkspacePathResolution(
                    allowed=False,
                    resolved_cwd=None,
                    error=(
                        f"Blocked: path '{cleaned}' is outside sandbox workspace. "
                        "In sandbox mode, provide '/workspace' or a path inside the configured sandbox.workspace_dir."
                    ),
                    effective_mode="sandbox",
                )
            target_candidate = ws_root / lexical_check.relative_to(lex_base)
        ok, norm_cwd, err = _validate_sandbox_candidate(target_candidate, ws_root, cleaned)
        return WorkspacePathResolution(
            allowed=ok,
            resolved_cwd=norm_cwd,
            error=err,
            effective_mode="sandbox",
            host_root_path=str(ws_root) if ok else None,
            sandbox_root=str(ws_root) if ok else None,
            is_sandbox=True,
            pinned_sandbox_rule=pinned_rule,
        )

    if config.mode == "sandbox" and (
        cleaned == "/workspace" or cleaned.startswith("/workspace/")
    ):
        ws_root = _safe_resolve(Path(config.sandbox.workspace_dir).expanduser())
        if ws_root is None:
            return WorkspacePathResolution(
                allowed=False,
                resolved_cwd=None,
                error="Invalid sandbox workspace configuration.",
                effective_mode="sandbox",
            )
        rel = "" if cleaned == "/workspace" else cleaned[len("/workspace/") :].lstrip("/")
        raw_candidate = ws_root / rel if rel else ws_root
        return _enter_sandbox_root(raw_candidate, str(ws_root), pinned_rule=False)

    if not (cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")):
        msg = (
            "Invalid relative workspace path. In sandbox mode, provide '/workspace' or an absolute path inside the configured sandbox.workspace_dir."
            if config.mode == "sandbox"
            else "Invalid relative workspace path. Provide an absolute directory path (e.g. '/home/user/project')."
        )
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error=msg,
            effective_mode=config.mode,
        )

    lexical = safe_resolve_path(cleaned, follow_symlinks=False)
    if lexical is None:
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error=f"Invalid workspace path: '{cleaned}'.",
            effective_mode=config.mode,
        )

    # Check lexical ModeRules BEFORE following symlinks so symlinks inside a sandbox-pinned
    # folder cannot escape the sandbox check via target resolution.
    lex_match = match_mode_rule(lexical, config, follow_symlinks=False)
    if lex_match.mode == "sandbox":
        lex_rule_root = (
            safe_resolve_path(lex_match.sandbox_root, follow_symlinks=False)
            if lex_match.sandbox_root
            else None
        )
        return _enter_sandbox_root(
            lexical,
            lex_match.sandbox_root or config.sandbox.workspace_dir,
            pinned_rule=(lex_match.sandbox_root is not None),
            lexical_check=lexical,
            lexical_root=lex_rule_root,
        )

    # Mode 1 (allowlist) & Mode 3 (unrestricted): resolve & check boundaries BEFORE exists/is_dir
    resolved = _safe_resolve(Path(cleaned).expanduser())
    if resolved is None:
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error=f"Invalid workspace path: '{cleaned}'.",
            effective_mode=lex_match.mode,
        )

    if _is_protected_host_path(resolved):
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error=f"Blocked: access to mcp-term configuration or data directory '{cleaned}' is forbidden.",
            effective_mode=lex_match.mode,
        )

    can_match = match_mode_rule(resolved, config, follow_symlinks=True)
    if can_match.mode == "sandbox":
        return _enter_sandbox_root(
            resolved,
            can_match.sandbox_root or config.sandbox.workspace_dir,
            pinned_rule=(can_match.sandbox_root is not None),
            lexical_check=resolved,
        )

    eff_allowlist_cfg = config_for_workspace(
        config,
        mode=can_match.mode,
        rule_overrides=can_match.overrides,
    )
    if can_match.mode == "allowlist" and eff_allowlist_cfg.allowlist.allowed_roots:
        canonical_roots = _resolve_allowed_roots(eff_allowlist_cfg.allowlist.allowed_roots)
        if not any(_is_within(resolved, root) for root in canonical_roots):
            return WorkspacePathResolution(
                allowed=False,
                resolved_cwd=None,
                error=f"Blocked: Directory boundary violation: '{cleaned}' is outside allowed_roots.",
                effective_mode=can_match.mode,
            )

    if not resolved.exists():
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error=f"Directory does not exist: '{cleaned}'.",
            effective_mode=can_match.mode,
        )
    if not resolved.is_dir():
        return WorkspacePathResolution(
            allowed=False,
            resolved_cwd=None,
            error=f"Path is not a directory: '{cleaned}'.",
            effective_mode=can_match.mode,
        )

    return WorkspacePathResolution(
        allowed=True,
        resolved_cwd=str(resolved),
        error=None,
        effective_mode=can_match.mode,
        host_root_path=str(resolved),
        is_sandbox=False,
    )


def validate_active_workspace_cwd(
    cwd: str,
    root_path: str,
    config: Config,
    *,
    sandbox_root: str | None = None,
    configured_sandbox_dir: str | None = None,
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
        if sandbox_root is not None:
            expected_raw = configured_sandbox_dir or config.sandbox.workspace_dir
            expected = _safe_resolve(Path(expected_raw).expanduser())
            actual = _safe_resolve(Path(sandbox_root))
            if expected is None or actual is None or expected != actual:
                return (
                    False,
                    "Sandbox Root configuration changed; close and reopen the Task Workspace.",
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
    created_at: float | None = None
    key: str | None = None
    spillover_dir: Path | None = None
    in_flight: int = 0
    closing: bool = False
    host_root_path: str | None = None
    sandbox_root: str | None = None
    is_sandbox: bool = False
    pinned_sandbox_rule: bool = False
    mode_override: Literal["allowlist", "unrestricted"] | None = None
    policy_override: WorkspacePolicyOverride | None = None

    def resolve_mode_match(self, base_config: Config) -> ModeRuleMatch:
        """Returns the ModeRuleMatch derived from global config and ModeRules."""
        if self.is_sandbox:
            target = self.host_root_path or self.sandbox_root or base_config.sandbox.workspace_dir
            matched = match_mode_rule(target, base_config)
            if self.pinned_sandbox_rule:
                return matched
            if matched.matched_rule_root is not None:
                return matched
            return ModeRuleMatch(mode=base_config.mode, matched_rule_root=None, sandbox_root=None)
        target = self.host_root_path or self.root_path
        return match_mode_rule(target, base_config)

    def resolve_config_mode(self, base_config: Config) -> ModeName:
        """Returns the Security Mode derived from global config and ModeRules (ignoring ModeOverride)."""
        return self.resolve_mode_match(base_config).mode

    def validation_sandbox_root(self, base_config: Config) -> str | None:
        """Returns sandbox_root to check against config.sandbox.workspace_dir, or None when actively pinned."""
        if not self.is_sandbox:
            return None
        if self.pinned_sandbox_rule:
            target = self.host_root_path or self.sandbox_root or base_config.sandbox.workspace_dir
            matched = match_mode_rule(target, base_config)
            if (
                matched.mode == "sandbox"
                and matched.sandbox_root is not None
                and _safe_resolve(Path(matched.sandbox_root)) == _safe_resolve(Path(self.sandbox_root or ""))
            ):
                return None
        return self.sandbox_root

    def effective_config(self, base_config: Config) -> Config:
        """Returns a Config view adjusted for this workspace's effective Security Mode and Sandbox Root."""
        matched = self.resolve_mode_match(base_config)
        rule_mode = matched.mode
        if self.is_sandbox:
            return config_for_workspace(
                base_config,
                mode=rule_mode,
                sandbox_root=self.sandbox_root,
                rule_overrides=matched.overrides,
                policy_override=self.policy_override,
            )
        # Newly configured sandbox ModeRules take precedence over a stale host ModeOverride.
        if rule_mode == "sandbox":
            return config_for_workspace(
                base_config,
                mode="sandbox",
                rule_overrides=matched.overrides,
                policy_override=self.policy_override,
            )
        eff_mode = (
            self.mode_override
            if self.mode_override is not None
            else rule_mode
        )
        return config_for_workspace(
            base_config,
            mode=eff_mode,
            rule_overrides=matched.overrides,
            policy_override=self.policy_override,
        )

    def ensure_spillover_dir(self) -> Path:
        """Creates and returns this workspace's private spillover directory (0700)."""
        if self.spillover_dir is None:
            self.spillover_dir = get_data_dir() / "spillover" / self.workspace_id
        self.spillover_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.spillover_dir, 0o700)
        except OSError:
            pass
        return self.spillover_dir

    def has_running_sessions(self) -> bool:
        return self.shell_manager.has_running_sessions()

    def close(self) -> None:
        try:
            self.shell_manager.close()
        except Exception:
            logger.exception(
                "Error closing shell_manager for workspace %s", self.workspace_id
            )
        if self.spillover_dir is not None:
            try:
                shutil.rmtree(self.spillover_dir, ignore_errors=True)
            except Exception:
                logger.exception(
                    "Error cleaning spillover_dir for workspace %s", self.workspace_id
                )


class WorkspaceManager:
    """Manages isolated (StatefulShellManager, ContextHarness) pairs keyed by workspace_id.

    Supports:
    - Explicit workspace creation and optional key/path re-attachment via create_workspace().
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
        idle_ttl_seconds: float | None = None,
        max_workspaces: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config_manager = config_manager
        self._context_template = default_context_harness
        self._idle_ttl_override: float | None = (
            float(idle_ttl_seconds) if idle_ttl_seconds is not None else None
        )
        self._max_workspaces_override: int | None = (
            max(1, int(max_workspaces)) if max_workspaces is not None else None
        )
        self._clock = clock
        self._workspaces: dict[str, Workspace] = {}

    @property
    def idle_ttl_seconds(self) -> float:
        if self._idle_ttl_override is not None:
            return self._idle_ttl_override
        cfg, _ = self._config_manager.get_config()
        return max(0.0, float(cfg.workspace.idle_ttl_seconds))

    @idle_ttl_seconds.setter
    def idle_ttl_seconds(self, value: float) -> None:
        self._idle_ttl_override = float(value)

    @property
    def max_workspaces(self) -> int:
        if self._max_workspaces_override is not None:
            return self._max_workspaces_override
        cfg, _ = self._config_manager.get_config()
        return max(1, int(cfg.workspace.max_workspaces))

    @max_workspaces.setter
    def max_workspaces(self, value: int) -> None:
        self._max_workspaces_override = max(1, int(value))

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
        ttl = self.idle_ttl_seconds
        expired_ids = [
            wid
            for wid, ws in self._workspaces.items()
            if ws.in_flight == 0
            and not ws.has_running_sessions()
            and (now - ws.last_used) > ttl
        ]
        for wid in expired_ids:
            logger.info("Reaping expired workspace %s", wid)
            self._remove_workspace(wid)
        return expired_ids

    def _evict_if_full(self) -> None:
        cap = self.max_workspaces
        if len(self._workspaces) < cap:
            return
        self.reap_expired()
        while len(self._workspaces) >= cap:
            non_inflight = [
                ws for ws in self._workspaces.values() if ws.in_flight == 0
            ]
            if not non_inflight:
                raise WorkspaceCapacityError(
                    f"Maximum workspaces ({cap}) reached and all are currently busy."
                )
            idle_candidates = [
                ws for ws in non_inflight if not ws.has_running_sessions()
            ]
            pool = idle_candidates or non_inflight
            victim = min(pool, key=lambda ws: (not ws.closing, ws.last_used))
            logger.info(
                "Evicting oldest workspace %s (cap=%d)",
                victim.workspace_id,
                cap,
            )
            self._remove_workspace(victim.workspace_id)

    def _find_reattach_candidate(
        self,
        initial_cwd: str,
        cleaned_key: str | None,
        reuse_existing: bool,
        *,
        sandbox_root: str | None = None,
    ) -> Workspace | None:
        if cleaned_key is not None:
            for ws in self._workspaces.values():
                if not ws.closing and ws.key == cleaned_key:
                    if ws.root_path != initial_cwd or ws.sandbox_root != sandbox_root:
                        raise WorkspaceKeyConflictError(
                            f"Workspace key '{cleaned_key}' is already bound to '{ws.root_path}' "
                            f"and cannot be reused for '{initial_cwd}'."
                        )
                    return ws

        if not reuse_existing:
            return None

        if cleaned_key is not None:
            candidates = [
                ws
                for ws in self._workspaces.values()
                if not ws.closing
                and ws.root_path == initial_cwd
                and ws.sandbox_root == sandbox_root
                and ws.key is None
            ]
            if not candidates:
                return None
            chosen = max(candidates, key=lambda ws: ws.last_used)
            chosen.key = cleaned_key
            return chosen

        candidates = [
            ws
            for ws in self._workspaces.values()
            if not ws.closing
            and ws.root_path == initial_cwd
            and ws.sandbox_root == sandbox_root
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda ws: (ws.key is None, ws.last_used))

    def create_workspace(
        self,
        initial_cwd: str,
        key: str | None = None,
        reuse_existing: bool = False,
        *,
        host_root_path: str | None = None,
        sandbox_root: str | None = None,
        is_sandbox: bool | None = None,
        pinned_sandbox_rule: bool = False,
    ) -> tuple[Workspace, bool]:
        """Creates or re-attaches an isolated workspace anchored at initial_cwd.

        Returns (workspace, reattached) where reattached is True when an existing
        active workspace matched by `key` or `reuse_existing=True` (same root_path).
        """
        self.reap_expired()
        cleaned_key = key.strip() if isinstance(key, str) and key.strip() else None
        inferred_sandbox = (
            is_sandbox
            if is_sandbox is not None
            else (initial_cwd == "/workspace" or initial_cwd.startswith("/workspace/"))
        )

        existing = self._find_reattach_candidate(
            initial_cwd=initial_cwd,
            cleaned_key=cleaned_key,
            reuse_existing=reuse_existing,
            sandbox_root=sandbox_root,
        )
        if existing is not None:
            existing.last_used = self._clock()
            return existing, True

        self._evict_if_full()
        ws_id = self._generate_id()
        spillover_dir = get_data_dir() / "spillover" / ws_id
        now = self._clock()

        sm = StatefulShellManager(
            config_manager=self._config_manager,
            initial_cwd=initial_cwd,
            spillover_dir=spillover_dir,
            clock=self._clock,
        )
        ws = Workspace(
            workspace_id=ws_id,
            root_path=initial_cwd,
            shell_manager=sm,
            context_harness=self._clone_context_harness(),
            last_used=now,
            created_at=now,
            key=cleaned_key,
            spillover_dir=spillover_dir,
            host_root_path=host_root_path or sandbox_root or initial_cwd,
            sandbox_root=sandbox_root,
            is_sandbox=inferred_sandbox,
            pinned_sandbox_rule=pinned_sandbox_rule,
        )
        sm.set_config_resolver(ws.effective_config)
        ws.ensure_spillover_dir()
        self._workspaces[ws_id] = ws
        return ws, False

    def peek_workspace_mode(self, workspace_id: str, base_config: Config) -> ModeName | None:
        """Returns an active workspace's effective mode without refreshing last_used, or None."""
        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else ""
        ws = self._workspaces.get(cleaned_id)
        if ws is None or ws.closing:
            return None
        return ws.effective_config(base_config).mode

    def set_workspace_mode_override(
        self,
        workspace_id: str,
        mode: Literal["allowlist", "unrestricted"] | None,
    ) -> Workspace:
        """Applies or clears an operator ModeOverride on an active host workspace."""
        self.reap_expired()
        ws = self._get_explicit_workspace(workspace_id)
        cfg, _ = self._config_manager.get_config()
        if ws.is_sandbox or ws.resolve_config_mode(cfg) == "sandbox":
            raise ValueError(
                "Cannot switch a sandbox workspace (or a workspace governed by a sandbox ModeRule) "
                "to allowlist/unrestricted mid-flight. Close and reopen the workspace instead."
            )
        if mode is not None and mode not in ("allowlist", "unrestricted"):
            raise ValueError(
                "Live ModeOverride only supports 'allowlist', 'unrestricted', or None (clear)."
            )
        ws.mode_override = mode
        return ws

    def set_workspace_policy_override(
        self,
        workspace_id: str,
        *,
        mode: Literal["allowlist", "unrestricted"] | None = None,
        update_mode: bool = False,
        policy_override: WorkspacePolicyOverride | None = None,
        update_policy: bool = False,
    ) -> Workspace:
        """Applies or clears live ModeOverride and/or WorkspacePolicyOverride on an active workspace."""
        self.reap_expired()
        ws = self._get_explicit_workspace(workspace_id)
        cfg, _ = self._config_manager.get_config()
        if update_mode:
            if ws.is_sandbox or ws.resolve_config_mode(cfg) == "sandbox":
                if mode is not None:
                    raise ValueError(
                        "Cannot switch a sandbox workspace (or a workspace governed by a sandbox ModeRule) "
                        "to allowlist/unrestricted mid-flight. Close and reopen the workspace instead."
                    )
            elif mode is not None and mode not in ("allowlist", "unrestricted"):
                raise ValueError(
                    "Live ModeOverride only supports 'allowlist', 'unrestricted', or None (clear)."
                )
            ws.mode_override = mode
        if update_policy:
            ws.policy_override = (
                policy_override.compact() if policy_override is not None else None
            )
        return ws

    async def list_workspaces(self, base_config: Config | None = None) -> list[dict[str, Any]]:
        """Returns live JSON-serializable snapshots for all active Task Workspaces."""
        self.reap_expired()
        cfg = base_config if base_config is not None else self._config_manager.get_config()[0]
        now = self._clock()
        ttl = self.idle_ttl_seconds
        snapshots: list[dict[str, Any]] = []
        for ws in list(self._workspaces.values()):
            if ws.closing:
                continue
            matched = ws.resolve_mode_match(cfg)
            eff_cfg = ws.effective_config(cfg)
            created_at = ws.created_at if ws.created_at is not None else ws.last_used
            age_sec = max(0.0, now - created_at)
            idle_sec = max(0.0, now - ws.last_used)
            sessions = await ws.shell_manager.describe_sessions()
            snapshots.append(
                {
                    "workspace_id": ws.workspace_id,
                    "key": ws.key,
                    "root_path": ws.root_path,
                    "host_root_path": ws.host_root_path,
                    "cwd": ws.shell_manager.cwd,
                    "is_sandbox": ws.is_sandbox,
                    "sandbox_root": ws.sandbox_root,
                    "pinned_sandbox_rule": ws.pinned_sandbox_rule,
                    "config_mode": matched.mode,
                    "matched_rule_root": matched.matched_rule_root,
                    "mode_override": ws.mode_override,
                    "effective_mode": eff_cfg.mode,
                    "rule_overrides": (
                        matched.overrides.dump_compact() if matched.overrides is not None else None
                    ),
                    "policy_override": (
                        ws.policy_override.dump_compact()
                        if ws.policy_override is not None
                        else None
                    ),
                    "effective_policy": {
                        "allowlist": eff_cfg.allowlist.model_dump(),
                        "sandbox": eff_cfg.sandbox.model_dump(),
                        "unrestricted": eff_cfg.unrestricted.model_dump(),
                        "shell": eff_cfg.shell.model_dump(),
                    },
                    "in_flight": ws.in_flight,
                    "age_seconds": round(age_sec, 1),
                    "idle_seconds": round(idle_sec, 1),
                    "ttl_remaining_seconds": round(max(0.0, ttl - idle_sec), 1),
                    "loaded_skills": sorted(ws.context_harness._loaded_skills.keys()),
                    "sessions": sessions,
                }
            )
        return snapshots

    def close_workspace(self, workspace_id: str) -> bool:
        """Closes and removes an active workspace (draining if in-flight). Returns True if active."""
        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else ""
        if not cleaned_id:
            return False
        ws = self._workspaces.get(cleaned_id)
        if ws is None or ws.closing:
            return False
        ws.closing = True
        ws.key = None
        if ws.in_flight == 0:
            self._remove_workspace(cleaned_id)
        return True

    def _get_explicit_workspace(self, workspace_id: str) -> Workspace:
        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else ""
        if not cleaned_id:
            raise WorkspaceNotFoundError(
                "Invalid empty workspace_id. Call create_workspace(path=...) first to create a workspace."
            )
        ws = self._workspaces.get(cleaned_id)
        if ws is None or ws.closing:
            raise WorkspaceNotFoundError(
                f"Unknown or expired workspace_id '{cleaned_id}'. "
                "Call create_workspace(path=...) to create a new workspace."
            )
        return ws

    def find_workspace_by_pty_session(self, session_id: str) -> Workspace | None:
        """Finds the active workspace that currently owns a PTY session_id."""
        for ws in self._workspaces.values():
            if not ws.closing and ws.shell_manager.has_session(session_id):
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
    def _guard_in_flight(self, ws: Workspace) -> Iterator[Workspace]:
        ws.in_flight += 1
        try:
            yield ws
        finally:
            ws.in_flight = max(0, ws.in_flight - 1)
            ws.last_used = self._clock()
            if ws.closing and ws.in_flight == 0:
                self._remove_workspace(ws.workspace_id)

    @contextmanager
    def use_workspace(self, workspace_id: str) -> Iterator[Workspace]:
        """Resolves workspace_id and guards it as in-flight for the duration of a tool call."""
        ws = self.resolve(workspace_id)
        with self._guard_in_flight(ws):
            yield ws

    @contextmanager
    def use_workspace_for_stdin(
        self, session_id: str, workspace_id: str
    ) -> Iterator[Workspace]:
        """Resolves workspace_id for write_stdin and guards it as in-flight for the duration."""
        ws = self.resolve_for_stdin(session_id, workspace_id)
        with self._guard_in_flight(ws):
            yield ws

    @property
    def workspace_ids(self) -> list[str]:
        return [wid for wid, ws in self._workspaces.items() if not ws.closing]

    def close_all(self) -> None:
        """Closes all managed workspaces immediately (for server shutdown)."""
        for wid in list(self._workspaces.keys()):
            self._remove_workspace(wid)

    def close_all_draining(self) -> int:
        """Marks all active workspaces closed, draining any with in-flight calls safely."""
        wids = list(self.workspace_ids)
        closed = 0
        for wid in wids:
            if self.close_workspace(wid):
                closed += 1
        return closed


def cleanup_orphaned_spillover_dirs(data_dir: Path | None = None) -> int:
    """Removes orphaned ws_* spillover directories left behind by prior server crashes."""
    spillover_root = (data_dir or get_data_dir()) / "spillover"
    if spillover_root.is_symlink() or not spillover_root.is_dir():
        return 0
    removed = 0
    for entry in list(spillover_root.iterdir()):
        if not entry.is_symlink() and entry.is_dir() and entry.name.startswith("ws_"):
            shutil.rmtree(entry, ignore_errors=True)
            if not entry.exists():
                removed += 1
    return removed
