"""Multi-workspace isolation manager: per-workspace shell, context harness, TTL reaping, and session fallback."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import secrets
import time
from typing import Callable

from mcp_term.config import ConfigManager
from mcp_term.context import ContextHarness
from mcp_term.shell import StatefulShellManager

logger = logging.getLogger("mcp_term.workspace")

DEFAULT_IDLE_TTL_SECONDS: float = 3600.0  # 60 minutes
MAX_WORKSPACES: int = 16


class WorkspaceError(Exception):
    """Base error for workspace resolution and isolation violations."""


class WorkspaceNotFoundError(WorkspaceError):
    """Raised when a caller passes an unknown or expired workspace_id."""


class CrossWorkspaceError(WorkspaceError):
    """Raised when a caller attempts to access a PTY session belonging to another workspace."""


@dataclass
class Workspace:
    """Isolated runtime state for a single client conversation/tab."""

    workspace_id: str
    shell_manager: StatefulShellManager
    context_harness: ContextHarness
    last_used: float
    pinned: bool = False

    def has_running_sessions(self) -> bool:
        return any(sess.running for sess in self.shell_manager.sessions.values())

    def close(self) -> None:
        try:
            self.shell_manager.close()
        except Exception:
            logger.exception("Error closing shell_manager for workspace %s", self.workspace_id)


class WorkspaceManager:
    """Manages isolated (StatefulShellManager, ContextHarness) pairs keyed by workspace_id.

    Supports:
    - Lazy mint-on-first-call (`ws_<8hex>`).
    - Hybrid fallback keyed on the real HTTP `mcp-session-id` header.
    - Fail-safe rejection of unknown/expired explicit `workspace_id`s.
    - PTY `session_id` lookup and cross-workspace write blocking for `write_stdin`.
    - Idle TTL reaping, max workspace cap with oldest-idle eviction, and clean shutdown.
    - Pinned default workspace when an explicit `shell_manager` is supplied (test compatibility).
    """

    def __init__(
        self,
        config_manager: ConfigManager,
        *,
        default_shell_manager: StatefulShellManager | None = None,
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
        self._mcp_session_map: dict[str, str] = {}
        self._default_workspace_id: str | None = None

        if default_shell_manager is not None:
            ws_id = self._generate_id()
            ch = default_context_harness or ContextHarness()
            ws = Workspace(
                workspace_id=ws_id,
                shell_manager=default_shell_manager,
                context_harness=ch,
                last_used=self._clock(),
                pinned=True,
            )
            self._workspaces[ws_id] = ws
            self._default_workspace_id = ws_id

    def _generate_id(self) -> str:
        while True:
            candidate = f"ws_{secrets.token_hex(4)}"
            if candidate not in self._workspaces:
                return candidate

    def _clone_context_harness(self) -> ContextHarness:
        if self._context_template is None:
            return ContextHarness()
        return ContextHarness(
            global_agents_dir=self._context_template.global_agents_dir,
            extra_global_rule_files=list(self._context_template.extra_global_rule_files),
            extra_global_skill_dirs=list(self._context_template.extra_global_skill_dirs),
        )

    def _remove_workspace(self, workspace_id: str) -> None:
        ws = self._workspaces.pop(workspace_id, None)
        if ws is None:
            return
        for sid, wid in list(self._mcp_session_map.items()):
            if wid == workspace_id:
                self._mcp_session_map.pop(sid, None)
        ws.close()

    def reap_expired(self) -> list[str]:
        """Evicts and closes workspaces that have been idle longer than idle_ttl_seconds."""
        now = self._clock()
        expired_ids = [
            wid
            for wid, ws in self._workspaces.items()
            if not ws.pinned and (now - ws.last_used) > self.idle_ttl_seconds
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
            candidates = [ws for ws in self._workspaces.values() if not ws.pinned]
            if not candidates:
                break
            # Prefer evicting oldest idle workspace without active running PTYs
            idle_candidates = [ws for ws in candidates if not ws.has_running_sessions()]
            pool = idle_candidates or candidates
            victim = min(pool, key=lambda ws: ws.last_used)
            logger.info("Evicting oldest workspace %s (cap=%d)", victim.workspace_id, self.max_workspaces)
            self._remove_workspace(victim.workspace_id)

    def _mint_workspace(self, mcp_session_id: str | None = None) -> Workspace:
        self._evict_if_full()
        ws_id = self._generate_id()
        ws = Workspace(
            workspace_id=ws_id,
            shell_manager=StatefulShellManager(config_manager=self._config_manager),
            context_harness=self._clone_context_harness(),
            last_used=self._clock(),
            pinned=False,
        )
        self._workspaces[ws_id] = ws
        if mcp_session_id:
            self._mcp_session_map[mcp_session_id] = ws_id
        return ws

    def resolve(
        self,
        workspace_id: str | None = None,
        *,
        mcp_session_id: str | None = None,
    ) -> Workspace:
        """Resolves an existing workspace or lazily mints a new one on first call.

        Raises WorkspaceNotFoundError if an explicit workspace_id is unknown or expired.
        """
        self.reap_expired()
        now = self._clock()
        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else None
        if cleaned_id:
            ws = self._workspaces.get(cleaned_id)
            if ws is None:
                raise WorkspaceNotFoundError(
                    f"Unknown or expired workspace_id '{cleaned_id}'. "
                    "Omit workspace_id to start a fresh workspace."
                )
            ws.last_used = now
            if mcp_session_id:
                self._mcp_session_map[mcp_session_id] = ws.workspace_id
            return ws

        # workspace_id omitted: check real mcp-session-id fallback first
        if mcp_session_id:
            mapped_id = self._mcp_session_map.get(mcp_session_id)
            if mapped_id:
                ws = self._workspaces.get(mapped_id)
                if ws is not None:
                    ws.last_used = now
                    return ws
                self._mcp_session_map.pop(mcp_session_id, None)
            return self._mint_workspace(mcp_session_id=mcp_session_id)

        # No workspace_id and no mcp_session_id: reuse pinned default if present (test compatibility)
        if self._default_workspace_id and self._default_workspace_id in self._workspaces:
            ws = self._workspaces[self._default_workspace_id]
            ws.last_used = now
            return ws

        return self._mint_workspace(mcp_session_id=None)

    def find_workspace_by_pty_session(self, session_id: str) -> Workspace | None:
        """Finds the active workspace that currently owns a PTY session_id."""
        for ws in self._workspaces.values():
            if session_id in ws.shell_manager.sessions:
                return ws
        return None

    def resolve_for_stdin(
        self,
        session_id: str,
        workspace_id: str | None = None,
        *,
        mcp_session_id: str | None = None,
    ) -> Workspace:
        """Resolves the owning workspace for write_stdin, blocking cross-workspace writes."""
        self.reap_expired()
        now = self._clock()
        owner_ws = self.find_workspace_by_pty_session(session_id)
        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else None

        if cleaned_id:
            ws = self._workspaces.get(cleaned_id)
            if ws is None:
                raise WorkspaceNotFoundError(
                    f"Unknown or expired workspace_id '{cleaned_id}'. "
                    "Omit workspace_id to start a fresh workspace."
                )
            if owner_ws is not None and owner_ws.workspace_id != ws.workspace_id:
                raise CrossWorkspaceError(
                    f"Blocked: PTY session '{session_id}' does not belong to workspace '{cleaned_id}'."
                )
            ws.last_used = now
            if mcp_session_id:
                self._mcp_session_map[mcp_session_id] = ws.workspace_id
            return ws

        # workspace_id omitted: route directly to the PTY session's owning workspace
        if owner_ws is not None:
            owner_ws.last_used = now
            if mcp_session_id:
                self._mcp_session_map[mcp_session_id] = owner_ws.workspace_id
            return owner_ws

        # PTY session_id not found in any active workspace; avoid minting a zombie workspace
        if mcp_session_id:
            mapped_id = self._mcp_session_map.get(mcp_session_id)
            if mapped_id and mapped_id in self._workspaces:
                ws = self._workspaces[mapped_id]
                ws.last_used = now
                return ws
        if self._default_workspace_id and self._default_workspace_id in self._workspaces:
            ws = self._workspaces[self._default_workspace_id]
            ws.last_used = now
            return ws

        raise KeyError(f"Unknown or closed session_id '{session_id}'.")

    @property
    def workspace_ids(self) -> list[str]:
        return list(self._workspaces.keys())

    def close_all(self) -> None:
        """Closes all managed workspaces and clears session mappings."""
        for wid in list(self._workspaces.keys()):
            self._remove_workspace(wid)
        self._mcp_session_map.clear()
