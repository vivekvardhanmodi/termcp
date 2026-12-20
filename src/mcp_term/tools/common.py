"""Shared tool context, auth verification, and error/audit helpers for MCP tool modules."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
import time
from typing import Any, Callable

from fastmcp.server.dependencies import get_access_token

from mcp_term.approvals import ApprovalManager
from mcp_term.audit import log_audit
from mcp_term.auth import parse_allowed_emails
from mcp_term.config import Config, ConfigManager
from mcp_term.fs import FsError
from mcp_term.media import EphemeralMediaStore
from mcp_term.workspace import (
    WorkspaceManager,
    WorkspaceNotFoundError,
    validate_active_workspace_cwd,
)


@dataclass(frozen=True)
class ToolContext:
    """Shared runtime dependencies injected into MCP tool registrars."""

    cm: ConfigManager
    wm: WorkspaceManager
    configured_allowed_emails: set[str]
    auth_required: bool
    media_store: EphemeralMediaStore | None = None
    public_base_url: str | None = None
    approval_manager: ApprovalManager | None = None

    def authenticate(self) -> tuple[Config, str, str | None]:
        """Reads current config and verifies the caller's OAuth token when required."""
        config, _ = self.cm.get_config()
        user_email = verify_request_token(
            config,
            self.configured_allowed_emails,
            auth_required=self.auth_required,
        )
        return config, config.mode, user_email


def verify_request_token(
    config: Config,
    configured_allowed_emails: set[str],
    *,
    auth_required: bool = False,
) -> str | None:
    """Belt-and-suspenders fail-closed email/verification check inside every MCP tool invocation."""
    expected_emails = configured_allowed_emails | parse_allowed_emails(
        config.allowed_emails
    )
    try:
        token = get_access_token()
    except RuntimeError:
        if auth_required:
            raise PermissionError("Access denied: missing OAuth request context")
        return None

    if token is None:
        if auth_required:
            raise PermissionError("Access denied: missing OAuth access token")
        return None

    claims = token.claims or {}
    token_email = claims.get("email")
    verified = claims.get("email_verified")
    if auth_required and not expected_emails:
        raise PermissionError("Access denied: no allowed_emails configured")
    if expected_emails:
        if verified not in (True, "true"):
            raise PermissionError(
                f"Access denied: email '{token_email}' is not verified by Google"
            )
        if not token_email or token_email.strip().lower() not in expected_emails:
            raise PermissionError(
                f"Access denied: email '{token_email}' is not in allowed emails"
            )
    return token_email


def shell_error_response(
    *,
    start_time: float,
    command: str,
    mode: str,
    allowed: bool,
    workspace_id: str | None,
    session_id: str | None,
    cwd: str | None,
    error: str | None,
    user: str | None,
    session_reset: bool = False,
    audit_session_id: str | None = None,
    tool: str | None = None,
) -> dict[str, Any]:
    """Logs a failed shell/stdin audit event and builds the standard shell error payload."""
    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
    log_audit(
        command=command,
        mode=mode,
        allowed=allowed,
        session_id=audit_session_id if audit_session_id is not None else (session_id or ""),
        workspace_id=workspace_id,
        duration_ms=duration_ms,
        output="",
        exit_code=None,
        cwd=cwd or "",
        timed_out=False,
        session_reset=session_reset,
        error=error,
        user=user,
        tool=tool,
    )
    return {
        "mode": mode,
        "allowed": allowed,
        "workspace_id": workspace_id,
        "session_id": session_id,
        "running": False,
        "exit_code": None,
        "cwd": cwd,
        "output": "",
        "total_bytes": 0,
        "shown_bytes": 0,
        "total_lines": 0,
        "truncated": False,
        "spillover_id": None,
        "spillover_truncated": False,
        "timed_out": False,
        "session_reset": session_reset,
        "error": error,
    }


@dataclass(frozen=True)
class WorkspaceFsSession:
    """Validated workspace snapshot held open for the duration of an fs tool call."""

    ws: Any
    ws_config: Config
    effective_mode: str
    snap_cwd: str
    snap_session_id: str
    user_email: str | None
    start_time: float


@dataclass(frozen=True)
class WorkspaceFsFailure:
    """Workspace lookup or active-cwd validation failure, already audited."""

    mode: str
    workspace_id: str | None
    cwd: str | None
    error: str
    start_time: float
    user_email: str | None


@asynccontextmanager
async def open_validated_workspace_fs(
    ctx: ToolContext,
    *,
    tool_name: str,
    audit_command: str,
    workspace_id: str,
    spillover_id: str | None = None,
) -> AsyncIterator[WorkspaceFsSession | WorkspaceFsFailure]:
    """Authenticates, locks/snapshots workspace cwd, validates active cwd, and audits setup failures."""
    start_time = time.perf_counter()
    config, current_mode, user_email = ctx.authenticate()

    try:
        with ctx.wm.use_workspace(workspace_id) as ws:
            ws_config = ws.effective_config(config)
            effective_mode = ws_config.mode
            sm = ws.shell_manager
            async with sm.lock:
                snap_cwd = sm.cwd
                snap_session_id = sm.session_id

            cwd_ok, cwd_err = validate_active_workspace_cwd(
                snap_cwd,
                ws.root_path,
                ws_config,
                sandbox_root=ws.validation_sandbox_root(config),
                configured_sandbox_dir=config.sandbox.workspace_dir,
            )
            if not cwd_ok:
                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=audit_command,
                    mode=effective_mode,
                    allowed=False,
                    session_id=snap_session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output="",
                    exit_code=None,
                    cwd=snap_cwd,
                    error=cwd_err,
                    user=user_email,
                    tool=tool_name,
                    spillover_id=spillover_id,
                )
                yield WorkspaceFsFailure(
                    mode=effective_mode,
                    workspace_id=ws.workspace_id,
                    cwd=snap_cwd,
                    error=cwd_err or "Invalid workspace cwd.",
                    start_time=start_time,
                    user_email=user_email,
                )
                return

            yield WorkspaceFsSession(
                ws=ws,
                ws_config=ws_config,
                effective_mode=effective_mode,
                snap_cwd=snap_cwd,
                snap_session_id=snap_session_id,
                user_email=user_email,
                start_time=start_time,
            )
    except WorkspaceNotFoundError as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_audit(
            command=audit_command,
            mode=current_mode,
            allowed=False,
            session_id="",
            workspace_id=None,
            duration_ms=duration_ms,
            output="",
            exit_code=None,
            cwd="",
            error=str(exc),
            user=user_email,
            tool=tool_name,
            spillover_id=spillover_id,
        )
        yield WorkspaceFsFailure(
            mode=current_mode,
            workspace_id=None,
            cwd=None,
            error=str(exc),
            start_time=start_time,
            user_email=user_email,
        )


async def run_workspace_fs_tool(
    ctx: ToolContext,
    *,
    tool_name: str,
    audit_command: str,
    workspace_id: str,
    error_defaults: dict[str, Any],
    op: Callable[[Any, str, Config], dict[str, Any]],
    audit_fields: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    spillover_id: str | None = None,
) -> dict[str, Any]:
    """Executes a synchronous fs helper in a threadpool with snapshotted cwd and audit logging."""
    async with open_validated_workspace_fs(
        ctx,
        tool_name=tool_name,
        audit_command=audit_command,
        workspace_id=workspace_id,
        spillover_id=spillover_id,
    ) as state:
        if isinstance(state, WorkspaceFsFailure):
            return {
                "mode": state.mode,
                "allowed": False,
                "workspace_id": state.workspace_id,
                "cwd": state.cwd,
                **error_defaults,
                "error": state.error,
            }

        loop = asyncio.get_running_loop()
        try:
            result = await loop.run_in_executor(
                None,
                lambda: op(state.ws, state.snap_cwd, state.ws_config),
            )
        except (FsError, OSError) as exc:
            err_msg = str(exc)
            blocked = err_msg.startswith("Blocked:")
            duration_ms = round((time.perf_counter() - state.start_time) * 1000, 2)
            log_audit(
                command=audit_command,
                mode=state.effective_mode,
                allowed=not blocked,
                session_id=state.snap_session_id,
                workspace_id=state.ws.workspace_id,
                duration_ms=duration_ms,
                output="",
                exit_code=None if blocked else 1,
                cwd=state.snap_cwd,
                error=err_msg,
                user=state.user_email,
                tool=tool_name,
                spillover_id=spillover_id,
            )
            return {
                "mode": state.effective_mode,
                "allowed": not blocked,
                "workspace_id": state.ws.workspace_id,
                "cwd": state.snap_cwd,
                **error_defaults,
                "error": err_msg,
            }

        duration_ms = round((time.perf_counter() - state.start_time) * 1000, 2)
        extra_audit = audit_fields(result) if audit_fields is not None else {}
        log_audit(
            command=audit_command,
            mode=state.effective_mode,
            allowed=True,
            session_id=state.snap_session_id,
            workspace_id=state.ws.workspace_id,
            duration_ms=duration_ms,
            output=extra_audit.get("output", ""),
            exit_code=0,
            cwd=state.snap_cwd,
            error=None,
            user=state.user_email,
            tool=tool_name,
            total_bytes=extra_audit.get("total_bytes"),
            truncated=bool(extra_audit.get("truncated", False)),
            spillover_id=spillover_id,
        )
        return {
            "mode": state.effective_mode,
            "allowed": True,
            "workspace_id": state.ws.workspace_id,
            "cwd": state.snap_cwd,
            **result,
            "error": None,
        }
