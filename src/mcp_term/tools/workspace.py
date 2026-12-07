"""Workspace lifecycle MCP tools (create_workspace, close_workspace)."""

from __future__ import annotations

import time
from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from mcp_term.audit import log_audit
from mcp_term.tools.common import ToolContext
from mcp_term.workspace import (
    WorkspaceCapacityError,
    WorkspaceKeyConflictError,
    resolve_workspace_path,
)


def register_workspace_tools(mcp: FastMCP, ctx: ToolContext) -> None:
    """Registers create_workspace and close_workspace on the FastMCP server."""

    @mcp.tool(
        name="create_workspace",
        description=(
            "Creates or re-attaches an isolated workspace (ws_<8hex>) anchored at an existing directory path and returns "
            "workspace_id, cwd, reattached, git_branch, project_rules, and available_skills. "
            "Must be called before using workspace-scoped tools."
        ),
        annotations={
            "title": "Create Isolated Workspace",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def create_workspace(
        path: Annotated[
            str,
            Field(
                description=(
                    "Existing absolute directory path for this workspace (e.g. '/home/user/project'). "
                    "In sandbox mode, pass '/workspace', '/workspace/<subdir>', or a path inside sandbox.workspace_dir."
                )
            ),
        ],
        key: Annotated[
            str | None,
            Field(
                default=None,
                description="Optional stable client/conversation key to reattach to an existing active workspace.",
            ),
        ] = None,
        reuse_existing: Annotated[
            bool,
            Field(
                default=False,
                description="If True, reattach to an existing active workspace matching this path (or key).",
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Creates or reattaches an isolated workspace anchored at the validated directory path."""
        start_time = time.perf_counter()
        config, current_mode, user_email = ctx.authenticate()

        resolved_mode = current_mode

        def _reject(cmd_label: str, err: str) -> dict[str, Any]:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=cmd_label,
                mode=resolved_mode,
                allowed=False,
                session_id="",
                workspace_id=None,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd="",
                timed_out=False,
                session_reset=False,
                error=err,
                user=user_email,
                tool="create_workspace",
            )
            return {
                "mode": resolved_mode,
                "allowed": False,
                "workspace_id": None,
                "cwd": None,
                "reattached": False,
                "error": err,
            }

        res = resolve_workspace_path(path, config)
        resolved_mode = res.effective_mode
        if not res.allowed or res.resolved_cwd is None:
            return _reject(f"<create_workspace:{path}>", res.error or "Invalid workspace path.")

        try:
            ws, reattached = ctx.wm.create_workspace(
                res.resolved_cwd,
                key=key,
                reuse_existing=reuse_existing,
                host_root_path=res.host_root_path,
                sandbox_root=res.sandbox_root,
                is_sandbox=res.is_sandbox,
                pinned_sandbox_rule=res.pinned_sandbox_rule,
            )
        except (WorkspaceCapacityError, WorkspaceKeyConflictError) as exc:
            return _reject(f"<create_workspace:{res.resolved_cwd}>", str(exc))

        ws_config = ws.effective_config(config)
        effective_mode = ws_config.mode
        live_cwd = ws.shell_manager.cwd if reattached else res.resolved_cwd
        delta = ws.context_harness.get_delta_context(
            cwd=live_cwd,
            mode=effective_mode,
            sandbox_workspace_dir=ws_config.sandbox.workspace_dir,
            force=not reattached,
        )
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_audit(
            command=f"<create_workspace:{live_cwd}>",
            mode=effective_mode,
            allowed=True,
            session_id=ws.shell_manager.session_id,
            workspace_id=ws.workspace_id,
            duration_ms=duration_ms,
            output="reattached" if reattached else "",
            exit_code=0,
            cwd=live_cwd,
            timed_out=False,
            session_reset=False,
            error=None,
            user=user_email,
            tool="create_workspace",
        )

        payload: dict[str, Any] = {
            "mode": effective_mode,
            "allowed": True,
            "workspace_id": ws.workspace_id,
            "cwd": live_cwd,
            "reattached": reattached,
            "error": None,
        }
        payload.update(delta)
        return payload

    @mcp.tool(
        name="close_workspace",
        description=(
            "Closes and removes an active workspace by workspace_id, terminating any active PTY sessions "
            "and cleaning up its spillover directory."
        ),
        annotations={
            "title": "Close Workspace",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def close_workspace(
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) to close and clean up."
            ),
        ],
    ) -> dict[str, Any]:
        """Closes and removes an active workspace, releasing its PTYs and spillover files."""
        start_time = time.perf_counter()
        _config, current_mode, user_email = ctx.authenticate()

        cleaned_id = workspace_id.strip() if isinstance(workspace_id, str) else ""
        ws_mode = ctx.wm.peek_workspace_mode(cleaned_id, _config) or current_mode
        closed = ctx.wm.close_workspace(cleaned_id)
        err_msg: str | None = None
        if not closed:
            err_msg = (
                "Invalid empty workspace_id."
                if not cleaned_id
                else f"Unknown or expired workspace_id '{cleaned_id}'."
            )

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_audit(
            command=f"<close_workspace:{cleaned_id}>",
            mode=ws_mode,
            allowed=True,
            session_id="",
            workspace_id=cleaned_id or None,
            duration_ms=duration_ms,
            output="closed" if closed else "not_found",
            exit_code=0 if closed else 1,
            cwd="",
            timed_out=False,
            session_reset=False,
            error=err_msg,
            user=user_email,
            tool="close_workspace",
        )
        return {
            "mode": ws_mode,
            "allowed": True,
            "workspace_id": cleaned_id or None,
            "closed": closed,
            "error": err_msg,
        }
