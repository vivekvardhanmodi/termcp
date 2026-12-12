"""Patching and lazy skill-loading MCP tools (apply_patch, load_skill)."""

from __future__ import annotations

import asyncio
import time
from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from mcp_term.audit import log_audit
from mcp_term.patch import PatchError, apply_patch as _apply_patch
from mcp_term.tools.common import ToolContext
from mcp_term.workspace import WorkspaceNotFoundError, validate_active_workspace_cwd


def register_patch_context_tools(mcp: FastMCP, ctx: ToolContext) -> None:
    """Registers apply_patch and load_skill on the FastMCP server."""

    @mcp.tool(
        name="apply_patch",
        description=(
            "Atomically applies a unified patch to add, update, move, or delete files within writable roots. "
            "Use this for all multi-line file edits instead of bash heredocs or sed. "
            "Format:\n"
            "*** Begin Patch\n"
            "*** Update File: path/to/file\n"
            "*** Move to: path/to/new_location  (optional)\n"
            "@@ optional header\n"
            " context line\n"
            "-old line\n"
            "+new line\n"
            "*** End of File  (optional)\n"
            "*** Add File: path/to/new_file\n"
            "+line 1\n"
            "*** Delete File: path/to/old_file\n"
            "*** End Patch\n"
            "Fails cleanly with zero files modified if any context line mismatches or any path violates security mode rules."
        ),
        annotations={
            "title": "Apply Unified Patch",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def apply_patch(
        patch: Annotated[
            str,
            Field(
                description="Unified patch string wrapped in '*** Begin Patch' and '*** End Patch'."
            ),
        ],
        workspace_id: Annotated[
            str,
            Field(
                description=(
                    "Required workspace_id (ws_<8hex>) returned by create_workspace; "
                    "relative patch paths resolve against this workspace's cwd."
                )
            ),
        ],
    ) -> dict[str, Any]:
        """Atomically applies a Codex-style unified patch respecting active security mode and path boundaries."""
        start_time = time.perf_counter()
        config, current_mode, user_email = ctx.authenticate()

        def _patch_err(
            *,
            mode: str = current_mode,
            allowed: bool,
            err_ws_id: str | None,
            session_id: str,
            cwd: str | None,
            exit_code: int | None,
            error: str | None,
        ) -> dict[str, Any]:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command="<apply_patch>",
                mode=mode,
                allowed=allowed,
                session_id=session_id,
                workspace_id=err_ws_id,
                duration_ms=duration_ms,
                output="",
                exit_code=exit_code,
                cwd=cwd or "",
                timed_out=False,
                session_reset=False,
                error=error,
                user=user_email,
                tool="apply_patch",
            )
            return {
                "mode": mode,
                "allowed": allowed,
                "applied": False,
                "workspace_id": err_ws_id,
                "cwd": cwd,
                "added": [],
                "updated": [],
                "deleted": [],
                "moved": [],
                "error": error,
            }

        try:
            with ctx.wm.use_workspace(workspace_id) as ws:
                ws_config = ws.effective_config(config)
                ws_mode = ws_config.mode
                sm = ws.shell_manager
                async with sm.lock:
                    patch_cwd = sm.cwd
                    patch_session_id = sm.session_id

                cwd_ok, cwd_err = validate_active_workspace_cwd(
                    patch_cwd,
                    ws.root_path,
                    ws_config,
                    sandbox_root=ws.validation_sandbox_root(config),
                    configured_sandbox_dir=config.sandbox.workspace_dir,
                )
                if not cwd_ok:
                    return _patch_err(
                        mode=ws_mode,
                        allowed=False,
                        err_ws_id=ws.workspace_id,
                        session_id=patch_session_id,
                        cwd=patch_cwd,
                        exit_code=None,
                        error=cwd_err,
                    )

                loop = asyncio.get_running_loop()
                try:
                    result = await loop.run_in_executor(
                        None,
                        lambda: _apply_patch(patch, cwd=patch_cwd, config=ws_config),
                    )
                except (PatchError, OSError) as exc:
                    err_msg = str(exc)
                    blocked = err_msg.startswith("Blocked:")
                    return _patch_err(
                        mode=ws_mode,
                        allowed=not blocked,
                        err_ws_id=ws.workspace_id,
                        session_id=patch_session_id,
                        cwd=patch_cwd,
                        exit_code=None if blocked else 1,
                        error=err_msg,
                    )

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                summary_str = (
                    f"added={result['added']} updated={result['updated']} "
                    f"deleted={result['deleted']} moved={result['moved']}"
                )
                log_audit(
                    command="<apply_patch>",
                    mode=ws_mode,
                    allowed=True,
                    session_id=patch_session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=summary_str,
                    exit_code=0,
                    cwd=patch_cwd,
                    timed_out=False,
                    session_reset=False,
                    error=None,
                    user=user_email,
                    tool="apply_patch",
                )

                return {
                    "mode": ws_mode,
                    "allowed": True,
                    "applied": True,
                    "workspace_id": ws.workspace_id,
                    "cwd": patch_cwd,
                    "added": result["added"],
                    "updated": result["updated"],
                    "deleted": result["deleted"],
                    "moved": result["moved"],
                    "error": None,
                }
        except WorkspaceNotFoundError as exc:
            return _patch_err(
                allowed=False,
                err_ws_id=None,
                session_id="",
                cwd=None,
                exit_code=None,
                error=str(exc),
            )

    @mcp.tool(
        name="load_skill",
        description=(
            "Loads full instructions for any named skill, including user-only (disable-model-invocation) or "
            "disabled-plugin skills omitted from available_skills when explicitly requested by the user. "
            "Deduplicated per workspace by (skill_name, sha256): repeat calls for an unchanged skill return a compact "
            "'already_loaded' note unless force=True is passed."
        ),
        annotations={
            "title": "Load Skill Instructions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def load_skill(
        name: Annotated[
            str,
            Field(
                description=(
                    "Exact skill name (from available_skills, or explicitly requested by the user "
                    "for disable-model-invocation / disabled-plugin skills)."
                )
            ),
        ],
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) returned by create_workspace."
            ),
        ],
        force: Annotated[
            bool,
            Field(
                default=False,
                description="If True, forces returning the full SKILL.md body even if already loaded in this workspace.",
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Lazily loads a skill's full SKILL.md body with SHA-256 workspace deduplication."""
        start_time = time.perf_counter()
        config, current_mode, user_email = ctx.authenticate()

        try:
            with ctx.wm.use_workspace(workspace_id) as ws:
                ws_config = ws.effective_config(config)
                ws_mode = ws_config.mode
                sm = ws.shell_manager
                ch = ws.context_harness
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
                        command=f"<load_skill:{name} force={force}>",
                        mode=ws_mode,
                        allowed=False,
                        session_id=snap_session_id,
                        workspace_id=ws.workspace_id,
                        duration_ms=duration_ms,
                        output="error",
                        exit_code=1,
                        cwd=snap_cwd,
                        timed_out=False,
                        session_reset=False,
                        error=cwd_err,
                        user=user_email,
                        tool="load_skill",
                    )
                    return {
                        "status": "error",
                        "name": name,
                        "workspace_id": ws.workspace_id,
                        "error": cwd_err,
                    }

                result = ch.load_skill(
                    name,
                    cwd=snap_cwd,
                    mode=ws_mode,
                    sandbox_workspace_dir=ws_config.sandbox.workspace_dir,
                    force=force,
                )
                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=f"<load_skill:{name} force={force}>",
                    mode=ws_mode,
                    allowed=True,
                    session_id=snap_session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=result.get("status", ""),
                    exit_code=0 if result.get("status") in ("loaded", "already_loaded") else 1,
                    cwd=snap_cwd,
                    timed_out=False,
                    session_reset=False,
                    error=result.get("error"),
                    user=user_email,
                    tool="load_skill",
                )
                return {**result, "workspace_id": ws.workspace_id}
        except WorkspaceNotFoundError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<load_skill:{name} force={force}>",
                mode=current_mode,
                allowed=False,
                session_id="",
                workspace_id=None,
                duration_ms=duration_ms,
                output="error",
                exit_code=1,
                cwd="",
                timed_out=False,
                session_reset=False,
                error=str(exc),
                user=user_email,
                tool="load_skill",
            )
            return {
                "status": "error",
                "name": name,
                "workspace_id": None,
                "error": str(exc),
            }
