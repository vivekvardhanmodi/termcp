"""Shell execution, stdin interaction, and PTY session lifecycle MCP tools."""

from __future__ import annotations

from pathlib import Path
import shlex
import time
from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from mcp_term.audit import log_audit
from mcp_term.policy import check_sudo_blocked, inspect_mode1_command, validate_mode1_command
from mcp_term.shell import ModeChangedError, ModeSwitchError
from mcp_term.tools.common import ToolContext, shell_error_response
from mcp_term.workspace import (
    CrossWorkspaceError,
    WorkspaceNotFoundError,
    validate_active_workspace_cwd,
)


def register_shell_tools(mcp: FastMCP, ctx: ToolContext) -> None:
    """Registers exec_command, write_stdin, and kill_session on the FastMCP server."""

    @mcp.tool(
        name="exec_command",
        description=(
            "Runs a bash command in a workspace's persistent PTY session on Linux. Working directory ('cd') and env vars persist. "
            "If the command is still running after yield_time_ms, returns running=true, partial output, and session_id (sess_...) "
            "without killing it—call write_stdin(session_id, workspace_id=...) to poll or interact. "
            "When project_rules or available_skills are returned in the response, follow project_rules strictly before "
            "modifying files and use load_skill(name, workspace_id=...) when a task matches a skill or when the user "
            "explicitly names any skill (even if omitted from available_skills)."
        ),
        annotations={
            "title": "Execute Terminal Command",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def exec_command(
        command: Annotated[
            str,
            Field(description="The bash command to execute inside the persistent PTY."),
        ],
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) returned by create_workspace."
            ),
        ],
        workdir: Annotated[
            str | None,
            Field(
                default=None,
                description="Optional working directory to cd into before running the command.",
            ),
        ] = None,
        yield_time_ms: Annotated[
            int,
            Field(
                default=15000,
                description="Milliseconds to wait before yielding partial output + session_id if still running. Default 15000.",
            ),
        ] = 15000,
        max_output_bytes: Annotated[
            int | None,
            Field(
                default=None,
                description="Optional per-call output cap in bytes (clamped to server max_output_bytes).",
            ),
        ] = None,
        reset: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "If True, terminates all active PTY sessions in this workspace, "
                    "spawns a fresh shell at the workspace root path, and clears context hashes."
                ),
            ),
        ] = False,
        pty: Annotated[
            bool,
            Field(
                default=True,
                description=(
                    "Run in persistent PTY (default True). Set False for stateless non-interactive "
                    "subprocess execution (stdin=/dev/null, cd/env do not persist, and processes still "
                    "running after yield_time_ms are terminated with SIGKILL instead of yielding a session_id)."
                ),
            ),
        ] = True,
        raw_pty: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "Preserve raw ANSI/CR PTY output when True; strip ANSI/CSI sequences and normalize "
                    "CRLF to LF when False (default)."
                ),
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Executes a stateful command in the persistent PTY with non-blocking yield and delta context injection."""
        start_time = time.perf_counter()
        config, current_mode, user_email = ctx.authenticate()

        try:
            with ctx.wm.use_workspace(workspace_id) as ws:
                sm = ws.shell_manager
                ch = ws.context_harness

                approved_for_call = False
                for _attempt in range(3):
                    config, _ = ctx.cm.get_config()
                    ws_config = ws.effective_config(config)
                    ws_mode = ws_config.mode
                    sb_root_check = ws.validation_sandbox_root(config)

                    # Standalone reset
                    if reset and not command.strip():
                        cwd_ok, cwd_err = validate_active_workspace_cwd(
                            sm.initial_cwd or sm.cwd,
                            ws.root_path,
                            ws_config,
                            sandbox_root=sb_root_check,
                            configured_sandbox_dir=config.sandbox.workspace_dir,
                        )
                        if not cwd_ok:
                            return shell_error_response(
                                start_time=start_time,
                                command="<reset>",
                                mode=ws_mode,
                                allowed=False,
                                workspace_id=ws.workspace_id,
                                session_id=sm.session_id,
                                cwd=sm.cwd,
                                error=cwd_err,
                                user=user_email,
                                tool="exec_command",
                            )
                        try:
                            res = await sm.exec_command("", reset=True, expected_mode=ws_mode)
                        except ModeChangedError:
                            continue
                        except RuntimeError as exc:
                            return shell_error_response(
                                start_time=start_time,
                                command="<reset>",
                                mode=ws_mode,
                                allowed=True,
                                workspace_id=ws.workspace_id,
                                session_id=sm.session_id,
                                cwd=sm.cwd,
                                error=str(exc),
                                user=user_email,
                                tool="exec_command",
                            )
                        ch.reset()
                        delta = ch.get_delta_context(
                            cwd=res.cwd,
                            mode=ws_mode,
                            sandbox_workspace_dir=ws_config.sandbox.workspace_dir,
                            force=True,
                        )
                        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                        log_audit(
                            command="<reset>",
                            mode=ws_mode,
                            allowed=True,
                            session_id=res.session_id,
                            workspace_id=ws.workspace_id,
                            duration_ms=duration_ms,
                            output="",
                            exit_code=0,
                            cwd=res.cwd,
                            timed_out=False,
                            session_reset=True,
                            error=None,
                            user=user_email,
                            tool="exec_command",
                        )
                        payload: dict[str, Any] = {
                            "mode": ws_mode,
                            "allowed": True,
                            "workspace_id": ws.workspace_id,
                            "session_id": res.session_id,
                            "running": False,
                            "exit_code": 0,
                            "cwd": res.cwd,
                            "output": "",
                            "total_bytes": res.total_bytes,
                            "shown_bytes": res.shown_bytes,
                            "total_lines": res.total_lines,
                            "truncated": res.truncated,
                            "spillover_id": res.spillover_id,
                            "spillover_truncated": res.spillover_truncated,
                            "timed_out": False,
                            "session_reset": True,
                            "error": None,
                        }
                        payload.update(delta)
                        return payload

                    target_state = sm.target_state_for(ws_config)
                    will_respawn = (
                        reset
                        or (sm.spawned_state is not None and sm.spawned_state != target_state)
                        or (
                            pty
                            and (
                                sm.primary_session is None
                                or sm.primary_session.proc.poll() is not None
                            )
                        )
                    )
                    base_cwd = (sm.initial_cwd or str(Path.home())) if will_respawn else sm.cwd

                    cwd_ok, cwd_err = validate_active_workspace_cwd(
                        base_cwd,
                        ws.root_path,
                        ws_config,
                        sandbox_root=sb_root_check,
                        configured_sandbox_dir=config.sandbox.workspace_dir,
                    )
                    if not cwd_ok:
                        return shell_error_response(
                            start_time=start_time,
                            command=command,
                            mode=ws_mode,
                            allowed=False,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=cwd_err,
                            user=user_email,
                            tool="exec_command",
                        )

                    # Mode 1 (Allowlist) validation — use post-reset/respawn cwd
                    if ws_mode == "allowlist":
                        validation_cwd = base_cwd
                        if workdir and workdir.strip():
                            cd_cmd = f"cd -- {shlex.quote(workdir.strip())}"
                            cd_ok, cd_err = validate_mode1_command(cd_cmd, ws_config, cwd=base_cwd)
                            if not cd_ok:
                                return shell_error_response(
                                    start_time=start_time,
                                    command=f"[workdir={workdir}] {command}",
                                    mode=ws_mode,
                                    allowed=False,
                                    workspace_id=ws.workspace_id,
                                    session_id=sm.session_id,
                                    cwd=sm.cwd,
                                    error=cd_err,
                                    user=user_email,
                                    tool="exec_command",
                                )
                            wd_path = Path(workdir.strip()).expanduser()
                            if not wd_path.is_absolute():
                                wd_path = Path(base_cwd) / wd_path
                            validation_cwd = str(wd_path.resolve())

                        inspection = inspect_mode1_command(
                            command, ws_config, cwd=validation_cwd
                        )
                        if not inspection.allowed and (not approved_for_call or not inspection.promptable):
                            can_prompt = (
                                inspection.promptable
                                and ws_config.allowlist.prompt_on_deny
                                and ctx.approval_manager is not None
                                and ctx.approval_manager.is_ui_active()
                            )
                            if can_prompt and ctx.approval_manager is not None:
                                timeout_s = ws_config.allowlist.approval_timeout_seconds
                                decision, timed_out = await ctx.approval_manager.request_approval(
                                    workspace_id=ws.workspace_id,
                                    cwd=validation_cwd,
                                    command=command,
                                    reason=inspection.error or "Blocked by allowlist policy",
                                    missing_commands=inspection.missing_commands,
                                    timeout_seconds=timeout_s,
                                    user=user_email,
                                    notify=ws_config.allowlist.desktop_notifications,
                                )
                                if decision in ("allow_once", "allow_workspace", "always_allow"):
                                    approved_for_call = True
                                else:
                                    deny_err = (
                                        f"Allowlist approval timed out after {timeout_s}s: {inspection.error}"
                                        if timed_out
                                        else f"Denied by user in Control Plane UI: {inspection.error}"
                                    )
                                    return shell_error_response(
                                        start_time=start_time,
                                        command=command,
                                        mode=ws_mode,
                                        allowed=False,
                                        workspace_id=ws.workspace_id,
                                        session_id=sm.session_id,
                                        cwd=sm.cwd,
                                        error=deny_err,
                                        user=user_email,
                                        tool="exec_command",
                                    )
                            else:
                                return shell_error_response(
                                    start_time=start_time,
                                    command=command,
                                    mode=ws_mode,
                                    allowed=False,
                                    workspace_id=ws.workspace_id,
                                    session_id=sm.session_id,
                                    cwd=sm.cwd,
                                    error=inspection.error,
                                    user=user_email,
                                    tool="exec_command",
                                )

                    # AST-based block_sudo check for sandbox and unrestricted modes
                    block_sudo = (
                        (ws_mode == "sandbox" and ws_config.sandbox.block_sudo)
                        or (ws_mode == "unrestricted" and ws_config.unrestricted.block_sudo)
                    )
                    if block_sudo:
                        is_blocked, reason = check_sudo_blocked(command)
                        if is_blocked:
                            return shell_error_response(
                                start_time=start_time,
                                command=command,
                                mode=ws_mode,
                                allowed=False,
                                workspace_id=ws.workspace_id,
                                session_id=sm.session_id,
                                cwd=sm.cwd,
                                error=reason,
                                user=user_email,
                                tool="exec_command",
                            )

                    # Execute command (verifies expected_mode == ws_mode under sm.lock)
                    try:
                        res = await sm.exec_command(
                            command,
                            workdir=workdir,
                            yield_time_ms=yield_time_ms,
                            max_output_bytes=max_output_bytes,
                            reset=reset,
                            raw_pty=raw_pty,
                            pty=pty,
                            expected_mode=ws_mode,
                        )
                        break
                    except ModeChangedError:
                        approved_for_call = False
                        continue
                    except RuntimeError as exc:
                        return shell_error_response(
                            start_time=start_time,
                            command=command,
                            mode=ws_mode,
                            allowed=True,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=str(exc),
                            user=user_email,
                            tool="exec_command",
                        )
                else:
                    return shell_error_response(
                        start_time=start_time,
                        command=command,
                        mode=ws_mode,
                        allowed=False,
                        workspace_id=ws.workspace_id,
                        session_id=sm.session_id,
                        cwd=sm.cwd,
                        error="Security mode changed concurrently during command validation; retry.",
                        user=user_email,
                        tool="exec_command",
                    )

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=command,
                    mode=ws_mode,
                    allowed=True,
                    session_id=res.session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=res.output,
                    exit_code=res.exit_code,
                    cwd=res.cwd,
                    timed_out=res.timed_out,
                    session_reset=res.session_reset,
                    error=None,
                    user=user_email,
                    tool="exec_command",
                    total_bytes=res.total_bytes,
                    truncated=res.truncated,
                    spillover_id=res.spillover_id,
                    running=res.running,
                )

                if res.session_reset:
                    ch.reset()
                delta = ch.get_delta_context(
                    cwd=res.cwd,
                    mode=ws_mode,
                    sandbox_workspace_dir=ws_config.sandbox.workspace_dir,
                    force=res.session_reset,
                )

                response: dict[str, Any] = {
                    "mode": ws_mode,
                    "allowed": True,
                    "workspace_id": ws.workspace_id,
                    "session_id": res.session_id,
                    "running": res.running,
                    "exit_code": res.exit_code,
                    "cwd": res.cwd,
                    "output": res.output,
                    "total_bytes": res.total_bytes,
                    "shown_bytes": res.shown_bytes,
                    "total_lines": res.total_lines,
                    "truncated": res.truncated,
                    "spillover_id": res.spillover_id,
                    "spillover_truncated": res.spillover_truncated,
                    "timed_out": res.timed_out,
                    "session_reset": res.session_reset,
                    "error": None,
                }
                response.update(delta)
                return response
        except WorkspaceNotFoundError as exc:
            return shell_error_response(
                start_time=start_time,
                command=command,
                mode=current_mode,
                allowed=False,
                workspace_id=None,
                session_id=None,
                cwd=None,
                error=str(exc),
                user=user_email,
                audit_session_id="",
                tool="exec_command",
            )

    @mcp.tool(
        name="write_stdin",
        description=(
            "Polls remaining output from or sends stdin characters to a live yielded PTY session returned by exec_command. "
            "Pass chars='' to poll a running build/test, or pass input like 'y\\n' or '\\x03' (Ctrl+C) to interact/interrupt."
        ),
        annotations={
            "title": "Write Stdin / Poll Session",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def write_stdin(
        session_id: Annotated[
            str,
            Field(
                description="The PTY session_id (sess_...) returned by a yielded exec_command call (not workspace_id)."
            ),
        ],
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) owning this PTY session."
            ),
        ],
        chars: Annotated[
            str,
            Field(
                default="",
                description="Characters to write to the PTY stdin. Leave empty ('') to poll for more output.",
            ),
        ] = "",
        yield_time_ms: Annotated[
            int,
            Field(
                default=15000,
                description="Milliseconds to wait for completion or additional output. Default 15000.",
            ),
        ] = 15000,
        max_output_bytes: Annotated[
            int | None,
            Field(
                default=None,
                description="Optional per-call output cap in bytes (clamped to server max_output_bytes).",
            ),
        ] = None,
        raw_pty: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "Preserve raw ANSI/CR PTY output when True; strip ANSI/CSI sequences and normalize "
                    "CRLF to LF when False (default)."
                ),
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Sends stdin or polls output on an active PTY session."""
        start_time = time.perf_counter()
        config, current_mode, user_email = ctx.authenticate()

        try:
            with ctx.wm.use_workspace_for_stdin(session_id, workspace_id) as ws:
                sm = ws.shell_manager
                ch = ws.context_harness

                for _attempt in range(3):
                    config, _ = ctx.cm.get_config()
                    ws_config = ws.effective_config(config)
                    ws_mode = ws_config.mode

                    # In Mode 1 (allowlist), only polling (chars='') or Ctrl+C (chars='\x03') is permitted
                    if ws_mode == "allowlist" and chars not in ("", "\x03"):
                        reason = (
                            "Blocked: in allowlist mode, write_stdin only permits polling (chars='') "
                            "or interrupt (chars='\\x03')."
                        )
                        return shell_error_response(
                            start_time=start_time,
                            command=f"<write_stdin:{session_id}> {chars!r}",
                            mode=ws_mode,
                            allowed=False,
                            workspace_id=ws.workspace_id,
                            session_id=session_id,
                            cwd=sm.cwd,
                            error=reason,
                            user=user_email,
                            tool="write_stdin",
                        )

                    try:
                        res = await sm.write_stdin(
                            session_id,
                            chars=chars,
                            yield_time_ms=yield_time_ms,
                            max_output_bytes=max_output_bytes,
                            raw_pty=raw_pty,
                            expected_mode=ws_mode,
                        )
                        break
                    except ModeChangedError:
                        continue
                    except ModeSwitchError as exc:
                        ch.reset()
                        return shell_error_response(
                            start_time=start_time,
                            command=f"<write_stdin:{session_id}> {chars!r}",
                            mode=ws_mode,
                            allowed=True,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=str(exc),
                            user=user_email,
                            session_reset=True,
                            tool="write_stdin",
                        )
                    except KeyError as exc:
                        err_msg = exc.args[0] if exc.args else str(exc)
                        return shell_error_response(
                            start_time=start_time,
                            command=f"<write_stdin:{session_id}> {chars!r}",
                            mode=ws_mode,
                            allowed=True,
                            workspace_id=ws.workspace_id,
                            session_id=session_id,
                            cwd=sm.cwd,
                            error=err_msg,
                            user=user_email,
                            tool="write_stdin",
                        )
                    except (RuntimeError, ValueError) as exc:
                        is_blocked = isinstance(exc, ValueError)
                        return shell_error_response(
                            start_time=start_time,
                            command=f"<write_stdin:{session_id}> {chars!r}",
                            mode=ws_mode,
                            allowed=not is_blocked,
                            workspace_id=ws.workspace_id,
                            session_id=session_id,
                            cwd=sm.cwd,
                            error=str(exc),
                            user=user_email,
                            tool="write_stdin",
                        )
                else:
                    return shell_error_response(
                        start_time=start_time,
                        command=f"<write_stdin:{session_id}> {chars!r}",
                        mode=ws_mode,
                        allowed=False,
                        workspace_id=ws.workspace_id,
                        session_id=session_id,
                        cwd=sm.cwd,
                        error="Security mode changed concurrently during write_stdin; retry.",
                        user=user_email,
                        tool="write_stdin",
                    )

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=f"<write_stdin:{session_id}> {chars!r}",
                    mode=ws_mode,
                    allowed=True,
                    session_id=res.session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=res.output,
                    exit_code=res.exit_code,
                    cwd=res.cwd,
                    timed_out=res.timed_out,
                    session_reset=res.session_reset,
                    error=None,
                    user=user_email,
                    tool="write_stdin",
                    total_bytes=res.total_bytes,
                    truncated=res.truncated,
                    spillover_id=res.spillover_id,
                    running=res.running,
                )

                delta = ch.get_delta_context(
                    cwd=res.cwd,
                    mode=ws_mode,
                    sandbox_workspace_dir=ws_config.sandbox.workspace_dir,
                    force=res.session_reset,
                )

                response: dict[str, Any] = {
                    "mode": ws_mode,
                    "allowed": True,
                    "workspace_id": ws.workspace_id,
                    "session_id": res.session_id,
                    "running": res.running,
                    "exit_code": res.exit_code,
                    "cwd": res.cwd,
                    "output": res.output,
                    "total_bytes": res.total_bytes,
                    "shown_bytes": res.shown_bytes,
                    "total_lines": res.total_lines,
                    "truncated": res.truncated,
                    "spillover_id": res.spillover_id,
                    "spillover_truncated": res.spillover_truncated,
                    "timed_out": res.timed_out,
                    "session_reset": res.session_reset,
                    "error": None,
                }
                response.update(delta)
                return response
        except WorkspaceNotFoundError as exc:
            return shell_error_response(
                start_time=start_time,
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=False,
                workspace_id=None,
                session_id=session_id,
                cwd=None,
                error=str(exc),
                user=user_email,
                tool="write_stdin",
            )
        except CrossWorkspaceError as exc:
            return shell_error_response(
                start_time=start_time,
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=False,
                workspace_id=workspace_id.strip(),
                session_id=session_id,
                cwd=None,
                error=str(exc),
                user=user_email,
                tool="write_stdin",
            )

    @mcp.tool(
        name="kill_session",
        description=(
            "Surgically terminates a single PTY session's process group (SIGINT, SIGTERM, or SIGKILL) "
            "without disturbing other running sessions in the workspace. If the primary session is killed, "
            "respawns a fresh primary shell at the workspace cwd."
        ),
        annotations={
            "title": "Kill PTY Session",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def kill_session(
        session_id: Annotated[
            str,
            Field(description="The PTY session_id (sess_...) to terminate."),
        ],
        workspace_id: Annotated[
            str,
            Field(description="Required workspace_id (ws_<8hex>) owning this PTY session."),
        ],
        signal: Annotated[
            str,
            Field(
                default="SIGKILL",
                description="Signal to send: 'SIGKILL' (default), 'SIGTERM', or 'SIGINT'.",
            ),
        ] = "SIGKILL",
    ) -> dict[str, Any]:
        """Surgically kills a single PTY session inside a workspace."""
        start_time = time.perf_counter()
        _config, current_mode, user_email = ctx.authenticate()
        audit_cmd = f"<kill_session:{session_id} signal={signal}>"

        def _kill_err(
            *,
            mode: str = current_mode,
            allowed: bool,
            err_ws_id: str | None,
            cwd: str | None,
            error: str,
        ) -> dict[str, Any]:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=audit_cmd,
                mode=mode,
                allowed=allowed,
                session_id=session_id,
                workspace_id=err_ws_id,
                duration_ms=duration_ms,
                output="",
                exit_code=None if not allowed else 1,
                cwd=cwd or "",
                error=error,
                user=user_email,
                tool="kill_session",
            )
            return {
                "mode": mode,
                "allowed": allowed,
                "killed": False,
                "workspace_id": err_ws_id,
                "killed_session_id": None,
                "signal": signal,
                "was_primary": False,
                "respawned_session_id": None,
                "cwd": cwd,
                "error": error,
            }

        try:
            with ctx.wm.use_workspace_for_stdin(session_id, workspace_id) as ws:
                ws_mode = ws.effective_config(_config).mode
                sm = ws.shell_manager
                try:
                    res = await sm.kill_session(session_id, sig=signal)
                except ValueError as exc:
                    return _kill_err(
                        mode=ws_mode,
                        allowed=False,
                        err_ws_id=ws.workspace_id,
                        cwd=sm.cwd,
                        error=str(exc),
                    )
                except KeyError as exc:
                    err_msg = exc.args[0] if exc.args else str(exc)
                    return _kill_err(
                        mode=ws_mode,
                        allowed=True,
                        err_ws_id=ws.workspace_id,
                        cwd=sm.cwd,
                        error=err_msg,
                    )
                except RuntimeError as exc:
                    return _kill_err(
                        mode=ws_mode,
                        allowed=True,
                        err_ws_id=ws.workspace_id,
                        cwd=sm.cwd,
                        error=str(exc),
                    )

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=f"<kill_session:{session_id} signal={res['signal']}>",
                    mode=ws_mode,
                    allowed=True,
                    session_id=session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=f"killed={session_id} respawned={res['respawned_session_id']}",
                    exit_code=0,
                    cwd=res["cwd"],
                    session_reset=bool(res["was_primary"]),
                    error=None,
                    user=user_email,
                    tool="kill_session",
                )
                return {
                    "mode": ws_mode,
                    "allowed": True,
                    "killed": True,
                    "workspace_id": ws.workspace_id,
                    **res,
                    "error": None,
                }
        except WorkspaceNotFoundError as exc:
            return _kill_err(allowed=False, err_ws_id=None, cwd=None, error=str(exc))
        except CrossWorkspaceError as exc:
            return _kill_err(
                allowed=False,
                err_ws_id=workspace_id.strip() or None,
                cwd=None,
                error=str(exc),
            )
