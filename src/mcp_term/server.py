"""FastMCP Streamable HTTP server exposing Codex-inspired stateful shell, patching, and lazy skill tools."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
from pathlib import Path
import shlex
import time
from typing import Annotated, Any, Sequence

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from pydantic import Field

from mcp_term.audit import log_audit
from mcp_term.auth import AllowlistedGoogleProvider, parse_allowed_emails, setup_log_hygiene
from mcp_term.config import Config, ConfigManager, load_secrets
from mcp_term.context import ContextHarness
from mcp_term.patch import PatchError, apply_patch as _apply_patch
from mcp_term.policy import check_sudo_blocked, validate_mode1_command
from mcp_term.shell import ModeSwitchError
from mcp_term.workspace import (
    CrossWorkspaceError,
    WorkspaceCapacityError,
    WorkspaceManager,
    WorkspaceNotFoundError,
    validate_active_workspace_cwd,
    validate_workspace_path,
)

logger = logging.getLogger("mcp_term.server")

SERVER_INSTRUCTIONS = """
mcp-term provides isolated stateful persistent terminals (bash), atomic file patching, and delta-only project context/skill loading on Linux.

Operating Contract:
1. Workspace Lifecycle (call `create_workspace` first — there is NO default workspace):
   - Start every task by calling `create_workspace(path="<absolute_dir>")` with the existing project/working directory path (or `"/workspace"` / `"/workspace/<subdir>"` in `sandbox` mode).
   - `create_workspace` returns `workspace_id` (e.g. `ws_1a2b3c4d`), `cwd`, and initial `project_rules`, `available_skills`, and `git_branch`.
   - `workspace_id` is REQUIRED on EVERY `exec_command`, `write_stdin`, `apply_patch`, and `load_skill` call. It isolates your shell `cwd`, env vars, PTYs, and loaded-skill cache from all other workspaces.
   - If a `workspace_id` is unknown or expired (idle TTL), the server rejects the call—create a new one with `create_workspace(path=...)`.
2. Context & Rules: Tool responses automatically inject `project_rules` (AGENTS.md, CLAUDE.md, GEMINI.md, `~/.gemini/GEMINI.md`, `~/.agents/rules/*.md`, `.agents/rules/*.md`) and `available_skills` (name + description catalog across `~/.agents/skills`, `~/.codex/skills`, enabled Gemini plugin skills in `~/.gemini/config/plugins/*/skills`, and repo `.agents/skills` / `.codex/skills`) when entering a directory/repo or when they change, and omit them when unchanged. Skills with `disable-model-invocation: true` and skills from disabled Gemini plugins are omitted from `available_skills`. Whenever `project_rules` are returned, follow them strictly before modifying files.
3. Lazy Skill Loading: When a task matches an entry in `available_skills` (or when the user explicitly requests a skill with `disable-model-invocation: true` or from a disabled Gemini plugin), call `load_skill(name, workspace_id=...)` to load its full SKILL.md instructions. Skills are deduplicated per workspace by SHA-256; pass `force=True` only to re-read an already-loaded skill.
4. Unified Shell Execution: Use `exec_command(command, workspace_id=...)` to run commands in a persistent PTY (`cd` and env vars persist across completed calls). If a command does not finish within `yield_time_ms` (default 15000ms), it stays alive and returns `running: true` + a PTY `session_id` (`sess_...`, distinct from `workspace_id` `ws_...`) + partial output. Use `write_stdin(session_id, workspace_id=..., chars="", yield_time_ms=15000)` to poll remaining output or send input (e.g. `\\n` or `\\x03` for Ctrl+C). Note: in `allowlist` mode, `write_stdin` only permits `chars=""` or standalone `chars="\\x03"` (no trailing chars). Use `max_output_bytes` to cap verbose logs per call.
5. Atomic File Edits: Use `apply_patch(patch, workspace_id=...)` with unified patch format (`*** Begin Patch` / `*** Update File:` / `*** Move to:` / `*** Add File:` / `*** Delete File:` / `*** End of File` / `*** End Patch`) for multi-line file edits instead of fragile bash heredocs or sed. Keep using `exec_command` (`rg`, `nl -ba`, `sed -n`, `git`) for reading and searching files.
6. Workspace Reset: Pass `reset=True` (along with `workspace_id`) to `exec_command` to terminate active PTY sessions in that workspace, reset shell `cwd` back to the workspace's initial `path`, and re-emit project rules/skills.
""".strip()


def _verify_request_token(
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


def _shell_error_response(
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
        "timed_out": False,
        "session_reset": session_reset,
        "error": error,
    }


def create_mcp_server(
    auth_provider: AuthProvider | None = None,
    config_manager: ConfigManager | None = None,
    allowed_email: str | Sequence[str] | None = None,
    context_harness: ContextHarness | None = None,
    workspace_manager: WorkspaceManager | None = None,
) -> FastMCP:
    """Factory function creating the FastMCP server instance and registering the 5 tools."""
    cm = config_manager or ConfigManager()
    wm = workspace_manager or WorkspaceManager(
        config_manager=cm,
        default_context_harness=context_harness,
    )

    @asynccontextmanager
    async def _lifespan(_server: FastMCP):
        try:
            yield
        finally:
            wm.close_all()

    mcp = FastMCP(
        "mcp-term",
        instructions=SERVER_INSTRUCTIONS,
        auth=auth_provider,
        lifespan=_lifespan,
    )

    auth_required = auth_provider is not None
    configured_allowed_emails = parse_allowed_emails(allowed_email)

    @mcp.tool(
        name="create_workspace",
        description=(
            "Creates an isolated workspace (ws_<8hex>) anchored at an existing directory path and returns "
            "workspace_id, cwd, git_branch, project_rules, and available_skills. "
            "Must be called before using exec_command, write_stdin, apply_patch, or load_skill."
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
    ) -> dict[str, Any]:
        """Creates a new isolated workspace anchored at the validated directory path."""
        start_time = time.perf_counter()

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        allowed, resolved_cwd, err_msg = validate_workspace_path(path, config)
        if not allowed or resolved_cwd is None:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<create_workspace:{path}>",
                mode=current_mode,
                allowed=False,
                session_id="",
                workspace_id=None,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd="",
                timed_out=False,
                session_reset=False,
                error=err_msg,
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": False,
                "workspace_id": None,
                "cwd": None,
                "error": err_msg,
            }

        try:
            ws = wm.create_workspace(resolved_cwd)
        except WorkspaceCapacityError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<create_workspace:{resolved_cwd}>",
                mode=current_mode,
                allowed=False,
                session_id="",
                workspace_id=None,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd="",
                timed_out=False,
                session_reset=False,
                error=str(exc),
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": False,
                "workspace_id": None,
                "cwd": None,
                "error": str(exc),
            }

        delta = ws.context_harness.get_delta_context(
            cwd=resolved_cwd,
            mode=current_mode,
            sandbox_workspace_dir=config.sandbox.workspace_dir,
            force=True,
        )
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_audit(
            command=f"<create_workspace:{resolved_cwd}>",
            mode=current_mode,
            allowed=True,
            session_id=ws.shell_manager.session_id,
            workspace_id=ws.workspace_id,
            duration_ms=duration_ms,
            output="",
            exit_code=0,
            cwd=resolved_cwd,
            timed_out=False,
            session_reset=False,
            error=None,
            user=user_email,
        )

        payload: dict[str, Any] = {
            "mode": current_mode,
            "allowed": True,
            "workspace_id": ws.workspace_id,
            "cwd": resolved_cwd,
            "error": None,
        }
        payload.update(delta)
        return payload

    @mcp.tool(
        name="exec_command",
        description=(
            "Runs a bash command in a workspace's persistent PTY session on Linux. Working directory ('cd') and env vars persist. "
            "If the command is still running after yield_time_ms, returns running=true, partial output, and session_id (sess_...) "
            "without killing it—call write_stdin(session_id, workspace_id=...) to poll or interact. "
            "When project_rules or available_skills are returned in the response, follow project_rules strictly before "
            "modifying files and use load_skill(name, workspace_id=...) when a task matches a skill."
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
            Field(
                description="The bash command string to execute (e.g. 'rg pattern src/' or 'pytest -v')."
            ),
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
    ) -> dict[str, Any]:
        """Executes a stateful command in the persistent PTY with non-blocking yield and delta context injection."""
        start_time = time.perf_counter()

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            with wm.use_workspace(workspace_id) as ws:
                sm = ws.shell_manager
                ch = ws.context_harness

                # Standalone reset
                if reset and not command.strip():
                    cwd_ok, cwd_err = validate_active_workspace_cwd(
                        sm.initial_cwd or sm.cwd, ws.root_path, config
                    )
                    if not cwd_ok:
                        return _shell_error_response(
                            start_time=start_time,
                            command="<reset>",
                            mode=current_mode,
                            allowed=False,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=cwd_err,
                            user=user_email,
                        )
                    try:
                        res = await sm.exec_command("", reset=True)
                    except RuntimeError as exc:
                        return _shell_error_response(
                            start_time=start_time,
                            command="<reset>",
                            mode=current_mode,
                            allowed=True,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=str(exc),
                            user=user_email,
                        )
                    ch.reset()
                    delta = ch.get_delta_context(
                        cwd=res.cwd,
                        mode=current_mode,
                        sandbox_workspace_dir=config.sandbox.workspace_dir,
                        force=True,
                    )
                    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                    log_audit(
                        command="<reset>",
                        mode=current_mode,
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
                    )
                    payload: dict[str, Any] = {
                        "mode": current_mode,
                        "allowed": True,
                        "workspace_id": ws.workspace_id,
                        "session_id": res.session_id,
                        "running": False,
                        "exit_code": 0,
                        "cwd": res.cwd,
                        "output": "",
                        "timed_out": False,
                        "session_reset": True,
                        "error": None,
                    }
                    payload.update(delta)
                    return payload

                will_respawn = (
                    reset
                    or (sm.spawned_state is not None and sm.spawned_state[0] != current_mode)
                    or sm.primary_session is None
                    or sm.primary_session.proc.poll() is not None
                )
                base_cwd = (sm.initial_cwd or str(Path.home())) if will_respawn else sm.cwd

                cwd_ok, cwd_err = validate_active_workspace_cwd(
                    base_cwd, ws.root_path, config
                )
                if not cwd_ok:
                    return _shell_error_response(
                        start_time=start_time,
                        command=command,
                        mode=current_mode,
                        allowed=False,
                        workspace_id=ws.workspace_id,
                        session_id=sm.session_id,
                        cwd=sm.cwd,
                        error=cwd_err,
                        user=user_email,
                    )

                # Mode 1 (Allowlist) validation — use post-reset/respawn cwd
                if current_mode == "allowlist":
                    validation_cwd = base_cwd
                    if workdir and workdir.strip():
                        cd_cmd = f"cd -- {shlex.quote(workdir.strip())}"
                        cd_ok, cd_err = validate_mode1_command(cd_cmd, config, cwd=base_cwd)
                        if not cd_ok:
                            return _shell_error_response(
                                start_time=start_time,
                                command=f"[workdir={workdir}] {command}",
                                mode=current_mode,
                                allowed=False,
                                workspace_id=ws.workspace_id,
                                session_id=sm.session_id,
                                cwd=sm.cwd,
                                error=cd_err,
                                user=user_email,
                            )
                        wd_path = Path(workdir.strip()).expanduser()
                        if not wd_path.is_absolute():
                            wd_path = Path(base_cwd) / wd_path
                        validation_cwd = str(wd_path.resolve())

                    allowed, error_reason = validate_mode1_command(
                        command, config, cwd=validation_cwd
                    )
                    if not allowed:
                        return _shell_error_response(
                            start_time=start_time,
                            command=command,
                            mode=current_mode,
                            allowed=False,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=error_reason,
                            user=user_email,
                        )

                # AST-based block_sudo check for sandbox and unrestricted modes
                block_sudo = (
                    (current_mode == "sandbox" and config.sandbox.block_sudo)
                    or (current_mode == "unrestricted" and config.unrestricted.block_sudo)
                )
                if block_sudo:
                    is_blocked, reason = check_sudo_blocked(command)
                    if is_blocked:
                        return _shell_error_response(
                            start_time=start_time,
                            command=command,
                            mode=current_mode,
                            allowed=False,
                            workspace_id=ws.workspace_id,
                            session_id=sm.session_id,
                            cwd=sm.cwd,
                            error=reason,
                            user=user_email,
                        )

                # Execute command
                try:
                    res = await sm.exec_command(
                        command,
                        workdir=workdir,
                        yield_time_ms=yield_time_ms,
                        max_output_bytes=max_output_bytes,
                        reset=reset,
                    )
                except RuntimeError as exc:
                    return _shell_error_response(
                        start_time=start_time,
                        command=command,
                        mode=current_mode,
                        allowed=True,
                        workspace_id=ws.workspace_id,
                        session_id=sm.session_id,
                        cwd=sm.cwd,
                        error=str(exc),
                        user=user_email,
                    )

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=command,
                    mode=current_mode,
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
                )

                if res.session_reset:
                    ch.reset()
                delta = ch.get_delta_context(
                    cwd=res.cwd,
                    mode=current_mode,
                    sandbox_workspace_dir=config.sandbox.workspace_dir,
                    force=res.session_reset,
                )

                response: dict[str, Any] = {
                    "mode": current_mode,
                    "allowed": True,
                    "workspace_id": ws.workspace_id,
                    "session_id": res.session_id,
                    "running": res.running,
                    "exit_code": res.exit_code,
                    "cwd": res.cwd,
                    "output": res.output,
                    "timed_out": res.timed_out,
                    "session_reset": res.session_reset,
                    "error": None,
                }
                response.update(delta)
                return response
        except WorkspaceNotFoundError as exc:
            return _shell_error_response(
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
    ) -> dict[str, Any]:
        """Sends stdin or polls output on an active PTY session."""
        start_time = time.perf_counter()

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            with wm.use_workspace_for_stdin(session_id, workspace_id) as ws:
                sm = ws.shell_manager
                ch = ws.context_harness

                # In Mode 1 (allowlist), only polling (chars='') or Ctrl+C (chars='\x03') is permitted
                if current_mode == "allowlist" and chars not in ("", "\x03"):
                    reason = (
                        "Blocked: in allowlist mode, write_stdin only permits polling (chars='') "
                        "or interrupt (chars='\\x03')."
                    )
                    return _shell_error_response(
                        start_time=start_time,
                        command=f"<write_stdin:{session_id}> {chars!r}",
                        mode=current_mode,
                        allowed=False,
                        workspace_id=ws.workspace_id,
                        session_id=session_id,
                        cwd=sm.cwd,
                        error=reason,
                        user=user_email,
                    )

                try:
                    res = await sm.write_stdin(
                        session_id,
                        chars=chars,
                        yield_time_ms=yield_time_ms,
                        max_output_bytes=max_output_bytes,
                    )
                except ModeSwitchError as exc:
                    ch.reset()
                    return _shell_error_response(
                        start_time=start_time,
                        command=f"<write_stdin:{session_id}> {chars!r}",
                        mode=current_mode,
                        allowed=True,
                        workspace_id=ws.workspace_id,
                        session_id=sm.session_id,
                        cwd=sm.cwd,
                        error=str(exc),
                        user=user_email,
                        session_reset=True,
                    )
                except KeyError as exc:
                    err_msg = exc.args[0] if exc.args else str(exc)
                    return _shell_error_response(
                        start_time=start_time,
                        command=f"<write_stdin:{session_id}> {chars!r}",
                        mode=current_mode,
                        allowed=True,
                        workspace_id=ws.workspace_id,
                        session_id=session_id,
                        cwd=sm.cwd,
                        error=err_msg,
                        user=user_email,
                    )
                except (RuntimeError, ValueError) as exc:
                    is_blocked = isinstance(exc, ValueError)
                    return _shell_error_response(
                        start_time=start_time,
                        command=f"<write_stdin:{session_id}> {chars!r}",
                        mode=current_mode,
                        allowed=not is_blocked,
                        workspace_id=ws.workspace_id,
                        session_id=session_id,
                        cwd=sm.cwd,
                        error=str(exc),
                        user=user_email,
                    )

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=f"<write_stdin:{session_id}> {chars!r}",
                    mode=current_mode,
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
                )

                delta = ch.get_delta_context(
                    cwd=res.cwd,
                    mode=current_mode,
                    sandbox_workspace_dir=config.sandbox.workspace_dir,
                    force=res.session_reset,
                )

                response: dict[str, Any] = {
                    "mode": current_mode,
                    "allowed": True,
                    "workspace_id": ws.workspace_id,
                    "session_id": res.session_id,
                    "running": res.running,
                    "exit_code": res.exit_code,
                    "cwd": res.cwd,
                    "output": res.output,
                    "timed_out": res.timed_out,
                    "session_reset": res.session_reset,
                    "error": None,
                }
                response.update(delta)
                return response
        except WorkspaceNotFoundError as exc:
            return _shell_error_response(
                start_time=start_time,
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=False,
                workspace_id=None,
                session_id=session_id,
                cwd=None,
                error=str(exc),
                user=user_email,
            )
        except CrossWorkspaceError as exc:
            return _shell_error_response(
                start_time=start_time,
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=False,
                workspace_id=workspace_id.strip(),
                session_id=session_id,
                cwd=None,
                error=str(exc),
                user=user_email,
            )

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

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            with wm.use_workspace(workspace_id) as ws:
                sm = ws.shell_manager

                cwd_ok, cwd_err = validate_active_workspace_cwd(
                    sm.cwd, ws.root_path, config
                )
                if not cwd_ok:
                    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                    log_audit(
                        command="<apply_patch>",
                        mode=current_mode,
                        allowed=False,
                        session_id=sm.session_id,
                        workspace_id=ws.workspace_id,
                        duration_ms=duration_ms,
                        output="",
                        exit_code=None,
                        cwd=sm.cwd,
                        timed_out=False,
                        session_reset=False,
                        error=cwd_err,
                        user=user_email,
                    )
                    return {
                        "mode": current_mode,
                        "allowed": False,
                        "applied": False,
                        "workspace_id": ws.workspace_id,
                        "cwd": sm.cwd,
                        "added": [],
                        "updated": [],
                        "deleted": [],
                        "moved": [],
                        "error": cwd_err,
                    }

                try:
                    result = _apply_patch(patch, cwd=sm.cwd, config=config)
                except (PatchError, OSError) as exc:
                    err_msg = str(exc)
                    blocked = err_msg.startswith("Blocked:")
                    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                    log_audit(
                        command="<apply_patch>",
                        mode=current_mode,
                        allowed=not blocked,
                        session_id=sm.session_id,
                        workspace_id=ws.workspace_id,
                        duration_ms=duration_ms,
                        output="",
                        exit_code=1 if not blocked else None,
                        cwd=sm.cwd,
                        timed_out=False,
                        session_reset=False,
                        error=err_msg,
                        user=user_email,
                    )
                    return {
                        "mode": current_mode,
                        "allowed": not blocked,
                        "applied": False,
                        "workspace_id": ws.workspace_id,
                        "cwd": sm.cwd,
                        "added": [],
                        "updated": [],
                        "deleted": [],
                        "moved": [],
                        "error": err_msg,
                    }

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                summary_str = (
                    f"added={result['added']} updated={result['updated']} "
                    f"deleted={result['deleted']} moved={result['moved']}"
                )
                log_audit(
                    command="<apply_patch>",
                    mode=current_mode,
                    allowed=True,
                    session_id=sm.session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=summary_str,
                    exit_code=0,
                    cwd=sm.cwd,
                    timed_out=False,
                    session_reset=False,
                    error=None,
                    user=user_email,
                )

                return {
                    "mode": current_mode,
                    "allowed": True,
                    "applied": True,
                    "workspace_id": ws.workspace_id,
                    "cwd": sm.cwd,
                    "added": result["added"],
                    "updated": result["updated"],
                    "deleted": result["deleted"],
                    "moved": result["moved"],
                    "error": None,
                }
        except WorkspaceNotFoundError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command="<apply_patch>",
                mode=current_mode,
                allowed=False,
                session_id="",
                workspace_id=None,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd="",
                timed_out=False,
                session_reset=False,
                error=str(exc),
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": False,
                "applied": False,
                "workspace_id": None,
                "cwd": None,
                "added": [],
                "updated": [],
                "deleted": [],
                "moved": [],
                "error": str(exc),
            }

    @mcp.tool(
        name="load_skill",
        description=(
            "Loads the full SKILL.md instructions for a named skill from available_skills "
            "(or a disable-model-invocation / disabled-plugin skill when explicitly requested by the user). "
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

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            with wm.use_workspace(workspace_id) as ws:
                sm = ws.shell_manager
                ch = ws.context_harness

                cwd_ok, cwd_err = validate_active_workspace_cwd(
                    sm.cwd, ws.root_path, config
                )
                if not cwd_ok:
                    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                    log_audit(
                        command=f"<load_skill:{name} force={force}>",
                        mode=current_mode,
                        allowed=False,
                        session_id=sm.session_id,
                        workspace_id=ws.workspace_id,
                        duration_ms=duration_ms,
                        output="error",
                        exit_code=1,
                        cwd=sm.cwd,
                        timed_out=False,
                        session_reset=False,
                        error=cwd_err,
                        user=user_email,
                    )
                    return {
                        "status": "error",
                        "name": name,
                        "workspace_id": ws.workspace_id,
                        "error": cwd_err,
                    }

                result = ch.load_skill(
                    name,
                    cwd=sm.cwd,
                    mode=current_mode,
                    sandbox_workspace_dir=config.sandbox.workspace_dir,
                    force=force,
                )
                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=f"<load_skill:{name} force={force}>",
                    mode=current_mode,
                    allowed=True,
                    session_id=sm.session_id,
                    workspace_id=ws.workspace_id,
                    duration_ms=duration_ms,
                    output=result.get("status", ""),
                    exit_code=0 if result.get("status") in ("loaded", "already_loaded") else 1,
                    cwd=sm.cwd,
                    timed_out=False,
                    session_reset=False,
                    error=result.get("error"),
                    user=user_email,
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
            )
            return {
                "status": "error",
                "name": name,
                "workspace_id": None,
                "error": str(exc),
            }

    return mcp


def create_http_app(mcp: FastMCP, path: str = "/mcp"):
    """Creates the Starlette HTTP app and ensures root /.well-known/oauth-protected-resource alias is mounted."""
    from starlette.routing import Route

    app = mcp.http_app(transport="streamable-http", path=path)

    has_root = any(
        getattr(r, "path", "") == "/.well-known/oauth-protected-resource"
        for r in app.routes
    )
    if not has_root:
        for r in app.routes:
            if getattr(r, "path", "") == f"/.well-known/oauth-protected-resource{path}":
                app.routes.append(
                    Route(
                        "/.well-known/oauth-protected-resource",
                        endpoint=r.endpoint,
                        methods=r.methods,
                    )
                )
                break
    return app


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Entrypoint to run the FastMCP Streamable HTTP server."""
    import uvicorn

    setup_log_hygiene()
    secrets = load_secrets()

    client_id = secrets.get("GOOGLE_CLIENT_ID", "")
    client_secret = secrets.get("GOOGLE_CLIENT_SECRET", "")
    allowed_email = secrets.get("ALLOWED_EMAIL", "")
    base_url = secrets.get("BASE_URL", "")
    jwt_key = secrets.get("JWT_SIGNING_KEY", "")
    storage_key = secrets.get("STORAGE_ENCRYPTION_KEY", "")

    cm = ConfigManager()
    config, _ = cm.get_config()
    allowed_emails = sorted(
        parse_allowed_emails(allowed_email)
        | parse_allowed_emails(config.allowed_emails)
    )

    if not client_id or not allowed_emails or not base_url:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise RuntimeError(
                f"Refusing to start unauthenticated server on non-loopback host '{host}'. "
                "Configure OAuth credentials in secrets.env or bind to 127.0.0.1."
            )
        logger.warning(
            "OAuth credentials incomplete in secrets.env. Starting in unauthenticated mode on loopback only."
        )
        auth_provider = None
    else:
        auth_provider = AllowlistedGoogleProvider(
            client_id=client_id,
            client_secret=client_secret or None,
            allowed_email=allowed_emails,
            base_url=base_url,
            jwt_signing_key=jwt_key,
            storage_encryption_key=storage_key,
        )

    mcp = create_mcp_server(
        auth_provider=auth_provider,
        config_manager=cm,
        allowed_email=allowed_emails,
    )
    app = create_http_app(mcp, path="/mcp")

    logger.info("Starting mcp-term Streamable HTTP server on %s:%d", host, port)
    uvicorn_cfg = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(uvicorn_cfg)
    asyncio.run(server.serve())
