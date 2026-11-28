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
from fastmcp.server.dependencies import get_access_token, get_http_headers
from pydantic import Field

from mcp_term.audit import log_audit
from mcp_term.auth import AllowlistedGoogleProvider, parse_allowed_emails, setup_log_hygiene
from mcp_term.config import Config, ConfigManager, load_secrets
from mcp_term.context import ContextHarness
from mcp_term.patch import PatchError, apply_patch as _apply_patch
from mcp_term.policy import check_sudo_blocked, validate_mode1_command
from mcp_term.shell import ModeSwitchError, StatefulShellManager
from mcp_term.workspace import CrossWorkspaceError, WorkspaceManager, WorkspaceNotFoundError

logger = logging.getLogger("mcp_term.server")

SERVER_INSTRUCTIONS = """
mcp-term provides a stateful persistent terminal (bash), atomic file patching, and delta-only project context/skill loading on Arch Linux.

Operating Contract:
1. Context & Rules: Tool responses automatically inject `project_rules` (AGENTS.md, CLAUDE.md, .agents/rules/*.md) and `available_skills` (name + description catalog) on first entry to a directory/repo or when they change, and omit them when unchanged. Whenever `project_rules` are returned, follow them strictly before modifying files.
2. Lazy Skill Loading: When a task matches an entry in `available_skills`, call `load_skill(name)` to load its full SKILL.md instructions. Skills are deduplicated per session by SHA-256; pass `force=True` only if you need to re-read an already-loaded skill.
3. Unified Shell Execution: Use `exec_command` to run commands in a persistent PTY (cd and env vars persist across completed calls). If a command does not finish within `yield_time_ms` (default 15000ms), it stays alive and returns `running: true` + `session_id` + partial output instead of killing it. Use `write_stdin(session_id, chars="", yield_time_ms=15000)` to poll remaining output or send input (e.g. `\\n` or `\\x03` for Ctrl+C). Use `max_output_bytes` to cap verbose logs per call.
4. Atomic File Edits: Use `apply_patch` with unified patch format (`*** Begin Patch` / `*** Update File:` / `*** Add File:` / `*** Delete File:` / `*** End Patch`) for multi-line file edits instead of fragile bash heredocs or sed. Keep using `exec_command` (`rg`, `nl -ba`, `sed -n`, `git`) for reading and searching files.
5. Session Reset: Pass `reset=True` to `exec_command` to terminate all active PTY sessions, reset shell state, and re-emit project rules/skills.
6. Multi-Workspace Isolation: Every tool response returns a `workspace_id` (`ws_<8hex>`). Omit `workspace_id` on your first call to create an isolated workspace, then pass the returned `workspace_id` on subsequent `exec_command`, `write_stdin`, `apply_patch`, and `load_skill` calls to keep your shell `cwd`, env vars, and skill cache isolated across clients and reconnects.
""".strip()


def _get_mcp_session_id() -> str | None:
    """Extracts the real HTTP mcp-session-id header when inside a Streamable HTTP request."""
    try:
        headers = get_http_headers(include_all=True)
    except Exception:
        return None
    if not headers:
        return None
    for key, val in headers.items():
        if key.lower() == "mcp-session-id":
            cleaned = val.strip()
            return cleaned or None
    return None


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
    user_email: str | None = None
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
    user_email = token_email
    return user_email


def create_mcp_server(
    auth_provider: AuthProvider | None = None,
    config_manager: ConfigManager | None = None,
    shell_manager: StatefulShellManager | None = None,
    allowed_email: str | Sequence[str] | None = None,
    context_harness: ContextHarness | None = None,
    workspace_manager: WorkspaceManager | None = None,
) -> FastMCP:
    """Factory function creating the FastMCP server instance and registering the 4 v2 tools."""
    cm = config_manager or ConfigManager()
    wm = workspace_manager or WorkspaceManager(
        config_manager=cm,
        default_shell_manager=shell_manager,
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
        name="exec_command",
        description=(
            "Runs a bash command in a persistent PTY session on Linux. Working directory ('cd') and env vars persist. "
            "If the command is still running after yield_time_ms, returns running=true, partial output, and session_id "
            "without killing it—call write_stdin(session_id) to poll or interact. "
            "When project_rules or available_skills are returned in the response, follow project_rules strictly before "
            "modifying files and use load_skill(name) when a task matches a skill."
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
                description="If True, terminates all active PTY sessions, spawns a fresh shell, and clears context hashes.",
            ),
        ] = False,
        workspace_id: Annotated[
            str | None,
            Field(
                default=None,
                description=(
                    "Optional workspace_id (ws_<8hex>) returned by a prior tool call. "
                    "Omit on your first call to create an isolated workspace; pass it back on subsequent calls."
                ),
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Executes a stateful command in the persistent PTY with non-blocking yield and delta context injection."""
        start_time = time.perf_counter()

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            ws = wm.resolve(workspace_id, mcp_session_id=_get_mcp_session_id())
        except WorkspaceNotFoundError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=command,
                mode=current_mode,
                allowed=False,
                session_id=workspace_id or "",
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
                "workspace_id": workspace_id,
                "session_id": None,
                "running": False,
                "exit_code": None,
                "cwd": None,
                "output": "",
                "timed_out": False,
                "session_reset": False,
                "error": str(exc),
            }

        sm = ws.shell_manager
        ch = ws.context_harness

        # Standalone reset
        if reset and not command.strip():
            res = await sm.exec_command("", reset=True)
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

        # Mode 1 (Allowlist) validation — use post-reset cwd when reset=True
        if current_mode == "allowlist":
            will_respawn = reset or (
                sm.spawned_state is not None and sm.spawned_state[0] != current_mode
            )
            base_cwd = str(Path.home()) if will_respawn else sm.cwd
            validation_cwd = base_cwd
            if workdir and workdir.strip():
                cd_cmd = f"cd -- {shlex.quote(workdir.strip())}"
                cd_ok, cd_err = validate_mode1_command(cd_cmd, config, cwd=base_cwd)
                if not cd_ok:
                    duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                    log_audit(
                        command=f"[workdir={workdir}] {command}",
                        mode=current_mode,
                        allowed=False,
                        session_id=sm.session_id,
                        duration_ms=duration_ms,
                        output="",
                        exit_code=None,
                        cwd=sm.cwd,
                        timed_out=False,
                        session_reset=False,
                        error=cd_err,
                        user=user_email,
                    )
                    return {
                        "mode": current_mode,
                        "allowed": False,
                        "workspace_id": ws.workspace_id,
                        "session_id": sm.session_id,
                        "running": False,
                        "exit_code": None,
                        "cwd": sm.cwd,
                        "output": "",
                        "timed_out": False,
                        "session_reset": False,
                        "error": cd_err,
                    }
                wd_path = Path(workdir.strip()).expanduser()
                if not wd_path.is_absolute():
                    wd_path = Path(base_cwd) / wd_path
                validation_cwd = str(wd_path.resolve())

            allowed, error_reason = validate_mode1_command(
                command, config, cwd=validation_cwd
            )
            if not allowed:
                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=command,
                    mode=current_mode,
                    allowed=False,
                    session_id=sm.session_id,
                    duration_ms=duration_ms,
                    output="",
                    exit_code=None,
                    cwd=sm.cwd,
                    timed_out=False,
                    session_reset=False,
                    error=error_reason,
                    user=user_email,
                )
                return {
                    "mode": current_mode,
                    "allowed": False,
                    "workspace_id": ws.workspace_id,
                    "session_id": sm.session_id,
                    "running": False,
                    "exit_code": None,
                    "cwd": sm.cwd,
                    "output": "",
                    "timed_out": False,
                    "session_reset": False,
                    "error": error_reason,
                }

        # AST-based block_sudo check for sandbox and unrestricted modes
        block_sudo = (
            (current_mode == "sandbox" and config.sandbox.block_sudo)
            or (current_mode == "unrestricted" and config.unrestricted.block_sudo)
        )
        if block_sudo:
            is_blocked, reason = check_sudo_blocked(command)
            if is_blocked:
                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                log_audit(
                    command=command,
                    mode=current_mode,
                    allowed=False,
                    session_id=sm.session_id,
                    duration_ms=duration_ms,
                    output="",
                    exit_code=None,
                    cwd=sm.cwd,
                    timed_out=False,
                    session_reset=False,
                    error=reason,
                    user=user_email,
                )
                return {
                    "mode": current_mode,
                    "allowed": False,
                    "workspace_id": ws.workspace_id,
                    "session_id": sm.session_id,
                    "running": False,
                    "exit_code": None,
                    "cwd": sm.cwd,
                    "output": "",
                    "timed_out": False,
                    "session_reset": False,
                    "error": reason,
                }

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
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=command,
                mode=current_mode,
                allowed=True,
                session_id=sm.session_id,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd=sm.cwd,
                timed_out=False,
                session_reset=False,
                error=str(exc),
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": True,
                "workspace_id": ws.workspace_id,
                "session_id": sm.session_id,
                "running": False,
                "exit_code": None,
                "cwd": sm.cwd,
                "output": "",
                "timed_out": False,
                "session_reset": False,
                "error": str(exc),
            }

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_audit(
            command=command,
            mode=current_mode,
            allowed=True,
            session_id=res.session_id,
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
            Field(description="The session_id returned by a yielded exec_command call."),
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
        workspace_id: Annotated[
            str | None,
            Field(
                default=None,
                description=(
                    "Optional workspace_id (ws_<8hex>). If omitted, routes automatically to the workspace "
                    "owning session_id; if provided, must match the owning workspace."
                ),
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
            ws = wm.resolve_for_stdin(
                session_id,
                workspace_id,
                mcp_session_id=_get_mcp_session_id(),
            )
        except (WorkspaceNotFoundError, CrossWorkspaceError) as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=False,
                session_id=session_id,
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
                "workspace_id": workspace_id,
                "session_id": session_id,
                "running": False,
                "exit_code": None,
                "cwd": None,
                "output": "",
                "timed_out": False,
                "session_reset": False,
                "error": str(exc),
            }
        except KeyError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=True,
                session_id=session_id,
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
                "allowed": True,
                "workspace_id": workspace_id,
                "session_id": session_id,
                "running": False,
                "exit_code": None,
                "cwd": None,
                "output": "",
                "timed_out": False,
                "session_reset": False,
                "error": str(exc),
            }

        sm = ws.shell_manager
        ch = ws.context_harness

        # In Mode 1 (allowlist), only polling (chars='') or Ctrl+C (chars='\x03') is permitted
        if current_mode == "allowlist" and chars not in ("", "\x03"):
            reason = (
                "Blocked: in allowlist mode, write_stdin only permits polling (chars='') "
                "or interrupt (chars='\\x03')."
            )
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=False,
                session_id=session_id,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd=sm.cwd,
                timed_out=False,
                session_reset=False,
                error=reason,
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": False,
                "workspace_id": ws.workspace_id,
                "session_id": session_id,
                "running": False,
                "exit_code": None,
                "cwd": sm.cwd,
                "output": "",
                "timed_out": False,
                "session_reset": False,
                "error": reason,
            }

        try:
            res = await sm.write_stdin(
                session_id,
                chars=chars,
                yield_time_ms=yield_time_ms,
                max_output_bytes=max_output_bytes,
            )
        except ModeSwitchError as exc:
            ch.reset()
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=True,
                session_id=sm.session_id,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd=sm.cwd,
                timed_out=False,
                session_reset=True,
                error=str(exc),
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": True,
                "workspace_id": ws.workspace_id,
                "session_id": sm.session_id,
                "running": False,
                "exit_code": None,
                "cwd": sm.cwd,
                "output": "",
                "timed_out": False,
                "session_reset": True,
                "error": str(exc),
            }
        except (KeyError, RuntimeError, ValueError) as exc:
            is_blocked = isinstance(exc, ValueError)
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<write_stdin:{session_id}> {chars!r}",
                mode=current_mode,
                allowed=not is_blocked,
                session_id=session_id,
                duration_ms=duration_ms,
                output="",
                exit_code=None,
                cwd=sm.cwd,
                timed_out=False,
                session_reset=False,
                error=str(exc),
                user=user_email,
            )
            return {
                "mode": current_mode,
                "allowed": not is_blocked,
                "workspace_id": ws.workspace_id,
                "session_id": session_id,
                "running": False,
                "exit_code": None,
                "cwd": sm.cwd,
                "output": "",
                "timed_out": False,
                "session_reset": False,
                "error": str(exc),
            }

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_audit(
            command=f"<write_stdin:{session_id}> {chars!r}",
            mode=current_mode,
            allowed=True,
            session_id=res.session_id,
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

    @mcp.tool(
        name="apply_patch",
        description=(
            "Atomically applies a unified patch to add, update, move, or delete files within writable roots. "
            "Use this for all multi-line file edits instead of bash heredocs or sed. "
            "Format:\n"
            "*** Begin Patch\n"
            "*** Update File: path/to/file\n"
            "@@ optional header\n"
            " context line\n"
            "-old line\n"
            "+new line\n"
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
            str | None,
            Field(
                default=None,
                description=(
                    "Optional workspace_id (ws_<8hex>) returned by a prior tool call. "
                    "Pass it back so relative patch paths resolve against your workspace's cwd."
                ),
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Atomically applies a Codex-style unified patch respecting active security mode and path boundaries."""
        start_time = time.perf_counter()

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            ws = wm.resolve(workspace_id, mcp_session_id=_get_mcp_session_id())
        except WorkspaceNotFoundError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command="<apply_patch>",
                mode=current_mode,
                allowed=False,
                session_id=workspace_id or "",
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
                "workspace_id": workspace_id,
                "cwd": None,
                "added": [],
                "updated": [],
                "deleted": [],
                "moved": [],
                "error": str(exc),
            }

        sm = ws.shell_manager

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

    @mcp.tool(
        name="load_skill",
        description=(
            "Loads the full SKILL.md instructions for a named skill from the available_skills catalog. "
            "Deduplicated per session by (skill_name, sha256): repeat calls for an unchanged skill return a compact "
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
            Field(description="Exact skill name from the available_skills catalog."),
        ],
        force: Annotated[
            bool,
            Field(
                default=False,
                description="If True, forces returning the full SKILL.md body even if already loaded in this session.",
            ),
        ] = False,
        workspace_id: Annotated[
            str | None,
            Field(
                default=None,
                description=(
                    "Optional workspace_id (ws_<8hex>) returned by a prior tool call. "
                    "Scopes skill deduplication and repo skill discovery to your workspace."
                ),
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Lazily loads a skill's full SKILL.md body with SHA-256 session deduplication."""
        start_time = time.perf_counter()

        config, _ = cm.get_config()
        current_mode = config.mode
        user_email = _verify_request_token(
            config, configured_allowed_emails, auth_required=auth_required
        )

        try:
            ws = wm.resolve(workspace_id, mcp_session_id=_get_mcp_session_id())
        except WorkspaceNotFoundError as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_audit(
                command=f"<load_skill:{name} force={force}>",
                mode=current_mode,
                allowed=False,
                session_id=workspace_id or "",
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
                "workspace_id": workspace_id,
                "error": str(exc),
            }

        sm = ws.shell_manager
        ch = ws.context_harness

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
