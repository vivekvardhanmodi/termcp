"""FastMCP Streamable HTTP server exposing the stateful run_command tool."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import time
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from pydantic import Field

from mcp_term.audit import log_audit
from mcp_term.auth import AllowlistedGoogleProvider, setup_log_hygiene
from mcp_term.config import ConfigManager, get_secrets_path, load_secrets
from mcp_term.policy import validate_mode1_command
from mcp_term.shell import StatefulShellManager

logger = logging.getLogger("mcp_term.server")

FORBIDDEN_SUDO_COMMANDS = {"sudo", "su", "doas", "pkexec"}

SERVER_INSTRUCTIONS = """
mcp-term provides a stateful persistent terminal (bash) session on Arch Linux.

Key behaviors:
1. Statefulness: The shell session is persistent across tool calls. Commands like 'cd <path>' or 'export VAR=value' remain active in subsequent calls. You do not need to re-enter directories on every turn.
2. Non-interactive only: Do not execute interactive TUIs, pagers, or commands that require terminal prompts (e.g., use 'git --no-pager', avoid 'nano'/'vim'/'less').
3. Structured Output: The tool returns exit_code, cwd, output, and policy validation status.
4. Session Reset: If a command hangs or you need a clean environment, pass reset=True to restart the shell.
""".strip()


def create_mcp_server(
    auth_provider: AuthProvider | None = None,
    config_manager: ConfigManager | None = None,
    shell_manager: StatefulShellManager | None = None,
    allowed_email: str | None = None,
) -> FastMCP:
    """Factory function creating the FastMCP server instance and registering the run_command tool."""
    mcp = FastMCP("mcp-term", instructions=SERVER_INSTRUCTIONS, auth=auth_provider)
    cm = config_manager or ConfigManager()
    sm = shell_manager or StatefulShellManager(config_manager=cm)

    expected_email = (allowed_email or "").strip().lower()

    @mcp.tool(
        name="run_command",
        description=(
            "Executes a bash command in a stateful persistent terminal session on Linux. "
            "Working directory changes ('cd') and environment variables persist across calls. "
            "Always run non-interactive commands. Returns exit code, current directory (cwd), and output."
        ),
        annotations={
            "title": "Run Terminal Command",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def run_command(
        command: Annotated[
            str,
            Field(
                description="The shell command string to execute. Must be non-interactive (e.g. 'git --no-pager log')."
            ),
        ],
        timeout_seconds: Annotated[
            int,
            Field(
                default=30,
                description="Seconds to wait before interrupting the command with SIGINT. Default 30, max 120.",
            ),
        ] = 30,
        reset: Annotated[
            bool,
            Field(
                default=False,
                description="If True, terminates the active shell and starts a fresh session before running the command.",
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Runs a stateful command in the persistent terminal session."""
        start_time = time.perf_counter()

        # 1. Second belt-and-suspenders token validation
        user_email: str | None = None
        try:
            token = get_access_token()
            if token is not None:
                claims = token.claims or {}
                token_email = claims.get("email")
                verified = claims.get("email_verified")
                if expected_email:
                    if verified not in (True, "true"):
                        raise PermissionError(
                            f"Access denied: email '{token_email}' is not verified by Google"
                        )
                    if (
                        not token_email
                        or token_email.strip().lower() != expected_email
                    ):
                        raise PermissionError(
                            f"Access denied: email '{token_email}' does not match allowed email"
                        )
                user_email = token_email
        except RuntimeError:
            pass

        # 2. Check config mtime and reload if modified
        config, _ = cm.get_config()
        current_mode = config.mode

        # 3. Handle standalone reset
        if reset and not command.strip():
            res = await sm.execute("", reset=True)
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
            return {
                "mode": current_mode,
                "allowed": True,
                "exit_code": 0,
                "cwd": res.cwd,
                "output": "",
                "timed_out": False,
                "session_reset": True,
                "error": None,
            }

        # 4. Mode 1 (Allowlist) validation
        if current_mode == "allowlist":
            allowed, error_reason = validate_mode1_command(
                command, config, cwd=sm.cwd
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
                    "exit_code": None,
                    "cwd": sm.cwd,
                    "output": "",
                    "timed_out": False,
                    "session_reset": False,
                    "error": error_reason,
                }

        # 5. Block sudo check for sandbox and unrestricted modes
        block_sudo = (
            (current_mode == "sandbox" and config.sandbox.block_sudo)
            or (current_mode == "unrestricted" and config.unrestricted.block_sudo)
        )
        if block_sudo:
            first_word = command.strip().split()[0] if command.strip() else ""
            # Strip path prefix if any (e.g. /usr/bin/sudo)
            cmd_basename = Path(first_word).name
            if cmd_basename in FORBIDDEN_SUDO_COMMANDS:
                reason = f"Privilege escalation is blocked by configuration: '{first_word}'"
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
                    "exit_code": None,
                    "cwd": sm.cwd,
                    "output": "",
                    "timed_out": False,
                    "session_reset": False,
                    "error": reason,
                }

        # 6. Execute stateful command
        res = await sm.execute(
            command, timeout_seconds=timeout_seconds, reset=reset
        )
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        # 7. Audit log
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

        return {
            "mode": current_mode,
            "allowed": True,
            "exit_code": res.exit_code,
            "cwd": res.cwd,
            "output": res.output,
            "timed_out": res.timed_out,
            "session_reset": res.session_reset,
            "error": None,
        }

    return mcp


def create_http_app(mcp: FastMCP, path: str = "/mcp"):
    """Creates the Starlette HTTP app and ensures root /.well-known/oauth-protected-resource alias is mounted."""
    from starlette.routing import Route

    app = mcp.http_app(transport="streamable-http", path=path)

    # Add root discovery alias for /.well-known/oauth-protected-resource if path-specific one exists
    has_root = any(getattr(r, "path", "") == "/.well-known/oauth-protected-resource" for r in app.routes)
    if not has_root:
        for r in app.routes:
            if getattr(r, "path", "") == f"/.well-known/oauth-protected-resource{path}":
                app.routes.append(
                    Route("/.well-known/oauth-protected-resource", endpoint=r.endpoint, methods=r.methods)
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

    if not client_id or not allowed_email or not base_url:
        logger.warning(
            "OAuth credentials incomplete in secrets.env. Starting in unauthenticated mode for local inspection."
        )
        auth_provider = None
    else:
        auth_provider = AllowlistedGoogleProvider(
            client_id=client_id,
            client_secret=client_secret or None,
            allowed_email=allowed_email,
            base_url=base_url,
            jwt_signing_key=jwt_key,
            storage_encryption_key=storage_key,
        )

    mcp = create_mcp_server(
        auth_provider=auth_provider, allowed_email=allowed_email
    )
    app = create_http_app(mcp, path="/mcp")

    logger.info("Starting mcp-term Streamable HTTP server on %s:%d", host, port)
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    asyncio.run(server.serve())
