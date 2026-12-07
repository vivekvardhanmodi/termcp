"""FastMCP Streamable HTTP server exposing isolated stateful shell, patching, file, and skill tools."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import socket
from typing import Awaitable, Callable, Sequence

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider

from mcp_term.auth import AllowlistedGoogleProvider, parse_allowed_emails, setup_log_hygiene
from mcp_term.config import ConfigManager, load_secrets
from mcp_term.context import ContextHarness
from mcp_term.control_ipc import ControlSocketServer
from mcp_term.lifecycle import LOOPBACK_HOSTS, clear_serve_pid_file, write_serve_pid_file
from mcp_term.media import EphemeralMediaStore
from mcp_term.tools import ToolContext, register_all_tools
from mcp_term.workspace import WorkspaceManager, cleanup_orphaned_spillover_dirs

logger = logging.getLogger("mcp_term.server")

SERVER_INSTRUCTIONS = """
mcp-term provides isolated stateful persistent terminals (bash), atomic file patching, file read/write utilities, and delta-only project context/skill loading on Linux.

Operating Contract:
1. Workspace Lifecycle (call `create_workspace` first — there is NO default workspace):
   - Start every task by calling `create_workspace(path="<absolute_dir>")` with the existing project/working directory path (or `"/workspace"` / `"/workspace/<subdir>"` in `sandbox` mode). Pass `key` or `reuse_existing=True` to reattach to an existing active workspace instead of creating a duplicate.
   - `create_workspace` returns `workspace_id` (e.g. `ws_1a2b3c4d`), `cwd`, `reattached`, and initial `project_rules`, `available_skills`, and `git_branch`.
   - `workspace_id` is REQUIRED on EVERY workspace-scoped tool (`exec_command`, `write_stdin`, `kill_session`, `apply_patch`, `read_file`, `read_image`, `write_file`, `load_skill`). It isolates your shell `cwd`, env vars, PTYs, spillover files, and loaded-skill cache from all other workspaces. Keep reusing your `workspace_id` across turns—idle workspaces are reaped automatically.
   - If a `workspace_id` is unknown or expired (idle TTL), the server rejects the call—create a new one with `create_workspace(path=...)`.
2. Context & Rules: Tool responses automatically inject `project_rules` (AGENTS.md, CLAUDE.md, GEMINI.md, `~/.gemini/GEMINI.md`, `~/.agents/rules/*.md`, `.agents/rules/*.md`) and `available_skills` (name + description catalog across `~/.agents/skills`, `~/.codex/skills`, enabled Gemini plugin skills in `~/.gemini/config/plugins/*/skills`, and repo `.agents/skills` / `.codex/skills`) when entering a directory/repo or when they change, and omit them when unchanged. Skills with `disable-model-invocation: true` and skills from disabled Gemini plugins are omitted from `available_skills`. Whenever `project_rules` are returned, follow them strictly before modifying files.
3. Lazy Skill Loading: When a task matches an entry in `available_skills` (or when the user explicitly requests a skill with `disable-model-invocation: true` or from a disabled Gemini plugin), call `load_skill(name, workspace_id=...)` to load its full SKILL.md instructions. Skills are deduplicated per workspace by SHA-256; pass `force=True` only to re-read an already-loaded skill.
4. Unified Shell Execution: Use `exec_command(command, workspace_id=...)` to run commands in a persistent PTY (`cd` and env vars persist across completed calls; pass `pty=False` for stateless non-interactive subprocess execution or `raw_pty=True` to preserve raw ANSI/CR sequences, and use `rg` inside `exec_command` for code/file search). If the primary PTY is already busy with a yielded command, `exec_command` falls back to spawning a secondary PTY session at the workspace `cwd` so concurrent commands can run without blocking. If a command does not finish within `yield_time_ms` (default 15000ms), `pty=True` keeps it alive and returns `running: true` + a PTY `session_id` (`sess_...`, distinct from `workspace_id` `ws_...`) + partial output; `pty=False` kills the timed-out process with `SIGKILL`. Use `write_stdin(session_id, workspace_id=..., chars="", yield_time_ms=15000)` to poll remaining output or send input (e.g. `\\n` or `\\x03` for Ctrl+C), or `kill_session(session_id, workspace_id=..., signal="SIGKILL")` to terminate a specific running session surgically without resetting the workspace. Note: in `allowlist` mode, `write_stdin` only permits `chars=""` or standalone `chars="\\x03"` (no trailing chars). Use `max_output_bytes` to cap verbose logs per call; when output is truncated (`truncated: true`), full unclipped output is saved to a workspace-scoped `spillover_id` that can be inspected via `read_file(spillover_id=..., workspace_id=...)`.
5. File & Atomic Edits:
   - Use `read_file` (with `start_line`/`end_line` or `spillover_id`), `read_image` (for PNG, JPEG, GIF, and WebP images as MCP `ImageContent`), and `write_file` (atomic file creation/overwrite) for safe file inspection and writes without shell quoting overhead.
   - Use `apply_patch(patch, workspace_id=...)` with unified patch format (`*** Begin Patch` / `*** Update File:` / `*** Move to:` / `*** Add File:` / `*** Delete File:` / `*** End of File` / `*** End Patch`) for multi-line file edits instead of fragile bash heredocs or sed.
6. Workspace Reset: Pass `reset=True` (along with `workspace_id`) to `exec_command` to terminate active PTY sessions in that workspace, reset shell `cwd` back to the workspace's initial `path`, and re-emit project rules/skills.
""".strip()


def create_mcp_server(
    auth_provider: AuthProvider | None = None,
    config_manager: ConfigManager | None = None,
    allowed_email: str | Sequence[str] | None = None,
    context_harness: ContextHarness | None = None,
    workspace_manager: WorkspaceManager | None = None,
    public_base_url: str | None = None,
    media_store: EphemeralMediaStore | None = None,
) -> FastMCP:
    """Factory function creating the FastMCP server instance and registering the MCP tools."""
    cm = config_manager or ConfigManager()
    wm = workspace_manager or WorkspaceManager(
        config_manager=cm,
        default_context_harness=context_harness,
    )
    normalized_base_url = public_base_url.strip().rstrip("/") if public_base_url else None
    store = media_store or (EphemeralMediaStore() if normalized_base_url else None)

    @asynccontextmanager
    async def _lifespan(_server: FastMCP):
        try:
            yield
        finally:
            if store is not None:
                store.clear()
            wm.close_all()

    mcp = FastMCP(
        "mcp-term",
        instructions=SERVER_INSTRUCTIONS,
        auth=auth_provider,
        lifespan=_lifespan,
    )

    ctx = ToolContext(
        cm=cm,
        wm=wm,
        configured_allowed_emails=parse_allowed_emails(allowed_email),
        auth_required=auth_provider is not None,
        media_store=store,
        public_base_url=normalized_base_url,
    )
    register_all_tools(mcp, ctx)
    setattr(mcp, "_mcp_term_media_store", store)
    return mcp


def create_http_app(
    mcp: FastMCP,
    path: str = "/mcp",
    *,
    stateless_http: bool = True,
    json_response: bool = True,
    media_store: EphemeralMediaStore | None = None,
):
    """Creates the Starlette HTTP app and ensures root /.well-known/oauth-protected-resource alias is mounted."""
    from starlette.requests import Request
    from starlette.responses import Response
    from starlette.routing import Route

    app = mcp.http_app(
        transport="streamable-http",
        path=path,
        stateless_http=stateless_http,
        json_response=json_response,
    )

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

    store = media_store or getattr(mcp, "_mcp_term_media_store", None)
    if store is not None:
        async def _serve_ephemeral_media(request: Request) -> Response:
            if request.method != "GET":
                return Response(
                    status_code=405,
                    headers={"Allow": "GET", "Cache-Control": "no-store"},
                )
            token = request.path_params.get("token", "")
            item = store.pop(token)
            if item is None:
                return Response(
                    status_code=404,
                    headers={"Cache-Control": "no-store"},
                )
            data, mime_type = item
            return Response(
                content=data,
                media_type=mime_type,
                headers={
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )

        app.routes.append(
            Route(
                "/media/{token}",
                endpoint=_serve_ephemeral_media,
                methods=["GET"],
            )
        )
    return app


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Entrypoint to run the FastMCP Streamable HTTP server."""
    import uvicorn

    setup_log_hygiene()
    cleanup_orphaned_spillover_dirs()
    secrets = load_secrets()

    client_id = secrets.get("GOOGLE_CLIENT_ID", "")
    client_secret = secrets.get("GOOGLE_CLIENT_SECRET", "")
    allowed_email = secrets.get("ALLOWED_EMAIL", "")
    base_url = secrets.get("BASE_URL", "")
    jwt_key = secrets.get("JWT_SIGNING_KEY", "")
    storage_key = secrets.get("STORAGE_ENCRYPTION_KEY", "")

    cm = ConfigManager()
    config, _ = cm.get_config()
    secrets_allowed_emails = parse_allowed_emails(allowed_email)
    allowed_emails = sorted(
        secrets_allowed_emails
        | parse_allowed_emails(config.allowed_emails)
    )

    if not client_id or not allowed_emails or not base_url:
        if host not in LOOPBACK_HOSTS:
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
            allowed_emails_provider=lambda: (
                secrets_allowed_emails
                | parse_allowed_emails(cm.get_config()[0].allowed_emails)
            ),
        )

    wm = WorkspaceManager(config_manager=cm)
    mcp = create_mcp_server(
        auth_provider=auth_provider,
        config_manager=cm,
        allowed_email=allowed_emails,
        workspace_manager=wm,
        public_base_url=base_url or None,
    )
    app = create_http_app(mcp, path="/mcp")

    control_server = ControlSocketServer(
        workspace_manager=wm,
        config_manager=cm,
        host=host,
        port=port,
        auth_enabled=auth_provider is not None,
    )

    logger.info("Starting mcp-term Streamable HTTP server on %s:%d", host, port)
    uvicorn_cfg = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
        timeout_keep_alive=120,
    )
    class _ControlAwareServer(uvicorn.Server):
        """Starts ControlSocketServer and writes serve.pid only after uvicorn binds (host, port)."""

        def __init__(
            self,
            uv_cfg: uvicorn.Config,
            on_started: Callable[[], Awaitable[None]],
        ) -> None:
            super().__init__(uv_cfg)
            self._on_started = on_started

        async def startup(self, sockets: list[socket.socket] | None = None) -> None:
            await super().startup(sockets=sockets)
            if self.started:
                await self._on_started()

    async def _on_http_bound() -> None:
        write_serve_pid_file(host, port, control_server.started_at)
        await control_server.start()

    server = _ControlAwareServer(uvicorn_cfg, _on_http_bound)

    async def _serve() -> None:
        try:
            await server.serve()
        finally:
            await control_server.stop()
            clear_serve_pid_file()
            if auth_provider is not None:
                await auth_provider.aclose()

    asyncio.run(_serve())
