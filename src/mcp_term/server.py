"""FastMCP Streamable HTTP server exposing isolated stateful shell, patching, file, and skill tools."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import socket
from typing import Awaitable, Callable, Sequence

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from mcp.types import ToolAnnotations

from mcp_term.approvals import ApprovalManager
from mcp_term.auth import AllowlistedGoogleProvider, parse_allowed_emails, setup_log_hygiene
from mcp_term.config import ConfigManager, load_secrets
from mcp_term.context import ContextHarness
from mcp_term.control_ipc import ControlSocketServer
from mcp_term.lifecycle import LOOPBACK_HOSTS, clear_serve_pid_file, write_serve_pid_file
from mcp_term.media import EphemeralMediaStore, iter_tar_bytes
from mcp_term.tools import ToolContext, register_all_tools
from mcp_term.workspace import WorkspaceManager, cleanup_orphaned_spillover_dirs

logger = logging.getLogger("mcp_term.server")

SERVER_INSTRUCTIONS = """
mcp-term provides isolated stateful bash PTYs, atomic patching, file/image utilities, and delta project context/skill loading on Linux.

Operating Contract:
1. Workspaces (no default): Call `create_workspace(path="<abs_dir>")` first (`"/workspace"` in `sandbox` mode; pass `key` or `reuse_existing=True` to reattach). Pass `workspace_id` (`ws_...`) to all other tools and reuse it across turns.
2. Context & Rules: `project_rules` and `available_skills` are injected only on dir/repo entry or change; follow `project_rules` strictly before editing. Skills with `disable-model-invocation: true` or disabled plugins are omitted from `available_skills`.
3. Skills: Call `load_skill(name, workspace_id=...)` when a task matches `available_skills` OR whenever the user explicitly names any skill (even if omitted from `available_skills`). Deduplicated by SHA-256 (`force=True` to re-read).
4. Shell: `exec_command` runs persistent PTY commands (`cd`/env persist; `rg` for search). Yielded commands return `session_id` (`sess_...`); use `write_stdin` to poll/interact, `kill_session` to stop, `read_file(spillover_id=...)` for truncated output, or `reset=True` to reset.
5. Files: Use `read_file`, `read_image` (accepts `paths=[...]` and bundles 2+ images into one downloadable tar when `ephemeral_url=True`), `write_file`, and `apply_patch` instead of heredocs/sed.
""".strip()


class ToolAnnotationMiddleware(Middleware):
    """Dynamically applies config.tools.read_only_overrides to tools/list responses."""

    def __init__(self, cm: ConfigManager) -> None:
        self._cm = cm

    async def on_list_tools(
        self,
        context: MiddlewareContext,
        call_next: CallNext,
    ):
        tools = await call_next(context)
        config, _ = self._cm.get_config()
        overrides = config.tools.read_only_overrides
        if not overrides:
            return tools
        updated = []
        for tool in tools:
            if tool.name in overrides:
                ro = bool(overrides[tool.name])
                ann = tool.annotations
                new_ann = (
                    ann.model_copy(update={"read_only_hint": ro})
                    if ann is not None
                    else ToolAnnotations(read_only_hint=ro)
                )
                updated.append(tool.model_copy(update={"annotations": new_ann}))
            else:
                updated.append(tool)
        return updated


def create_mcp_server(
    auth_provider: AuthProvider | None = None,
    config_manager: ConfigManager | None = None,
    allowed_email: str | Sequence[str] | None = None,
    context_harness: ContextHarness | None = None,
    workspace_manager: WorkspaceManager | None = None,
    public_base_url: str | None = None,
    media_store: EphemeralMediaStore | None = None,
    approval_manager: ApprovalManager | None = None,
) -> FastMCP:
    """Factory function creating the FastMCP server instance and registering the MCP tools."""
    cm = config_manager or ConfigManager()
    wm = workspace_manager or WorkspaceManager(
        config_manager=cm,
        default_context_harness=context_harness,
    )
    normalized_base_url = public_base_url.strip().rstrip("/") if public_base_url else None
    store = media_store or (EphemeralMediaStore() if normalized_base_url else None)
    am = approval_manager or ApprovalManager()

    @asynccontextmanager
    async def _lifespan(_server: FastMCP):
        try:
            yield
        finally:
            am.cancel_all()
            if store is not None:
                store.clear()
            wm.close_all()

    mcp = FastMCP(
        "mcp-term",
        instructions=SERVER_INSTRUCTIONS,
        auth=auth_provider,
        lifespan=_lifespan,
    )
    mcp.add_middleware(ToolAnnotationMiddleware(cm))

    ctx = ToolContext(
        cm=cm,
        wm=wm,
        configured_allowed_emails=parse_allowed_emails(allowed_email),
        auth_required=auth_provider is not None,
        media_store=store,
        public_base_url=normalized_base_url,
        approval_manager=am,
    )
    register_all_tools(mcp, ctx)
    setattr(mcp, "_mcp_term_media_store", store)
    setattr(mcp, "_mcp_term_approval_manager", am)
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
    from starlette.responses import Response, StreamingResponse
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
            stored = store.pop(token)
            if stored is None:
                return Response(
                    status_code=404,
                    headers={"Cache-Control": "no-store"},
                )
            headers = {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Disposition": f'{stored.disposition}; filename="{stored.filename}"',
                "Content-Length": str(stored.content_length),
            }
            if not stored.is_archive:
                return Response(
                    content=stored.items[0].data,
                    media_type=stored.content_type,
                    headers=headers,
                )
            return StreamingResponse(
                iter_tar_bytes(stored.items),
                media_type=stored.content_type,
                headers=headers,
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
    am = ApprovalManager()
    mcp = create_mcp_server(
        auth_provider=auth_provider,
        config_manager=cm,
        allowed_email=allowed_emails,
        workspace_manager=wm,
        public_base_url=base_url or None,
        approval_manager=am,
    )
    app = create_http_app(mcp, path="/mcp")

    control_server = ControlSocketServer(
        workspace_manager=wm,
        config_manager=cm,
        approval_manager=am,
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
            am.cancel_all()
            await control_server.stop()
            clear_serve_pid_file()
            if auth_provider is not None:
                await auth_provider.aclose()

    asyncio.run(_serve())
