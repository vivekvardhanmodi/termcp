"""Local-only Starlette HTTP + SSE backend for the mcp-term Control Plane GUI."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import time
from typing import Any
from urllib.parse import urlparse

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from mcp_term.audit import get_audit_path, read_audit_records, summarize_audit_records
from mcp_term.config import (
    Config,
    get_config_path,
    load_config,
    match_mode_rule,
    save_config,
)
from mcp_term.control_ipc import send_control_request
from mcp_term.lifecycle import (
    LOOPBACK_HOSTS,
    SHELL_ESCAPE_BINARIES,
    get_secrets_status,
    get_serve_log_path,
    get_serve_status,
    get_tailscale_funnel_status,
    initialize_runtime,
    panic_kill,
    read_serve_logs,
    restart_serve_detached,
    start_serve_detached,
    stop_serve_processes,
    tunnel_down,
    tunnel_up,
    update_secrets,
)

UI_STATIC_DIR = Path(__file__).resolve().parent / "ui_static"


def _parse_authority(host_or_origin: str) -> tuple[str, int | None]:
    raw = host_or_origin.strip()
    if not raw:
        return "", None
    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if port is None and "://" in raw:
            port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None
        return host, port
    except ValueError:
        return "", None


def format_http_url(host: str, port: int) -> str:
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{formatted_host}:{port}"


class LoopbackGuardMiddleware(BaseHTTPMiddleware):
    """Silently blocks DNS rebinding and cross-origin/cross-port CSRF against localhost."""

    async def dispatch(self, request: Request, call_next) -> Response:
        host_header = request.headers.get("host")
        req_host = ""
        req_port: int | None = None
        if host_header is not None:
            req_host, req_port = _parse_authority(host_header)
            if not req_host or req_host not in LOOPBACK_HOSTS:
                return JSONResponse(
                    {"error": f"Forbidden non-loopback Host header '{host_header}'."},
                    status_code=403,
                )

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
            if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
                return JSONResponse(
                    {"error": f"Forbidden Sec-Fetch-Site '{sec_fetch_site}'."},
                    status_code=403,
                )

            origin = request.headers.get("origin")
            if origin is not None:
                orig_host, orig_port = _parse_authority(origin)
                if not orig_host or orig_host not in LOOPBACK_HOSTS:
                    return JSONResponse(
                        {"error": f"Forbidden cross-origin request from '{origin}'."},
                        status_code=403,
                    )
                if host_header is not None and (
                    orig_host != req_host or (orig_port or 80) != (req_port or 80)
                ):
                    return JSONResponse(
                        {"error": f"Forbidden cross-port/cross-host Origin '{origin}'."},
                        status_code=403,
                    )

            content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if content_type and content_type != "application/json":
                return JSONResponse(
                    {"error": f"Unsupported Content-Type '{content_type}'; expected application/json."},
                    status_code=415,
                )

        return await call_next(request)


async def _fetch_workspaces_safe() -> tuple[bool, list[dict[str, Any]]]:
    try:
        resp = await send_control_request("list_workspaces", timeout=1.5)
        if resp.get("ok"):
            return True, list(resp.get("data", {}).get("workspaces", []))
    except Exception:
        pass
    return False, []


def _config_warnings(cfg: Config) -> list[str]:
    warnings: list[str] = []
    risky = sorted(cmd for cmd in cfg.allowlist.commands if cmd in SHELL_ESCAPE_BINARIES)
    if risky:
        warnings.append(
            f"Allowlist includes shell-escape binaries ({', '.join(risky)}) that can run arbitrary commands."
        )
    if cfg.mode == "unrestricted":
        warnings.append(
            "Default Security Mode is 'unrestricted': new Task Workspaces without a Mode Rule run directly on the host."
        )
    return warnings


def _filter_audit_records(
    records: list[dict[str, Any]],
    *,
    mode: str | None = None,
    allowed: str | None = None,
    workspace_id: str | None = None,
    session_id: str | None = None,
    tool: str | None = None,
    query: str | None = None,
) -> list[dict[str, Any]]:
    out = records
    if mode and mode != "all":
        out = [r for r in out if r.get("mode") == mode]
    if allowed == "true":
        out = [r for r in out if r.get("allowed") is True]
    elif allowed == "false":
        out = [r for r in out if r.get("allowed") is False]
    if workspace_id:
        out = [r for r in out if (r.get("workspace_id") or "").startswith(workspace_id)]
    if session_id:
        out = [r for r in out if (r.get("session_id") or "").startswith(session_id)]
    if tool and tool != "all":
        out = [r for r in out if (r.get("tool") or "") == tool]
    if query:
        q = query.lower()
        out = [
            r
            for r in out
            if q in str(r.get("command") or "").lower()
            or q in str(r.get("output") or "").lower()
            or q in str(r.get("error") or "").lower()
            or q in str(r.get("cwd") or "").lower()
        ]
    return out


async def _read_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw:
        return {}
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object.")
    return data


def _parse_port(raw: Any, default: int = 8000) -> int:
    val = default if raw is None or raw == "" else raw
    if isinstance(val, bool):
        raise ValueError("Port must be an integer between 1 and 65535.")
    try:
        port = int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid port '{raw}'.") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Port {port} out of range (1-65535).")
    return port


async def _control_ipc_response(
    action: str, payload: dict[str, Any] | None = None
) -> JSONResponse:
    try:
        resp = await send_control_request(action, payload)
    except Exception as exc:
        return JSONResponse({"error": f"Control socket unavailable: {exc}"}, status_code=503)
    if not resp.get("ok"):
        return JSONResponse({"error": resp.get("error", "Failed")}, status_code=400)
    return JSONResponse(resp["data"])


def create_ui_app(*, static_dir: Path | None = None) -> Starlette:
    """Creates the Starlette Control Plane API and SPA static file server."""
    resolved_static = static_dir or UI_STATIC_DIR
    tunnel_cache: dict[str, Any] = {"ts": 0.0, "data": None}
    tunnel_lock = asyncio.Lock()
    audit_cache: dict[str, Any] = {
        "key": None,
        "summary": summarize_audit_records([]),
        "recent": [],
    }

    async def _get_tunnel_cached(force: bool = False) -> dict[str, Any]:
        async with tunnel_lock:
            now = time.monotonic()
            if not force and tunnel_cache["data"] is not None and (now - tunnel_cache["ts"]) < 6.0:
                return tunnel_cache["data"]
            data = await asyncio.to_thread(get_tailscale_funnel_status)
            tunnel_cache["ts"] = time.monotonic()
            tunnel_cache["data"] = data
            return data

    def _get_cached_audit_overview() -> tuple[dict[str, Any], list[dict[str, Any]]]:
        audit_path = get_audit_path()
        try:
            st = audit_path.stat()
            cache_key = (str(audit_path), st.st_mtime_ns, st.st_size)
        except OSError:
            cache_key = (str(audit_path), None, 0)

        if audit_cache["key"] != cache_key:
            all_records = read_audit_records(tail=None)
            audit_cache["key"] = cache_key
            audit_cache["summary"] = summarize_audit_records(all_records)
            audit_cache["recent"] = list(reversed(all_records[-25:]))
        return audit_cache["summary"], audit_cache["recent"]

    async def _get_serve_and_workspaces() -> tuple[dict[str, Any], bool, list[dict[str, Any]]]:
        serve_status = await get_serve_status()
        if serve_status.get("control_socket_connected"):
            try:
                resp = await send_control_request("overview", timeout=1.5)
                if resp.get("ok"):
                    data = resp.get("data", {})
                    return serve_status, True, list(data.get("workspaces", []))
            except Exception:
                pass
        return serve_status, False, []

    async def _build_overview(*, force_tunnel: bool = False) -> dict[str, Any]:
        cfg = load_config()
        (serve_status, ipc_connected, workspaces), tunnel_status = await asyncio.gather(
            _get_serve_and_workspaces(),
            _get_tunnel_cached(force=force_tunnel),
        )
        summary, recent = _get_cached_audit_overview()
        return {
            "serve": serve_status,
            "tunnel": tunnel_status,
            "secrets": get_secrets_status(),
            "config": cfg.model_dump(),
            "config_path": str(get_config_path()),
            "config_warnings": _config_warnings(cfg),
            "escape_binaries": sorted(SHELL_ESCAPE_BINARIES),
            "ipc_connected": ipc_connected,
            "workspaces": workspaces,
            "audit_summary": summary,
            "recent_audit": recent,
            "serve_logs": read_serve_logs(tail=120),
        }

    async def api_overview(request: Request) -> JSONResponse:
        force_tunnel = request.query_params.get("refresh_tunnel") == "1"
        try:
            return JSONResponse(await _build_overview(force_tunnel=force_tunnel))
        except Exception as exc:
            return JSONResponse({"error": f"Failed to load overview: {exc}"}, status_code=400)

    async def api_get_config(_request: Request) -> JSONResponse:
        try:
            cfg = load_config()
        except Exception as exc:
            return JSONResponse({"error": f"Invalid config.toml: {exc}"}, status_code=400)
        return JSONResponse(
            {
                "config": cfg.model_dump(),
                "config_path": str(get_config_path()),
                "warnings": _config_warnings(cfg),
                "escape_binaries": sorted(SHELL_ESCAPE_BINARIES),
            }
        )

    async def api_put_config(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            if not body:
                raise ValueError("Request body must contain configuration fields.")
            payload = body.get("config") if "config" in body else body
            if not isinstance(payload, dict) or not payload:
                raise ValueError("Configuration payload cannot be empty.")
            cfg = Config.model_validate(payload)
        except Exception as exc:
            return JSONResponse({"error": f"Invalid configuration: {exc}"}, status_code=400)

        save_config(cfg)
        return JSONResponse(
            {
                "config": cfg.model_dump(),
                "config_path": str(get_config_path()),
                "warnings": _config_warnings(cfg),
            }
        )

    async def api_resolve_path(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            raw_path = str(body.get("path") or "").strip()
            if not raw_path:
                return JSONResponse({"error": "Path is required."}, status_code=400)
            cfg = load_config()
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        if raw_path == "/workspace" or raw_path.startswith("/workspace/"):
            return JSONResponse(
                {
                    "path": raw_path,
                    "effective_mode": "sandbox" if cfg.mode == "sandbox" else cfg.mode,
                    "matched_rule_root": cfg.sandbox.workspace_dir if cfg.mode == "sandbox" else None,
                    "source": "default_mode",
                }
            )

        matched = match_mode_rule(raw_path, cfg)
        return JSONResponse(
            {
                "path": raw_path,
                "effective_mode": matched.mode,
                "matched_rule_root": matched.matched_rule_root,
                "source": "mode_rule" if matched.matched_rule_root is not None else "default_mode",
            }
        )

    async def api_init(_request: Request) -> JSONResponse:
        result = await asyncio.to_thread(initialize_runtime)
        return JSONResponse(result)

    async def api_get_secrets(_request: Request) -> JSONResponse:
        return JSONResponse(get_secrets_status())

    async def api_put_secrets(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        def _opt_str(key: str) -> str | None:
            if key not in body or body[key] is None:
                return None
            return str(body[key])

        updated = await asyncio.to_thread(
            update_secrets,
            google_client_id=_opt_str("google_client_id"),
            google_client_secret=_opt_str("google_client_secret"),
            allowed_email=_opt_str("allowed_email"),
            base_url=_opt_str("base_url"),
            regenerate_keys=bool(body.get("regenerate_keys", False)),
        )
        serve_status = await get_serve_status()
        return JSONResponse({"secrets": updated, "serve": serve_status})

    async def api_serve_start(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            host = str(body.get("host") or "127.0.0.1")
            port = _parse_port(body.get("port"), 8000)
            status = await start_serve_detached(host=host, port=port)
        except (ValueError, RuntimeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"serve": status})

    async def api_serve_stop(_request: Request) -> JSONResponse:
        killed = await asyncio.to_thread(stop_serve_processes)
        return JSONResponse({"stopped": killed, "serve": await get_serve_status()})

    async def api_serve_restart(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            host = str(body.get("host") or "127.0.0.1")
            port = _parse_port(body.get("port"), 8000)
            status = await restart_serve_detached(host=host, port=port)
        except (ValueError, RuntimeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"serve": status})

    async def api_serve_logs(request: Request) -> JSONResponse:
        try:
            tail = max(1, min(2000, int(request.query_params.get("tail", "200"))))
        except ValueError:
            tail = 200
        return JSONResponse(
            {
                "log_path": str(get_serve_log_path()),
                "lines": read_serve_logs(tail=tail),
            }
        )

    async def api_tunnel_status(_request: Request) -> JSONResponse:
        return JSONResponse(await _get_tunnel_cached(force=True))

    async def api_tunnel_up(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            port = _parse_port(body.get("port"), 8000)
            res = await asyncio.to_thread(tunnel_up, port)
        except (ValueError, RuntimeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        tunnel_cache["ts"] = time.monotonic()
        tunnel_cache["data"] = res["status"]
        return JSONResponse(res)

    async def api_tunnel_down(_request: Request) -> JSONResponse:
        res = await asyncio.to_thread(tunnel_down)
        tunnel_cache["ts"] = time.monotonic()
        tunnel_cache["data"] = res["status"]
        return JSONResponse(res)

    async def api_panic_kill(_request: Request) -> JSONResponse:
        res = await asyncio.to_thread(panic_kill)
        tunnel_cache["ts"] = time.monotonic()
        tunnel_cache["data"] = res["tunnel"]
        return JSONResponse({**res, "serve": await get_serve_status()})

    async def api_workspaces(_request: Request) -> JSONResponse:
        connected, workspaces = await _fetch_workspaces_safe()
        return JSONResponse({"connected": connected, "workspaces": workspaces})

    async def api_workspace_mode(request: Request) -> JSONResponse:
        workspace_id = request.path_params["workspace_id"]
        try:
            body = await _read_json_body(request)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        raw_mode = body.get("mode")
        if raw_mode is not None and raw_mode not in ("allowlist", "unrestricted"):
            return JSONResponse(
                {"error": "Mode override must be 'allowlist', 'unrestricted', or null."},
                status_code=400,
            )
        return await _control_ipc_response(
            "set_workspace_mode",
            {"workspace_id": workspace_id, "mode": raw_mode},
        )

    async def api_workspace_close(request: Request) -> JSONResponse:
        workspace_id = request.path_params["workspace_id"]
        return await _control_ipc_response(
            "close_workspace", {"workspace_id": workspace_id}
        )

    async def api_session_kill(request: Request) -> JSONResponse:
        workspace_id = request.path_params["workspace_id"]
        session_id = request.path_params["session_id"]
        try:
            body = await _read_json_body(request)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        sig = str(body.get("signal") or "SIGKILL")
        return await _control_ipc_response(
            "kill_session",
            {"workspace_id": workspace_id, "session_id": session_id, "signal": sig},
        )

    async def api_workspaces_reset_all(_request: Request) -> JSONResponse:
        return await _control_ipc_response("reset_all_workspaces")

    async def api_audit(request: Request) -> JSONResponse:
        qp = request.query_params
        try:
            tail = max(1, min(1000, int(qp.get("tail", "100"))))
        except ValueError:
            tail = 100
        all_records = read_audit_records(tail=None)
        filtered = _filter_audit_records(
            all_records,
            mode=qp.get("mode"),
            allowed=qp.get("allowed"),
            workspace_id=qp.get("workspace_id"),
            session_id=qp.get("session_id"),
            tool=qp.get("tool"),
            query=qp.get("q"),
        )
        summary = summarize_audit_records(filtered)
        recent = list(reversed(filtered[-tail:]))
        return JSONResponse(
            {
                "audit_path": str(get_audit_path()),
                "total_matching": len(filtered),
                "summary": summary,
                "records": recent,
            }
        )

    async def api_events(request: Request) -> StreamingResponse:
        async def _stream():
            last_sig = ""
            while True:
                if await request.is_disconnected():
                    break
                try:
                    snapshot = await _build_overview()
                except Exception as exc:
                    err_payload = json.dumps({"error": str(exc)}, ensure_ascii=False)
                    yield f"event: error\ndata: {err_payload}\n\n"
                    await asyncio.sleep(1.5)
                    continue

                sig_obj = {
                    **snapshot,
                    "serve": {**snapshot["serve"], "uptime_seconds": None},
                }
                sig = json.dumps(sig_obj, ensure_ascii=False, sort_keys=True)
                if sig != last_sig:
                    last_sig = sig
                    encoded = json.dumps(snapshot, ensure_ascii=False)
                    yield f"event: snapshot\ndata: {encoded}\n\n"
                else:
                    yield ": keepalive\n\n"
                await asyncio.sleep(1.5)

        return StreamingResponse(
            _stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    async def spa_serve(request: Request) -> Response:
        rel_path = request.path_params.get("full_path", "").lstrip("/")
        if rel_path:
            try:
                base = resolved_static.resolve()
                candidate = (base / rel_path).resolve()
                if candidate.is_relative_to(base) and candidate.is_file():
                    return FileResponse(candidate)
            except (OSError, ValueError):
                pass
        index_file = resolved_static / "index.html"
        if index_file.is_file():
            return FileResponse(index_file)
        return JSONResponse(
            {
                "message": "Control Plane API is running, but the frontend bundle has not been built yet.",
                "hint": "Run `npm --prefix web run build` to compile the SPA into src/mcp_term/ui_static.",
            },
            status_code=503,
        )

    routes: list[Any] = [
        Route("/api/overview", api_overview, methods=["GET"]),
        Route("/api/config", api_get_config, methods=["GET"]),
        Route("/api/config", api_put_config, methods=["PUT"]),
        Route("/api/config/resolve-path", api_resolve_path, methods=["POST"]),
        Route("/api/init", api_init, methods=["POST"]),
        Route("/api/secrets", api_get_secrets, methods=["GET"]),
        Route("/api/secrets", api_put_secrets, methods=["PUT"]),
        Route("/api/serve/start", api_serve_start, methods=["POST"]),
        Route("/api/serve/stop", api_serve_stop, methods=["POST"]),
        Route("/api/serve/restart", api_serve_restart, methods=["POST"]),
        Route("/api/serve/logs", api_serve_logs, methods=["GET"]),
        Route("/api/tunnel/status", api_tunnel_status, methods=["GET"]),
        Route("/api/tunnel/up", api_tunnel_up, methods=["POST"]),
        Route("/api/tunnel/down", api_tunnel_down, methods=["POST"]),
        Route("/api/kill", api_panic_kill, methods=["POST"]),
        Route("/api/workspaces", api_workspaces, methods=["GET"]),
        Route("/api/workspaces/reset-all", api_workspaces_reset_all, methods=["POST"]),
        Route("/api/workspaces/{workspace_id}/mode", api_workspace_mode, methods=["POST"]),
        Route("/api/workspaces/{workspace_id}/close", api_workspace_close, methods=["POST"]),
        Route(
            "/api/workspaces/{workspace_id}/sessions/{session_id}/kill",
            api_session_kill,
            methods=["POST"],
        ),
        Route("/api/audit", api_audit, methods=["GET"]),
        Route("/api/events", api_events, methods=["GET"]),
        Route("/", spa_serve, methods=["GET"]),
        Route("/{full_path:path}", spa_serve, methods=["GET"]),
    ]

    app = Starlette(routes=routes)
    app.add_middleware(LoopbackGuardMiddleware)
    return app


def run_ui_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    open_browser: bool = True,
) -> None:
    """Starts the local-only Control Plane web UI server."""
    if host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback host '{host}'. Control Plane UI must bind to loopback only."
        )

    import threading
    import uvicorn
    import webbrowser

    url = format_http_url(host, port)
    app = create_ui_app()

    if open_browser:
        def _open() -> None:
            time.sleep(0.5)
            try:
                webbrowser.open(url)
            except Exception:
                pass

        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
    )
