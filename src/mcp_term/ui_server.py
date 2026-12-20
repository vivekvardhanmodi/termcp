"""Local-only Starlette HTTP + SSE backend for the mcp-term Control Plane GUI."""

from __future__ import annotations

import asyncio
import errno
import json
import os
from pathlib import Path
import threading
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
    get_tool_metadata,
    load_config,
    match_mode_rule,
    safe_resolve_path,
    save_config,
)
from mcp_term.control_ipc import send_control_request
from mcp_term.workspace import is_protected_host_path
from mcp_term.lifecycle import (
    LOOPBACK_HOSTS,
    SHELL_ESCAPE_BINARIES,
    PortInUseError,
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
MAX_DIR_ENTRIES = 500


def _list_subdirectories(
    raw_path: str | None, *, show_hidden: bool = False
) -> tuple[int, dict[str, Any]]:
    home_resolved = safe_resolve_path(Path.home(), follow_symlinks=True)
    home_str = str(home_resolved) if home_resolved is not None and home_resolved.is_dir() else "/"

    cleaned = (raw_path or "").strip()
    if not cleaned:
        target = Path(home_str)
    else:
        if "\x00" in cleaned:
            return 400, {"error": "Invalid directory path: contains null byte."}
        if not (cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")):
            return 400, {"error": "Directory path must be absolute (or start with '~/')."}
        resolved = safe_resolve_path(cleaned, follow_symlinks=True)
        if resolved is None:
            return 400, {"error": f"Invalid directory path: '{cleaned}'."}
        target = resolved

    if is_protected_host_path(target):
        return 403, {"error": "Access to mcp-term configuration or data directories is blocked."}
    if not target.exists():
        return 404, {"error": f"Directory does not exist: '{target}'."}
    if not target.is_dir():
        return 400, {"error": f"Path is not a directory: '{target}'."}

    entries: list[dict[str, str]] = []
    truncated = False
    try:
        with os.scandir(target) as it:
            for entry in it:
                name = entry.name
                if not show_hidden and name.startswith("."):
                    continue
                try:
                    if not entry.is_dir(follow_symlinks=True):
                        continue
                    entry_path = safe_resolve_path(entry.path, follow_symlinks=True)
                    if entry_path is None or is_protected_host_path(entry_path):
                        continue
                except OSError:
                    continue
                entries.append({"name": name, "path": str(entry_path)})
    except PermissionError:
        return 403, {"error": f"Permission denied: '{target}'."}
    except OSError as exc:
        return 400, {"error": f"Cannot list directory '{target}': {exc}"}

    entries.sort(key=lambda item: (item["name"].lower(), item["name"]))
    if len(entries) > MAX_DIR_ENTRIES:
        entries = entries[:MAX_DIR_ENTRIES]
        truncated = True

    parent = str(target.parent) if target.parent != target else None
    if parent is not None and is_protected_host_path(Path(parent)):
        parent = None

    return 200, {
        "path": str(target),
        "parent": parent,
        "home": home_str,
        "entries": entries,
        "truncated": truncated,
        "show_hidden": show_hidden,
    }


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


def _error_response(message: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse({"error": message, "detail": message}, status_code=status_code)


def create_ui_app(
    *,
    static_dir: Path | None = None,
    bound_host: str | None = None,
    bound_port: int | None = None,
) -> Starlette:
    """Creates the Starlette Control Plane API and SPA static file server."""
    resolved_static = static_dir or UI_STATIC_DIR
    tunnel_cache: dict[str, Any] = {"ts": 0.0, "data": None}
    tunnel_lock = asyncio.Lock()
    audit_cache_lock = threading.Lock()
    audit_cache: dict[str, Any] = {
        "key": None,
        "path": None,
        "dev": None,
        "ino": None,
        "offset": 0,
        "anchor": b"",
        "records": [],
        "recent": [],
    }

    def _check_ui_port_collision(host: str, port: int) -> JSONResponse | None:
        if bound_port is None or port != bound_port:
            return None
        ui_host = (bound_host or "127.0.0.1").lower()
        req_host = host.lower()
        same_iface = (
            req_host == ui_host
            or (
                req_host in LOOPBACK_HOSTS
                and (ui_host in LOOPBACK_HOSTS or ui_host in {"0.0.0.0", "::"})
            )
        )
        if same_iface:
            return _error_response(
                f"Port {port} is already bound by the Control Plane UI ({ui_host}:{bound_port}). "
                "Choose a different port for mcp-term serve (for example 8000).",
                status_code=409,
            )
        return None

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
        path_str = str(audit_path)
        try:
            st = audit_path.stat()
            cache_key = (path_str, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            st = None
            cache_key = (path_str, None, None, None, 0)

        with audit_cache_lock:
            if audit_cache["key"] != cache_key:
                can_append = (
                    st is not None
                    and audit_cache["path"] == path_str
                    and audit_cache["dev"] == st.st_dev
                    and audit_cache["ino"] == st.st_ino
                    and 0 <= audit_cache["offset"] <= st.st_size
                )
                if can_append:
                    new_records: list[dict[str, Any]] = []
                    old_offset = audit_cache["offset"]
                    try:
                        with open(audit_path, "rb") as f:
                            fst = os.fstat(f.fileno())
                            if (
                                fst.st_dev != audit_cache["dev"]
                                or fst.st_ino != audit_cache["ino"]
                                or old_offset > fst.st_size
                            ):
                                can_append = False
                            else:
                                if old_offset > 0:
                                    anchor_len = len(audit_cache["anchor"])
                                    f.seek(old_offset - anchor_len)
                                    if f.read(anchor_len) != audit_cache["anchor"]:
                                        can_append = False
                                else:
                                    f.seek(0)
                            if can_append:
                                raw_tail = f.read()
                                last_nl = raw_tail.rfind(b"\n")
                                if last_nl != -1:
                                    complete_bytes = raw_tail[: last_nl + 1]
                                    for raw_line in complete_bytes.split(b"\n"):
                                        stripped = raw_line.strip()
                                        if not stripped:
                                            continue
                                        try:
                                            new_records.append(json.loads(stripped))
                                        except (json.JSONDecodeError, UnicodeDecodeError):
                                            continue
                                    new_offset = old_offset + last_nl + 1
                                    if len(complete_bytes) >= 64:
                                        new_anchor = complete_bytes[-64:]
                                    else:
                                        new_anchor = (audit_cache["anchor"] + complete_bytes)[-64:]
                                    if new_records:
                                        audit_cache["records"].extend(new_records)
                                        audit_cache["recent"] = list(reversed(audit_cache["records"][-25:]))
                                    audit_cache["offset"] = new_offset
                                    audit_cache["anchor"] = new_anchor
                                cache_key = (path_str, fst.st_dev, fst.st_ino, fst.st_mtime_ns, fst.st_size)
                    except OSError:
                        can_append = False
                if not can_append:
                    all_records: list[dict[str, Any]] = []
                    try:
                        with open(audit_path, "rb") as f:
                            fst = os.fstat(f.fileno())
                            raw_all = f.read()
                        last_nl = raw_all.rfind(b"\n")
                        complete_bytes = raw_all[: last_nl + 1] if last_nl != -1 else b""
                        for raw_line in complete_bytes.split(b"\n"):
                            stripped = raw_line.strip()
                            if not stripped:
                                continue
                            try:
                                all_records.append(json.loads(stripped))
                            except (json.JSONDecodeError, UnicodeDecodeError):
                                continue
                        audit_cache["records"] = all_records
                        audit_cache["recent"] = list(reversed(all_records[-25:]))
                        audit_cache["path"] = path_str
                        audit_cache["dev"] = fst.st_dev
                        audit_cache["ino"] = fst.st_ino
                        audit_cache["offset"] = len(complete_bytes)
                        audit_cache["anchor"] = complete_bytes[-64:]
                        cache_key = (path_str, fst.st_dev, fst.st_ino, fst.st_mtime_ns, fst.st_size)
                    except OSError:
                        audit_cache["records"] = []
                        audit_cache["recent"] = []
                        audit_cache["path"] = path_str
                        audit_cache["dev"] = None
                        audit_cache["ino"] = None
                        audit_cache["offset"] = 0
                        audit_cache["anchor"] = b""
                        cache_key = (path_str, None, None, None, 0)
                audit_cache["key"] = cache_key
            records = list(audit_cache["records"])
            recent = audit_cache["recent"]

        # Recompute outside the file cache miss so rolling 1h/1m command rates stay current as time passes.
        return summarize_audit_records(records), recent

    async def _get_serve_and_workspaces(
        *, ui_client: bool = False
    ) -> tuple[dict[str, Any], bool, list[dict[str, Any]], list[dict[str, Any]]]:
        serve_status = await get_serve_status()
        if serve_status.get("control_socket_connected"):
            try:
                resp = await send_control_request(
                    "overview",
                    {"ui_client": True} if ui_client else None,
                    timeout=1.5,
                )
                if resp.get("ok"):
                    data = resp.get("data", {})
                    return (
                        serve_status,
                        True,
                        list(data.get("workspaces", [])),
                        list(data.get("pending_approvals", [])),
                    )
            except Exception:
                pass
        return serve_status, False, [], []

    def _read_local_overview_files() -> tuple[Config, dict[str, Any], dict[str, Any], list[dict[str, Any]], list[str]]:
        cfg = load_config()
        secrets = get_secrets_status()
        summary, recent = _get_cached_audit_overview()
        logs = read_serve_logs(tail=120)
        return cfg, secrets, summary, recent, logs

    def _get_ui_build_id() -> str:
        index_file = resolved_static / "index.html"
        try:
            st = index_file.stat()
            return f"{st.st_mtime_ns}:{st.st_size}"
        except OSError:
            return "none"

    async def _build_overview(
        *, force_tunnel: bool = False, ui_client: bool = False
    ) -> dict[str, Any]:
        (
            (serve_status, ipc_connected, workspaces, pending_approvals),
            tunnel_status,
            (cfg, secrets, summary, recent, logs),
        ) = await asyncio.gather(
            _get_serve_and_workspaces(ui_client=ui_client),
            _get_tunnel_cached(force=force_tunnel),
            asyncio.to_thread(_read_local_overview_files),
        )
        return {
            "serve": serve_status,
            "tunnel": tunnel_status,
            "secrets": secrets,
            "config": cfg.model_dump(),
            "config_path": str(get_config_path()),
            "config_warnings": _config_warnings(cfg),
            "escape_binaries": sorted(SHELL_ESCAPE_BINARIES),
            "tool_metadata": get_tool_metadata(),
            "ui_build_id": _get_ui_build_id(),
            "ipc_connected": ipc_connected,
            "workspaces": workspaces,
            "pending_approvals": pending_approvals,
            "audit_summary": summary,
            "recent_audit": recent,
            "serve_logs": logs,
        }

    async def api_overview(request: Request) -> JSONResponse:
        force_tunnel = request.query_params.get("refresh_tunnel") == "1"
        try:
            return JSONResponse(
                await _build_overview(force_tunnel=force_tunnel, ui_client=True)
            )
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
                "tool_metadata": get_tool_metadata(),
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
            if cfg.mode == "sandbox":
                return JSONResponse(
                    {
                        "path": raw_path,
                        "effective_mode": "sandbox",
                        "matched_rule_root": cfg.sandbox.workspace_dir,
                        "source": "default_mode",
                    }
                )

        lex = safe_resolve_path(raw_path, follow_symlinks=False)
        if lex is not None:
            lex_match = match_mode_rule(lex, cfg, follow_symlinks=False)
            if lex_match.mode == "sandbox":
                return JSONResponse(
                    {
                        "path": raw_path,
                        "effective_mode": lex_match.mode,
                        "matched_rule_root": lex_match.matched_rule_root,
                        "source": "mode_rule" if lex_match.matched_rule_root is not None else "default_mode",
                    }
                )

        matched = match_mode_rule(raw_path, cfg, follow_symlinks=True)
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
            host = str(body.get("host") or "127.0.0.1").strip() or "127.0.0.1"
            port = _parse_port(body.get("port"), 8000)
        except ValueError as exc:
            return _error_response(str(exc), status_code=400)

        collision = _check_ui_port_collision(host, port)
        if collision is not None:
            return collision

        try:
            status = await start_serve_detached(host=host, port=port)
        except ValueError as exc:
            return _error_response(str(exc), status_code=400)
        except PortInUseError as exc:
            return _error_response(str(exc), status_code=409)
        except RuntimeError as exc:
            return _error_response(str(exc), status_code=400)
        except OSError as exc:
            return _error_response(
                str(exc),
                status_code=409 if exc.errno == errno.EADDRINUSE else 500,
            )

        if not status.get("running") or not status.get("control_socket_connected"):
            return _error_response(
                f"mcp-term serve failed to stay running on {host}:{port}.",
                status_code=500,
            )
        return JSONResponse({"serve": status})

    async def api_serve_stop(_request: Request) -> JSONResponse:
        killed = await asyncio.to_thread(stop_serve_processes)
        return JSONResponse({"stopped": killed, "serve": await get_serve_status()})

    async def api_serve_restart(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            raw_host = body.get("host")
            host = str(raw_host).strip() if raw_host is not None and str(raw_host).strip() else None
            raw_port = body.get("port")
            port = _parse_port(raw_port) if raw_port not in (None, "") else None
        except ValueError as exc:
            return _error_response(str(exc), status_code=400)

        if port is not None:
            collision = _check_ui_port_collision(host or "127.0.0.1", port)
            if collision is not None:
                return collision

        try:
            status = await restart_serve_detached(host=host, port=port)
        except ValueError as exc:
            return _error_response(str(exc), status_code=400)
        except PortInUseError as exc:
            return _error_response(str(exc), status_code=409)
        except RuntimeError as exc:
            return _error_response(str(exc), status_code=400)
        except OSError as exc:
            return _error_response(
                str(exc),
                status_code=409 if exc.errno == errno.EADDRINUSE else 500,
            )

        if not status.get("running") or not status.get("control_socket_connected"):
            return _error_response(
                "mcp-term serve failed to stay running after restart.",
                status_code=500,
            )
        return JSONResponse({"serve": status})

    async def api_serve_logs(request: Request) -> JSONResponse:
        try:
            tail = max(1, min(2000, int(request.query_params.get("tail", "200"))))
        except ValueError:
            tail = 200
        lines = await asyncio.to_thread(read_serve_logs, tail=tail)
        return JSONResponse(
            {
                "log_path": str(get_serve_log_path()),
                "lines": lines,
            }
        )

    async def api_tunnel_status(_request: Request) -> JSONResponse:
        return JSONResponse(await _get_tunnel_cached(force=True))

    async def api_tunnel_up(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
            port = _parse_port(body.get("port"), 8000)
            res = await asyncio.to_thread(tunnel_up, port)
        except (ValueError, RuntimeError, OSError) as exc:
            return _error_response(str(exc), status_code=400)
        tunnel_cache["ts"] = time.monotonic()
        tunnel_cache["data"] = res["status"]
        return JSONResponse(res)

    async def api_tunnel_down(_request: Request) -> JSONResponse:
        try:
            res = await asyncio.to_thread(tunnel_down)
        except Exception as exc:
            return _error_response(str(exc), status_code=500)
        tunnel_cache["ts"] = time.monotonic()
        tunnel_cache["data"] = res["status"]
        if not res.get("stopped") and res.get("error"):
            return _error_response(str(res["error"]), status_code=400)
        return JSONResponse(res)

    async def api_panic_kill(_request: Request) -> JSONResponse:
        try:
            res = await asyncio.to_thread(panic_kill)
        except Exception as exc:
            return _error_response(str(exc), status_code=500)
        tunnel_cache["ts"] = time.monotonic()
        tunnel_cache["data"] = res["tunnel"]
        return JSONResponse({**res, "serve": await get_serve_status()})

    async def api_list_dirs(request: Request) -> JSONResponse:
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
            return _error_response(f"Forbidden Sec-Fetch-Site '{sec_fetch_site}'.", status_code=403)
        raw_path = request.query_params.get("path")
        show_hidden = request.query_params.get("show_hidden", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        status_code, payload = await asyncio.to_thread(
            _list_subdirectories, raw_path, show_hidden=show_hidden
        )
        return JSONResponse(payload, status_code=status_code)

    async def api_workspaces(_request: Request) -> JSONResponse:
        connected, workspaces = await _fetch_workspaces_safe()
        return JSONResponse({"connected": connected, "workspaces": workspaces})

    async def api_create_workspace(request: Request) -> JSONResponse:
        try:
            body = await _read_json_body(request)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        raw_path = str(body.get("path") or "").strip()
        if not raw_path:
            return JSONResponse({"error": "Workspace path is required."}, status_code=400)
        payload: dict[str, Any] = {
            "path": raw_path,
            "reuse_existing": bool(body.get("reuse_existing", False)),
            "save_as_rule": bool(body.get("save_as_rule", False)),
        }
        if body.get("key") is not None:
            payload["key"] = body.get("key")
        if "mode" in body:
            payload["mode"] = body.get("mode")
        if "policy_override" in body:
            payload["policy_override"] = body.get("policy_override")
        return await _control_ipc_response("create_workspace", payload)

    async def api_workspace_policy(request: Request) -> JSONResponse:
        workspace_id = request.path_params["workspace_id"]
        try:
            body = await _read_json_body(request)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        payload: dict[str, Any] = {
            "workspace_id": workspace_id,
            "save_as_rule": bool(body.get("save_as_rule", False)),
        }
        if "mode" in body:
            raw_mode = body.get("mode")
            if raw_mode is not None and raw_mode not in ("allowlist", "unrestricted"):
                return JSONResponse(
                    {"error": "Mode override must be 'allowlist', 'unrestricted', or null."},
                    status_code=400,
                )
            payload["mode"] = raw_mode
        if "policy_override" in body:
            payload["policy_override"] = body.get("policy_override")
        return await _control_ipc_response("set_workspace_policy", payload)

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

    async def api_resolve_approval(request: Request) -> JSONResponse:
        approval_id = request.path_params["approval_id"]
        try:
            body = await _read_json_body(request)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        decision = str(body.get("decision") or "").strip().lower()
        if decision not in ("deny", "allow_once", "allow_workspace", "always_allow"):
            return JSONResponse(
                {"error": "Decision must be 'deny', 'allow_once', 'allow_workspace', or 'always_allow'."},
                status_code=400,
            )
        return await _control_ipc_response(
            "resolve_approval",
            {"approval_id": approval_id, "decision": decision},
        )

    async def api_audit(request: Request) -> JSONResponse:
        qp = request.query_params
        try:
            tail = max(1, min(1000, int(qp.get("tail", "100"))))
        except ValueError:
            tail = 100

        def _query_audit() -> tuple[str, int, dict[str, Any], list[dict[str, Any]]]:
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
            return str(get_audit_path()), len(filtered), summary, recent

        audit_path, total_matching, summary, recent = await asyncio.to_thread(_query_audit)
        return JSONResponse(
            {
                "audit_path": audit_path,
                "total_matching": total_matching,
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
                    snapshot = await _build_overview(ui_client=True)
                except Exception as exc:
                    err_payload = json.dumps({"error": str(exc)}, ensure_ascii=False)
                    yield f"event: error\ndata: {err_payload}\n\n"
                    await asyncio.sleep(1.5)
                    continue

                sig_obj = {
                    **snapshot,
                    "serve": {**snapshot["serve"], "uptime_seconds": None},
                    "workspaces": [
                        {
                            **ws,
                            "age_seconds": None,
                            "idle_seconds": None,
                            "ttl_remaining_seconds": None,
                            "sessions": [
                                {**sess, "age_seconds": None}
                                for sess in ws.get("sessions", [])
                            ],
                        }
                        for ws in snapshot.get("workspaces", [])
                    ],
                    "pending_approvals": [
                        {**apr, "remaining_seconds": None}
                        for apr in snapshot.get("pending_approvals", [])
                    ],
                }
                sig = json.dumps(sig_obj, ensure_ascii=False, sort_keys=True)
                if sig != last_sig:
                    last_sig = sig
                    encoded = json.dumps(snapshot, ensure_ascii=False)
                    yield f"event: snapshot\ndata: {encoded}\n\n"
                else:
                    yield ": keepalive\n\n"

                if snapshot.get("ipc_connected"):
                    last_approval_ids = [
                        apr.get("approval_id") for apr in snapshot.get("pending_approvals", [])
                    ]
                    for _ in range(3):
                        await asyncio.sleep(0.5)
                        if await request.is_disconnected():
                            break
                        try:
                            apr_resp = await send_control_request(
                                "list_approvals", {"ui_client": True}, timeout=1.0
                            )
                            if apr_resp.get("ok"):
                                cur_ids = [
                                    apr.get("approval_id")
                                    for apr in apr_resp.get("data", {}).get("pending_approvals", [])
                                ]
                                if cur_ids != last_approval_ids:
                                    break
                        except Exception:
                            break
                else:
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
        if rel_path == "api" or rel_path.startswith("api/"):
            return _error_response(f"Not found: /{rel_path}", status_code=404)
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
            return FileResponse(index_file, headers={"Cache-Control": "no-cache"})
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
        Route("/api/fs/dirs", api_list_dirs, methods=["GET"]),
        Route("/api/workspaces", api_workspaces, methods=["GET"]),
        Route("/api/workspaces", api_create_workspace, methods=["POST"]),
        Route("/api/workspaces/reset-all", api_workspaces_reset_all, methods=["POST"]),
        Route("/api/workspaces/{workspace_id}/policy", api_workspace_policy, methods=["POST"]),
        Route("/api/workspaces/{workspace_id}/mode", api_workspace_mode, methods=["POST"]),
        Route("/api/workspaces/{workspace_id}/close", api_workspace_close, methods=["POST"]),
        Route(
            "/api/workspaces/{workspace_id}/sessions/{session_id}/kill",
            api_session_kill,
            methods=["POST"],
        ),
        Route(
            "/api/approvals/{approval_id}/resolve",
            api_resolve_approval,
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

    import uvicorn
    import webbrowser

    url = format_http_url(host, port)
    app = create_ui_app(bound_host=host, bound_port=port)
    uv_cfg = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(uv_cfg)
    stop_watcher = threading.Event()

    if open_browser:
        def _open_when_ready() -> None:
            deadline = time.monotonic() + 10.0
            while not stop_watcher.is_set() and time.monotonic() < deadline:
                if server.started:
                    try:
                        webbrowser.open(url)
                    except Exception:
                        pass
                    return
                if server.should_exit:
                    return
                stop_watcher.wait(0.05)

        threading.Thread(target=_open_when_ready, daemon=True).start()

    try:
        server.run()
    finally:
        stop_watcher.set()
