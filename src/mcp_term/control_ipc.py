"""Local-only Unix domain socket IPC between mcp-term serve and the Control Plane."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
import time
from typing import Any

from mcp_term.approvals import ApprovalDecision, ApprovalManager
from mcp_term.audit import log_audit
from mcp_term.config import ConfigManager, get_data_dir, load_config, save_config
from mcp_term.workspace import CrossWorkspaceError, WorkspaceManager, WorkspaceNotFoundError

logger = logging.getLogger("mcp_term.control_ipc")

MAX_IPC_LINE_BYTES = 1024 * 1024  # 1 MiB safety cap


def get_control_socket_path() -> Path:
    """Returns the path to the local 0600 Unix domain control socket."""
    override = os.environ.get("MCP_TERM_CONTROL_SOCKET")
    if override:
        return Path(override).expanduser().resolve()
    return get_data_dir() / "control.sock"


class ControlSocketServer:
    """Asyncio Unix domain socket RPC server hosted inside mcp-term serve."""

    def __init__(
        self,
        *,
        workspace_manager: WorkspaceManager,
        config_manager: ConfigManager,
        approval_manager: ApprovalManager | None = None,
        socket_path: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 8000,
        auth_enabled: bool = False,
    ) -> None:
        self.wm = workspace_manager
        self.cm = config_manager
        self.approval_manager = approval_manager
        self.socket_path = socket_path or get_control_socket_path()
        self.host = host
        self.port = port
        self.auth_enabled = auth_enabled
        self.started_at = time.time()
        self._server: asyncio.AbstractServer | None = None
        self._config_lock = asyncio.Lock()

    async def start(self) -> None:
        """Binds the Unix domain socket with 0600 permissions."""
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.socket_path.parent, 0o700)
        except OSError:
            pass

        if self.socket_path.exists() or self.socket_path.is_symlink():
            try:
                self.socket_path.unlink()
            except OSError as exc:
                logger.warning("Could not remove stale control socket %s: %s", self.socket_path, exc)

        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=str(self.socket_path),
            limit=MAX_IPC_LINE_BYTES,
        )
        try:
            os.chmod(self.socket_path, 0o600)
        except OSError:
            pass

    async def stop(self) -> None:
        """Stops the Unix domain socket server and removes the socket file."""
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        if self.socket_path.exists() or self.socket_path.is_symlink():
            try:
                self.socket_path.unlink()
            except OSError:
                pass

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not raw:
                return
            req = json.loads(raw.decode("utf-8"))
            if not isinstance(req, dict):
                resp = {"ok": False, "error": "Invalid IPC request payload."}
            else:
                resp = await self._dispatch(req)
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)}

        try:
            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        action = str(req.get("action") or "").strip()

        if action == "ping":
            return {
                "ok": True,
                "data": {
                    "pid": os.getpid(),
                    "host": self.host,
                    "port": self.port,
                    "auth_enabled": self.auth_enabled,
                    "started_at": self.started_at,
                    "uptime_seconds": round(max(0.0, time.time() - self.started_at), 1),
                    "workspace_count": len(self.wm.workspace_ids),
                },
            }

        if action == "overview":
            if req.get("ui_client") and self.approval_manager is not None:
                self.approval_manager.mark_ui_active()
            cfg, _ = self.cm.get_config()
            workspaces = await self.wm.list_workspaces(cfg)
            return {
                "ok": True,
                "data": {
                    "serve": {
                        "pid": os.getpid(),
                        "host": self.host,
                        "port": self.port,
                        "auth_enabled": self.auth_enabled,
                        "started_at": self.started_at,
                        "uptime_seconds": round(max(0.0, time.time() - self.started_at), 1),
                        "workspace_count": len(workspaces),
                    },
                    "workspaces": workspaces,
                    "pending_approvals": (
                        self.approval_manager.list_pending()
                        if self.approval_manager is not None
                        else []
                    ),
                },
            }

        if action == "list_approvals":
            if req.get("ui_client") and self.approval_manager is not None:
                self.approval_manager.mark_ui_active()
            return {
                "ok": True,
                "data": {
                    "pending_approvals": (
                        self.approval_manager.list_pending()
                        if self.approval_manager is not None
                        else []
                    )
                },
            }

        if action == "resolve_approval":
            if self.approval_manager is None:
                return {"ok": False, "error": "Approval manager is not enabled."}
            approval_id = str(req.get("approval_id") or "").strip()
            raw_decision = str(req.get("decision") or "").strip().lower()
            if raw_decision not in ("deny", "allow_once", "always_allow"):
                return {
                    "ok": False,
                    "error": "Decision must be 'deny', 'allow_once', or 'always_allow'.",
                }
            decision: ApprovalDecision = raw_decision  # type: ignore[assignment]
            added_commands: list[str] = []
            async with self._config_lock:
                try:
                    claimed = self.approval_manager.claim(approval_id, decision)
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                if claimed is None:
                    return {
                        "ok": False,
                        "error": f"Approval request '{approval_id}' not found or already resolved.",
                    }
                try:
                    if decision == "always_allow":
                        cfg = load_config(self.cm.config_path)
                        existing = set(cfg.allowlist.commands)
                        for cmd in claimed.missing_commands:
                            if cmd not in existing:
                                cfg.allowlist.commands.append(cmd)
                                existing.add(cmd)
                                added_commands.append(cmd)
                        if added_commands:
                            save_config(cfg, self.cm.config_path)
                            self.cm.get_config(force_reload=True)
                except Exception:
                    self.approval_manager.complete(claimed, "deny")
                    raise
                self.approval_manager.complete(claimed, decision)
                resolved = claimed
            log_audit(
                command=f"<control:approval:{decision}> {resolved.command}",
                mode="allowlist",
                allowed=decision != "deny",
                session_id="",
                workspace_id=resolved.workspace_id,
                output=(
                    f"added_commands={','.join(added_commands)}"
                    if added_commands
                    else decision
                ),
                exit_code=0,
                cwd=resolved.cwd,
                user="control-plane",
                tool="control_plane",
            )
            return {
                "ok": True,
                "data": {
                    "approval_id": approval_id,
                    "decision": decision,
                    "added_commands": added_commands,
                },
            }

        if action == "list_workspaces":
            cfg, _ = self.cm.get_config()
            return {"ok": True, "data": {"workspaces": await self.wm.list_workspaces(cfg)}}

        if action == "set_workspace_mode":
            workspace_id = str(req.get("workspace_id") or "")
            raw_mode = req.get("mode")
            mode: Any = None
            if raw_mode is not None:
                cleaned_mode = str(raw_mode).strip().lower()
                if cleaned_mode not in ("allowlist", "unrestricted"):
                    return {
                        "ok": False,
                        "error": "Live ModeOverride only supports 'allowlist', 'unrestricted', or null.",
                    }
                mode = cleaned_mode
            try:
                ws = self.wm.set_workspace_mode_override(workspace_id, mode)
            except (WorkspaceNotFoundError, ValueError) as exc:
                return {"ok": False, "error": str(exc)}
            cfg, _ = self.cm.get_config()
            items = [
                item
                for item in await self.wm.list_workspaces(cfg)
                if item["workspace_id"] == ws.workspace_id
            ]
            eff_mode = items[0]["effective_mode"] if items else ws.effective_config(cfg).mode
            log_audit(
                command=f"<control:set_workspace_mode:{ws.workspace_id} mode={mode or 'auto'}>",
                mode=eff_mode,
                allowed=True,
                session_id="",
                workspace_id=ws.workspace_id,
                output=f"effective_mode={eff_mode}",
                exit_code=0,
                cwd=ws.shell_manager.cwd,
                user="control-plane",
                tool="control_plane",
            )
            return {"ok": True, "data": {"workspace": items[0] if items else None}}

        if action == "kill_session":
            workspace_id = str(req.get("workspace_id") or "")
            session_id = str(req.get("session_id") or "")
            sig = str(req.get("signal") or "SIGKILL")
            try:
                with self.wm.use_workspace_for_stdin(session_id, workspace_id) as ws:
                    cfg, _ = self.cm.get_config()
                    ws_mode = ws.effective_config(cfg).mode
                    result = await ws.shell_manager.kill_session(session_id, sig=sig)
            except (
                WorkspaceNotFoundError,
                CrossWorkspaceError,
                KeyError,
                ValueError,
                RuntimeError,
            ) as exc:
                err_msg = exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)
                return {"ok": False, "error": err_msg}
            log_audit(
                command=f"<control:kill_session:{session_id} signal={result.get('signal', sig)}>",
                mode=ws_mode,
                allowed=True,
                session_id=session_id,
                workspace_id=workspace_id,
                output=f"killed={session_id} respawned={result.get('respawned_session_id')}",
                exit_code=0,
                cwd=str(result.get("cwd") or ""),
                session_reset=bool(result.get("was_primary")),
                user="control-plane",
                tool="control_plane",
            )
            return {"ok": True, "data": result}

        if action == "close_workspace":
            workspace_id = str(req.get("workspace_id") or "")
            cfg, _ = self.cm.get_config()
            ws_mode = self.wm.peek_workspace_mode(workspace_id, cfg) or cfg.mode
            closed = self.wm.close_workspace(workspace_id)
            if not closed:
                return {
                    "ok": False,
                    "error": f"Unknown or already closed workspace '{workspace_id}'.",
                }
            log_audit(
                command=f"<control:close_workspace:{workspace_id}>",
                mode=ws_mode,
                allowed=True,
                session_id="",
                workspace_id=workspace_id,
                output="closed",
                exit_code=0,
                user="control-plane",
                tool="control_plane",
            )
            return {"ok": True, "data": {"workspace_id": workspace_id, "closed": True}}

        if action == "reset_all_workspaces":
            cfg, _ = self.cm.get_config()
            count = self.wm.close_all_draining()
            log_audit(
                command="<control:reset_all_workspaces>",
                mode=cfg.mode,
                allowed=True,
                session_id="",
                workspace_id=None,
                output=f"closed_count={count}",
                exit_code=0,
                user="control-plane",
                tool="control_plane",
            )
            return {"ok": True, "data": {"closed_count": count}}

        return {"ok": False, "error": f"Unknown control action '{action}'."}


async def send_control_request(
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    socket_path: Path | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Sends a single JSON RPC command to the local mcp-term serve control socket."""
    path = socket_path or get_control_socket_path()
    if not path.exists():
        raise ConnectionError(f"Control socket not found at {path}")

    req = {"action": action, **(payload or {})}
    reader, writer = await asyncio.wait_for(
        asyncio.open_unix_connection(str(path), limit=MAX_IPC_LINE_BYTES),
        timeout=timeout,
    )
    try:
        writer.write((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not raw:
            raise ConnectionError("Empty response from control socket.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ConnectionError("Malformed response from control socket.")
        return data
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
