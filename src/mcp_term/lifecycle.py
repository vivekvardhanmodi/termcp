"""Host lifecycle, initialization, masked secrets management, and Tailscale Funnel control."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets as py_secrets
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

from cryptography.fernet import Fernet

from mcp_term.config import (
    DEFAULT_WORKSPACE_DIR,
    Config,
    get_config_path,
    get_data_dir,
    get_secrets_path,
    load_secrets,
    save_config,
)
from mcp_term.control_ipc import get_control_socket_path, send_control_request

SHELL_ESCAPE_BINARIES = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "env",
        "find",
        "xargs",
        "awk",
        "sed",
        "vim",
        "nano",
        "git",
    }
)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def get_serve_pid_path() -> Path:
    return get_data_dir() / "serve.pid"


def get_serve_log_path() -> Path:
    return get_data_dir() / "serve.log"


def get_tailscale_dns_name() -> str | None:
    """Retrieves this node's Tailscale DNS name without trailing dot."""
    try:
        res = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        data = json.loads(res.stdout)
        dns = data.get("Self", {}).get("DNSName", "").rstrip(".")
        return dns or None
    except Exception:
        return None


def get_tailscale_funnel_status() -> dict[str, Any]:
    """Returns Tailscale Funnel availability, active state, and raw status text."""
    dns = get_tailscale_dns_name()
    try:
        res = subprocess.run(
            ["tailscale", "funnel", "status"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        out = (res.stdout + res.stderr).strip()
        lower = out.lower()
        active = (
            res.returncode == 0
            and bool(out)
            and (
                "funnel on" in lower
                or (
                    "https://" in lower
                    and "funnel not active" not in lower
                    and "no serve config" not in lower
                )
            )
        )
        return {
            "available": True,
            "active": active,
            "dns_name": dns,
            "raw": out or "Funnel not active or no configuration",
            "mcp_url": f"https://{dns}/mcp" if dns else None,
            "callback_url": f"https://{dns}/auth/callback" if dns else None,
        }
    except FileNotFoundError:
        return {
            "available": False,
            "active": False,
            "dns_name": dns,
            "raw": "tailscale CLI not found in PATH",
            "mcp_url": None,
            "callback_url": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "active": False,
            "dns_name": dns,
            "raw": f"Unavailable ({exc})",
            "mcp_url": f"https://{dns}/mcp" if dns else None,
            "callback_url": f"https://{dns}/auth/callback" if dns else None,
        }


def tunnel_up(port: int = 8000) -> dict[str, Any]:
    """Enables Tailscale Funnel forwarding HTTPS traffic to the given local port."""
    dns = get_tailscale_dns_name()
    if not dns:
        raise RuntimeError("Tailscale is not running or node has no MagicDNS name.")

    res = subprocess.run(
        ["tailscale", "funnel", "--bg", str(port)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "tailscale funnel failed").strip()
        raise RuntimeError(detail)

    base_url = f"https://{dns}"
    return {
        "dns_name": dns,
        "base_url": base_url,
        "mcp_url": f"{base_url}/mcp",
        "callback_url": f"{base_url}/auth/callback",
        "status": get_tailscale_funnel_status(),
    }


def tunnel_down() -> dict[str, Any]:
    """Disables Tailscale Funnel and Serve handlers on port 443."""
    subprocess.run(
        ["tailscale", "funnel", "--https=443", "off"],
        capture_output=True,
        timeout=10,
    )
    subprocess.run(
        ["tailscale", "serve", "--https=443", "off"],
        capture_output=True,
        timeout=10,
    )
    return {"stopped": True, "status": get_tailscale_funnel_status()}


def _write_secrets_file(
    secrets_path: Path,
    *,
    google_id: str,
    google_secret: str,
    allowed_email: str,
    base_url: str,
    jwt_key: str,
    storage_key: str,
) -> None:
    secrets_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(secrets_path.parent, 0o700)
    except OSError:
        pass

    def _quote(val: str) -> str:
        escaped = (
            val.replace("\r", "")
            .replace("\n", "")
            .replace("\\", "\\\\")
            .replace('"', '\\"')
        )
        return f'"{escaped}"'

    content = (
        "# mcp-term Runtime Secrets (Permissions: 0600)\n"
        "# DO NOT COMMIT OR EXPOSE THIS FILE\n\n"
        "# Google Cloud OAuth 2.0 Web Client Credentials\n"
        f"GOOGLE_CLIENT_ID={_quote(google_id)}\n"
        f"GOOGLE_CLIENT_SECRET={_quote(google_secret)}\n\n"
        "# Single-User Verified Google Email Allowlist\n"
        f"ALLOWED_EMAIL={_quote(allowed_email)}\n\n"
        "# Public Base URL for OAuth discovery and callbacks\n"
        f"BASE_URL={_quote(base_url)}\n\n"
        "# Cryptographic Keys (Auto-generated by `mcp-term init`)\n"
        f"JWT_SIGNING_KEY={_quote(jwt_key)}\n"
        f"STORAGE_ENCRYPTION_KEY={_quote(storage_key)}\n"
    )

    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=secrets_path.parent,
        delete=False,
        prefix=".secrets_tmp_",
    ) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp_name = tmp.name

    os.chmod(tmp_name, 0o600)
    os.replace(tmp_name, secrets_path)
    try:
        os.chmod(secrets_path, 0o600)
    except OSError:
        pass


def initialize_runtime() -> dict[str, Any]:
    """Creates 0700 directories, default config.toml, and 0600 secrets.env if absent."""
    config_path = get_config_path()
    secrets_path = get_secrets_path()
    data_dir = get_data_dir()
    oauth_dir = data_dir / "oauth"
    workspace_dir = DEFAULT_WORKSPACE_DIR

    for d in [config_path.parent, data_dir, oauth_dir, workspace_dir]:
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass

    config_created = False
    if not config_path.exists():
        save_config(Config(), config_path)
        config_created = True

    existing = load_secrets(secrets_path)
    jwt_key = existing.get("JWT_SIGNING_KEY") or py_secrets.token_hex(32)
    storage_key = existing.get("STORAGE_ENCRYPTION_KEY") or Fernet.generate_key().decode()
    google_id = existing.get("GOOGLE_CLIENT_ID", "")
    google_secret = existing.get("GOOGLE_CLIENT_SECRET", "")
    allowed_email = existing.get("ALLOWED_EMAIL", "")

    dns_name = get_tailscale_dns_name()
    default_base_url = f"https://{dns_name}" if dns_name else "https://<machine>.<tailnet>.ts.net"
    base_url = existing.get("BASE_URL") or default_base_url

    _write_secrets_file(
        secrets_path,
        google_id=google_id,
        google_secret=google_secret,
        allowed_email=allowed_email,
        base_url=base_url,
        jwt_key=jwt_key,
        storage_key=storage_key,
    )

    return {
        "config_path": str(config_path),
        "config_created": config_created,
        "secrets_path": str(secrets_path),
        "data_dir": str(data_dir),
        "workspace_dir": str(workspace_dir),
        "base_url": base_url,
        "oauth_ready": bool(google_id and google_secret and allowed_email),
        "secrets": get_secrets_status(),
    }


def get_secrets_status() -> dict[str, Any]:
    """Returns non-secret onboarding values and SET/NOT SET flags without exposing credentials."""
    secrets_path = get_secrets_path()
    exists = secrets_path.exists()
    data = load_secrets(secrets_path) if exists else {}
    try:
        mtime = secrets_path.stat().st_mtime if exists else None
    except OSError:
        mtime = None

    google_id = data.get("GOOGLE_CLIENT_ID", "").strip()
    google_secret = data.get("GOOGLE_CLIENT_SECRET", "").strip()
    allowed_email = data.get("ALLOWED_EMAIL", "").strip()
    base_url = data.get("BASE_URL", "").strip()
    jwt_key = data.get("JWT_SIGNING_KEY", "").strip()
    storage_key = data.get("STORAGE_ENCRYPTION_KEY", "").strip()

    return {
        "exists": exists,
        "path": str(secrets_path),
        "mtime": mtime,
        "google_client_id_set": bool(google_id),
        "google_client_secret_set": bool(google_secret),
        "jwt_signing_key_set": bool(jwt_key),
        "storage_encryption_key_set": bool(storage_key),
        "allowed_email": allowed_email,
        "base_url": base_url,
        "oauth_configured": bool(google_id and allowed_email and base_url and "<machine>" not in base_url),
    }


def update_secrets(
    *,
    google_client_id: str | None = None,
    google_client_secret: str | None = None,
    allowed_email: str | None = None,
    base_url: str | None = None,
    regenerate_keys: bool = False,
) -> dict[str, Any]:
    """Atomically updates secrets.env while keeping existing secrets when omitted/blank-preserved."""
    secrets_path = get_secrets_path()
    existing = load_secrets(secrets_path)

    next_id = (
        google_client_id.strip()
        if google_client_id is not None
        else existing.get("GOOGLE_CLIENT_ID", "")
    )
    next_secret = (
        google_client_secret.strip()
        if google_client_secret is not None
        else existing.get("GOOGLE_CLIENT_SECRET", "")
    )
    next_email = (
        allowed_email.strip()
        if allowed_email is not None
        else existing.get("ALLOWED_EMAIL", "")
    )
    next_base_url = (
        base_url.strip().rstrip("/")
        if base_url is not None
        else existing.get("BASE_URL", "")
    )

    if regenerate_keys:
        jwt_key = py_secrets.token_hex(32)
        storage_key = Fernet.generate_key().decode()
    else:
        jwt_key = existing.get("JWT_SIGNING_KEY") or py_secrets.token_hex(32)
        storage_key = existing.get("STORAGE_ENCRYPTION_KEY") or Fernet.generate_key().decode()

    _write_secrets_file(
        secrets_path,
        google_id=next_id,
        google_secret=next_secret,
        allowed_email=next_email,
        base_url=next_base_url,
        jwt_key=jwt_key,
        storage_key=storage_key,
    )
    return get_secrets_status()


def _is_serve_pid(pid: int) -> bool:
    """Verifies via /proc/<pid>/cmdline that pid is actually an mcp-term serve process."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="ignore")
    except (OSError, PermissionError):
        return False
    args = [arg for arg in raw.split("\x00") if arg]
    if not args:
        return False
    has_prog = any("mcp-term" in tok or "mcp_term" in tok for tok in args[:3])
    has_serve = any(tok == "serve" for tok in args[1:])
    return has_prog and has_serve


def find_serve_pids() -> list[int]:
    """Finds running mcp-term serve process PIDs via verified PID file and /proc scan."""
    my_pid = os.getpid()
    pids: set[int] = set()

    pid_file = get_serve_pid_path()
    if pid_file.exists():
        try:
            meta = json.loads(pid_file.read_text(encoding="utf-8"))
            pid = int(meta.get("pid", 0))
            if pid > 0 and pid != my_pid and _is_serve_pid(pid):
                pids.add(pid)
        except Exception:
            pass

    if os.environ.get("MCP_TERM_DATA_DIR"):
        return sorted(pids)

    proc_dir = Path("/proc")
    if proc_dir.exists():
        for pid_entry in proc_dir.iterdir():
            if not pid_entry.is_dir() or not pid_entry.name.isdigit():
                continue
            pid = int(pid_entry.name)
            if pid == my_pid:
                continue
            if _is_serve_pid(pid):
                pids.add(pid)
    return sorted(pids)


def write_serve_pid_file(host: str, port: int, started_at: float) -> None:
    pid_path = get_serve_pid_path()
    pid_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = json.dumps(
        {"pid": os.getpid(), "host": host, "port": port, "started_at": started_at}
    )
    pid_path.write_text(payload, encoding="utf-8")
    try:
        os.chmod(pid_path, 0o600)
    except OSError:
        pass


def clear_serve_pid_file() -> None:
    pid_path = get_serve_pid_path()
    try:
        if pid_path.exists():
            meta = json.loads(pid_path.read_text(encoding="utf-8"))
            if int(meta.get("pid", 0)) == os.getpid():
                pid_path.unlink(missing_ok=True)
    except Exception:
        pass


async def get_serve_status() -> dict[str, Any]:
    """Returns combined PID, Unix control socket, and secrets-restart status for mcp-term serve."""
    pids = find_serve_pids()
    pid_meta: dict[str, Any] = {}
    pid_path = get_serve_pid_path()
    if pid_path.exists():
        try:
            pid_meta = json.loads(pid_path.read_text(encoding="utf-8"))
        except Exception:
            pid_meta = {}

    ipc_info: dict[str, Any] | None = None
    sock_path = get_control_socket_path()
    if sock_path.exists():
        try:
            resp = await send_control_request("ping", socket_path=sock_path, timeout=1.5)
            if resp.get("ok"):
                ipc_info = resp.get("data")
        except Exception:
            ipc_info = None

    running = bool(pids or ipc_info)
    started_at = (
        ipc_info.get("started_at")
        if ipc_info
        else pid_meta.get("started_at")
    )
    secrets_info = get_secrets_status()
    secrets_mtime = secrets_info.get("mtime")
    restart_required = bool(
        running
        and started_at is not None
        and secrets_mtime is not None
        and float(secrets_mtime) > float(started_at)
    )

    return {
        "running": running,
        "pids": pids,
        "pid": ipc_info.get("pid") if ipc_info else (pids[0] if pids else None),
        "host": ipc_info.get("host") if ipc_info else pid_meta.get("host", "127.0.0.1"),
        "port": ipc_info.get("port") if ipc_info else pid_meta.get("port", 8000),
        "auth_enabled": ipc_info.get("auth_enabled") if ipc_info else None,
        "started_at": started_at,
        "uptime_seconds": ipc_info.get("uptime_seconds") if ipc_info else None,
        "workspace_count": ipc_info.get("workspace_count") if ipc_info else 0,
        "control_socket_connected": ipc_info is not None,
        "restart_required_for_secrets": restart_required,
        "log_path": str(get_serve_log_path()),
    }


async def start_serve_detached(host: str = "127.0.0.1", port: int = 8000) -> dict[str, Any]:
    """Starts mcp-term serve as a detached background process with a 0600 log file."""
    if host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback host '{host}'. mcp-term serve must bind to loopback only."
        )

    current = await get_serve_status()
    if current["running"]:
        return current

    log_path = get_serve_log_path()
    log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(log_path.parent, 0o700)
    except OSError:
        pass

    log_fd = os.open(
        log_path,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        0o600,
    )
    try:
        os.chmod(log_path, 0o600)
    except OSError:
        pass

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    cmd = [
        sys.executable,
        "-m",
        "mcp_term.cli",
        "serve",
        "--host",
        host,
        "--port",
        str(port),
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            env=env,
        )
    finally:
        os.close(log_fd)

    # Wait briefly for control socket or detect immediate crash
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = read_serve_logs(tail=30)
            snippet = "\n".join(tail[-10:]) if tail else f"exit code {proc.returncode}"
            raise RuntimeError(f"mcp-term serve exited immediately:\n{snippet}")
        status = await get_serve_status()
        if status["control_socket_connected"]:
            return status
        await asyncio.sleep(0.15)

    return await get_serve_status()


def stop_serve_processes(*, timeout: float = 5.0) -> int:
    """Terminates all running mcp-term serve processes (SIGTERM then SIGKILL fallback)."""
    pids = find_serve_pids()
    if not pids:
        get_serve_pid_path().unlink(missing_ok=True)
        return 0

    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = [p for p in pids if Path(f"/proc/{p}").exists()]
        if not alive:
            break
        time.sleep(0.1)

    for pid in pids:
        if Path(f"/proc/{pid}").exists():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    get_serve_pid_path().unlink(missing_ok=True)
    sock = get_control_socket_path()
    try:
        if sock.exists():
            sock.unlink()
    except OSError:
        pass
    return len(pids)


async def restart_serve_detached(host: str = "127.0.0.1", port: int = 8000) -> dict[str, Any]:
    """Stops any running serve process and starts a fresh detached instance."""
    current = await get_serve_status()
    target_host = host or str(current.get("host") or "127.0.0.1")
    target_port = int(port or current.get("port") or 8000)
    await asyncio.to_thread(stop_serve_processes)
    return await start_serve_detached(host=target_host, port=target_port)


def panic_kill() -> dict[str, Any]:
    """Stops Tailscale Funnel and terminates any running mcp-term serve processes."""
    tunnel_res = tunnel_down()
    killed = stop_serve_processes()
    return {"killed_count": killed, "tunnel": tunnel_res["status"]}


def read_serve_logs(*, tail: int = 200) -> list[str]:
    """Reads the last N lines from serve.log."""
    log_path = get_serve_log_path()
    if not log_path.exists():
        return []
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if tail <= 0:
        return []
    return lines[-tail:]
