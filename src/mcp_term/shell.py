"""Stateful PTY session manager for host bash and bwrap sandboxed bash."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import fnmatch
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import subprocess
import termios
from typing import Tuple

from mcp_term.config import Config, ConfigManager, get_config_path

SENSITIVE_ENV_PATTERNS = [
    "GOOGLE_*",
    "MCP_*",
    "FASTMCP_*",
    "JWT_*",
    "STORAGE_*",
    "*_SECRET*",
    "*_TOKEN*",
    "*_KEY*",
    "FORCE_COLOR*",
    "CLICOLOR_FORCE*",
    "COLORTERM*",
]


def _is_env_sensitive(key: str) -> bool:
    key_upper = key.upper()
    for pattern in SENSITIVE_ENV_PATTERNS:
        if fnmatch.fnmatch(key_upper, pattern):
            return True
    return False


def get_sanitized_env() -> dict[str, str]:
    """Builds a sanitized copy of os.environ with secret tokens and color-forcing overrides removed."""
    sanitized: dict[str, str] = {}
    for k, v in os.environ.items():
        if not _is_env_sensitive(k):
            sanitized[k] = v
    sanitized["TERM"] = "dumb"
    sanitized["NO_COLOR"] = "1"
    sanitized["CLICOLOR"] = "0"
    return sanitized


def truncate_output(output_bytes: bytes, max_bytes: int = 32768) -> bytes:
    """Caps output to max_bytes, preserving first 8 KB and last 24 KB with a clear marker."""
    if len(output_bytes) <= max_bytes:
        return output_bytes

    head_bytes = 8192
    tail_bytes = 24576
    if head_bytes + tail_bytes >= max_bytes:
        # Fallback if max_bytes is smaller than standard 32 KB
        half = max_bytes // 2
        truncated = len(output_bytes) - max_bytes
        marker = f"\n[... truncated {truncated} bytes ...]\n".encode("utf-8")
        return output_bytes[:half] + marker + output_bytes[-half:]

    truncated = len(output_bytes) - (head_bytes + tail_bytes)
    marker = f"\n[... truncated {truncated} bytes ...]\n".encode("utf-8")
    return output_bytes[:head_bytes] + marker + output_bytes[-tail_bytes:]


@dataclass
class ExecutionResult:
    exit_code: int | None
    cwd: str
    output: str
    timed_out: bool
    session_reset: bool
    session_id: str


class StatefulShellManager:
    """Manages a persistent PTY session for bash (host or bwrap sandbox)."""

    def __init__(self, config_manager: ConfigManager | None = None):
        self.config_manager = config_manager or ConfigManager()
        self.lock = asyncio.Lock()
        self.proc: subprocess.Popen[bytes] | None = None
        self.master_fd: int | None = None
        self.cwd: str = str(Path.home())
        self.spawned_state: Tuple[str, str, bool] | None = None
        self.session_id: str = f"sess_{secrets.token_hex(6)}"

    def _build_bwrap_command(self, workspace_dir: str, share_net: bool) -> list[str]:
        """Constructs bubblewrap invocation arguments for Arch Linux."""
        workspace_path = Path(workspace_dir).expanduser().resolve()
        workspace_path.mkdir(parents=True, exist_ok=True, mode=0o700)

        cmd = [
            "bwrap",
            "--unshare-all",
        ]
        if share_net:
            cmd.append("--share-net")

        cmd.extend([
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
        ])

        # Dynamic Arch Linux merged symlinks
        symlink_mappings = [
            ("usr/bin", "/bin"),
            ("usr/lib", "/lib"),
            ("usr/lib", "/lib64"),
            ("usr/bin", "/sbin"),
        ]
        for src, target in symlink_mappings:
            target_path = Path(target)
            if target_path.is_symlink():
                cmd.extend(["--symlink", src, target])
            elif target_path.exists():
                cmd.extend(["--ro-bind", target, target])

        # Minimal /etc read-only mounts
        etc_candidates = [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/passwd",
            "/etc/group",
        ]
        for p in etc_candidates:
            if Path(p).exists():
                cmd.extend(["--ro-bind", p, p])

        cmd.extend([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/home/sandbox",
            "--bind",
            str(workspace_path),
            "/workspace",
            "--chdir",
            "/workspace",
            "--clearenv",
            "--setenv",
            "HOME",
            "/home/sandbox",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "TERM",
            "dumb",
            "--setenv",
            "NO_COLOR",
            "1",
            "--setenv",
            "CLICOLOR",
            "0",
            "/bin/bash",
            "--noprofile",
            "--norc",
        ])
        return cmd

    def _terminate_process(self) -> None:
        """Kills the active PTY process group and closes file descriptors."""
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
            try:
                self.proc.wait(timeout=1.0)
            except Exception:
                pass
            self.proc = None

        if self.master_fd is not None:
            try:
                os.close(self.master_fd)
            except OSError:
                pass
            self.master_fd = None

        self.spawned_state = None

    def _spawn_shell(self, config: Config) -> None:
        """Spawns a fresh persistent PTY-backed bash session according to active config."""
        self._terminate_process()

        master, slave = pty.openpty()

        # Disable ECHO on the slave PTY before spawning so command input isn't mirrored
        try:
            attrs = termios.tcgetattr(slave)
            attrs[3] = attrs[3] & ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
        except Exception:
            pass

        sanitized_env = get_sanitized_env()

        if config.mode == "sandbox":
            cmd = self._build_bwrap_command(
                config.sandbox.workspace_dir, config.sandbox.share_net
            )
            initial_cwd = "/workspace"
        else:
            cmd = ["/bin/bash", "--noprofile", "--norc"]
            initial_cwd = str(Path.home())

        try:
            self.proc = subprocess.Popen(
                cmd,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                preexec_fn=os.setsid,
                env=sanitized_env,
                cwd=initial_cwd if config.mode != "sandbox" else None,
            )
        finally:
            os.close(slave)

        self.master_fd = master
        os.set_blocking(master, False)

        # Initialize PTY: clear prompt variables and drain startup banner
        init_token = secrets.token_hex(16)
        init_cmd = (
            f"stty -echo 2>/dev/null; PS1=''; PS2=''; PROMPT_COMMAND=''; export TERM=dumb NO_COLOR=1 CLICOLOR=0\n"
            f"printf '\\n__MCP_INIT_%s__\\n' '{init_token}'\n"
        )
        os.write(self.master_fd, init_cmd.encode("utf-8"))

        init_marker = f"__MCP_INIT_{init_token}__".encode("utf-8")
        init_buf = b""
        start = asyncio.get_event_loop().time()
        while asyncio.get_event_loop().time() - start < 5.0:
            r, _, _ = select.select([self.master_fd], [], [], 0.05)
            if r:
                try:
                    data = os.read(self.master_fd, 4096)
                    if not data:
                        break
                    init_buf += data
                    if init_marker in init_buf:
                        break
                except OSError:
                    break

        self.cwd = initial_cwd
        self.session_id = f"sess_{secrets.token_hex(6)}"
        self.spawned_state = (
            config.mode,
            config.sandbox.workspace_dir,
            config.sandbox.share_net,
        )

    async def execute(
        self,
        command: str,
        timeout_seconds: int = 30,
        reset: bool = False,
    ) -> ExecutionResult:
        """Executes a command statefully in the persistent PTY session."""
        async with self.lock:
            config, _ = self.config_manager.get_config()

            # Clamp timeout_seconds to [1, max_timeout_seconds]
            max_t = config.shell.max_timeout_seconds
            timeout = max(1, min(timeout_seconds, max_t))

            target_state = (
                config.mode,
                config.sandbox.workspace_dir,
                config.sandbox.share_net,
            )

            # Check if respawn is needed
            session_reset = False
            need_spawn = (
                reset
                or self.proc is None
                or self.master_fd is None
                or self.proc.poll() is not None
                or self.spawned_state != target_state
            )

            if need_spawn:
                self._spawn_shell(config)
                session_reset = True
                if not command.strip():
                    return ExecutionResult(
                        exit_code=0,
                        cwd=self.cwd,
                        output="",
                        timed_out=False,
                        session_reset=session_reset,
                        session_id=self.session_id,
                    )

            if not command.strip():
                return ExecutionResult(
                    exit_code=0,
                    cwd=self.cwd,
                    output="",
                    timed_out=False,
                    session_reset=session_reset,
                    session_id=self.session_id,
                )

            assert self.master_fd is not None

            # Generate random 128-bit hex token for completion marker
            token = secrets.token_hex(16)
            cmd_payload = (
                f"{command}\n"
                f"__mcp_rc=$?; printf '\\n__MCP_DONE_{token}_%d_%s__\\n' \"$__mcp_rc\" \"$(pwd)\"\n"
            )

            payload_bytes = cmd_payload.encode("utf-8")
            payload_view = memoryview(payload_bytes)
            write_offset = 0

            pattern = re.compile(rf"__MCP_DONE_{token}_(-?\d+)_(.*)__".encode("utf-8"))
            buf = bytearray()
            loop = asyncio.get_running_loop()
            start_time = loop.time()
            timed_out = False

            while loop.time() - start_time < timeout:
                # Concurrently write pending command bytes and drain PTY output so
                # large payloads (> ~11 KB) never suffer short writes or deadlock.
                write_fds = [self.master_fd] if write_offset < len(payload_bytes) else []
                readable, writable, _ = await loop.run_in_executor(
                    None,
                    select.select,
                    [self.master_fd],
                    write_fds,
                    [],
                    0.05,
                )
                if writable and write_offset < len(payload_bytes):
                    try:
                        written = os.write(self.master_fd, payload_view[write_offset:])
                        write_offset += written
                    except BlockingIOError:
                        pass
                    except OSError:
                        break
                if readable:
                    try:
                        chunk = os.read(self.master_fd, 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    except BlockingIOError:
                        pass
                    except OSError:
                        break

                    if write_offset >= len(payload_bytes):
                        match = pattern.search(buf)
                        if match:
                            raw_output = buf[: match.start()]
                            exit_code = int(match.group(1))
                            self.cwd = (
                                match.group(2).decode("utf-8", errors="replace").strip()
                            )

                            # Truncate output if necessary
                            clean_bytes = truncate_output(
                                raw_output, config.shell.max_output_bytes
                            )
                            output_str = clean_bytes.decode(
                                "utf-8", errors="replace"
                            ).strip()
                            return ExecutionResult(
                                exit_code=exit_code,
                                cwd=self.cwd,
                                output=output_str,
                                timed_out=False,
                                session_reset=session_reset,
                                session_id=self.session_id,
                            )
            else:
                timed_out = True

            # Timeout occurred: attempt SIGINT recovery
            partial_bytes = truncate_output(buf, config.shell.max_output_bytes)
            partial_str = partial_bytes.decode("utf-8", errors="replace").strip()

            # 1. Send SIGINT to PTY
            try:
                os.write(self.master_fd, b"\x03")
            except OSError:
                pass

            # Small pause so PTY input flush completes before sending sentinel
            await asyncio.sleep(0.1)

            # 2. Send recovery sentinel
            alive_token = secrets.token_hex(16)
            alive_cmd = f"\nprintf '\\n__MCP_ALIVE_{alive_token}__\\n'\n"
            try:
                os.write(self.master_fd, alive_cmd.encode("utf-8"))
            except OSError:
                pass

            alive_marker = f"__MCP_ALIVE_{alive_token}__".encode("utf-8")
            alive_buf = bytearray()
            recovered = False
            recovery_start = loop.time()

            while loop.time() - recovery_start < 3.0:
                readable = await loop.run_in_executor(
                    None,
                    lambda: select.select([self.master_fd], [], [], 0.05)[0],
                )
                if readable:
                    try:
                        chunk = os.read(self.master_fd, 4096)
                        if not chunk:
                            break
                        alive_buf.extend(chunk)
                        if alive_marker in alive_buf:
                            recovered = True
                            break
                    except OSError:
                        break

            if recovered:
                return ExecutionResult(
                    exit_code=None,
                    cwd=self.cwd,
                    output=partial_str,
                    timed_out=True,
                    session_reset=False,
                    session_id=self.session_id,
                )

            # Shell remains wedged: force kill and respawn
            self._spawn_shell(config)
            return ExecutionResult(
                exit_code=None,
                cwd=self.cwd,
                output=partial_str,
                timed_out=True,
                session_reset=True,
                session_id=self.session_id,
            )

    def close(self) -> None:
        """Terminates active shell process and closes resources."""
        self._terminate_process()
