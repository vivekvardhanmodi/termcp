"""Stateful PTY session manager for host bash and bwrap sandboxed bash."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import fnmatch
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shlex
import signal
import subprocess
import termios
import time
from typing import Tuple

from mcp_term.config import Config, ConfigManager

SENSITIVE_ENV_PATTERNS = [
    "GOOGLE_*",
    "MCP_*",
    "FASTMCP_*",
    "JWT_*",
    "STORAGE_*",
    "*_SECRET*",
    "*_TOKEN*",
    "*_KEY*",
    "*_PASSWORD*",
    "*_PASS*",
    "*_CREDENTIAL*",
    "*_AUTH*",
    "AWS_*",
    "OPENAI_*",
    "ANTHROPIC_*",
    "GH_*",
    "GITHUB_*",
    "FORCE_COLOR*",
    "CLICOLOR_FORCE*",
    "COLORTERM*",
]

MAX_CONCURRENT_SESSIONS = 8


class ModeSwitchError(RuntimeError):
    """Raised when a security mode or sandbox change terminates existing PTY sessions."""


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


def truncate_output(
    output_bytes: bytes, max_bytes: int = 32768, extra_dropped_bytes: int = 0
) -> bytes:
    """Caps output strictly within max_bytes, preserving ~25% head (up to 8 KB) and ~75% tail."""
    if len(output_bytes) <= max_bytes and extra_dropped_bytes == 0:
        return output_bytes

    # Estimate marker size first and compute exact budget
    approx_truncated = max(0, len(output_bytes) - max_bytes) + extra_dropped_bytes
    marker = f"\n[... truncated {approx_truncated} bytes ...]\n".encode("utf-8")
    budget = max(0, max_bytes - len(marker))
    if budget < 16:
        return output_bytes[:max_bytes]

    head_bytes = min(8192, budget // 4)
    tail_bytes = budget - head_bytes
    actual_truncated = max(0, len(output_bytes) - (head_bytes + tail_bytes)) + extra_dropped_bytes
    marker = f"\n[... truncated {actual_truncated} bytes ...]\n".encode("utf-8")

    # Re-adjust tail slightly if digit count changed marker length
    if head_bytes + len(marker) + tail_bytes > max_bytes:
        tail_bytes = max(1, max_bytes - head_bytes - len(marker))

    return output_bytes[:head_bytes] + marker + output_bytes[-tail_bytes:]


@dataclass
class ExecutionResult:
    exit_code: int | None
    cwd: str
    output: str
    timed_out: bool
    session_reset: bool
    session_id: str
    running: bool = False


@dataclass
class PtySession:
    proc: subprocess.Popen[bytes]
    master_fd: int
    cwd: str
    session_id: str
    spawned_state: Tuple[str, str, bool]
    is_primary: bool = True
    running: bool = False
    pending_token: str | None = None
    pending_pattern: re.Pattern[bytes] | None = None
    carry_buf: bytearray = field(default_factory=bytearray)
    io_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: bool = False

    def terminate(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
        try:
            self.proc.wait(timeout=1.0)
        except Exception:
            pass
        try:
            os.close(self.master_fd)
        except OSError:
            pass


def _split_for_partial_marker(
    buf: bytearray, token: str | None
) -> tuple[bytes, bytearray]:
    """Splits buffer into safe-to-emit bytes and a tail only if the exact token sentinel may be incomplete."""
    if not token:
        return bytes(buf), bytearray()

    exact_prefix = f"__MCP_DONE_{token}_".encode("utf-8")
    idx = buf.rfind(exact_prefix)
    if idx != -1:
        # Only hold if there's no newline completing the marker yet
        if b"\n" not in buf[idx:]:
            return bytes(buf[:idx]), bytearray(buf[idx:])

    # Hold trailing partial match of exact_prefix (at most len(exact_prefix) - 1 bytes)
    max_k = min(len(exact_prefix) - 1, len(buf))
    for k in range(max_k, 0, -1):
        if buf.endswith(exact_prefix[:k]):
            return bytes(buf[:-k]), bytearray(buf[-k:])

    return bytes(buf), bytearray()


class StatefulShellManager:
    """Manages persistent PTY sessions for bash (host or bwrap sandbox) with non-blocking yield support."""

    def __init__(
        self,
        config_manager: ConfigManager | None = None,
        *,
        initial_cwd: str | None = None,
    ):
        self.config_manager = config_manager or ConfigManager()
        self.lock = asyncio.Lock()
        self.primary_session: PtySession | None = None
        self.sessions: dict[str, PtySession] = {}
        self.initial_cwd: str | None = initial_cwd
        self.cwd: str = initial_cwd or str(Path.home())
        self.spawned_state: Tuple[str, str, bool] | None = None
        self.session_id: str = f"sess_{secrets.token_hex(6)}"
        self._closed: bool = False

    def has_session(self, session_id: str) -> bool:
        """Returns True if session_id is currently tracked by this shell manager."""
        return session_id in self.sessions

    def has_running_sessions(self) -> bool:
        """Returns True if any managed PTY session is actively running a command."""
        return any(sess.running for sess in self.sessions.values())

    # Legacy attribute accessors for backward compatibility with existing tests
    @property
    def proc(self) -> subprocess.Popen[bytes] | None:
        return self.primary_session.proc if self.primary_session else None

    @property
    def master_fd(self) -> int | None:
        return self.primary_session.master_fd if self.primary_session else None

    def _build_bwrap_command(
        self, workspace_dir: str, share_net: bool, chdir: str = "/workspace"
    ) -> list[str]:
        """Constructs bubblewrap invocation arguments for Arch Linux."""
        workspace_path = Path(workspace_dir).expanduser().resolve()
        workspace_path.mkdir(parents=True, exist_ok=True, mode=0o700)

        safe_chdir = chdir if (chdir == "/workspace" or chdir.startswith("/workspace/")) else "/workspace"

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
            safe_chdir,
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

    def _terminate_all_sessions(self) -> None:
        """Kills all active PTY process groups and closes file descriptors."""
        for sess in list(self.sessions.values()):
            sess.terminate()
        self.sessions.clear()
        self.primary_session = None
        self.spawned_state = None

    def _terminate_process(self) -> None:
        self._terminate_all_sessions()

    def _create_pty_session(
        self,
        config: Config,
        *,
        is_primary: bool,
        start_cwd: str | None = None,
    ) -> PtySession:
        if self._closed:
            raise RuntimeError("Workspace shell has been closed.")
        master, slave = pty.openpty()

        try:
            attrs = termios.tcgetattr(slave)
            attrs[3] = attrs[3] & ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
        except Exception:
            pass

        sanitized_env = get_sanitized_env()

        effective_start = start_cwd or self.initial_cwd
        if config.mode == "sandbox":
            sb_cwd = (
                effective_start
                if (effective_start and (effective_start == "/workspace" or effective_start.startswith("/workspace/")))
                else "/workspace"
            )
            cmd = self._build_bwrap_command(
                config.sandbox.workspace_dir, config.sandbox.share_net, chdir=sb_cwd
            )
            initial_cwd = sb_cwd
            popen_cwd = None
        else:
            cmd = ["/bin/bash", "--noprofile", "--norc"]
            initial_cwd = effective_start or str(Path.home())
            if not Path(initial_cwd).is_dir():
                initial_cwd = str(Path.home())
            popen_cwd = initial_cwd

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                preexec_fn=os.setsid,
                env=sanitized_env,
                cwd=popen_cwd,
            )
        finally:
            os.close(slave)

        os.set_blocking(master, False)

        init_token = secrets.token_hex(16)
        init_cmd = (
            f"stty -echo 2>/dev/null; PS1=''; PS2=''; PROMPT_COMMAND=''; export TERM=dumb NO_COLOR=1 CLICOLOR=0\n"
            f"printf '\\n__MCP_INIT_%s__\\n' '{init_token}'\n"
        )
        os.write(master, init_cmd.encode("utf-8"))

        init_marker = f"__MCP_INIT_{init_token}__".encode("utf-8")
        init_buf = b""
        start = time.monotonic()
        while time.monotonic() - start < 5.0:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                try:
                    data = os.read(master, 4096)
                    if not data:
                        break
                    init_buf += data
                    if init_marker in init_buf:
                        break
                except OSError:
                    break

        sess_id = f"sess_{secrets.token_hex(6)}"
        state = (
            config.mode,
            config.sandbox.workspace_dir,
            config.sandbox.share_net,
        )
        session = PtySession(
            proc=proc,
            master_fd=master,
            cwd=initial_cwd,
            session_id=sess_id,
            spawned_state=state,
            is_primary=is_primary,
        )
        self.sessions[sess_id] = session
        if self._closed:
            session.terminate()
            self.sessions.pop(sess_id, None)
            raise RuntimeError("Workspace shell has been closed.")
        return session

    def _spawn_shell(self, config: Config) -> PtySession:
        """Terminates all sessions and spawns a fresh primary persistent PTY-backed bash session."""
        if self._closed:
            raise RuntimeError("Workspace shell has been closed.")
        self._terminate_all_sessions()
        session = self._create_pty_session(config, is_primary=True)
        if self._closed:
            session.terminate()
            self.sessions.pop(session.session_id, None)
            raise RuntimeError("Workspace shell has been closed.")
        self.primary_session = session
        self.cwd = session.cwd
        self.session_id = session.session_id
        self.spawned_state = session.spawned_state
        return session

    def _prune_finished_secondary_sessions(self) -> None:
        for sid, sess in list(self.sessions.items()):
            if not sess.is_primary and (not sess.running or sess.proc.poll() is not None):
                sess.terminate()
                self.sessions.pop(sid, None)

    def _clamp_max_output_bytes(
        self, requested: int | None, config: Config
    ) -> int:
        ceiling = config.shell.max_output_bytes
        if requested is None:
            return ceiling
        return max(256, min(int(requested), ceiling))

    async def _write_and_read_until_done(
        self,
        session: PtySession,
        payload_bytes: bytes,
        pattern: re.Pattern[bytes],
        wait_seconds: float,
        *,
        output_cap: int = 32768,
    ) -> tuple[bool, bytes, int | None, str, int]:
        """Writes payload_bytes concurrently while reading until pattern matches or wait_seconds elapses.

        Enforces an in-flight RAM cap so noisy output cannot OOM the server, and respects wait_seconds
        even if a large write blocks.
        Returns (completed, raw_output_bytes, exit_code, cwd, dropped_bytes).
        """
        payload_view = memoryview(payload_bytes)
        write_offset = 0
        buf = bytearray(session.carry_buf)
        session.carry_buf.clear()
        dropped_bytes = 0

        head_keep = min(8192, max(1024, output_cap // 4))
        tail_keep = max(output_cap * 2, 65536)
        inflight_limit = head_keep + tail_keep + 65536

        loop = asyncio.get_running_loop()
        start_time = loop.time()

        # Drain any already-buffered PTY output BEFORE writing payload_bytes so we never write
        # stdin to an idle bash prompt if the yielded command already finished naturally.
        if not session.closed:
            for _ in range(16):
                if loop.time() - start_time >= wait_seconds or session.closed:
                    break
                try:
                    r_pre, _, _ = select.select([session.master_fd], [], [], 0.0)
                except (OSError, ValueError):
                    break
                if not r_pre:
                    break
                try:
                    chunk = os.read(session.master_fd, 4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) > inflight_limit:
                        drop_count = len(buf) - (head_keep + tail_keep)
                        dropped_bytes += drop_count
                        buf = bytearray(buf[:head_keep]) + bytearray(buf[-tail_keep:])
                except (BlockingIOError, OSError):
                    break

        match = pattern.search(buf)
        if match:
            raw_output = bytes(buf[: match.start()])
            exit_code = int(match.group(1))
            cwd = match.group(2).decode("utf-8", errors="replace").strip()
            return True, raw_output, exit_code, cwd, dropped_bytes
        if session.proc.poll() is not None:
            emit_bytes, carry = _split_for_partial_marker(buf, session.pending_token)
            session.carry_buf = carry
            return False, emit_bytes, None, session.cwd, dropped_bytes

        while True:
            elapsed = loop.time() - start_time
            if elapsed >= wait_seconds:
                break
            remaining = max(0.01, min(0.05, wait_seconds - elapsed))

            if session.closed:
                break
            write_fds = [session.master_fd] if write_offset < len(payload_bytes) else []
            try:
                readable, writable, _ = await loop.run_in_executor(
                    None,
                    select.select,
                    [session.master_fd],
                    write_fds,
                    [],
                    remaining,
                )
            except (OSError, ValueError):
                break
            if writable and write_offset < len(payload_bytes):
                try:
                    written = os.write(session.master_fd, payload_view[write_offset:])
                    write_offset += written
                except BlockingIOError:
                    pass
                except OSError:
                    break
            if readable:
                try:
                    chunk = os.read(session.master_fd, 4096)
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
                        raw_output = bytes(buf[: match.start()])
                        exit_code = int(match.group(1))
                        cwd = match.group(2).decode("utf-8", errors="replace").strip()
                        return True, raw_output, exit_code, cwd, dropped_bytes

                # Cap in-flight RAM usage while preserving head and rolling tail (for sentinel detection)
                if len(buf) > inflight_limit:
                    drop_count = len(buf) - (head_keep + tail_keep)
                    dropped_bytes += drop_count
                    buf = bytearray(buf[:head_keep]) + bytearray(buf[-tail_keep:])

            if session.proc.poll() is not None and not readable:
                break

        emit_bytes, carry = _split_for_partial_marker(buf, session.pending_token)
        session.carry_buf = carry
        return False, emit_bytes, None, session.cwd, dropped_bytes

    async def _probe_shell_alive(
        self, session: PtySession, timeout_seconds: float = 1.5
    ) -> bool:
        """Probes whether the bash prompt is idle and responsive after SIGINT."""
        alive_token = secrets.token_hex(16)
        alive_cmd = f"\nprintf '\\n__MCP_ALIVE_{alive_token}__\\n'\n"
        try:
            os.write(session.master_fd, alive_cmd.encode("utf-8"))
        except OSError:
            return False

        alive_marker = f"__MCP_ALIVE_{alive_token}__".encode("utf-8")
        alive_buf = bytearray()
        loop = asyncio.get_running_loop()
        start = loop.time()

        while loop.time() - start < timeout_seconds:
            readable = await loop.run_in_executor(
                None,
                lambda: select.select([session.master_fd], [], [], 0.05)[0],
            )
            if readable:
                try:
                    chunk = os.read(session.master_fd, 4096)
                    if not chunk:
                        return False
                    alive_buf.extend(chunk)
                    if alive_marker in alive_buf:
                        return True
                    if len(alive_buf) > 4096:
                        alive_buf = bytearray(alive_buf[-4096:])
                except OSError:
                    return False
        return False

    async def exec_command(
        self,
        command: str,
        *,
        workdir: str | None = None,
        yield_time_ms: int = 15000,
        max_output_bytes: int | None = None,
        reset: bool = False,
    ) -> ExecutionResult:
        """Executes a command in a persistent PTY, yielding partial output + session_id if still running."""
        loop = asyncio.get_running_loop()

        # Brief table/mode-switch critical section
        async with self.lock:
            config, _ = self.config_manager.get_config()
            output_cap = self._clamp_max_output_bytes(max_output_bytes, config)

            max_wait_ms = config.shell.max_timeout_seconds * 1000
            clamped_ms = max(100, min(int(yield_time_ms), max_wait_ms))
            wait_seconds = clamped_ms / 1000.0

            target_state = (
                config.mode,
                config.sandbox.workspace_dir,
                config.sandbox.share_net,
            )

            session_reset = False
            was_initialized = self.spawned_state is not None or self.primary_session is not None
            mode_changed = self.spawned_state is not None and self.spawned_state != target_state
            primary_dead = (
                self.primary_session is None
                or self.primary_session.proc.poll() is not None
            )

            if reset or mode_changed or primary_dead:
                await loop.run_in_executor(None, self._spawn_shell, config)
                session_reset = reset or was_initialized
                if not command.strip():
                    return ExecutionResult(
                        exit_code=0,
                        cwd=self.cwd,
                        output="",
                        timed_out=False,
                        session_reset=session_reset,
                        session_id=self.session_id,
                        running=False,
                    )

            if not command.strip():
                return ExecutionResult(
                    exit_code=0,
                    cwd=self.cwd,
                    output="",
                    timed_out=False,
                    session_reset=session_reset,
                    session_id=self.session_id,
                    running=False,
                )

            self._prune_finished_secondary_sessions()

            assert self.primary_session is not None
            if not self.primary_session.running:
                session = self.primary_session
            else:
                if len(self.sessions) >= MAX_CONCURRENT_SESSIONS:
                    raise RuntimeError(
                        f"Maximum concurrent PTY sessions ({MAX_CONCURRENT_SESSIONS}) reached. "
                        "Poll or terminate an active session via write_stdin, or pass reset=True."
                    )
                session = await loop.run_in_executor(
                    None,
                    lambda: self._create_pty_session(
                        config, is_primary=False, start_cwd=self.cwd
                    ),
                )

            effective_cmd = command
            if workdir and workdir.strip():
                # Wrap command in { ...; } so cd failure aborts all chained commands (;, ||, newlines)
                effective_cmd = f"cd -- {shlex.quote(workdir.strip())} && {{\n{command}\n}}"

            token = secrets.token_hex(16)
            pattern = re.compile(rf"__MCP_DONE_{token}_(-?\d+)_(.*)__".encode("utf-8"))
            cmd_payload = (
                f"{{\n{effective_cmd}\n}}; "
                f"__mcp_rc=$?; printf '\\n__MCP_DONE_{token}_%d_%s__\\n' \"$__mcp_rc\" \"$(pwd)\"\n"
            )

            session.running = True
            session.pending_token = token
            session.pending_pattern = pattern
            session.carry_buf.clear()

        # Perform PTY I/O under per-session lock so concurrent sessions aren't blocked
        async with session.io_lock:
            async with self.lock:
                if self.sessions.get(session.session_id) is not session or session.closed:
                    raise RuntimeError(
                        f"Session '{session.session_id}' was terminated before command execution."
                    )

            completed, raw_output, exit_code, new_cwd, dropped = (
                await self._write_and_read_until_done(
                    session,
                    cmd_payload.encode("utf-8"),
                    pattern,
                    wait_seconds,
                    output_cap=output_cap,
                )
            )

            clean_bytes = truncate_output(
                raw_output, output_cap, extra_dropped_bytes=dropped
            )
            output_str = clean_bytes.decode("utf-8", errors="replace").strip("\r\n")

            if completed:
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    session.carry_buf.clear()
                    session.cwd = new_cwd
                    if self.primary_session is session:
                        self.cwd = new_cwd
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)

                return ExecutionResult(
                    exit_code=exit_code,
                    cwd=new_cwd,
                    output=output_str,
                    timed_out=False,
                    session_reset=session_reset,
                    session_id=session.session_id,
                    running=False,
                )

            # Handle dead PTY (e.g. `exit 1` or `set -e` killed bash)
            if session.proc.poll() is not None:
                rc = session.proc.returncode
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    if self.primary_session is session:
                        await loop.run_in_executor(None, self._spawn_shell, config)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=self.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=True,
                            session_id=self.session_id,
                            running=False,
                        )
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=session.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=session_reset,
                            session_id=session.session_id,
                            running=False,
                        )

            return ExecutionResult(
                exit_code=None,
                cwd=session.cwd,
                output=output_str,
                timed_out=False,
                session_reset=session_reset,
                session_id=session.session_id,
                running=True,
            )

    async def write_stdin(
        self,
        session_id: str,
        *,
        chars: str = "",
        yield_time_ms: int = 15000,
        max_output_bytes: int | None = None,
    ) -> ExecutionResult:
        """Sends stdin characters to (or polls output from) an active yielded PTY session."""
        loop = asyncio.get_running_loop()

        async with self.lock:
            config, _ = self.config_manager.get_config()
            output_cap = self._clamp_max_output_bytes(max_output_bytes, config)

            target_state = (
                config.mode,
                config.sandbox.workspace_dir,
                config.sandbox.share_net,
            )
            if self.spawned_state is not None and self.spawned_state != target_state:
                await loop.run_in_executor(None, self._spawn_shell, config)
                raise ModeSwitchError(
                    "Security mode or sandbox configuration changed; all prior PTY sessions were terminated."
                )

            session = self.sessions.get(session_id)
            if session is None:
                raise KeyError(
                    f"Unknown or completed session_id '{session_id}'. "
                    f"Active sessions: {sorted(self.sessions.keys())}"
                )

            if not session.running or session.pending_pattern is None:
                if chars:
                    raise RuntimeError(
                        f"Session '{session_id}' is not currently running a command; stdin input was not sent."
                    )
                return ExecutionResult(
                    exit_code=0,
                    cwd=session.cwd,
                    output="",
                    timed_out=False,
                    session_reset=False,
                    session_id=session.session_id,
                    running=False,
                )

            max_wait_ms = config.shell.max_timeout_seconds * 1000
            clamped_ms = max(100, min(int(yield_time_ms), max_wait_ms))
            wait_seconds = clamped_ms / 1000.0
            pending_pattern = session.pending_pattern

        has_sigint = "\x03" in chars
        if has_sigint and chars != "\x03":
            raise ValueError(
                "Blocked: trailing or extra characters combined with Ctrl+C (\\x03) are not allowed."
            )
        effective_wait = min(wait_seconds, 1.5) if has_sigint else wait_seconds

        async with session.io_lock:
            # Re-verify session state under self.lock to eliminate concurrent write_stdin TOCTOU
            async with self.lock:
                cur_sess = self.sessions.get(session_id)
                if cur_sess is not session or session.closed:
                    raise KeyError(
                        f"Session '{session_id}' is no longer active."
                    )
                if not session.running or session.pending_pattern is not pending_pattern:
                    if chars:
                        raise RuntimeError(
                            f"Session '{session_id}' already finished; stdin input was not sent."
                        )
                    return ExecutionResult(
                        exit_code=0,
                        cwd=session.cwd,
                        output="",
                        timed_out=False,
                        session_reset=False,
                        session_id=session.session_id,
                        running=False,
                    )

            payload = chars.encode("utf-8") if chars else b""
            completed, raw_output, exit_code, new_cwd, dropped = (
                await self._write_and_read_until_done(
                    session,
                    payload,
                    pending_pattern,
                    effective_wait,
                    output_cap=output_cap,
                )
            )

            clean_bytes = truncate_output(
                raw_output, output_cap, extra_dropped_bytes=dropped
            )
            output_str = clean_bytes.decode("utf-8", errors="replace").strip("\r\n")

            if completed:
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    session.carry_buf.clear()
                    session.cwd = new_cwd
                    if self.primary_session is session:
                        self.cwd = new_cwd
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)

                return ExecutionResult(
                    exit_code=exit_code,
                    cwd=new_cwd,
                    output=output_str,
                    timed_out=False,
                    session_reset=False,
                    session_id=session.session_id,
                    running=False,
                )

            # Critical Mode 1 guard: if Ctrl+C (\x03) aborted the sentinel list and returned bash
            # to an idle prompt, detect it immediately and mark running=False (or respawn if wedged)
            # so subsequent write_stdin calls can NEVER execute raw commands at the bash prompt.
            if has_sigint:
                await asyncio.sleep(0.1)
                recovered = await self._probe_shell_alive(session, timeout_seconds=1.5)
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    session.carry_buf.clear()
                    if recovered:
                        if self.primary_session is not session:
                            session.terminate()
                            self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=130,
                            cwd=session.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=False,
                            session_id=session.session_id,
                            running=False,
                        )
                    # Wedged after Ctrl+C: kill & respawn primary or terminate secondary
                    if self.primary_session is session:
                        await loop.run_in_executor(None, self._spawn_shell, config)
                        return ExecutionResult(
                            exit_code=None,
                            cwd=self.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=True,
                            session_id=self.session_id,
                            running=False,
                        )
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=None,
                            cwd=session.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=False,
                            session_id=session.session_id,
                            running=False,
                        )

            # Check if process died unexpectedly without emitting completion sentinel
            if session.proc.poll() is not None:
                rc = session.proc.returncode
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    if self.primary_session is session:
                        await loop.run_in_executor(None, self._spawn_shell, config)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=self.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=True,
                            session_id=self.session_id,
                            running=False,
                        )
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=session.cwd,
                            output=output_str,
                            timed_out=False,
                            session_reset=False,
                            session_id=session.session_id,
                            running=False,
                        )

            return ExecutionResult(
                exit_code=None,
                cwd=session.cwd,
                output=output_str,
                timed_out=False,
                session_reset=False,
                session_id=session.session_id,
                running=True,
            )

    async def execute(
        self,
        command: str,
        timeout_seconds: int = 30,
        reset: bool = False,
    ) -> ExecutionResult:
        """Legacy blocking execute with SIGINT timeout recovery (retained for backward compatibility)."""
        loop = asyncio.get_running_loop()
        async with self.lock:
            config, _ = self.config_manager.get_config()

            max_t = config.shell.max_timeout_seconds
            timeout = max(1, min(timeout_seconds, max_t))

            target_state = (
                config.mode,
                config.sandbox.workspace_dir,
                config.sandbox.share_net,
            )

            session_reset = False
            need_spawn = (
                reset
                or self.primary_session is None
                or self.primary_session.proc.poll() is not None
                or self.primary_session.running
                or self.spawned_state != target_state
            )

            if need_spawn:
                await loop.run_in_executor(None, self._spawn_shell, config)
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

            assert self.primary_session is not None
            session = self.primary_session

            token = secrets.token_hex(16)
            pattern = re.compile(rf"__MCP_DONE_{token}_(-?\d+)_(.*)__".encode("utf-8"))
            cmd_payload = (
                f"{command}\n"
                f"__mcp_rc=$?; printf '\\n__MCP_DONE_{token}_%d_%s__\\n' \"$__mcp_rc\" \"$(pwd)\"\n"
            )

            completed, raw_output, exit_code, new_cwd, dropped = (
                await self._write_and_read_until_done(
                    session,
                    cmd_payload.encode("utf-8"),
                    pattern,
                    float(timeout),
                    output_cap=config.shell.max_output_bytes,
                )
            )

            if completed:
                session.cwd = new_cwd
                self.cwd = new_cwd
                clean_bytes = truncate_output(
                    raw_output, config.shell.max_output_bytes, extra_dropped_bytes=dropped
                )
                output_str = clean_bytes.decode("utf-8", errors="replace").strip("\r\n")
                return ExecutionResult(
                    exit_code=exit_code,
                    cwd=self.cwd,
                    output=output_str,
                    timed_out=False,
                    session_reset=session_reset,
                    session_id=self.session_id,
                )

            partial_bytes = truncate_output(
                raw_output, config.shell.max_output_bytes, extra_dropped_bytes=dropped
            )
            partial_str = partial_bytes.decode("utf-8", errors="replace").strip("\r\n")
            session.carry_buf.clear()

            try:
                os.write(session.master_fd, b"\x03")
            except OSError:
                pass

            await asyncio.sleep(0.1)
            recovered = await self._probe_shell_alive(session, timeout_seconds=3.0)

            if recovered:
                return ExecutionResult(
                    exit_code=None,
                    cwd=self.cwd,
                    output=partial_str,
                    timed_out=True,
                    session_reset=False,
                    session_id=self.session_id,
                )

            await loop.run_in_executor(None, self._spawn_shell, config)
            return ExecutionResult(
                exit_code=None,
                cwd=self.cwd,
                output=partial_str,
                timed_out=True,
                session_reset=True,
                session_id=self.session_id,
            )

    def close(self) -> None:
        """Terminates all active shell processes and closes resources."""
        self._closed = True
        self._terminate_all_sessions()
