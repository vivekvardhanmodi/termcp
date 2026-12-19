"""Stateful PTY session manager for host bash and bwrap sandboxed bash."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import fcntl
import fnmatch
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shlex
import signal
import struct
import subprocess
import tempfile
import termios
import time
from typing import Any, Callable, Tuple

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
DEFAULT_PTY_ROWS = 40
DEFAULT_PTY_COLS = 120
MAX_SPILLOVER_BYTES = 20 * 1024 * 1024  # 20 MiB per spillover file
SPILLOVER_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

NON_PAGING_ENV: dict[str, str] = {
    "TERM": "dumb",
    "NO_COLOR": "1",
    "CLICOLOR": "0",
    "PAGER": "cat",
    "GIT_PAGER": "cat",
    "MANPAGER": "cat",
    "SYSTEMD_PAGER": "cat",
    "DELTA_PAGER": "cat",
    "BAT_PAGER": "cat",
    "LESS": "-FRX",
    "GIT_TERMINAL_PROMPT": "0",
}

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC
    r"|\x1b[PX^_][^\x1b]*\x1b\\"          # DCS, SOS, PM, APC
    r"|[\x1b\x9b]\[[0-?]*[ -/]*[@-~]"     # CSI
    r"|\x1b[()#%*+./][@-~]"               # 3-byte designate/charset sequences
    r"|\x1b[@-Z\\-_]"                     # 2-byte ESC sequences
)

_SUPPORTED_KILL_SIGNALS: dict[str, signal.Signals] = {
    "SIGINT": signal.SIGINT,
    "INT": signal.SIGINT,
    "SIGTERM": signal.SIGTERM,
    "TERM": signal.SIGTERM,
    "SIGKILL": signal.SIGKILL,
    "KILL": signal.SIGKILL,
}

_SENSITIVE_ENV_RE = re.compile(
    "|".join(fnmatch.translate(p) for p in SENSITIVE_ENV_PATTERNS),
    re.IGNORECASE,
)
_PTY_READ_CHUNK_BYTES = 65536
_PTY_DRAIN_CAP_BYTES = 262144


class ModeSwitchError(RuntimeError):
    """Raised when a security mode or sandbox change terminates existing PTY sessions."""


class ModeChangedError(RuntimeError):
    """Raised when a workspace's effective security mode changes while waiting for lock."""


def _is_env_sensitive(key: str) -> bool:
    return _SENSITIVE_ENV_RE.match(key) is not None


def get_sanitized_env() -> dict[str, str]:
    """Builds a sanitized copy of os.environ with secret tokens, color overrides, and interactive pagers neutralized."""
    is_sens = _SENSITIVE_ENV_RE.match
    sanitized = {k: v for k, v in os.environ.items() if is_sens(k) is None}
    sanitized.update(NON_PAGING_ENV)
    return sanitized


def clean_ansi_and_eol(text: str) -> str:
    """Normalizes CRLF line endings to LF and strips ANSI/CSI/OSC escape sequences."""
    if "\x1b" in text or "\x9b" in text:
        text = _ANSI_ESCAPE_RE.sub("", text)
    if "\r\n" in text:
        return text.replace("\r\n", "\n")
    return text


def _trim_utf8_edges(data: bytes, *, from_end: bool = False, from_start: bool = False) -> bytes:
    """Trims incomplete multi-byte UTF-8 sequences at slice boundaries."""
    if not data:
        return data
    if from_start:
        idx = 0
        limit = min(3, len(data))
        while idx < limit and (data[idx] & 0xC0) == 0x80:
            idx += 1
        data = data[idx:]
    if from_end and data:
        # Walk back up to 3 bytes if trailing bytes are an incomplete UTF-8 sequence
        end = len(data)
        pos = end - 1
        cont = 0
        while pos >= max(0, end - 4) and (data[pos] & 0xC0) == 0x80:
            cont += 1
            pos -= 1
        if pos >= 0:
            lead = data[pos]
            if lead >= 0xC0:
                if lead < 0xE0:
                    expected = 2
                elif lead < 0xF0:
                    expected = 3
                elif lead < 0xF8:
                    expected = 4
                else:
                    expected = 1
                if end - pos < expected:
                    data = data[:pos]
    return data


def _find_safe_split_point(buf: bytearray, target_cut: int, *, raw_pty: bool) -> int:
    """Adjusts a streaming split offset backward to avoid cutting UTF-8, CRLF, or ANSI sequences."""
    cut = min(target_cut, len(buf))
    if cut <= 0:
        return 0

    # Avoid splitting a multi-byte UTF-8 character
    pos = cut - 1
    while pos >= max(0, cut - 4) and (buf[pos] & 0xC0) == 0x80:
        pos -= 1
    if pos >= 0 and buf[pos] >= 0xC0:
        lead = buf[pos]
        expected = 2 if lead < 0xE0 else (3 if lead < 0xF0 else (4 if lead < 0xF8 else 1))
        if cut - pos < expected:
            cut = pos

    if not raw_pty and cut > 0:
        if buf[cut - 1] == ord("\r"):
            cut -= 1
        search_start = max(0, cut - 256)
        last_esc = buf.rfind(b"\x1b", search_start, cut)
        if last_esc > 0:
            tail_esc = bytes(buf[last_esc:cut]).decode("utf-8", errors="replace")
            if _ANSI_ESCAPE_RE.match(tail_esc) is None:
                cut = last_esc

    return max(0, cut)


def _truncate_utf8_parts(
    head_source: bytes,
    tail_source: bytes,
    *,
    total_bytes: int,
    max_bytes: int,
) -> bytes:
    """Builds a <=max_bytes head+marker+tail summary on valid UTF-8 boundaries."""
    if total_bytes <= max_bytes and len(tail_source) <= max_bytes:
        return tail_source

    approx_truncated = max(0, total_bytes - max_bytes)
    marker = f"\n[... truncated {approx_truncated} bytes ...]\n".encode("utf-8")
    budget = max(0, max_bytes - len(marker))
    if budget < 16:
        return _trim_utf8_edges(head_source[:max_bytes], from_end=True)

    head_len = min(8192, budget // 4)
    tail_len = budget - head_len
    head = _trim_utf8_edges(head_source[:head_len], from_end=True)
    tail = _trim_utf8_edges(tail_source[-tail_len:] if tail_len > 0 else b"", from_start=True)

    actual_truncated = max(0, total_bytes - (len(head) + len(tail)))
    marker = f"\n[... truncated {actual_truncated} bytes ...]\n".encode("utf-8")

    while len(head) + len(marker) + len(tail) > max_bytes and tail:
        excess = len(head) + len(marker) + len(tail) - max_bytes
        tail = _trim_utf8_edges(tail[excess:], from_start=True)

    if len(head) + len(marker) + len(tail) > max_bytes:
        avail_head = max(0, max_bytes - len(marker))
        head = _trim_utf8_edges(head[:avail_head], from_end=True)

    return head + marker + tail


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
    total_bytes: int = 0
    shown_bytes: int = 0
    total_lines: int = 0
    truncated: bool = False
    spillover_id: str | None = None
    spillover_truncated: bool = False


@dataclass
class _ProcessedOutput:
    output: str
    total_bytes: int
    shown_bytes: int
    total_lines: int
    truncated: bool
    spillover_id: str | None
    spillover_truncated: bool = False


class _OutputAccumulator:
    """Streams excess command output to a workspace-scoped spillover file without dropping middle bytes."""

    def __init__(
        self,
        *,
        output_cap: int,
        raw_pty: bool,
        spillover_dir_provider: Callable[[], Path],
        max_disk_bytes: int = MAX_SPILLOVER_BYTES,
    ) -> None:
        self.output_cap = output_cap
        self.raw_pty = raw_pty
        self._spillover_dir_provider = spillover_dir_provider
        self.max_disk_bytes = max_disk_bytes
        self.head_keep = min(8192, max(1024, output_cap // 4))
        self.tail_keep = max(output_cap * 2, 65536)

        self.spillover_id: str | None = None
        self._file_path: Path | None = None
        self._file: Any = None
        self._disk_written: int = 0
        self._head_preview = bytearray()
        self.total_bytes: int = 0
        self._newlines: int = 0
        self._ended_with_nl: bool = False
        self.spillover_truncated: bool = False

    def _process_bytes(self, raw_chunk: bytes) -> bytes:
        if not raw_chunk or self.raw_pty:
            return raw_chunk
        if (
            raw_chunk.isascii()
            and b"\x1b" not in raw_chunk
            and b"\r\n" not in raw_chunk
        ):
            return raw_chunk
        text = raw_chunk.decode("utf-8", errors="replace")
        return clean_ansi_and_eol(text).encode("utf-8")

    def _ensure_file_open(self) -> None:
        if self._file is not None:
            return
        sdir = self._spillover_dir_provider()
        sdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(sdir, 0o700)
        except OSError:
            pass
        for _ in range(8):
            sid = f"out_{secrets.token_hex(6)}"
            path = sdir / f"{sid}.txt"
            try:
                fd = os.open(
                    path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
            except FileExistsError:
                continue
            self.spillover_id = sid
            self._file_path = path
            self._file = os.fdopen(fd, "wb")
            return
        raise RuntimeError("Failed to allocate unique spillover file.")

    def _write_disk(self, data: bytes) -> None:
        if not data or self._file is None:
            return
        remaining = self.max_disk_bytes - self._disk_written
        if remaining > 0:
            chunk = data[:remaining]
            self._file.write(chunk)
            self._disk_written += len(chunk)
        if len(data) > max(0, remaining):
            self.spillover_truncated = True

    def flush_from_buffer(self, buf: bytearray) -> None:
        """Flushes aged prefix bytes out of buf to the spillover file while keeping tail_keep bytes."""
        if len(buf) <= self.head_keep + self.tail_keep:
            return
        target_cut = len(buf) - self.tail_keep
        cut = _find_safe_split_point(buf, target_cut, raw_pty=self.raw_pty)
        if cut <= 0:
            return
        raw_chunk = bytes(buf[:cut])
        del buf[:cut]

        processed = self._process_bytes(raw_chunk)
        self._ensure_file_open()
        if len(self._head_preview) < 8192:
            need = 8192 - len(self._head_preview)
            self._head_preview.extend(processed[:need])
        self._write_disk(processed)
        self.total_bytes += len(processed)
        self._newlines += processed.count(b"\n")
        if processed:
            self._ended_with_nl = processed.endswith(b"\n")

    def close(self) -> None:
        if self._file is not None:
            try:
                self._file.flush()
            except Exception:
                pass
            try:
                self._file.close()
            except Exception:
                pass
            self._file = None

    def finalize(self, tail_raw: bytes, *, strip_synthetic_nl: bool) -> _ProcessedOutput:
        """Finalizes output processing, creating/closing spillover only if truncated."""
        try:
            if strip_synthetic_nl:
                if tail_raw.endswith(b"\r\n"):
                    tail_raw = tail_raw[:-2]
                elif tail_raw.endswith(b"\n"):
                    tail_raw = tail_raw[:-1]

            tail_processed = self._process_bytes(tail_raw)

            if self._file is None:
                full_bytes = tail_processed
                total_bytes = len(full_bytes)
                newlines = full_bytes.count(b"\n")
                total_lines = (
                    0
                    if total_bytes == 0
                    else (newlines if full_bytes.endswith(b"\n") else newlines + 1)
                )
                if total_bytes <= self.output_cap:
                    output_str = full_bytes.decode("utf-8", errors="replace")
                    shown_bytes = (
                        len(output_str)
                        if output_str.isascii()
                        else len(output_str.encode("utf-8"))
                    )
                    return _ProcessedOutput(
                        output=output_str,
                        total_bytes=total_bytes,
                        shown_bytes=shown_bytes,
                        total_lines=total_lines,
                        truncated=False,
                        spillover_id=None,
                        spillover_truncated=False,
                    )

                self._ensure_file_open()
                self._write_disk(full_bytes)
                self.close()

                capped = _truncate_utf8_parts(
                    full_bytes,
                    full_bytes,
                    total_bytes=total_bytes,
                    max_bytes=self.output_cap,
                )
                output_str = capped.decode("utf-8", errors="replace")
                shown_bytes = (
                    len(output_str)
                    if output_str.isascii()
                    else len(output_str.encode("utf-8"))
                )
                return _ProcessedOutput(
                    output=output_str,
                    total_bytes=total_bytes,
                    shown_bytes=shown_bytes,
                    total_lines=total_lines,
                    truncated=True,
                    spillover_id=self.spillover_id,
                    spillover_truncated=self.spillover_truncated,
                )

            # Already spilled chunks during streaming
            if len(self._head_preview) < 8192 and tail_processed:
                need = 8192 - len(self._head_preview)
                self._head_preview.extend(tail_processed[:need])
            self._write_disk(tail_processed)
            self.close()

            self.total_bytes += len(tail_processed)
            self._newlines += tail_processed.count(b"\n")
            if tail_processed:
                self._ended_with_nl = tail_processed.endswith(b"\n")
            total_lines = (
                0
                if self.total_bytes == 0
                else (self._newlines if self._ended_with_nl else self._newlines + 1)
            )

            if self.total_bytes <= self.output_cap and self._file_path is not None:
                full_bytes = self._file_path.read_bytes()
                try:
                    self._file_path.unlink(missing_ok=True)
                except OSError:
                    pass
                self.spillover_id = None
                output_str = full_bytes.decode("utf-8", errors="replace")
                shown_bytes = (
                    len(output_str)
                    if output_str.isascii()
                    else len(output_str.encode("utf-8"))
                )
                return _ProcessedOutput(
                    output=output_str,
                    total_bytes=self.total_bytes,
                    shown_bytes=shown_bytes,
                    total_lines=total_lines,
                    truncated=False,
                    spillover_id=None,
                    spillover_truncated=False,
                )

            tail_source = tail_processed
            if (
                len(tail_source) < self.output_cap
                and self._file_path is not None
                and self._file_path.exists()
            ):
                # Read up to output_cap bytes from end of spillover file if tail was shrunk by ANSI stripping
                try:
                    file_size = self._file_path.stat().st_size
                    read_len = min(file_size, max(self.output_cap, 65536))
                    with self._file_path.open("rb") as f:
                        f.seek(max(0, file_size - read_len))
                        tail_source = f.read(read_len)
                except OSError:
                    pass

            capped = _truncate_utf8_parts(
                bytes(self._head_preview),
                tail_source,
                total_bytes=self.total_bytes,
                max_bytes=self.output_cap,
            )
            output_str = capped.decode("utf-8", errors="replace")
            shown_bytes = (
                len(output_str)
                if output_str.isascii()
                else len(output_str.encode("utf-8"))
            )
            return _ProcessedOutput(
                output=output_str,
                total_bytes=self.total_bytes,
                shown_bytes=shown_bytes,
                total_lines=total_lines,
                truncated=True,
                spillover_id=self.spillover_id,
                spillover_truncated=self.spillover_truncated,
            )
        finally:
            self.close()


@dataclass
class PtySession:
    proc: subprocess.Popen[bytes]
    master_fd: int
    cwd: str
    session_id: str
    spawned_state: Tuple[str, str, bool]
    spawned_mode: str = "allowlist"
    is_primary: bool = True
    created_at: float = field(default_factory=time.monotonic)
    running: bool = False
    pending_token: str | None = None
    pending_pattern: re.Pattern[bytes] | None = None
    carry_buf: bytearray = field(default_factory=bytearray)
    io_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: bool = False
    eof: bool = False
    _loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)
    _reader_attached: bool = field(default=False, repr=False)
    _writer_attached: bool = field(default=False, repr=False)
    _fd_closed: bool = field(default=False, repr=False)
    _wake_event: asyncio.Event | None = field(default=None, repr=False)

    def attach_reader(
        self, loop: asyncio.AbstractEventLoop, callback: Callable[[], None]
    ) -> None:
        if self.closed or self._fd_closed:
            return
        self._loop = loop
        loop.add_reader(self.master_fd, callback)
        self._reader_attached = True

    def attach_writer(
        self, loop: asyncio.AbstractEventLoop, callback: Callable[[], None]
    ) -> None:
        if self.closed or self._fd_closed:
            return
        self._loop = loop
        loop.add_writer(self.master_fd, callback)
        self._writer_attached = True

    def detach_writer(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        target = loop or self._loop
        if self._writer_attached and target is not None and not target.is_closed():
            try:
                target.remove_writer(self.master_fd)
            except (OSError, ValueError, RuntimeError):
                pass
        self._writer_attached = False

    def detach_io(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        target = loop or self._loop
        if target is not None and not target.is_closed():
            if self._reader_attached:
                try:
                    target.remove_reader(self.master_fd)
                except (OSError, ValueError, RuntimeError):
                    pass
            if self._writer_attached:
                try:
                    target.remove_writer(self.master_fd)
                except (OSError, ValueError, RuntimeError):
                    pass
        self._reader_attached = False
        self._writer_attached = False

    def wake(self) -> None:
        ev = self._wake_event
        if ev is not None:
            ev.set()

    def close_fd_now(self) -> None:
        """Detaches event-loop I/O callbacks and closes master_fd exactly once."""
        if self._fd_closed:
            return
        self.detach_io()
        self._fd_closed = True
        try:
            os.close(self.master_fd)
        except OSError:
            pass
        self.wake()

    def _close_fd_on_owner_loop(self) -> None:
        if self._fd_closed:
            return
        owner = self._loop
        if owner is not None and not owner.is_closed():
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is owner:
                self.close_fd_now()
                return
            if owner.is_running():
                try:
                    owner.call_soon_threadsafe(self.close_fd_now)
                    return
                except RuntimeError:
                    pass
        self.close_fd_now()

    def terminate(self) -> None:
        if self.closed and self._fd_closed:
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
        self._close_fd_on_owner_loop()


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
        spillover_dir: Path | str | None = None,
        config_resolver: Callable[[Config], Config] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.config_manager = config_manager or ConfigManager()
        self._config_resolver = config_resolver
        self._clock = clock
        self.lock = asyncio.Lock()
        self.primary_session: PtySession | None = None
        self.sessions: dict[str, PtySession] = {}
        self.initial_cwd: str | None = initial_cwd
        self.cwd: str = initial_cwd or str(Path.home())
        self.spawned_state: Tuple[str, str, bool] | None = None
        self.session_id: str = f"sess_{secrets.token_hex(6)}"
        self._closed: bool = False
        self.spillover_dir: Path | None = (
            Path(spillover_dir) if spillover_dir is not None else None
        )
        self._temp_spillover_dir: tempfile.TemporaryDirectory[str] | None = None

    def _get_spillover_dir(self) -> Path:
        if self.spillover_dir is not None:
            self.spillover_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            return self.spillover_dir
        if self._temp_spillover_dir is None:
            self._temp_spillover_dir = tempfile.TemporaryDirectory(
                prefix="mcp_term_spillover_"
            )
            try:
                os.chmod(self._temp_spillover_dir.name, 0o700)
            except OSError:
                pass
        return Path(self._temp_spillover_dir.name)

    def set_config_resolver(self, resolver: Callable[[Config], Config] | None) -> None:
        self._config_resolver = resolver

    def _get_effective_config(self) -> Config:
        config, _ = self.config_manager.get_config()
        if self._config_resolver is not None:
            return self._config_resolver(config)
        return config

    @staticmethod
    def target_state_for(config: Config) -> Tuple[str, str, bool]:
        """Returns the PTY process isolation signature; allowlist/unrestricted share 'host'."""
        if config.mode == "sandbox":
            return (
                "sandbox",
                config.sandbox.workspace_dir,
                config.sandbox.share_net,
            )
        return ("host", "", False)

    def has_session(self, session_id: str) -> bool:
        """Returns True if session_id is currently tracked by this shell manager."""
        return session_id in self.sessions

    def has_running_sessions(self) -> bool:
        """Returns True if any managed PTY session is actively running a command."""
        return any(sess.running for sess in self.sessions.values())

    async def describe_sessions(self) -> list[dict[str, Any]]:
        """Returns JSON-serializable metadata for all active PTY sessions under self.lock."""
        async with self.lock:
            eff_mode = self._get_effective_config().mode
            now = self._clock()
            items: list[dict[str, Any]] = []
            for sess in self.sessions.values():
                if sess.closed:
                    continue
                alive = sess.proc.poll() is None
                age_sec = max(0.0, now - sess.created_at)
                items.append(
                    {
                        "session_id": sess.session_id,
                        "is_primary": sess.is_primary,
                        "running": sess.running,
                        "alive": alive,
                        "pid": sess.proc.pid if alive else None,
                        "cwd": sess.cwd,
                        "spawned_mode": eff_mode if sess.spawned_mode != "sandbox" else "sandbox",
                        "sandbox_root": sess.spawned_state[1] if sess.spawned_state[0] == "sandbox" else None,
                        "share_net": sess.spawned_state[2] if sess.spawned_state[0] == "sandbox" else None,
                        "age_seconds": round(age_sec, 1),
                    }
                )
            return items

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
        ])
        for env_key, env_val in NON_PAGING_ENV.items():
            cmd.extend(["--setenv", env_key, env_val])
        cmd.extend([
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
            winsize = struct.pack("HHHH", DEFAULT_PTY_ROWS, DEFAULT_PTY_COLS, 0, 0)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, winsize)
        except Exception:
            pass

        termios_ok = False
        try:
            attrs = termios.tcgetattr(slave)
            attrs[1] = attrs[1] & ~termios.ONLCR
            attrs[3] = attrs[3] & ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
            termios_ok = True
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
        export_pairs = " ".join(
            f"{k}={shlex.quote(v)}" for k, v in NON_PAGING_ENV.items()
        )
        stty_prefix = "" if termios_ok else "stty -echo -onlcr 2>/dev/null; "
        init_cmd = (
            f"{stty_prefix}PS1=''; PS2=''; PROMPT_COMMAND=''; export {export_pairs}\n"
            f"printf '\\n__MCP_INIT_%s__\\n' '{init_token}'\n"
        )
        os.write(master, init_cmd.encode("utf-8"))

        init_marker = f"__MCP_INIT_{init_token}__".encode("utf-8")
        init_buf = bytearray()
        start = time.monotonic()
        while time.monotonic() - start < 5.0:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                try:
                    data = os.read(master, 4096)
                    if not data:
                        break
                    init_buf.extend(data)
                    idx = init_buf.find(init_marker)
                    if idx != -1 and b"\n" in init_buf[idx + len(init_marker) :]:
                        break
                except OSError:
                    break

        sess_id = f"sess_{secrets.token_hex(6)}"
        state = self.target_state_for(config)
        session = PtySession(
            proc=proc,
            master_fd=master,
            cwd=initial_cwd,
            session_id=sess_id,
            spawned_state=state,
            spawned_mode=config.mode,
            is_primary=is_primary,
            created_at=self._clock(),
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

    async def _spawn_new_primary(
        self, config: Config, *, start_cwd: str | None = None
    ) -> PtySession:
        """Spawns and commits a new primary PTY in executor, aborting if closed."""
        if self._closed:
            raise RuntimeError("Workspace shell has been closed.")
        loop = asyncio.get_running_loop()
        session = await loop.run_in_executor(
            None,
            lambda: self._create_pty_session(
                config, is_primary=True, start_cwd=start_cwd
            ),
        )
        if self._closed:
            session.terminate()
            self.sessions.pop(session.session_id, None)
            raise RuntimeError("Workspace shell has been closed.")
        self.primary_session = session
        self.cwd = session.cwd
        self.session_id = session.session_id
        self.spawned_state = session.spawned_state
        return session

    async def _respawn_primary(self, config: Config) -> PtySession:
        """Terminates all active sessions on the event loop before spawning a fresh primary PTY."""
        if self._closed:
            raise RuntimeError("Workspace shell has been closed.")
        self._terminate_all_sessions()
        return await self._spawn_new_primary(config)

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
        raw_pty: bool = False,
    ) -> tuple[bool, _ProcessedOutput, int | None, str]:
        """Writes payload_bytes concurrently while reading until pattern matches or wait_seconds elapses.

        Uses event-loop I/O callbacks (loop.add_reader/add_writer) with single-owner FD lifecycle,
        streaming excess output to a workspace-scoped spillover file without dropping middle bytes.
        Returns (completed, processed_output, exit_code, cwd).
        """
        payload_view = memoryview(payload_bytes)
        write_offset = 0
        buf = bytearray(session.carry_buf)
        session.carry_buf.clear()

        acc = _OutputAccumulator(
            output_cap=output_cap,
            raw_pty=raw_pty,
            spillover_dir_provider=self._get_spillover_dir,
        )

        loop = asyncio.get_running_loop()
        session._loop = loop
        start_time = loop.time()
        wake_event = asyncio.Event()
        session._wake_event = wake_event
        pat_bytes = pattern.pattern
        marker_prefix: bytes | None = None
        if isinstance(pat_bytes, bytes) and pat_bytes.startswith(b"__MCP_DONE_"):
            tok_end = pat_bytes.find(b"_(-?\\d+)_")
            if tok_end > len(b"__MCP_DONE_"):
                marker_prefix = pat_bytes[: tok_end + 1]
        search_from = 0

        def _check_complete() -> tuple[bool, _ProcessedOutput, int | None, str] | None:
            nonlocal search_from
            if write_offset >= len(payload_bytes):
                if marker_prefix is not None:
                    pos = buf.find(marker_prefix, search_from)
                    if pos == -1:
                        search_from = max(0, len(buf) - len(marker_prefix))
                        return None
                    match = pattern.search(buf, pos)
                else:
                    match = pattern.search(buf)
                if match:
                    processed = acc.finalize(
                        bytes(buf[: match.start()]),
                        strip_synthetic_nl=True,
                    )
                    exit_code = int(match.group(1))
                    cwd = match.group(2).decode("utf-8", errors="replace").strip()
                    return True, processed, exit_code, cwd
            return None

        def _flush_buf() -> None:
            nonlocal search_from
            before_len = len(buf)
            acc.flush_from_buffer(buf)
            dropped = before_len - len(buf)
            if dropped > 0:
                search_from = max(0, search_from - dropped)

        try:
            # Drain any already-buffered PTY output BEFORE writing payload_bytes so we never write
            # stdin to an idle bash prompt if the yielded command already finished naturally.
            if not session.closed and not session._fd_closed:
                for _ in range(16):
                    if (
                        loop.time() - start_time >= wait_seconds
                        or session.closed
                        or session._fd_closed
                    ):
                        break
                    try:
                        chunk = os.read(session.master_fd, _PTY_READ_CHUNK_BYTES)
                    except BlockingIOError:
                        break
                    except OSError:
                        session.eof = True
                        break
                    if not chunk:
                        session.eof = True
                        break
                    buf.extend(chunk)
                    if not payload_bytes:
                        done = _check_complete()
                        if done is not None:
                            return done
                    _flush_buf()

            if not payload_bytes:
                done = _check_complete()
                if done is not None:
                    return done
            if (
                session.closed
                or session._fd_closed
                or session.eof
                or session.proc.poll() is not None
            ):
                emit_bytes, carry = _split_for_partial_marker(buf, session.pending_token)
                session.carry_buf = carry
                processed = acc.finalize(emit_bytes, strip_synthetic_nl=False)
                return False, processed, None, session.cwd

            if write_offset < len(payload_bytes):
                try:
                    written = os.write(session.master_fd, payload_view[write_offset:])
                    write_offset += written
                except BlockingIOError:
                    pass
                except OSError:
                    session.eof = True

            def _on_readable() -> None:
                if session.closed or session._fd_closed:
                    session.detach_io(loop)
                    wake_event.set()
                    return
                read_bytes = 0
                while read_bytes < _PTY_DRAIN_CAP_BYTES:
                    try:
                        chunk = os.read(session.master_fd, _PTY_READ_CHUNK_BYTES)
                    except BlockingIOError:
                        break
                    except OSError:
                        session.eof = True
                        session.detach_io(loop)
                        break
                    if not chunk:
                        session.eof = True
                        session.detach_io(loop)
                        break
                    buf.extend(chunk)
                    read_bytes += len(chunk)
                wake_event.set()

            def _on_writable() -> None:
                nonlocal write_offset
                if (
                    session.closed
                    or session._fd_closed
                    or write_offset >= len(payload_bytes)
                ):
                    session.detach_writer(loop)
                    wake_event.set()
                    return
                try:
                    written = os.write(session.master_fd, payload_view[write_offset:])
                    write_offset += written
                except BlockingIOError:
                    return
                except OSError:
                    session.eof = True
                    session.detach_io(loop)
                    wake_event.set()
                    return
                if write_offset >= len(payload_bytes):
                    session.detach_writer(loop)
                    wake_event.set()

            if not session.closed and not session._fd_closed and not session.eof:
                session.attach_reader(loop, _on_readable)
                if write_offset < len(payload_bytes):
                    session.attach_writer(loop, _on_writable)

            while True:
                done = _check_complete()
                if done is not None:
                    return done
                _flush_buf()

                if session.closed or session._fd_closed or session.eof:
                    break
                if session.proc.poll() is not None:
                    while not session._fd_closed:
                        try:
                            chunk = os.read(session.master_fd, _PTY_READ_CHUNK_BYTES)
                        except (BlockingIOError, OSError):
                            break
                        if not chunk:
                            break
                        buf.extend(chunk)
                    done = _check_complete()
                    if done is not None:
                        return done
                    _flush_buf()
                    break

                elapsed = loop.time() - start_time
                remaining = wait_seconds - elapsed
                if remaining <= 0:
                    break

                wake_event.clear()
                try:
                    await asyncio.wait_for(wake_event.wait(), timeout=min(remaining, 0.1))
                except asyncio.TimeoutError:
                    pass

            emit_bytes, carry = _split_for_partial_marker(buf, session.pending_token)
            session.carry_buf = carry
            processed = acc.finalize(emit_bytes, strip_synthetic_nl=False)
            return False, processed, None, session.cwd
        except BaseException:
            acc.close()
            raise
        finally:
            session.detach_io(loop)
            if session._wake_event is wake_event:
                session._wake_event = None

    async def _probe_shell_alive(
        self, session: PtySession, timeout_seconds: float = 1.5
    ) -> bool:
        """Probes whether the bash prompt is idle and responsive after SIGINT."""
        if session.closed or session._fd_closed:
            return False
        alive_token = secrets.token_hex(16)
        alive_cmd = f"\nprintf '\\n__MCP_ALIVE_{alive_token}__\\n'\n"
        try:
            os.write(session.master_fd, alive_cmd.encode("utf-8"))
        except OSError:
            return False

        alive_marker = f"__MCP_ALIVE_{alive_token}__".encode("utf-8")
        alive_buf = bytearray()
        loop = asyncio.get_running_loop()
        session._loop = loop
        wake_event = asyncio.Event()
        session._wake_event = wake_event
        start = loop.time()

        def _on_readable() -> None:
            if session.closed or session._fd_closed:
                session.detach_io(loop)
                wake_event.set()
                return
            while True:
                try:
                    chunk = os.read(session.master_fd, 4096)
                except BlockingIOError:
                    break
                except OSError:
                    session.eof = True
                    session.detach_io(loop)
                    break
                if not chunk:
                    session.eof = True
                    session.detach_io(loop)
                    break
                alive_buf.extend(chunk)
                if alive_marker in alive_buf:
                    break
                if len(alive_buf) > 4096:
                    del alive_buf[:-4096]
            wake_event.set()

        try:
            session.attach_reader(loop, _on_readable)
            while True:
                if alive_marker in alive_buf:
                    return True
                if session.closed or session._fd_closed or session.eof:
                    return False
                remaining = timeout_seconds - (loop.time() - start)
                if remaining <= 0:
                    return False
                wake_event.clear()
                try:
                    await asyncio.wait_for(wake_event.wait(), timeout=min(remaining, 0.1))
                except asyncio.TimeoutError:
                    pass
        finally:
            session.detach_io(loop)
            if session._wake_event is wake_event:
                session._wake_event = None

    async def kill_session(
        self, session_id: str, sig: str = "SIGKILL"
    ) -> dict[str, Any]:
        """Surgically kills a single PTY session's process group without disturbing other sessions.

        If the killed session was primary_session, cleanly respawns primary at self.cwd
        while preserving any running secondary sessions.
        """
        sig_key = sig.strip().upper() if isinstance(sig, str) else ""
        signum = _SUPPORTED_KILL_SIGNALS.get(sig_key)
        if signum is None:
            raise ValueError(
                f"Unsupported signal '{sig}'. Supported signals: SIGINT, SIGTERM, SIGKILL."
            )
        canonical_sig = signum.name

        loop = asyncio.get_running_loop()

        async with self.lock:
            if self._closed:
                raise RuntimeError("Workspace shell has been closed.")
            session = self.sessions.get(session_id)
            if session is None:
                raise KeyError(
                    f"Unknown or completed session_id '{session_id}'. "
                    f"Active sessions: {sorted(self.sessions.keys())}"
                )

            was_primary = self.primary_session is session
            self.sessions.pop(session_id, None)
            if was_primary:
                self.primary_session = None

            session.running = False
            session.pending_token = None
            session.pending_pattern = None
            session.closed = True
            session.wake()

            def _kill_proc_only() -> None:
                try:
                    os.killpg(session.proc.pid, signum)
                except (ProcessLookupError, OSError):
                    pass
                if signum != signal.SIGKILL:
                    try:
                        session.proc.wait(timeout=0.3)
                    except Exception:
                        try:
                            os.killpg(session.proc.pid, signal.SIGKILL)
                        except (ProcessLookupError, OSError):
                            pass
                        try:
                            session.proc.wait(timeout=0.5)
                        except Exception:
                            pass
                else:
                    try:
                        session.proc.wait(timeout=1.0)
                    except Exception:
                        pass

            await loop.run_in_executor(None, _kill_proc_only)
            session.close_fd_now()
            if self._closed:
                raise RuntimeError("Workspace shell has been closed.")

            respawned_session_id: str | None = None
            if was_primary:
                config = self._get_effective_config()
                new_primary = await self._spawn_new_primary(config, start_cwd=self.cwd)
                respawned_session_id = new_primary.session_id

            return {
                "killed_session_id": session_id,
                "signal": canonical_sig,
                "was_primary": was_primary,
                "respawned_session_id": respawned_session_id,
                "cwd": self.cwd,
            }

    def _killed_session_result(
        self,
        session: PtySession,
        processed: _ProcessedOutput,
        *,
        session_reset: bool = False,
    ) -> ExecutionResult:
        """Builds an ExecutionResult when an active session was closed via kill_session.

        Must be called with self.lock held so self._closed, self.session_id, self.cwd,
        and session.proc reaping are serialized with kill_session and close().
        """
        if self._closed:
            raise RuntimeError("Workspace shell has been closed.")
        return ExecutionResult(
            exit_code=session.proc.poll(),
            cwd=self.cwd if session.is_primary else session.cwd,
            output=processed.output,
            timed_out=False,
            session_reset=True if session.is_primary else session_reset,
            session_id=self.session_id if session.is_primary else session.session_id,
            running=False,
            total_bytes=processed.total_bytes,
            shown_bytes=processed.shown_bytes,
            total_lines=processed.total_lines,
            truncated=processed.truncated,
            spillover_id=processed.spillover_id,
            spillover_truncated=processed.spillover_truncated,
        )

    async def _exec_subprocess(
        self,
        command: str,
        *,
        config: Config,
        target_cwd: str,
        workdir: str | None,
        wait_seconds: float,
        output_cap: int,
        raw_pty: bool,
        session_reset: bool,
    ) -> ExecutionResult:
        """Executes a stateless non-interactive command via subprocess.Popen with stdin=DEVNULL."""
        effective_cmd = command
        if workdir and workdir.strip():
            effective_cmd = f"cd -- {shlex.quote(workdir.strip())} && {{\n{command}\n}}"

        if config.mode == "sandbox":
            sb_cwd = (
                target_cwd
                if (target_cwd == "/workspace" or target_cwd.startswith("/workspace/"))
                else "/workspace"
            )
            cmd = self._build_bwrap_command(
                config.sandbox.workspace_dir, config.sandbox.share_net, chdir=sb_cwd
            )
            cmd.extend(["-c", effective_cmd])
            popen_cwd = None
        else:
            cmd = ["/bin/bash", "--noprofile", "--norc", "-c", effective_cmd]
            popen_cwd = target_cwd if Path(target_cwd).is_dir() else str(Path.home())

        sanitized_env = get_sanitized_env()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            close_fds=True,
            preexec_fn=os.setsid,
            env=sanitized_env,
            cwd=popen_cwd,
        )
        assert proc.stdout is not None
        stdout_fd = proc.stdout.fileno()
        os.set_blocking(stdout_fd, False)

        acc = _OutputAccumulator(
            output_cap=output_cap,
            raw_pty=raw_pty,
            spillover_dir_provider=self._get_spillover_dir,
        )
        buf = bytearray()
        loop = asyncio.get_running_loop()
        start_time = loop.time()
        timed_out = False
        eof = False
        reader_attached = False
        wake_event = asyncio.Event()

        def _detach_stdout() -> None:
            nonlocal reader_attached
            if reader_attached and not loop.is_closed():
                try:
                    loop.remove_reader(stdout_fd)
                except (OSError, ValueError, RuntimeError):
                    pass
            reader_attached = False

        def _on_stdout_readable() -> None:
            nonlocal eof
            read_bytes = 0
            while read_bytes < _PTY_DRAIN_CAP_BYTES:
                try:
                    chunk = os.read(stdout_fd, _PTY_READ_CHUNK_BYTES)
                except BlockingIOError:
                    break
                except OSError:
                    eof = True
                    _detach_stdout()
                    break
                if not chunk:
                    eof = True
                    _detach_stdout()
                    break
                buf.extend(chunk)
                read_bytes += len(chunk)
            acc.flush_from_buffer(buf)
            wake_event.set()

        try:
            loop.add_reader(stdout_fd, _on_stdout_readable)
            reader_attached = True
            while True:
                if eof:
                    break
                if proc.poll() is not None:
                    while True:
                        try:
                            chunk = os.read(stdout_fd, _PTY_READ_CHUNK_BYTES)
                        except (BlockingIOError, OSError):
                            break
                        if not chunk:
                            eof = True
                            break
                        buf.extend(chunk)
                    acc.flush_from_buffer(buf)
                    break
                elapsed = loop.time() - start_time
                remaining = wait_seconds - elapsed
                if remaining <= 0:
                    timed_out = True
                    break
                wake_event.clear()
                try:
                    await asyncio.wait_for(wake_event.wait(), timeout=min(remaining, 0.1))
                except asyncio.TimeoutError:
                    pass

            _detach_stdout()

            if timed_out:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    pass
                try:
                    await loop.run_in_executor(None, lambda: proc.wait(timeout=1.0))
                except Exception:
                    pass
                rc = None
            else:
                try:
                    rc = await loop.run_in_executor(None, lambda: proc.wait(timeout=1.0))
                except Exception:
                    rc = proc.poll()

            processed = acc.finalize(bytes(buf), strip_synthetic_nl=False)
            return ExecutionResult(
                exit_code=rc,
                cwd=target_cwd,
                output=processed.output,
                timed_out=timed_out,
                session_reset=session_reset,
                session_id="",
                running=False,
                total_bytes=processed.total_bytes,
                shown_bytes=processed.shown_bytes,
                total_lines=processed.total_lines,
                truncated=processed.truncated,
                spillover_id=processed.spillover_id,
                spillover_truncated=processed.spillover_truncated,
            )
        except BaseException:
            acc.close()
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
            raise
        finally:
            _detach_stdout()
            try:
                proc.stdout.close()
            except Exception:
                pass

    async def exec_command(
        self,
        command: str,
        *,
        workdir: str | None = None,
        yield_time_ms: int = 15000,
        max_output_bytes: int | None = None,
        reset: bool = False,
        raw_pty: bool = False,
        pty: bool = True,
        expected_mode: str | None = None,
    ) -> ExecutionResult:
        """Executes a command in a persistent PTY (pty=True) or stateless subprocess (pty=False)."""
        loop = asyncio.get_running_loop()

        # Brief table/mode-switch critical section
        async with self.lock:
            if self._closed:
                raise RuntimeError("Workspace shell has been closed.")
            config = self._get_effective_config()
            if expected_mode is not None and config.mode != expected_mode:
                raise ModeChangedError(config.mode)
            output_cap = self._clamp_max_output_bytes(max_output_bytes, config)

            max_wait_ms = config.shell.max_timeout_seconds * 1000
            clamped_ms = max(100, min(int(yield_time_ms), max_wait_ms))
            wait_seconds = clamped_ms / 1000.0

            target_state = self.target_state_for(config)

            session_reset = False
            was_initialized = self.spawned_state is not None or self.primary_session is not None
            mode_changed = self.spawned_state is not None and self.spawned_state != target_state

            if not pty:
                if reset or mode_changed:
                    self._terminate_all_sessions()
                    self.cwd = self.initial_cwd or str(Path.home())
                    session_reset = reset or was_initialized
                if not command.strip():
                    return ExecutionResult(
                        exit_code=0,
                        cwd=self.cwd,
                        output="",
                        timed_out=False,
                        session_reset=session_reset,
                        session_id=self.session_id if session_reset else "",
                        running=False,
                    )
                sub_cwd = self.cwd
                sub_config = config
            else:
                primary_dead = (
                    self.primary_session is None
                    or self.primary_session.proc.poll() is not None
                )

                if reset or mode_changed or primary_dead:
                    await self._respawn_primary(config)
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
                    f"__mcp_rc=$?; "
                    f"case \"${{PWD-}}\" in *$'\\n'*|/*/|*/.|*/..|*/./*|*/../*|*//*) __mcp_pwd=$(builtin pwd) ;; /*) if [[ \"${{PWD-}}\" -ef . ]]; then __mcp_pwd=$PWD; else __mcp_pwd=$(builtin pwd); fi ;; *) __mcp_pwd=$(builtin pwd) ;; esac; "
                    f"printf '\\n__MCP_DONE_{token}_%d_%s__\\n' \"$__mcp_rc\" \"$__mcp_pwd\"\n"
                )

                session.running = True
                session.pending_token = token
                session.pending_pattern = pattern
                session.carry_buf.clear()

        if not pty:
            return await self._exec_subprocess(
                command,
                config=sub_config,
                target_cwd=sub_cwd,
                workdir=workdir,
                wait_seconds=wait_seconds,
                output_cap=output_cap,
                raw_pty=raw_pty,
                session_reset=session_reset,
            )

        # Perform PTY I/O under per-session lock so concurrent sessions aren't blocked
        async with session.io_lock:
            async with self.lock:
                if self.sessions.get(session.session_id) is not session or session.closed:
                    raise RuntimeError(
                        f"Session '{session.session_id}' was terminated before command execution."
                    )

            completed, processed, exit_code, new_cwd = (
                await self._write_and_read_until_done(
                    session,
                    cmd_payload.encode("utf-8"),
                    pattern,
                    wait_seconds,
                    output_cap=output_cap,
                    raw_pty=raw_pty,
                )
            )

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
                    output=processed.output,
                    timed_out=False,
                    session_reset=session_reset,
                    session_id=session.session_id,
                    running=False,
                    total_bytes=processed.total_bytes,
                    shown_bytes=processed.shown_bytes,
                    total_lines=processed.total_lines,
                    truncated=processed.truncated,
                    spillover_id=processed.spillover_id,
                    spillover_truncated=processed.spillover_truncated,
                )

            # Handle session killed surgically via kill_session while running
            if session.closed:
                async with self.lock:
                    return self._killed_session_result(
                        session, processed, session_reset=session_reset
                    )

            # Handle dead PTY (e.g. `exit 1` or `set -e` killed bash)
            if session.proc.poll() is not None:
                rc = session.proc.returncode
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    if self.primary_session is session:
                        await self._respawn_primary(config)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=self.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=True,
                            session_id=self.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=session.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=session_reset,
                            session_id=session.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )

            return ExecutionResult(
                exit_code=None,
                cwd=session.cwd,
                output=processed.output,
                timed_out=False,
                session_reset=session_reset,
                session_id=session.session_id,
                running=True,
                total_bytes=processed.total_bytes,
                shown_bytes=processed.shown_bytes,
                total_lines=processed.total_lines,
                truncated=processed.truncated,
                spillover_id=processed.spillover_id,
                spillover_truncated=processed.spillover_truncated,
            )

    async def write_stdin(
        self,
        session_id: str,
        *,
        chars: str = "",
        yield_time_ms: int = 15000,
        max_output_bytes: int | None = None,
        raw_pty: bool = False,
        expected_mode: str | None = None,
    ) -> ExecutionResult:
        """Sends stdin characters to (or polls output from) an active yielded PTY session."""
        loop = asyncio.get_running_loop()

        async with self.lock:
            if self._closed:
                raise RuntimeError("Workspace shell has been closed.")
            config = self._get_effective_config()
            if expected_mode is not None and config.mode != expected_mode:
                raise ModeChangedError(config.mode)
            output_cap = self._clamp_max_output_bytes(max_output_bytes, config)

            target_state = self.target_state_for(config)
            if self.spawned_state is not None and self.spawned_state != target_state:
                await self._respawn_primary(config)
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
            completed, processed, exit_code, new_cwd = (
                await self._write_and_read_until_done(
                    session,
                    payload,
                    pending_pattern,
                    effective_wait,
                    output_cap=output_cap,
                    raw_pty=raw_pty,
                )
            )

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
                    output=processed.output,
                    timed_out=False,
                    session_reset=False,
                    session_id=session.session_id,
                    running=False,
                    total_bytes=processed.total_bytes,
                    shown_bytes=processed.shown_bytes,
                    total_lines=processed.total_lines,
                    truncated=processed.truncated,
                    spillover_id=processed.spillover_id,
                    spillover_truncated=processed.spillover_truncated,
                )

            if session.closed:
                async with self.lock:
                    return self._killed_session_result(session, processed)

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
                    if session.closed:
                        return self._killed_session_result(session, processed)
                    if recovered:
                        if self.primary_session is not session:
                            session.terminate()
                            self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=130,
                            cwd=session.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=False,
                            session_id=session.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )
                    # Wedged after Ctrl+C: kill & respawn primary or terminate secondary
                    if self.primary_session is session:
                        await self._respawn_primary(config)
                        return ExecutionResult(
                            exit_code=None,
                            cwd=self.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=True,
                            session_id=self.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=None,
                            cwd=session.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=False,
                            session_id=session.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )

            # Check if process died unexpectedly without emitting completion sentinel
            if session.proc.poll() is not None:
                rc = session.proc.returncode
                async with self.lock:
                    session.running = False
                    session.pending_token = None
                    session.pending_pattern = None
                    if self.primary_session is session:
                        await self._respawn_primary(config)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=self.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=True,
                            session_id=self.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )
                    else:
                        session.terminate()
                        self.sessions.pop(session.session_id, None)
                        return ExecutionResult(
                            exit_code=rc,
                            cwd=session.cwd,
                            output=processed.output,
                            timed_out=False,
                            session_reset=False,
                            session_id=session.session_id,
                            running=False,
                            total_bytes=processed.total_bytes,
                            shown_bytes=processed.shown_bytes,
                            total_lines=processed.total_lines,
                            truncated=processed.truncated,
                            spillover_id=processed.spillover_id,
                            spillover_truncated=processed.spillover_truncated,
                        )

            return ExecutionResult(
                exit_code=None,
                cwd=session.cwd,
                output=processed.output,
                timed_out=False,
                session_reset=False,
                session_id=session.session_id,
                running=True,
                total_bytes=processed.total_bytes,
                shown_bytes=processed.shown_bytes,
                total_lines=processed.total_lines,
                truncated=processed.truncated,
                spillover_id=processed.spillover_id,
                spillover_truncated=processed.spillover_truncated,
            )

    async def execute(
        self,
        command: str,
        timeout_seconds: int = 30,
        reset: bool = False,
        raw_pty: bool = False,
    ) -> ExecutionResult:
        """Legacy blocking execute with SIGINT timeout recovery (retained for backward compatibility)."""
        loop = asyncio.get_running_loop()
        async with self.lock:
            config = self._get_effective_config()

            max_t = config.shell.max_timeout_seconds
            timeout = max(1, min(timeout_seconds, max_t))

            target_state = self.target_state_for(config)

            session_reset = False
            need_spawn = (
                reset
                or self.primary_session is None
                or self.primary_session.proc.poll() is not None
                or self.primary_session.running
                or self.spawned_state != target_state
            )

            if need_spawn:
                await self._respawn_primary(config)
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
                f"__mcp_rc=$?; "
                f"case \"${{PWD-}}\" in *$'\\n'*|/*/|*/.|*/..|*/./*|*/../*|*//*) __mcp_pwd=$(builtin pwd) ;; /*) if [[ \"${{PWD-}}\" -ef . ]]; then __mcp_pwd=$PWD; else __mcp_pwd=$(builtin pwd); fi ;; *) __mcp_pwd=$(builtin pwd) ;; esac; "
                f"printf '\\n__MCP_DONE_{token}_%d_%s__\\n' \"$__mcp_rc\" \"$__mcp_pwd\"\n"
            )

            completed, processed, exit_code, new_cwd = (
                await self._write_and_read_until_done(
                    session,
                    cmd_payload.encode("utf-8"),
                    pattern,
                    float(timeout),
                    output_cap=config.shell.max_output_bytes,
                    raw_pty=raw_pty,
                )
            )

            if completed:
                session.cwd = new_cwd
                self.cwd = new_cwd
                return ExecutionResult(
                    exit_code=exit_code,
                    cwd=self.cwd,
                    output=processed.output,
                    timed_out=False,
                    session_reset=session_reset,
                    session_id=self.session_id,
                    total_bytes=processed.total_bytes,
                    shown_bytes=processed.shown_bytes,
                    total_lines=processed.total_lines,
                    truncated=processed.truncated,
                    spillover_id=processed.spillover_id,
                    spillover_truncated=processed.spillover_truncated,
                )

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
                    output=processed.output,
                    timed_out=True,
                    session_reset=False,
                    session_id=self.session_id,
                    total_bytes=processed.total_bytes,
                    shown_bytes=processed.shown_bytes,
                    total_lines=processed.total_lines,
                    truncated=processed.truncated,
                    spillover_id=processed.spillover_id,
                    spillover_truncated=processed.spillover_truncated,
                )

            await self._respawn_primary(config)
            return ExecutionResult(
                exit_code=None,
                cwd=self.cwd,
                output=processed.output,
                timed_out=True,
                session_reset=True,
                session_id=self.session_id,
                total_bytes=processed.total_bytes,
                shown_bytes=processed.shown_bytes,
                total_lines=processed.total_lines,
                truncated=processed.truncated,
                spillover_id=processed.spillover_id,
                spillover_truncated=processed.spillover_truncated,
            )

    def close(self) -> None:
        """Terminates all active shell processes and closes resources."""
        self._closed = True
        self._terminate_all_sessions()
        if self._temp_spillover_dir is not None:
            try:
                self._temp_spillover_dir.cleanup()
            except Exception:
                pass
            self._temp_spillover_dir = None
