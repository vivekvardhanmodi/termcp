"""Shared path validation, TOCTOU-safe sandbox I/O, and file read/write tool implementations."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
from typing import Any, Sequence

from mcp_term.config import (
    Config,
    DEFAULT_CONFIG_DIR,
    DEFAULT_DATA_DIR,
    get_config_path,
    get_data_dir,
    get_secrets_path,
)

MAX_READ_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB safety ceiling
_BINARY_SAMPLE_BYTES = 8192
_SPILLOVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


class FsError(ValueError):
    """Raised when file validation, policy checks, or safe I/O fails."""


class FileSizeLimitError(FsError):
    """Raised when a regular file exceeds the active byte cap."""

    def __init__(
        self,
        message: str,
        *,
        limit_bytes: int,
        actual_size: int | None = None,
    ) -> None:
        super().__init__(message)
        self.limit_bytes = limit_bytes
        self.actual_size = actual_size


def _protected_dirs() -> list[Path]:
    return list({
        DEFAULT_CONFIG_DIR.resolve(),
        DEFAULT_DATA_DIR.resolve(),
        get_config_path().parent.resolve(),
        get_secrets_path().parent.resolve(),
        get_data_dir().resolve(),
    })


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _read_proc_umask() -> int | None:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Umask:"):
                    return int(line.split(":", 1)[1].strip(), 8)
    except (OSError, ValueError):
        pass
    return None


def _default_file_mode() -> int:
    """Returns 0o666 masked by current process umask without mutating process state."""
    umask = _read_proc_umask()
    if umask is None:
        umask = 0o022
    return 0o666 & ~umask


def _to_sandbox_virtual_path(host_path: Path, ws_root: Path) -> str:
    rel = host_path.relative_to(ws_root).as_posix()
    return "/workspace" if rel == "." else f"/workspace/{rel}"


def _check_no_symlink_components(path: Path, stop_at: Path | None = None) -> None:
    """Rejects symlink targets (and any symlink directory components below stop_at)."""
    if path.is_symlink():
        raise FsError(
            f"Blocked: symlink target '{path.name}' inside sandbox path is forbidden."
        )
    if stop_at is not None:
        stop_resolved = stop_at.resolve()
        cur = path
        while cur != stop_resolved and cur != cur.parent:
            if cur.is_symlink():
                raise FsError(
                    f"Blocked: symlink component '{cur.name}' inside sandbox path is forbidden."
                )
            cur = cur.parent


def resolve_and_validate_path(
    raw_path: str,
    *,
    cwd: str,
    config: Config,
    allow_symlinks: bool = False,
    required_allowlist_commands: Sequence[str] | None = None,
    tool_label: str = "file tool",
) -> Path:
    """Resolves a target path and enforces mode, allowlist, sandbox, and protected-dir boundaries."""
    if not isinstance(raw_path, str):
        raise FsError("Invalid path: expected a string.")
    if "\x00" in raw_path:
        raise FsError("Invalid path: contains null byte.")

    cleaned = raw_path.strip()
    if not cleaned:
        raise FsError("Path must not be empty.")

    if config.mode == "allowlist" and required_allowlist_commands:
        allowed_cmds = set(config.allowlist.commands)
        if not any(cmd in allowed_cmds for cmd in required_allowlist_commands):
            if tuple(required_allowlist_commands) == ("apply_patch",):
                raise FsError(
                    "Blocked: 'apply_patch' is not in allowlist.commands (Mode 1). "
                    "Add it via 'mcp-term allow add apply_patch' or switch to sandbox/unrestricted mode."
                )
            joined = "' nor '".join(required_allowlist_commands)
            raise FsError(
                f"Blocked: neither '{joined}' is in allowlist.commands (Mode 1). "
                "Add one via 'mcp-term allow add <cmd>' or switch to sandbox/unrestricted mode."
            )

    if config.mode == "sandbox":
        ws_root = Path(config.sandbox.workspace_dir).expanduser().resolve()
        if cleaned == "/workspace":
            raw_candidate = ws_root
        elif cleaned.startswith("/workspace/"):
            raw_candidate = ws_root / cleaned[len("/workspace/") :]
        elif cleaned.startswith("/"):
            raise FsError(
                f"Blocked: path '{cleaned}' is outside sandbox workspace '/workspace'."
            )
        else:
            if cwd == "/workspace":
                base = ws_root
            elif cwd.startswith("/workspace/"):
                base = ws_root / cwd[len("/workspace/") :]
            else:
                base = ws_root
            raw_candidate = base / cleaned

        # Normalize lexical '..' first without following symlinks, then verify symlinks & containment
        lexical = Path(os.path.normpath(str(raw_candidate)))
        if not _is_within(lexical, ws_root):
            raise FsError(
                f"Blocked: path '{cleaned}' escapes sandbox workspace '{ws_root}'."
            )
        _check_no_symlink_components(lexical, stop_at=ws_root)
        candidate = lexical.resolve()
        if not _is_within(candidate, ws_root):
            raise FsError(
                f"Blocked: path '{cleaned}' escapes sandbox workspace '{ws_root}'."
            )
    else:
        p = Path(cleaned).expanduser()
        if not p.is_absolute():
            p = Path(cwd).expanduser() / p
        lexical = Path(os.path.normpath(str(p)))
        if not allow_symlinks and lexical.is_symlink():
            raise FsError(
                f"Blocked: modifying or deleting symlink '{cleaned}' via {tool_label} is forbidden."
            )
        candidate = lexical.resolve()

    # Protect mcp-term config/secrets/oauth/audit directories in ALL modes
    for protected in _protected_dirs():
        if _is_within(candidate, protected):
            verb = "modifying" if required_allowlist_commands else "accessing"
            raise FsError(
                f"Blocked: {verb} protected mcp-term path '{cleaned}' is forbidden."
            )

    # Enforce allowed_roots in Mode 1 when configured
    if config.mode == "allowlist" and config.allowlist.allowed_roots:
        roots = [Path(r).expanduser().resolve() for r in config.allowlist.allowed_roots]
        if not any(_is_within(candidate, r) for r in roots):
            raise FsError(
                f"Blocked: path '{cleaned}' is outside configured allowed_roots."
            )

    return candidate


def _open_sandbox_parent_fd(
    ws_root: Path, rel_path: Path, *, create_dirs: bool
) -> tuple[int, str]:
    """Walks rel_path from ws_root using O_NOFOLLOW | O_DIRECTORY to prevent TOCTOU symlink swaps."""
    parts = rel_path.parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise FsError(f"Blocked: invalid sandbox path '{rel_path}'.")

    cur_fd = os.open(ws_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for dir_part in parts[:-1]:
            try:
                next_fd = os.open(
                    dir_part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_fd,
                )
            except FileNotFoundError:
                if not create_dirs:
                    raise
                try:
                    os.mkdir(dir_part, 0o755, dir_fd=cur_fd)
                    next_fd = os.open(
                        dir_part,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=cur_fd,
                    )
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise FsError(
                            f"Blocked: symlink or non-directory component '{dir_part}' in sandbox path."
                        ) from exc
                    raise FsError(
                        f"Failed to create sandbox directory '{dir_part}': {exc}"
                    ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise FsError(
                        f"Blocked: symlink or non-directory component '{dir_part}' in sandbox path."
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, parts[-1]
    except Exception:
        os.close(cur_fd)
        raise


def _check_binary_sample(
    sample: bytes, display_path: str, *, is_spillover: bool
) -> None:
    if not sample:
        return
    nul_count = sample.count(b"\x00")
    if nul_count == 0:
        return
    if is_spillover:
        if nul_count <= max(4, len(sample) // 20):
            return
    raise FsError(
        f"Blocked: '{display_path}' appears to be a binary file (contains NUL bytes)."
    )


def read_fd_bytes(
    fd: int,
    display_path: str,
    *,
    max_read_bytes: int | None = None,
    check_binary: bool = False,
    is_spillover: bool = False,
) -> tuple[bytes, int | None]:
    st = os.fstat(fd)
    if stat.S_ISFIFO(st.st_mode):
        raise FsError(
            f"Blocked: '{display_path}' is a FIFO/named pipe, not a regular file."
        )
    if stat.S_ISDIR(st.st_mode):
        raise FsError(f"Path '{display_path}' is a directory, not a regular file.")
    if not stat.S_ISREG(st.st_mode):
        raise FsError(f"Target '{display_path}' is not a regular file.")
    if max_read_bytes is not None and st.st_size > max_read_bytes:
        raise FileSizeLimitError(
            f"File '{display_path}' exceeds maximum readable size ({max_read_bytes} bytes).",
            limit_bytes=max_read_bytes,
            actual_size=st.st_size,
        )

    chunks: list[bytes] = []
    total = 0
    checked_sample = False
    if check_binary and st.st_size > 65536:
        sample = os.read(fd, _BINARY_SAMPLE_BYTES)
        if not sample:
            return b"", st.st_mode & 0o777
        _check_binary_sample(sample, display_path, is_spillover=is_spillover)
        checked_sample = True
        total = len(sample)
        if max_read_bytes is not None and total > max_read_bytes:
            raise FileSizeLimitError(
                f"File '{display_path}' exceeds maximum readable size ({max_read_bytes} bytes).",
                limit_bytes=max_read_bytes,
                actual_size=total,
            )
        chunks.append(sample)
    if st.st_size > 0:
        remaining = max(0, st.st_size - total)
        target_read = remaining + 1
        if max_read_bytes is not None:
            target_read = min(target_read, max(1, (max_read_bytes - total) + 1))
        read_size = max(65536, target_read)
    else:
        read_size = 65536
    while True:
        chunk = os.read(fd, read_size)
        if not chunk:
            break
        if check_binary and not checked_sample:
            _check_binary_sample(
                chunk[:_BINARY_SAMPLE_BYTES], display_path, is_spillover=is_spillover
            )
            checked_sample = True
        total += len(chunk)
        if max_read_bytes is not None and total > max_read_bytes:
            raise FileSizeLimitError(
                f"File '{display_path}' exceeds maximum readable size ({max_read_bytes} bytes).",
                limit_bytes=max_read_bytes,
                actual_size=total,
            )
        chunks.append(chunk)
        if st.st_size > 0 and total >= st.st_size:
            # Reached expected EOF; next read verifies no concurrent growth
            read_size = 65536
    data = chunks[0] if len(chunks) == 1 else b"".join(chunks)
    return data, st.st_mode & 0o777


@contextmanager
def _open_sandbox_fd(ws_root: Path, target: Path) -> Iterator[tuple[int, Path]]:
    rel = target.relative_to(ws_root)
    parent_fd, leaf = _open_sandbox_parent_fd(ws_root, rel, create_dirs=False)
    try:
        try:
            fd = os.open(
                leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FsError(
                    f"Blocked: symlink target '{rel}' cannot be opened in sandbox."
                ) from exc
            raise
        try:
            yield fd, rel
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _sandbox_read_bytes(
    ws_root: Path,
    target: Path,
    *,
    check_binary: bool = False,
) -> tuple[bytes, int | None]:
    with _open_sandbox_fd(ws_root, target) as (fd, rel):
        return read_fd_bytes(fd, str(rel), check_binary=check_binary)


def _sandbox_read_file(ws_root: Path, target: Path) -> tuple[str, int | None]:
    data, mode = _sandbox_read_bytes(ws_root, target)
    return data.decode("utf-8", errors="replace"), mode


def _sandbox_atomic_write(
    ws_root: Path,
    target: Path,
    content: str,
    mode: int | None,
    *,
    overwrite: bool = True,
    create_dirs: bool = True,
) -> None:
    rel = target.relative_to(ws_root)
    try:
        parent_fd, leaf = _open_sandbox_parent_fd(ws_root, rel, create_dirs=create_dirs)
    except FileNotFoundError as exc:
        raise FsError(f"Parent directory does not exist for '{rel}'.") from exc

    tmp_name = f".mcp_patch_{secrets.token_hex(8)}"
    file_mode = mode if mode is not None else _default_file_mode()
    data = content.encode("utf-8")
    created_tmp = False
    try:
        # Reject replacing an existing symlink, directory, or (if overwrite=False) regular file
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
            if stat.S_ISLNK(st.st_mode):
                raise FsError(f"Blocked: cannot overwrite symlink '{rel}'.")
            if stat.S_ISDIR(st.st_mode):
                raise FsError(f"Cannot write '{rel}': target is a directory.")
            if not overwrite:
                raise FsError(
                    f"File already exists: '{rel}' (pass overwrite=True to replace)."
                )
        except FileNotFoundError:
            pass

        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            file_mode,
            dir_fd=parent_fd,
        )
        created_tmp = True
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_name, file_mode, dir_fd=parent_fd)
        except OSError:
            pass

        if not overwrite:
            try:
                os.link(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                os.unlink(tmp_name, dir_fd=parent_fd)
                created_tmp = False
                return
            except FileExistsError as exc:
                raise FsError(
                    f"File already exists: '{rel}' (pass overwrite=True to replace)."
                ) from exc
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV):
                    raise

        os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        created_tmp = False
    finally:
        if created_tmp:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def _sandbox_unlink(ws_root: Path, target: Path) -> None:
    rel = target.relative_to(ws_root)
    parent_fd, leaf = _open_sandbox_parent_fd(ws_root, rel, create_dirs=False)
    try:
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
            if stat.S_ISLNK(st.st_mode):
                raise FsError(f"Blocked: cannot delete symlink '{rel}'.")
            os.unlink(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    finally:
        os.close(parent_fd)


def _atomic_write(
    target: Path,
    content: str,
    mode: int | None = None,
    *,
    overwrite: bool = True,
    create_dirs: bool = True,
) -> None:
    if create_dirs:
        target.parent.mkdir(parents=True, exist_ok=True)
    elif not target.parent.is_dir():
        raise FsError(f"Parent directory does not exist for '{target}'.")

    try:
        st = target.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise FsError(f"Blocked: cannot overwrite symlink '{target}'.")
        if stat.S_ISDIR(st.st_mode):
            raise FsError(f"Cannot write '{target}': target is a directory.")
        if not overwrite:
            raise FsError(
                f"File already exists: '{target}' (pass overwrite=True to replace)."
            )
    except FileNotFoundError:
        pass

    file_mode = mode if mode is not None else _default_file_mode()
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=target.parent,
            delete=False,
            prefix=".mcp_patch_",
        ) as tmp:
            tmp_name = tmp.name
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        try:
            os.chmod(tmp_name, file_mode)
        except OSError:
            pass
        if not overwrite:
            try:
                os.link(tmp_name, target)
                os.unlink(tmp_name)
                tmp_name = None
                return
            except FileExistsError as exc:
                raise FsError(
                    f"File already exists: '{target}' (pass overwrite=True to replace)."
                ) from exc
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV):
                    raise
        os.replace(tmp_name, target)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _read_spillover_bytes(spillover_dir: Path | str | None, spillover_id: str) -> bytes:
    if spillover_dir is None:
        raise FsError(
            "Blocked: no spillover directory is configured for this workspace."
        )
    if not isinstance(spillover_id, str) or not _SPILLOVER_ID_RE.fullmatch(
        spillover_id
    ):
        raise FsError(f"Blocked: invalid spillover_id '{spillover_id}'.")

    sdir = Path(spillover_dir).expanduser().resolve()
    try:
        sdir_fd = os.open(sdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise FsError(f"Spillover output '{spillover_id}' not found.") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise FsError("Blocked: invalid spillover directory.") from exc
        raise

    leaf = f"{spillover_id}.txt"
    try:
        try:
            fd = os.open(
                leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=sdir_fd
            )
        except FileNotFoundError as exc:
            raise FsError(f"Spillover output '{spillover_id}' not found.") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FsError(
                    f"Blocked: symlink spillover target '{spillover_id}' cannot be opened."
                ) from exc
            raise
        try:
            data, _ = read_fd_bytes(
                fd,
                f"spillover:{spillover_id}",
                max_read_bytes=MAX_READ_FILE_BYTES,
                check_binary=True,
                is_spillover=True,
            )
            return data
        finally:
            os.close(fd)
    finally:
        os.close(sdir_fd)


def _utf8_prefix(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _find_line_byte_offset(
    raw_bytes: bytes,
    target_line: int,
    total_lines: int,
    *,
    ends_with_nl: bool,
) -> int:
    """Finds the 0-based byte offset where 1-based `target_line` begins without decoding the file."""
    if target_line <= 1:
        return 0
    steps_from_start = target_line - 1
    # Number of '\n' chars after target_line's start:
    # If ends_with_nl, there are total_lines newlines; the newline before target_line is index (target_line - 2).
    # From the end, skipping back (total_lines - target_line + 1) newlines lands on that exact '\n'.
    steps_from_end = total_lines - target_line + (1 if ends_with_nl else 0)
    if steps_from_start <= steps_from_end:
        pos = 0
        find = raw_bytes.find
        for _ in range(steps_from_start):
            nl = find(b"\n", pos)
            if nl == -1:
                return len(raw_bytes)
            pos = nl + 1
        return pos
    else:
        pos = len(raw_bytes)
        if ends_with_nl:
            pos -= 1  # skip the final trailing '\n'
        rfind = raw_bytes.rfind
        for _ in range(total_lines - target_line + 1):
            nl = rfind(b"\n", 0, pos)
            if nl == -1:
                return 0
            pos = nl
        return pos + 1


def read_file(
    path: str | None = None,
    *,
    cwd: str,
    config: Config,
    start_line: int = 1,
    end_line: int | None = None,
    line_numbers: bool = True,
    max_bytes: int = 32768,
    spillover_dir: Path | str | None = None,
    spillover_id: str | None = None,
) -> dict[str, Any]:
    """Reads a text file or workspace-scoped spillover output safely across all security modes."""
    if start_line < 1:
        raise FsError("start_line must be >= 1.")
    if end_line is not None and end_line < start_line:
        raise FsError("end_line must be >= start_line.")
    if max_bytes <= 0:
        raise FsError("max_bytes must be > 0.")

    has_path = isinstance(path, str) and bool(path.strip())
    has_spillover = isinstance(spillover_id, str) and bool(spillover_id.strip())
    if has_path and has_spillover:
        raise FsError("Specify either 'path' or 'spillover_id', not both.")
    if not has_path and not has_spillover:
        raise FsError("Must provide either 'path' or 'spillover_id'.")

    if has_spillover:
        assert spillover_id is not None
        raw_bytes = _read_spillover_bytes(spillover_dir, spillover_id)
        display_path = f"spillover:{spillover_id}"
    else:
        display_path, raw_bytes = read_bytes(path, cwd, config, "read_file")

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if not raw_bytes:
        return {
            "path": display_path,
            "content": "",
            "start_line": start_line,
            "end_line": 0,
            "total_lines": 0,
            "truncated": False,
            "sha256": sha256,
        }

    nl_count = raw_bytes.count(b"\n")
    ends_with_nl = raw_bytes[-1] == 10  # ord('\n')
    total_lines = nl_count if ends_with_nl else nl_count + 1

    if start_line > total_lines:
        return {
            "path": display_path,
            "content": "",
            "start_line": start_line,
            "end_line": total_lines,
            "total_lines": total_lines,
            "truncated": False,
            "sha256": sha256,
        }

    eff_end = total_lines if end_line is None else min(end_line, total_lines)
    out_parts: list[str] = []
    used_bytes = 0
    actual_end = start_line - 1
    truncated = False

    pos = _find_line_byte_offset(
        raw_bytes, start_line, total_lines, ends_with_nl=ends_with_nl
    )
    raw_len = len(raw_bytes)
    find = raw_bytes.find

    for line_no in range(start_line, eff_end + 1):
        nl = find(b"\n", pos)
        if nl == -1:
            line_bytes = raw_bytes[pos:raw_len]
            pos = raw_len
        else:
            if nl > pos and raw_bytes[nl - 1] == 13:  # ord('\r') for CRLF
                line_bytes = raw_bytes[pos : nl - 1]
            else:
                line_bytes = raw_bytes[pos:nl]
            pos = nl + 1

        raw_line = line_bytes.decode("utf-8", errors="replace")
        formatted = f"{line_no}: {raw_line}" if line_numbers else raw_line
        sep_bytes = 1 if out_parts else 0
        fmt_bytes = len(formatted) if formatted.isascii() else len(formatted.encode("utf-8"))
        addition_bytes = sep_bytes + fmt_bytes

        if used_bytes + addition_bytes > max_bytes:
            if not out_parts:
                clipped = _utf8_prefix(formatted, max_bytes)
                out_parts.append(clipped)
                actual_end = line_no
            truncated = True
            break

        out_parts.append(formatted)
        used_bytes += addition_bytes
        actual_end = line_no

    return {
        "path": display_path,
        "content": "\n".join(out_parts),
        "start_line": start_line,
        "end_line": actual_end,
        "total_lines": total_lines,
        "truncated": truncated,
        "sha256": sha256,
    }


def canonical_display_path(target: Path, config: Config) -> tuple[str, Path | None]:
    if config.mode == "sandbox":
        ws_root = Path(config.sandbox.workspace_dir).expanduser().resolve()
        if target == ws_root:
            raise FsError("Path '/workspace' is a directory, not a regular file.")
        return _to_sandbox_virtual_path(target, ws_root), ws_root
    return str(target), None


@contextmanager
def open_validated_target_fd(
    target: Path,
    display_path: str,
    ws_root: Path | None,
) -> Iterator[int]:
    """Opens a validated target path with O_NOFOLLOW | O_NONBLOCK across sandbox and host modes."""
    if ws_root is not None:
        cm = _open_sandbox_fd(ws_root, target)
        try:
            fd, _ = cm.__enter__()
        except FileNotFoundError as exc:
            raise FsError(f"File not found: '{display_path}'.") from exc
        try:
            yield fd
        except BaseException:
            if not cm.__exit__(*sys.exc_info()):
                raise
        else:
            cm.__exit__(None, None, None)
        return

    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError as exc:
        raise FsError(f"File not found: '{display_path}'.") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FsError(
                f"Blocked: symlink target '{display_path}' changed during open."
            ) from exc
        raise
    try:
        yield fd
    finally:
        os.close(fd)


def read_bytes(
    path: str,
    cwd: str,
    config: Config,
    tool_label: str,
    check_binary: bool = True,
) -> tuple[str, bytes]:
    target = resolve_and_validate_path(
        path,
        cwd=cwd,
        config=config,
        allow_symlinks=True,
        required_allowlist_commands=None,
        tool_label=tool_label,
    )
    display_path, ws_root = canonical_display_path(target, config)
    with open_validated_target_fd(target, display_path, ws_root) as fd:
        raw_bytes, _ = read_fd_bytes(
            fd,
            display_path,
            max_read_bytes=MAX_READ_FILE_BYTES,
            check_binary=check_binary,
        )
    return display_path, raw_bytes


def write_file(
    path: str,
    content: str,
    *,
    cwd: str,
    config: Config,
    overwrite: bool = False,
    create_dirs: bool = True,
) -> dict[str, Any]:
    """Atomically writes a text file respecting Mode 1 allowlist, sandbox O_NOFOLLOW, and protected dirs."""
    if not isinstance(content, str):
        raise FsError("Content must be a string.")

    target = resolve_and_validate_path(
        path,
        cwd=cwd,
        config=config,
        allow_symlinks=False,
        required_allowlist_commands=("write_file", "apply_patch"),
        tool_label="write_file",
    )

    data = content.encode("utf-8")
    sha256 = hashlib.sha256(data).hexdigest()

    if config.mode == "sandbox":
        ws_root = Path(config.sandbox.workspace_dir).expanduser().resolve()
        if target == ws_root:
            raise FsError(
                "Blocked: cannot overwrite sandbox root directory '/workspace'."
            )
        _sandbox_atomic_write(
            ws_root,
            target,
            content,
            None,
            overwrite=overwrite,
            create_dirs=create_dirs,
        )
        display_path = _to_sandbox_virtual_path(target, ws_root)
    else:
        _atomic_write(
            target,
            content,
            overwrite=overwrite,
            create_dirs=create_dirs,
        )
        display_path = str(target)

    return {
        "path": display_path,
        "bytes_written": len(data),
        "sha256": sha256,
    }
