"""Atomic Codex-compatible apply_patch parser and applier with mode, symlink, and TOCTOU guards."""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import os
from pathlib import Path
import secrets
import stat
import tempfile
from typing import Any

from mcp_term.config import (
    Config,
    DEFAULT_CONFIG_DIR,
    DEFAULT_DATA_DIR,
    get_config_path,
    get_data_dir,
    get_secrets_path,
)


class PatchError(ValueError):
    """Raised when a patch cannot be parsed, validated, or applied cleanly."""


@dataclass
class Hunk:
    header: str = ""
    lines: list[tuple[str, str]] = field(default_factory=list)  # (op: ' '|'-'|'+', text)
    is_eof: bool = False


@dataclass
class PatchOp:
    kind: str  # "add" | "delete" | "update"
    path: str
    move_to: str | None = None
    add_lines: list[str] = field(default_factory=list)
    hunks: list[Hunk] = field(default_factory=list)


def _protected_dirs() -> list[Path]:
    dirs = {
        DEFAULT_CONFIG_DIR.resolve(),
        DEFAULT_DATA_DIR.resolve(),
        get_config_path().parent.resolve(),
        get_secrets_path().parent.resolve(),
        get_data_dir().resolve(),
    }
    return list(dirs)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _default_file_mode() -> int:
    """Returns 0o666 masked by current process umask."""
    umask = os.umask(0o022)
    os.umask(umask)
    return 0o666 & ~umask


def _check_no_symlink_components(path: Path, stop_at: Path | None = None) -> None:
    """Rejects symlink targets (and any symlink directory components below stop_at)."""
    if path.is_symlink():
        raise PatchError(
            f"Blocked: modifying or deleting symlink '{path.name}' via apply_patch is forbidden."
        )
    if stop_at is not None:
        stop_resolved = stop_at.resolve()
        cur = path
        while cur != stop_resolved and cur != cur.parent:
            if cur.is_symlink():
                raise PatchError(
                    f"Blocked: symlink component '{cur.name}' inside sandbox path is forbidden."
                )
            cur = cur.parent


def resolve_and_validate_path(
    raw_path: str,
    *,
    cwd: str,
    config: Config,
) -> Path:
    """Resolves a patch target path and enforces mode/sandbox/protected-directory boundaries."""
    cleaned = raw_path.strip()
    if not cleaned:
        raise PatchError("Patch contains an empty file path.")

    if config.mode == "allowlist":
        if "apply_patch" not in config.allowlist.commands:
            raise PatchError(
                "Blocked: 'apply_patch' is not in allowlist.commands (Mode 1). "
                "Add it via 'mcp-term allow add apply_patch' or switch to sandbox/unrestricted mode."
            )

    if config.mode == "sandbox":
        ws_root = Path(config.sandbox.workspace_dir).expanduser().resolve()
        if cleaned == "/workspace":
            raw_candidate = ws_root
        elif cleaned.startswith("/workspace/"):
            raw_candidate = ws_root / cleaned[len("/workspace/") :]
        elif cleaned.startswith("/"):
            raise PatchError(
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
            raise PatchError(
                f"Blocked: path '{cleaned}' escapes sandbox workspace '{ws_root}'."
            )
        _check_no_symlink_components(lexical, stop_at=ws_root)
        candidate = lexical.resolve()
        if not _is_within(candidate, ws_root):
            raise PatchError(
                f"Blocked: path '{cleaned}' escapes sandbox workspace '{ws_root}'."
            )
    else:
        p = Path(cleaned).expanduser()
        if not p.is_absolute():
            p = Path(cwd).expanduser() / p
        lexical = Path(os.path.normpath(str(p)))
        if lexical.is_symlink():
            raise PatchError(
                f"Blocked: modifying or deleting symlink '{cleaned}' via apply_patch is forbidden."
            )
        candidate = lexical.resolve()

    # Protect mcp-term config/secrets/oauth/audit directories in ALL modes
    for protected in _protected_dirs():
        if _is_within(candidate, protected):
            raise PatchError(
                f"Blocked: modifying protected mcp-term path '{cleaned}' is forbidden."
            )

    # Enforce allowed_roots in Mode 1 when configured
    if config.mode == "allowlist" and config.allowlist.allowed_roots:
        roots = [Path(r).expanduser().resolve() for r in config.allowlist.allowed_roots]
        if not any(_is_within(candidate, r) for r in roots):
            raise PatchError(
                f"Blocked: path '{cleaned}' is outside configured allowed_roots."
            )

    return candidate


def _open_sandbox_parent_fd(
    ws_root: Path, rel_path: Path, *, create_dirs: bool
) -> tuple[int, str]:
    """Walks rel_path from ws_root using O_NOFOLLOW | O_DIRECTORY to prevent TOCTOU symlink swaps."""
    parts = rel_path.parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise PatchError(f"Blocked: invalid sandbox path '{rel_path}'.")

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
                        raise PatchError(
                            f"Blocked: symlink or non-directory component '{dir_part}' in sandbox path."
                        ) from exc
                    raise PatchError(
                        f"Failed to create sandbox directory '{dir_part}': {exc}"
                    ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise PatchError(
                        f"Blocked: symlink or non-directory component '{dir_part}' in sandbox path."
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, parts[-1]
    except Exception:
        os.close(cur_fd)
        raise


def _sandbox_read_file(ws_root: Path, target: Path) -> tuple[str, int | None]:
    rel = target.relative_to(ws_root)
    parent_fd, leaf = _open_sandbox_parent_fd(ws_root, rel, create_dirs=False)
    try:
        try:
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PatchError(
                    f"Blocked: symlink target '{rel}' cannot be opened in sandbox."
                ) from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PatchError(f"Target '{rel}' is not a regular file.")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace"), st.st_mode & 0o777
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _sandbox_atomic_write(
    ws_root: Path, target: Path, content: str, mode: int | None
) -> None:
    rel = target.relative_to(ws_root)
    parent_fd, leaf = _open_sandbox_parent_fd(ws_root, rel, create_dirs=True)
    tmp_name = f".mcp_patch_{secrets.token_hex(8)}"
    file_mode = mode if mode is not None else _default_file_mode()
    data = content.encode("utf-8")
    created_tmp = False
    try:
        # Reject replacing an existing symlink
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
            if stat.S_ISLNK(st.st_mode):
                raise PatchError(f"Blocked: cannot overwrite symlink '{rel}'.")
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
                raise PatchError(f"Blocked: cannot delete symlink '{rel}'.")
            os.unlink(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    finally:
        os.close(parent_fd)


def parse_patch(patch_text: str) -> list[PatchOp]:
    """Parses a Codex-style unified patch (*** Begin Patch ... *** End Patch)."""
    lines = patch_text.replace("\r\n", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()

    if not lines or lines[0].strip() != "*** Begin Patch":
        raise PatchError("Patch must start with '*** Begin Patch'.")
    if lines[-1].strip() != "*** End Patch":
        raise PatchError("Patch must end with '*** End Patch'.")

    body = lines[1:-1]
    ops: list[PatchOp] = []
    i = 0

    def _next_nonblank_is_directive(idx: int) -> bool:
        j = idx
        while j < len(body) and body[j] == "":
            j += 1
        return j >= len(body) or body[j].startswith("*** ")

    while i < len(body):
        line = body[i]
        if line.startswith("*** Add File: "):
            path = line[len("*** Add File: ") :].strip()
            i += 1
            add_lines: list[str] = []
            while i < len(body) and not body[i].startswith("*** "):
                if body[i] == "" and _next_nonblank_is_directive(i):
                    i += 1
                    break
                if not body[i].startswith("+"):
                    raise PatchError(
                        f"Add File '{path}' line {i + 1} must start with '+': {body[i]!r}"
                    )
                add_lines.append(body[i][1:])
                i += 1
            ops.append(PatchOp(kind="add", path=path, add_lines=add_lines))

        elif line.startswith("*** Delete File: "):
            path = line[len("*** Delete File: ") :].strip()
            ops.append(PatchOp(kind="delete", path=path))
            i += 1

        elif line.startswith("*** Update File: "):
            path = line[len("*** Update File: ") :].strip()
            i += 1
            move_to: str | None = None
            if i < len(body) and body[i].startswith("*** Move to: "):
                move_to = body[i][len("*** Move to: ") :].strip()
                i += 1

            hunks: list[Hunk] = []
            current_hunk: Hunk | None = None

            while i < len(body):
                cur = body[i]
                if (
                    cur.startswith("*** Add File: ")
                    or cur.startswith("*** Delete File: ")
                    or cur.startswith("*** Update File: ")
                ):
                    break
                if cur.strip() == "*** End of File":
                    if current_hunk is not None:
                        current_hunk.is_eof = True
                    i += 1
                    continue
                if cur.startswith("@@"):
                    header = cur[2:].strip()
                    current_hunk = Hunk(header=header)
                    hunks.append(current_hunk)
                    i += 1
                    continue
                if cur == "":
                    # Blank separator before next *** directive or end of patch is NOT hunk context
                    if _next_nonblank_is_directive(i):
                        i += 1
                        break
                    if current_hunk is None:
                        current_hunk = Hunk()
                        hunks.append(current_hunk)
                    current_hunk.lines.append((" ", ""))
                    i += 1
                    continue
                prefix = cur[0]
                if prefix in (" ", "-", "+"):
                    if current_hunk is None:
                        current_hunk = Hunk()
                        hunks.append(current_hunk)
                    current_hunk.lines.append((prefix, cur[1:]))
                    i += 1
                    continue
                raise PatchError(f"Unexpected line in Update File '{path}': {cur!r}")

            if not hunks and move_to is None:
                raise PatchError(
                    f"Update File '{path}' has no hunks or Move to directive."
                )
            ops.append(PatchOp(kind="update", path=path, move_to=move_to, hunks=hunks))

        elif not line.strip():
            i += 1
        else:
            raise PatchError(f"Unexpected directive in patch: {line!r}")

    if not ops:
        raise PatchError("Patch contains no file operations.")
    return ops


def _find_subsequence(
    haystack: list[str], needle: list[str], start: int, eof: bool
) -> int:
    """Finds needle in haystack starting at start (exact first, then rstrip fallback)."""
    if not needle:
        return len(haystack) if eof else start

    n_len = len(needle)
    h_len = len(haystack)
    if n_len > h_len:
        return -1

    if eof:
        eof_pos = h_len - n_len
        if eof_pos >= start and haystack[eof_pos : eof_pos + n_len] == needle:
            return eof_pos
        if eof_pos >= start and [
            s.rstrip() for s in haystack[eof_pos : eof_pos + n_len]
        ] == [s.rstrip() for s in needle]:
            return eof_pos

    for idx in range(start, h_len - n_len + 1):
        if haystack[idx : idx + n_len] == needle:
            return idx

    needle_stripped = [s.rstrip() for s in needle]
    for idx in range(start, h_len - n_len + 1):
        if [s.rstrip() for s in haystack[idx : idx + n_len]] == needle_stripped:
            return idx

    for idx in range(0, min(start, h_len - n_len + 1)):
        if haystack[idx : idx + n_len] == needle:
            return idx

    return -1


def _apply_hunks(original_text: str, hunks: list[Hunk], display_path: str) -> str:
    """Applies all hunks to original_text in memory, preserving CRLF and trailing blank lines."""
    newline = "\r\n" if "\r\n" in original_text else "\n"
    normalized = original_text.replace("\r\n", "\n")
    had_trailing_newline = normalized.endswith("\n")

    if normalized == "":
        lines: list[str] = []
    elif had_trailing_newline:
        lines = normalized[:-1].split("\n")
    else:
        lines = normalized.split("\n")

    cursor = 0
    for hunk_idx, hunk in enumerate(hunks, start=1):
        old_chunk = [text for op, text in hunk.lines if op in (" ", "-")]
        new_chunk = [text for op, text in hunk.lines if op in (" ", "+")]

        search_start = cursor
        if hunk.header:
            for idx in range(cursor, len(lines)):
                if hunk.header in lines[idx]:
                    search_start = idx
                    break

        pos = _find_subsequence(lines, old_chunk, search_start, hunk.is_eof)
        if pos == -1 and search_start != cursor:
            pos = _find_subsequence(lines, old_chunk, cursor, hunk.is_eof)
        if pos == -1:
            preview = "\n".join(old_chunk[:5])
            raise PatchError(
                f"Failed to match hunk #{hunk_idx} in '{display_path}'. "
                f"Expected context not found:\n{preview}"
            )

        lines[pos : pos + len(old_chunk)] = new_chunk
        cursor = pos + len(new_chunk)

    if not lines:
        return ""
    result = newline.join(lines)
    if had_trailing_newline or not original_text:
        result += newline
    return result


def _atomic_write(target: Path, content: str, mode: int | None = None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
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
        os.replace(tmp_name, target)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def apply_patch(
    patch_text: str,
    *,
    cwd: str,
    config: Config,
) -> dict[str, Any]:
    """Parses, validates, and atomically applies a unified patch with virtual multi-op state."""
    ops = parse_patch(patch_text)
    is_sandbox = config.mode == "sandbox"
    ws_root = (
        Path(config.sandbox.workspace_dir).expanduser().resolve()
        if is_sandbox
        else None
    )

    # Virtual state maps Path -> (content_or_None_if_deleted, file_mode)
    virtual_files: dict[Path, tuple[str | None, int | None]] = {}
    summary: dict[str, list[str]] = {
        "added": [],
        "updated": [],
        "deleted": [],
        "moved": [],
    }

    def _get_virtual(path: Path) -> tuple[bool, str | None, int | None]:
        if path in virtual_files:
            content, mode = virtual_files[path]
            return (content is not None), content, mode
        if is_sandbox:
            assert ws_root is not None
            try:
                content, mode = _sandbox_read_file(ws_root, path)
                return True, content, mode
            except FileNotFoundError:
                return False, None, None
        if not path.exists():
            return False, None, None
        if path.is_symlink():
            raise PatchError(
                f"Blocked: modifying or deleting symlink '{path.name}' via apply_patch is forbidden."
            )
        if not path.is_file():
            raise PatchError(f"Path '{path}' is not a regular file.")
        content = path.read_bytes().decode("utf-8", errors="replace")
        try:
            mode = path.stat().st_mode & 0o777
        except OSError:
            mode = None
        return True, content, mode

    # Phase 1: Validate ALL paths and compute ALL final virtual states in memory
    for op in ops:
        target = resolve_and_validate_path(op.path, cwd=cwd, config=config)

        if op.kind == "add":
            exists, _, _ = _get_virtual(target)
            if exists:
                raise PatchError(f"Cannot add file '{op.path}': file already exists.")
            content = "\n".join(op.add_lines)
            if op.add_lines:
                content += "\n"
            virtual_files[target] = (content, None)
            summary["added"].append(op.path)

        elif op.kind == "delete":
            exists, _, _ = _get_virtual(target)
            if not exists:
                raise PatchError(
                    f"Cannot delete file '{op.path}': file does not exist."
                )
            virtual_files[target] = (None, None)
            summary["deleted"].append(op.path)

        elif op.kind == "update":
            exists, original, file_mode = _get_virtual(target)
            if not exists or original is None:
                raise PatchError(
                    f"Cannot update file '{op.path}': file does not exist."
                )
            updated = (
                _apply_hunks(original, op.hunks, op.path) if op.hunks else original
            )

            if op.move_to is not None:
                dest = resolve_and_validate_path(op.move_to, cwd=cwd, config=config)
                if dest != target:
                    dest_exists, _, _ = _get_virtual(dest)
                    if dest_exists:
                        raise PatchError(
                            f"Cannot move '{op.path}' to '{op.move_to}': destination already exists."
                        )
                    virtual_files[dest] = (updated, file_mode)
                    virtual_files[target] = (None, None)
                    summary["moved"].append(f"{op.path} -> {op.move_to}")
                else:
                    virtual_files[target] = (updated, file_mode)
                    summary["updated"].append(op.path)
            else:
                virtual_files[target] = (updated, file_mode)
                summary["updated"].append(op.path)

    # Phase 2: Commit final virtual state atomically
    for path, (content, file_mode) in virtual_files.items():
        if content is not None:
            if is_sandbox:
                assert ws_root is not None
                _sandbox_atomic_write(ws_root, path, content, file_mode)
            else:
                _atomic_write(path, content, mode=file_mode)

    for path, (content, _) in virtual_files.items():
        if content is None:
            if is_sandbox:
                assert ws_root is not None
                _sandbox_unlink(ws_root, path)
            else:
                if path.exists() and not path.is_symlink():
                    path.unlink()

    return {
        "applied": True,
        "added": summary["added"],
        "updated": summary["updated"],
        "deleted": summary["deleted"],
        "moved": summary["moved"],
    }
