"""Atomic Codex-compatible apply_patch parser and applier with mode, symlink, and TOCTOU guards."""

from __future__ import annotations

from dataclasses import dataclass, field
import difflib
from pathlib import Path
from typing import Any

from mcp_term.config import Config
from mcp_term.fs import (
    FsError,
    _atomic_write,
    _open_sandbox_parent_fd,
    _protected_dirs,
    _sandbox_atomic_write,
    _sandbox_read_file,
    _sandbox_unlink,
    resolve_and_validate_path as _fs_resolve_and_validate_path,
)


class PatchError(FsError):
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


def resolve_and_validate_path(
    raw_path: str,
    *,
    cwd: str,
    config: Config,
) -> Path:
    """Resolves a patch target path and enforces mode/sandbox/protected-directory boundaries."""
    try:
        return _fs_resolve_and_validate_path(
            raw_path,
            cwd=cwd,
            config=config,
            allow_symlinks=False,
            required_allowlist_commands=("apply_patch",),
            tool_label="apply_patch",
        )
    except FsError as exc:
        raise PatchError(str(exc)) from exc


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

    limit = h_len - n_len + 1
    first = needle[0]
    idx = start
    while idx < limit:
        try:
            idx = haystack.index(first, idx, limit)
        except ValueError:
            break
        if n_len == 1 or haystack[idx : idx + n_len] == needle:
            return idx
        idx += 1

    needle_stripped = [s.rstrip() for s in needle]
    first_stripped = needle_stripped[0]
    for idx in range(start, limit):
        if haystack[idx].rstrip() == first_stripped:
            if n_len == 1 or all(
                haystack[idx + off].rstrip() == needle_stripped[off]
                for off in range(1, n_len)
            ):
                return idx

    wrap_limit = min(start, limit)
    idx = 0
    while idx < wrap_limit:
        try:
            idx = haystack.index(first, idx, wrap_limit)
        except ValueError:
            break
        if n_len == 1 or haystack[idx : idx + n_len] == needle:
            return idx
        idx += 1

    return -1


def _find_closest_mismatch_region(
    lines: list[str],
    old_chunk: list[str],
    search_start: int = 0,
    *,
    min_similarity: float = 0.4,
    max_snippet_lines: int = 20,
) -> tuple[int, int, float, str] | None:
    """Locates the closest region in `lines` to `old_chunk` using SequenceMatcher."""
    if not lines or not old_chunk:
        return None

    old_text = "\n".join(old_chunk)
    old_len = len(old_text)
    win_len = min(len(lines), len(old_chunk))
    max_start = len(lines) - win_len
    # Prefix sums of line lengths allow O(1) window length checks before joining strings
    prefix_lens = [0] * (len(lines) + 1)
    acc_len = 0
    for i, ln in enumerate(lines):
        acc_len += len(ln)
        prefix_lens[i + 1] = acc_len
    nl_overhead = win_len - 1

    # Reuse one SequenceMatcher with old_text as seq2 so b2j & fullbcount are computed once
    sm = difflib.SequenceMatcher(None, "", old_text, autojunk=False)

    best_ratio = 0.0
    best_start = 0

    def _eval_window(idx: int) -> None:
        nonlocal best_ratio, best_start
        threshold = max(min_similarity, best_ratio)
        win_chars = (prefix_lens[idx + win_len] - prefix_lens[idx]) + nl_overhead
        total_chars = old_len + win_chars
        if total_chars == 0:
            ratio = 1.0
            if ratio > best_ratio or (
                ratio == best_ratio
                and ratio >= min_similarity
                and abs(idx - search_start) < abs(best_start - search_start)
            ):
                best_ratio = ratio
                best_start = idx
            return
        if (2.0 * (old_len if old_len < win_chars else win_chars)) / total_chars < threshold:
            return
        window_text = "\n".join(lines[idx : idx + win_len])
        sm.set_seq1(window_text)
        if sm.quick_ratio() < threshold:
            return
        ratio = sm.ratio()
        if ratio > best_ratio or (
            ratio == best_ratio
            and ratio >= min_similarity
            and abs(idx - search_start) < abs(best_start - search_start)
        ):
            best_ratio = ratio
            best_start = idx

    if max_start <= 5000:
        for idx in range(0, max_start + 1):
            _eval_window(idx)
    else:
        step = max(1, win_len // 4)
        candidates: list[tuple[float, int]] = []
        for idx in range(0, max_start + 1, step):
            win_chars = (prefix_lens[idx + win_len] - prefix_lens[idx]) + nl_overhead
            total_chars = old_len + win_chars
            if total_chars == 0 or (2.0 * (old_len if old_len < win_chars else win_chars)) / total_chars < min_similarity:
                continue
            window_text = "\n".join(lines[idx : idx + win_len])
            sm.set_seq1(window_text)
            if sm.quick_ratio() >= min_similarity:
                candidates.append((sm.ratio(), idx))
        candidates.sort(reverse=True)
        seen: set[int] = set()
        for _, center in candidates[:5]:
            lo = max(0, center - step)
            hi = min(max_start, center + step)
            for idx in range(lo, hi + 1):
                if idx not in seen:
                    seen.add(idx)
                    _eval_window(idx)

    if best_ratio < min_similarity:
        return None

    best_end = best_start + win_len
    disp_start = best_start
    disp_end = min(best_end, best_start + max_snippet_lines)
    start_1 = disp_start + 1
    end_1 = disp_end
    snippet_lines = [f"  {ln}: {lines[ln - 1]}" for ln in range(start_1, end_1 + 1)]
    if best_end > disp_end:
        snippet_lines.append(
            f"  ... ({best_end - disp_end} more lines in matched region)"
        )
    return start_1, end_1, best_ratio, "\n".join(snippet_lines)


def _apply_hunks(original_text: str, hunks: list[Hunk], display_path: str) -> str:
    """Applies all hunks to original_text in memory, preserving CRLF and trailing blank lines."""
    if "\r\n" in original_text:
        newline = "\r\n"
        normalized = original_text.replace("\r\n", "\n")
    else:
        newline = "\n"
        normalized = original_text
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
            closest = _find_closest_mismatch_region(lines, old_chunk, search_start)
            if closest is not None:
                start_1, end_1, ratio, snippet = closest
                raise PatchError(
                    f"Failed to match hunk #{hunk_idx} in '{display_path}'. "
                    f"Expected context not found:\n{preview}\n"
                    f"Closest match in '{display_path}' (lines {start_1}-{end_1}, similarity {ratio:.0%}):\n"
                    f"{snippet}"
                )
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
            except FsError as exc:
                raise PatchError(str(exc)) from exc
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
    try:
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
    except FsError as exc:
        if isinstance(exc, PatchError):
            raise
        raise PatchError(str(exc)) from exc

    return {
        "applied": True,
        "added": summary["added"],
        "updated": summary["updated"],
        "deleted": summary["deleted"],
        "moved": summary["moved"],
    }
