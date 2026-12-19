"""Context-injecting harness: delta-only project rules, skill catalog, and lazy skill loading."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
from pathlib import Path
import stat
import struct
import sys
import threading
import time
from typing import Any
import ctypes

import yaml

logger = logging.getLogger("mcp_term.context")

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_RACY_WINDOW_NS = 20_000_000  # 20 ms racy-stat guard (coarse kernel clock granularity)
_STAT_SIG = tuple[int, int, int, int, int]  # (dev, ino, mtime_ns, ctime_ns, size)

_CACHE_LOCK = threading.Lock()
_SKILL_META_CACHE: dict[tuple[str, _STAT_SIG], "SkillMetadata"] = {}
_DISABLED_PLUGINS_CACHE: dict[tuple[str, _STAT_SIG], frozenset[str]] = {}
_SKILL_DIR_CACHE: dict[
    tuple[str, str, str, bool],
    tuple[
        _STAT_SIG,
        list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]],
        list["SkillEntry"],
        list[str],
        _InotifySnapshot | None,
    ],
] = {}
_MAX_SKILL_META_CACHE = 2048
_MAX_DISABLED_PLUGINS_CACHE = 64
_MAX_SKILL_DIR_CACHE = 256
_MAX_INOTIFY_WATCHES = 2048


@dataclass(frozen=True)
class _InotifySnapshot:
    global_gen: int
    overflow_gen: int
    wd_gens: tuple[tuple[int, int], ...]


class _InotifyWatcher:
    """Process-wide Linux inotify directory monitor for O(1) cache validation."""

    _IN_NONBLOCK = 0x800
    _IN_CLOEXEC = 0x80000
    _IN_MASK = (
        0x00000002  # IN_MODIFY
        | 0x00000004  # IN_ATTRIB
        | 0x00000008  # IN_CLOSE_WRITE
        | 0x00000040  # IN_MOVED_FROM
        | 0x00000080  # IN_MOVED_TO
        | 0x00000100  # IN_CREATE
        | 0x00000200  # IN_DELETE
        | 0x00000400  # IN_DELETE_SELF
        | 0x00000800  # IN_MOVE_SELF
    )
    _IN_DELETE_SELF = 0x00000400
    _IN_MOVE_SELF = 0x00000800
    _IN_Q_OVERFLOW = 0x00004000
    _IN_IGNORED = 0x00008000
    _EVENT_STRUCT = struct.Struct("iIII")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fd: int = -1
        self._libc: Any = None
        self._path_to_wd: dict[str, int] = {}
        self._wd_to_paths: dict[int, set[str]] = {}
        self._wd_inode: dict[int, tuple[int, int]] = {}
        self._wd_gen: dict[int, int] = {}
        self._global_gen: int = 0
        self._overflow_gen: int = 0
        self.enabled: bool = False
        if sys.platform != "linux":
            return
        try:
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                _ = libc.inotify_init1
            except (OSError, AttributeError):
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.inotify_init1.argtypes = [ctypes.c_int]
            libc.inotify_init1.restype = ctypes.c_int
            libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            libc.inotify_add_watch.restype = ctypes.c_int
            libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
            libc.inotify_rm_watch.restype = ctypes.c_int
            fd = libc.inotify_init1(self._IN_NONBLOCK | self._IN_CLOEXEC)
            if fd >= 0:
                self._libc = libc
                self._fd = fd
                self.enabled = True
        except Exception:
            self.enabled = False

    def _evict_wd_locked(self, wd: int, *, rm_kernel_watch: bool = False) -> None:
        if rm_kernel_watch and self._fd >= 0 and self._libc is not None:
            try:
                self._libc.inotify_rm_watch(self._fd, wd)
            except Exception:
                pass
        old_paths = self._wd_to_paths.pop(wd, None)
        if old_paths:
            for p in old_paths:
                if self._path_to_wd.get(p) == wd:
                    del self._path_to_wd[p]
        self._wd_inode.pop(wd, None)
        self._wd_gen.pop(wd, None)

    def _drain_locked(self) -> None:
        fd = self._fd
        if fd < 0:
            return
        unpack_from = self._EVENT_STRUCT.unpack_from
        hdr_size = self._EVENT_STRUCT.size
        while True:
            try:
                buf = os.read(fd, 65536)
            except BlockingIOError:
                break
            except OSError:
                # Fail closed on unexpected read errors
                self._global_gen += 1
                self._overflow_gen += 1
                break
            if not buf:
                break
            offset = 0
            buf_len = len(buf)
            while offset + hdr_size <= buf_len:
                wd, mask, _cookie, name_len = unpack_from(buf, offset)
                offset += hdr_size + name_len
                self._global_gen += 1
                if mask & self._IN_Q_OVERFLOW:
                    self._overflow_gen += 1
                else:
                    self._wd_gen[wd] = self._wd_gen.get(wd, 0) + 1
                    if mask & self._IN_IGNORED:
                        self._evict_wd_locked(wd, rm_kernel_watch=False)
                    elif mask & (self._IN_MOVE_SELF | self._IN_DELETE_SELF):
                        # Directory was moved or unlinked; drop path bindings so a new dir
                        # created at the same path gets a fresh watch descriptor.
                        old_paths = self._wd_to_paths.pop(wd, None)
                        if old_paths:
                            for p in old_paths:
                                if self._path_to_wd.get(p) == wd:
                                    del self._path_to_wd[p]
                        self._wd_inode.pop(wd, None)

    @staticmethod
    def _dirs_for_paths(paths: list[str]) -> set[str]:
        dirs: set[str] = set()
        seen_prefixes: set[str] = set()

        def _watch_symlink_hops(path_str: str) -> None:
            # Watch parent dir of any symlink component along path_str (and its target chain)
            cur_p = path_str
            for _ in range(16):
                parts = cur_p.split("/")
                prefix = "/" if cur_p.startswith("/") else ""
                found_link = False
                for idx, part in enumerate(parts):
                    if not part:
                        continue
                    nxt = f"/{part}" if prefix == "/" else (f"{prefix}/{part}" if prefix else part)
                    if nxt not in seen_prefixes:
                        seen_prefixes.add(nxt)
                        try:
                            lst = os.lstat(nxt)
                            if stat.S_ISLNK(lst.st_mode):
                                parent_dir = os.path.dirname(nxt)
                                if parent_dir:
                                    dirs.add(parent_dir)
                                target = os.readlink(nxt)
                                if not os.path.isabs(target):
                                    target = os.path.normpath(os.path.join(parent_dir or ".", target))
                                rest = "/".join(parts[idx + 1 :])
                                cur_p = os.path.join(target, rest) if rest else target
                                found_link = True
                                break
                        except OSError:
                            break
                    prefix = nxt
                if not found_link:
                    break

        for p in paths:
            if not p:
                continue
            _watch_symlink_hops(p)
            cur = p
            # If path exists as a directory, watch it AND its parent (in case it is renamed/deleted)
            try:
                lst = os.lstat(cur)
                if stat.S_ISDIR(lst.st_mode):
                    dirs.add(cur)
                    parent = os.path.dirname(cur)
                    if parent:
                        dirs.add(parent)
                    continue
                if stat.S_ISLNK(lst.st_mode):
                    parent = os.path.dirname(cur)
                    if parent:
                        dirs.add(parent)
                    try:
                        real = os.path.realpath(cur)
                        _watch_symlink_hops(real)
                        if os.path.isdir(real):
                            dirs.add(real)
                        rp = os.path.dirname(real)
                        if rp:
                            dirs.add(rp)
                    except OSError:
                        pass
                    continue
                parent = os.path.dirname(cur)
                if parent:
                    dirs.add(parent)
                continue
            except OSError:
                pass
            # Non-existent path: walk up to nearest existing directory
            while True:
                parent = os.path.dirname(cur)
                if not parent or parent == cur:
                    break
                if os.path.isdir(parent):
                    dirs.add(parent)
                    break
                cur = parent
        return dirs

    def snapshot_for_paths(self, paths: list[str]) -> _InotifySnapshot | None:
        if not self.enabled:
            return None
        dirs = self._dirs_for_paths(paths)
        if not dirs:
            return None
        # Stat directories outside the lock to verify inode identity
        dir_inodes: list[tuple[str, tuple[int, int]]] = []
        for d in dirs:
            try:
                st = os.stat(d)
                if not stat.S_ISDIR(st.st_mode):
                    return None
                dir_inodes.append((d, (st.st_dev, st.st_ino)))
            except OSError:
                return None
        with self._lock:
            self._drain_locked()
            wds: list[tuple[int, int]] = []
            for d, inode_key in dir_inodes:
                wd = self._path_to_wd.get(d)
                if wd is not None and self._wd_inode.get(wd) != inode_key:
                    # Directory at path `d` was replaced with a different inode
                    self._evict_wd_locked(wd, rm_kernel_watch=True)
                    wd = None
                if wd is None:
                    while len(self._wd_to_paths) >= _MAX_INOTIFY_WATCHES:
                        oldest_wd = next(iter(self._wd_to_paths))
                        self._evict_wd_locked(oldest_wd, rm_kernel_watch=True)
                    wd = self._libc.inotify_add_watch(
                        self._fd, os.fsencode(d), self._IN_MASK
                    )
                    if wd < 0:
                        return None
                    self._path_to_wd[d] = wd
                    self._wd_to_paths.setdefault(wd, set()).add(d)
                    self._wd_inode[wd] = inode_key
                    self._wd_gen.setdefault(wd, 0)
                else:
                    # Refresh LRU order for wd
                    paths_set = self._wd_to_paths.pop(wd, None)
                    if paths_set is None:
                        paths_set = {d}
                    else:
                        paths_set.add(d)
                    self._wd_to_paths[wd] = paths_set
                wds.append((wd, self._wd_gen.get(wd, 0)))
            return _InotifySnapshot(
                global_gen=self._global_gen,
                overflow_gen=self._overflow_gen,
                wd_gens=tuple(wds),
            )

    def is_clean(self, snap: _InotifySnapshot | None) -> bool:
        if snap is None or not self.enabled:
            return False
        with self._lock:
            self._drain_locked()
            if snap.global_gen == self._global_gen:
                return True
            if snap.overflow_gen != self._overflow_gen:
                return False
            wd_gen = self._wd_gen
            for wd, gen in snap.wd_gens:
                if wd_gen.get(wd, -1) != gen:
                    return False
            return True


_INOTIFY = _InotifyWatcher()


def _is_within_str(path_str: str, root_str: str) -> bool:
    if path_str == root_str:
        return True
    if root_str == "/":
        return path_str.startswith("/")
    return path_str.startswith(root_str + "/")


def _stat_tuple(st: os.stat_result) -> _STAT_SIG:
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def _is_racy_sig(sig: _STAT_SIG | None, snapshot_ns: int) -> bool:
    if sig is None:
        return False
    threshold = snapshot_ns - _RACY_WINDOW_NS
    return sig[2] >= threshold or sig[3] >= threshold


def _watch_probe(path_str: str) -> tuple[_STAT_SIG | None, _STAT_SIG | None]:
    """Returns (lstat_sig, stat_sig) with a single syscall for non-symlinks."""
    try:
        lst = os.lstat(path_str)
    except OSError:
        return None, None
    lsig = _stat_tuple(lst)
    if stat.S_ISLNK(lst.st_mode):
        try:
            st = os.stat(path_str)
            return lsig, _stat_tuple(st)
        except OSError:
            return lsig, None
    return lsig, lsig


def _watch_list_valid(
    watches: list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]],
) -> bool:
    """Verifies every watched path still has identical lstat/stat signatures."""
    for path_str, exp_lsig, exp_ssig in watches:
        try:
            lst = os.lstat(path_str)
        except OSError:
            if exp_lsig is not None:
                return False
            continue
        if exp_lsig is None:
            return False
        lsig = (lst.st_dev, lst.st_ino, lst.st_mtime_ns, lst.st_ctime_ns, lst.st_size)
        if lsig != exp_lsig:
            return False
        if stat.S_ISLNK(lst.st_mode):
            try:
                st = os.stat(path_str)
                ssig: _STAT_SIG | None = (
                    st.st_dev,
                    st.st_ino,
                    st.st_mtime_ns,
                    st.st_ctime_ns,
                    st.st_size,
                )
            except OSError:
                ssig = None
            if ssig != exp_ssig:
                return False
        elif lsig != exp_ssig:
            return False
    return True

RULE_FILENAMES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")
MAX_RULE_FILE_BYTES = 64 * 1024  # 64 KB cap per rule file
MAX_SKILL_FILE_BYTES = 512 * 1024  # 512 KB safety ceiling for load_skill (rejects oversized/non-regular files)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


@dataclass(frozen=True)
class SkillMetadata:
    name: str
    description: str
    disable_model_invocation: bool = False


@dataclass(frozen=True)
class SkillEntry:
    name: str
    description: str
    path: Path
    source: str  # "repo" | "global"
    root_boundary: Path  # Trusted root that path must remain contained within
    model_invocable: bool = True

    def to_catalog_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "description": self.description,
        }


def parse_skill_frontmatter(
    text: str, fallback_name: str, *, source: Path | str | None = None
) -> SkillMetadata:
    """Parses YAML frontmatter (name, description, disable-model-invocation) from SKILL.md."""
    fallback = SkillMetadata(name=fallback_name, description="")
    loc = f" ({source})" if source is not None else ""
    lines = text.splitlines()
    if not lines or lines[0].rstrip() != "---":
        return fallback
    end = next(
        (
            i
            for i in range(1, len(lines))
            # Require column-0 delimiter so indented '---' inside block scalars don't terminate frontmatter
            if lines[i].rstrip() == "---" and not lines[i].startswith((" ", "\t"))
        ),
        None,
    )
    if end is None:
        logger.warning("Unterminated YAML frontmatter for skill '%s'%s; using defaults.", fallback_name, loc)
        return fallback
    try:
        data = yaml.load("\n".join(lines[1:end]), Loader=_YAML_LOADER)
    except (yaml.YAMLError, RecursionError) as exc:
        logger.warning("Failed to parse YAML frontmatter for skill '%s'%s: %s", fallback_name, loc, exc)
        return fallback
    if not isinstance(data, dict):
        if data is not None:
            logger.warning("Invalid YAML frontmatter for skill '%s'%s: expected mapping, got %s.", fallback_name, loc, type(data).__name__)
        return fallback

    def _scalar(key: str) -> str:
        val = data.get(key)
        if val is None or (isinstance(val, (str, int, float)) and not isinstance(val, bool)):
            return "" if val is None else str(val).strip()
        logger.warning("Ignoring non-scalar '%s' (%s) in skill '%s'%s.", key, type(val).__name__, fallback_name, loc)
        return ""

    raw_flag = data.get("disable-model-invocation", data.get("disable_model_invocation"))
    if raw_flag is not None and not isinstance(raw_flag, (bool, str)):
        logger.warning("Ignoring non-boolean 'disable-model-invocation' (%s) in skill '%s'%s.", type(raw_flag).__name__, fallback_name, loc)
    disabled = raw_flag if isinstance(raw_flag, bool) else isinstance(raw_flag, str) and raw_flag.strip().lower() in ("true", "yes")
    return SkillMetadata(name=_scalar("name") or fallback_name, description=_scalar("description"), disable_model_invocation=disabled)


def find_git_root(
    directory: Path,
    boundary: Path | None = None,
    *,
    _watch_paths: list[str] | None = None,
) -> Path | None:
    """Walks upward from directory to find the nearest .git directory/file, respecting boundary."""
    current = _safe_resolve(directory)
    if current is None:
        return None
    bound = _safe_resolve(boundary) if boundary is not None else None
    if boundary is not None and bound is None:
        return None

    for candidate in (current, *current.parents):
        if bound is not None and not _is_within(candidate, bound):
            break
        git_marker = candidate / ".git"
        if _watch_paths is not None:
            _watch_paths.append(str(git_marker))
        if git_marker.exists():
            return candidate
        if bound is not None and candidate == bound:
            break
    return None


def _read_regular_bounded(
    path: Path,
    *,
    max_bytes: int,
    boundary: Path | None = None,
) -> tuple[bytes | None, bool]:
    """Reads up to max_bytes from a regular file after verifying boundary containment.

    Returns (raw_bytes_or_None, exceeded_limit).
    """
    resolved = _safe_resolve(path)
    if resolved is None:
        return None, False
    if boundary is not None:
        resolved_boundary = _safe_resolve(boundary)
        if resolved_boundary is None or not _is_within(resolved, resolved_boundary):
            return None, False
    try:
        fd = os.open(resolved, os.O_RDONLY | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, False
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > max_bytes:
                return raw[:max_bytes], True
            return raw, False
        finally:
            os.close(fd)
    except OSError:
        return None, False


def read_git_branch(
    git_root: Path | None,
    boundary: Path | None = None,
    *,
    _watch_paths: list[str] | None = None,
) -> str | None:
    """Reads the current git branch from .git/HEAD without spawning a subprocess, enforcing boundary."""
    if git_root is None:
        return None
    resolved_bound = _safe_resolve(boundary) if boundary is not None else None
    if boundary is not None and resolved_bound is None:
        return None

    resolved_git = _safe_resolve(git_root / ".git")
    if resolved_git is None:
        return None
    if resolved_bound is not None and not _is_within(resolved_git, resolved_bound):
        return None

    try:
        if resolved_git.is_file():
            if _watch_paths is not None:
                _watch_paths.append(str(resolved_git))
            raw, _ = _read_regular_bounded(resolved_git, max_bytes=4096, boundary=boundary)
            if raw is None:
                return None
            content = raw.decode("utf-8", errors="replace").strip()
            if content.startswith("gitdir:"):
                raw_dir = content.split(":", 1)[1].strip()
                resolved_git = _safe_resolve(git_root / raw_dir)
                if resolved_git is None:
                    return None
                if resolved_bound is not None and not _is_within(resolved_git, resolved_bound):
                    return None

        head_file = resolved_git / "HEAD"
        if _watch_paths is not None:
            _watch_paths.append(str(head_file))
        raw_head, _ = _read_regular_bounded(head_file, max_bytes=1024, boundary=boundary)
        if raw_head is None:
            return None
        head = raw_head.decode("utf-8", errors="replace").strip()
        if head.startswith("ref: refs/heads/"):
            return head[len("ref: refs/heads/") :]
        if head.startswith("ref: "):
            return head[len("ref: ") :]
        return head[:12] if head else None
    except OSError:
        return None


def _read_text_capped(
    path: Path,
    *,
    max_bytes: int = MAX_RULE_FILE_BYTES,
    boundary: Path | None = None,
) -> str | None:
    raw, exceeded = _read_regular_bounded(path, max_bytes=max_bytes, boundary=boundary)
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace")
    if exceeded:
        return text + f"\n[... truncated to {max_bytes} bytes ...]"
    return text


def _scan_skill_dir(
    skills_dir: Path,
    source: str,
    *,
    boundary: Path,
    plugin_enabled: bool = True,
    _watch_paths: list[str] | None = None,
) -> list[SkillEntry]:
    entries: list[SkillEntry] = []
    skills_dir_str = str(skills_dir)
    if _watch_paths is not None:
        _watch_paths.append(skills_dir_str)
    resolved_dir = _safe_resolve(skills_dir)
    resolved_boundary = _safe_resolve(boundary)
    if (
        resolved_dir is None
        or resolved_boundary is None
        or not _is_within_str(str(resolved_dir), str(resolved_boundary))
    ):
        return entries
    resolved_dir_str = str(resolved_dir)
    resolved_boundary_str = str(resolved_boundary)
    try:
        dir_st = os.stat(resolved_dir_str)
    except OSError:
        return entries
    if not stat.S_ISDIR(dir_st.st_mode):
        return entries
    if _watch_paths is not None and resolved_dir_str != skills_dir_str:
        _watch_paths.append(resolved_dir_str)

    now_ns = time.time_ns()
    dir_sig = _stat_tuple(dir_st)
    dir_cache_key = (resolved_dir_str, resolved_boundary_str, source, plugin_enabled)
    if not _is_racy_sig(dir_sig, now_ns):
        with _CACHE_LOCK:
            cached_dir = _SKILL_DIR_CACHE.get(dir_cache_key)
        if cached_dir is not None and cached_dir[0] == dir_sig:
            _, child_watches, cached_entries, cached_wpaths, cached_snap = cached_dir
            if (cached_snap is not None and _INOTIFY.is_clean(cached_snap)) or _watch_list_valid(child_watches):
                if _watch_paths is not None:
                    _watch_paths.extend(cached_wpaths)
                return list(cached_entries)

    try:
        with os.scandir(resolved_dir_str) as it:
            dirents = sorted(
                (e for e in it if not e.name.startswith(".")),
                key=lambda e: e.name,
            )
    except OSError:
        return entries

    local_watch_paths: list[str] = []
    local_watches: list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]] = []
    dir_racy = _is_racy_sig(dir_sig, now_ns)

    for dirent in dirents:
        child_path = dirent.path
        try:
            is_sym = dirent.is_symlink()
        except OSError:
            continue
        if is_sym:
            local_watch_paths.append(child_path)
            lsig_c, ssig_c = _watch_probe(child_path)
            local_watches.append((child_path, lsig_c, ssig_c))
            if _is_racy_sig(lsig_c, now_ns) or _is_racy_sig(ssig_c, now_ns):
                dir_racy = True
            try:
                resolved_child_str = os.path.realpath(child_path)
            except OSError:
                continue
            if not _is_within_str(resolved_child_str, resolved_boundary_str):
                continue
            try:
                cst = os.stat(resolved_child_str)
            except OSError:
                continue
            if not stat.S_ISDIR(cst.st_mode):
                continue
        else:
            try:
                if not dirent.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            resolved_child_str = child_path

        skill_candidate = os.path.join(resolved_child_str, "SKILL.md")
        local_watch_paths.append(skill_candidate)
        try:
            sk_lst = os.lstat(skill_candidate)
        except OSError:
            local_watches.append((skill_candidate, None, None))
            continue

        sk_lsig = _stat_tuple(sk_lst)
        if stat.S_ISLNK(sk_lst.st_mode):
            try:
                resolved_skill_str = os.path.realpath(skill_candidate)
            except OSError:
                local_watches.append((skill_candidate, sk_lsig, None))
                continue
            try:
                sk_st = os.stat(resolved_skill_str)
            except OSError:
                local_watches.append((skill_candidate, sk_lsig, None))
                continue
            sk_ssig = _stat_tuple(sk_st)
            local_watches.append((skill_candidate, sk_lsig, sk_ssig))
            if _is_racy_sig(sk_lsig, now_ns) or _is_racy_sig(sk_ssig, now_ns):
                dir_racy = True
            if not _is_within_str(resolved_skill_str, resolved_boundary_str):
                continue
            if not stat.S_ISREG(sk_st.st_mode):
                continue
            sig = sk_ssig
        else:
            local_watches.append((skill_candidate, sk_lsig, sk_lsig))
            if _is_racy_sig(sk_lsig, now_ns):
                dir_racy = True
            if not stat.S_ISREG(sk_lst.st_mode):
                continue
            resolved_skill_str = skill_candidate
            sig = sk_lsig

        resolved_skill = Path(resolved_skill_str)
        cache_key = (resolved_skill_str, dirent.name, sig)
        meta: SkillMetadata | None = None
        if not _is_racy_sig(sig, now_ns):
            with _CACHE_LOCK:
                meta = _SKILL_META_CACHE.get(cache_key)

        if meta is None:
            raw, _ = _read_regular_bounded(
                resolved_skill, max_bytes=4096, boundary=resolved_boundary
            )
            if raw is None:
                continue
            meta = parse_skill_frontmatter(
                raw.decode("utf-8", errors="replace"),
                fallback_name=dirent.name,
                source=resolved_skill,
            )
            if not _is_racy_sig(sig, now_ns):
                with _CACHE_LOCK:
                    if len(_SKILL_META_CACHE) >= _MAX_SKILL_META_CACHE:
                        _SKILL_META_CACHE.clear()
                    _SKILL_META_CACHE[cache_key] = meta
        entries.append(
            SkillEntry(
                name=meta.name,
                description=meta.description,
                path=resolved_skill,
                source=source,
                root_boundary=resolved_boundary,
                model_invocable=plugin_enabled and (not meta.disable_model_invocation),
            )
        )

    if _watch_paths is not None:
        _watch_paths.extend(local_watch_paths)
    if not dir_racy:
        dir_snap = _INOTIFY.snapshot_for_paths([resolved_dir_str, *local_watch_paths])
        if _watch_list_valid(local_watches):
            with _CACHE_LOCK:
                if len(_SKILL_DIR_CACHE) >= _MAX_SKILL_DIR_CACHE:
                    _SKILL_DIR_CACHE.clear()
                _SKILL_DIR_CACHE[dir_cache_key] = (
                    dir_sig,
                    local_watches,
                    list(entries),
                    local_watch_paths,
                    dir_snap,
                )
    return entries


def _read_disabled_gemini_plugins(
    gemini_dir: Path, *, _watch_paths: list[str] | None = None
) -> set[str]:
    """Reads disabled Gemini plugin names from config/config.json, defaulting to empty set on errors."""
    config_path = gemini_dir / "config" / "config.json"
    if _watch_paths is not None:
        _watch_paths.append(str(config_path))
    resolved_cfg = _safe_resolve(config_path)
    resolved_gem = _safe_resolve(gemini_dir)
    if resolved_cfg is None or resolved_gem is None or not _is_within(resolved_cfg, resolved_gem):
        return set()
    cfg_str = str(resolved_cfg)
    if _watch_paths is not None and cfg_str != str(config_path):
        _watch_paths.append(cfg_str)
    now_ns = time.time_ns()
    sig: _STAT_SIG | None = None
    try:
        st = os.stat(cfg_str)
        if not stat.S_ISREG(st.st_mode):
            return set()
        sig = _stat_tuple(st)
    except OSError:
        return set()
    if not _is_racy_sig(sig, now_ns):
        with _CACHE_LOCK:
            cached = _DISABLED_PLUGINS_CACHE.get((cfg_str, sig))
            if cached is not None:
                return set(cached)

    raw, exceeded = _read_regular_bounded(
        resolved_cfg, max_bytes=MAX_SKILL_FILE_BYTES, boundary=resolved_gem
    )
    if raw is None or exceeded:
        return set()
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return set()
    if not isinstance(data, dict):
        return set()
    plugins = data.get("plugins")
    if not isinstance(plugins, dict):
        return set()
    disabled: set[str] = set()
    for name, cfg in plugins.items():
        if isinstance(name, str) and isinstance(cfg, dict) and cfg.get("enabled") is False:
            disabled.add(name)
    if not _is_racy_sig(sig, now_ns):
        with _CACHE_LOCK:
            if len(_DISABLED_PLUGINS_CACHE) >= _MAX_DISABLED_PLUGINS_CACHE:
                _DISABLED_PLUGINS_CACHE.clear()
            _DISABLED_PLUGINS_CACHE[(cfg_str, sig)] = frozenset(disabled)
    return disabled


def _sha256_str(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


HIDDEN_SKILLS_NOTE = (
    "User-only (disable-model-invocation) and disabled-plugin skills are omitted from "
    "available_skills; if the user explicitly names a skill not listed here, call "
    "load_skill(name, workspace_id=...) directly."
)


@dataclass
class ContextHarness:
    """Tracks per-session delta-only project rules, skill catalog, and loaded skill deduplication."""

    global_agents_dir: Path = field(default_factory=lambda: Path.home() / ".agents")
    extra_global_rule_files: list[Path] = field(
        default_factory=lambda: [
            Path.home() / ".agents" / "AGENTS.md",
        ]
    )
    extra_global_skill_dirs: list[Path] = field(
        default_factory=lambda: [
            Path.home() / ".codex" / "skills",
        ]
    )
    gemini_dir: Path | None = field(default_factory=lambda: Path.home() / ".gemini")

    _last_rules_hash: str | None = field(default=None, init=False)
    _last_skills_hash: str | None = field(default=None, init=False)
    _had_rules: bool = field(default=False, init=False)
    _had_skills: bool = field(default=False, init=False)
    _last_has_hidden_skills: bool = field(default=False, init=False)
    _loaded_skills: dict[str, str] = field(default_factory=dict, init=False)
    _catalog_by_name: dict[str, SkillEntry] = field(default_factory=dict, init=False)
    _rules_cache_key: tuple[str, str, str | None] | None = field(default=None, init=False)
    _rules_watches: list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]] = field(
        default_factory=list, init=False
    )
    _rules_cache_racy: bool = field(default=True, init=False)
    _rules_inotify_snap: _InotifySnapshot | None = field(default=None, init=False)
    _cached_git_branch: str | None = field(default=None, init=False)
    _skills_cache_key: tuple[str, str, str | None] | None = field(default=None, init=False)
    _skills_watches: list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]] = field(
        default_factory=list, init=False
    )
    _skills_cache_racy: bool = field(default=True, init=False)
    _skills_inotify_snap: _InotifySnapshot | None = field(default=None, init=False)
    _cached_has_hidden_skills: bool = field(default=False, init=False)

    def clone(self) -> ContextHarness:
        """Creates an independent ContextHarness copying this template's directory configuration."""
        return ContextHarness(
            global_agents_dir=self.global_agents_dir,
            extra_global_rule_files=list(self.extra_global_rule_files),
            extra_global_skill_dirs=list(self.extra_global_skill_dirs),
            gemini_dir=self.gemini_dir,
        )

    def reset(self) -> None:
        """Clears session-level hashes and loaded skill deduplication state."""
        self._last_rules_hash = None
        self._last_skills_hash = None
        self._had_rules = False
        self._had_skills = False
        self._last_has_hidden_skills = False
        self._loaded_skills.clear()
        self._rules_cache_key = None
        self._rules_watches.clear()
        self._rules_cache_racy = True
        self._rules_inotify_snap = None
        self._cached_git_branch = None
        self._skills_cache_key = None
        self._skills_watches.clear()
        self._skills_cache_racy = True
        self._skills_inotify_snap = None
        self._cached_has_hidden_skills = False

    def _resolve_host_cwd(
        self, cwd: str, mode: str, sandbox_workspace_dir: str | None = None
    ) -> tuple[Path | None, Path | None]:
        """Returns (host_cwd, workspace_boundary). Global rules/skills are always allowed from trusted host dirs."""
        if mode == "sandbox":
            if not sandbox_workspace_dir:
                return None, None
            ws_root = _safe_resolve(Path(sandbox_workspace_dir).expanduser())
            if ws_root is None:
                return None, None
            if cwd == "/workspace":
                return ws_root, ws_root
            if cwd.startswith("/workspace/"):
                rel = cwd[len("/workspace/") :]
                candidate = _safe_resolve(ws_root / rel)
                if candidate is not None and _is_within(candidate, ws_root):
                    return candidate, ws_root
            return ws_root, ws_root

        host_path = _safe_resolve(Path(cwd).expanduser())
        if host_path is None:
            return None, None
        return host_path, None

    def _format_display_path(
        self, path: Path, scope: str, mode: str, boundary: Path | None
    ) -> str:
        if mode == "sandbox":
            if scope == "global":
                agents_root = _safe_resolve(self.global_agents_dir)
                if agents_root is not None and _is_within(path, agents_root):
                    return f"~/.agents/{path.relative_to(agents_root).as_posix()}"
                if self.gemini_dir is not None:
                    gemini_root = _safe_resolve(self.gemini_dir)
                    if gemini_root is not None and _is_within(path, gemini_root):
                        return f"~/.gemini/{path.relative_to(gemini_root).as_posix()}"
                return f"global:{path.name}"
            if boundary is not None:
                resolved_boundary = _safe_resolve(boundary)
                if resolved_boundary is not None and _is_within(path, resolved_boundary):
                    return f"/workspace/{path.relative_to(resolved_boundary).as_posix()}"
                return f"/workspace/{path.name}"
        return str(path)

    def collect_rules(
        self,
        cwd: str,
        mode: str,
        sandbox_workspace_dir: str | None = None,
        *,
        _watch_paths: list[str] | None = None,
        _git_root_out: list[Path | None] | None = None,
        _git_watch_paths_out: list[str] | None = None,
    ) -> tuple[str, list[dict[str, str]], str | None]:
        """Collects applicable global and project rules with strict per-root containment."""
        if _watch_paths is not None:
            if cwd:
                _watch_paths.append(cwd)
            if sandbox_workspace_dir:
                _watch_paths.append(sandbox_workspace_dir)
            _watch_paths.append(str(self.global_agents_dir))
            if self.gemini_dir is not None:
                _watch_paths.append(str(self.gemini_dir))
        host_cwd, boundary = self._resolve_host_cwd(cwd, mode, sandbox_workspace_dir)
        rule_files: list[tuple[str, Path, Path | None]] = []
        seen_paths: set[Path] = set()

        def _add_file(scope: str, p: Path, file_boundary: Path | None) -> None:
            if _watch_paths is not None:
                _watch_paths.append(str(p))
            resolved = _safe_resolve(p)
            if resolved is None:
                return
            if _watch_paths is not None and str(resolved) != str(p):
                _watch_paths.append(str(resolved))
            if file_boundary is not None:
                resolved_bound = _safe_resolve(file_boundary)
                if resolved_bound is None or not _is_within(resolved, resolved_bound):
                    return
            if resolved in seen_paths or not resolved.is_file():
                return
            seen_paths.add(resolved)
            rule_files.append((scope, resolved, file_boundary))

        # Trusted global host rules (enabled in all modes including sandbox, confined to their own roots)
        global_root = _safe_resolve(self.global_agents_dir)
        for extra in self.extra_global_rule_files:
            _add_file("global", extra, extra.parent)
        if global_root is not None:
            global_rules_dir = global_root / "rules"
            if _watch_paths is not None:
                _watch_paths.append(str(global_rules_dir))
            if global_rules_dir.is_dir():
                for md in sorted(global_rules_dir.glob("*.md")):
                    _add_file("global", md, global_root)
        if self.gemini_dir is not None:
            _add_file("global", self.gemini_dir / "GEMINI.md", self.gemini_dir)

        git_watch_paths: list[str] | None = [] if (_watch_paths is not None or _git_watch_paths_out is not None) else None
        git_root = (
            find_git_root(host_cwd, boundary=boundary, _watch_paths=git_watch_paths)
            if host_cwd
            else None
        )
        if git_watch_paths:
            if _watch_paths is not None:
                _watch_paths.extend(git_watch_paths)
            if _git_watch_paths_out is not None:
                _git_watch_paths_out.extend(git_watch_paths)
        if _git_root_out is not None:
            _git_root_out.append(git_root)
        git_branch = read_git_branch(git_root, boundary=boundary, _watch_paths=_watch_paths)

        search_roots: list[Path] = []
        if git_root is not None:
            search_roots.append(git_root)
        if host_cwd is not None and (git_root is None or host_cwd != git_root):
            search_roots.append(host_cwd)

        for root in search_roots:
            for fname in RULE_FILENAMES:
                _add_file("project", root / fname, boundary)
            proj_rules_dir = root / ".agents" / "rules"
            if _watch_paths is not None:
                _watch_paths.append(str(proj_rules_dir))
            if proj_rules_dir.is_dir():
                for md in sorted(proj_rules_dir.glob("*.md")):
                    _add_file("project", md, boundary)

        rules_payload: list[dict[str, str]] = []
        hasher = hashlib.sha256()
        for scope, path, file_boundary in rule_files:
            content = _read_text_capped(path, boundary=file_boundary)
            if content is None or not content.strip():
                continue
            label = self._format_display_path(path, scope, mode, boundary)
            rules_payload.append(
                {
                    "scope": scope,
                    "source": label,
                    "content": content.strip(),
                }
            )
            hasher.update(f"{scope}:{label}\n".encode("utf-8"))
            hasher.update(content.encode("utf-8"))
            hasher.update(b"\x00")

        return hasher.hexdigest(), rules_payload, git_branch

    def collect_skills(
        self,
        cwd: str,
        mode: str,
        sandbox_workspace_dir: str | None = None,
        *,
        _watch_paths: list[str] | None = None,
        _precomputed_git_root: tuple[bool, Path | None] | None = None,
    ) -> tuple[str, dict[str, SkillEntry]]:
        """Scans global and repo skill directories with strict per-root containment."""
        host_cwd, boundary = self._resolve_host_cwd(cwd, mode, sandbox_workspace_dir)
        catalog: dict[str, SkillEntry] = {}

        # Trusted global host skills (enabled in all modes including sandbox, confined to their own roots)
        global_skills_dir = self.global_agents_dir / "skills"
        for entry in _scan_skill_dir(
            global_skills_dir,
            "global",
            boundary=self.global_agents_dir,
            _watch_paths=_watch_paths,
        ):
            catalog[entry.name] = entry
        for extra_dir in self.extra_global_skill_dirs:
            for entry in _scan_skill_dir(
                extra_dir, "global", boundary=extra_dir, _watch_paths=_watch_paths
            ):
                catalog.setdefault(entry.name, entry)

        if self.gemini_dir is not None:
            disabled_plugins = _read_disabled_gemini_plugins(
                self.gemini_dir, _watch_paths=_watch_paths
            )
            plugins_dir = self.gemini_dir / "config" / "plugins"
            if _watch_paths is not None:
                _watch_paths.append(str(plugins_dir))
            try:
                plugin_children = (
                    sorted(plugins_dir.iterdir(), key=lambda p: p.name)
                    if plugins_dir.is_dir()
                    else []
                )
            except OSError:
                plugin_children = []

            enabled_plugin_entries: list[SkillEntry] = []
            disabled_plugin_entries: list[SkillEntry] = []
            for plugin_dir in plugin_children:
                if plugin_dir.name.startswith("."):
                    continue
                if _watch_paths is not None:
                    _watch_paths.append(str(plugin_dir))
                resolved_plugin = _safe_resolve(plugin_dir)
                if resolved_plugin is None or not resolved_plugin.is_dir():
                    continue
                plugin_enabled = plugin_dir.name not in disabled_plugins
                entries = _scan_skill_dir(
                    resolved_plugin / "skills",
                    "global",
                    boundary=resolved_plugin,
                    plugin_enabled=plugin_enabled,
                    _watch_paths=_watch_paths,
                )
                if plugin_enabled:
                    enabled_plugin_entries.extend(entries)
                else:
                    disabled_plugin_entries.extend(entries)

            for entry in enabled_plugin_entries:
                catalog.setdefault(entry.name, entry)
            for entry in disabled_plugin_entries:
                catalog.setdefault(entry.name, entry)

        if _precomputed_git_root is not None and _precomputed_git_root[0]:
            git_root = _precomputed_git_root[1]
        else:
            git_root = (
                find_git_root(host_cwd, boundary=boundary, _watch_paths=_watch_paths)
                if host_cwd
                else None
            )
        repo_roots: list[Path] = []
        if git_root is not None:
            repo_roots.append(git_root)
        if host_cwd is not None and (git_root is None or host_cwd != git_root):
            repo_roots.append(host_cwd)

        for root in repo_roots:
            repo_boundary = boundary if boundary is not None else root
            for rel_dir in (".agents/skills", ".codex/skills"):
                for entry in _scan_skill_dir(
                    root / rel_dir,
                    "repo",
                    boundary=repo_boundary,
                    _watch_paths=_watch_paths,
                ):
                    catalog[entry.name] = entry

        ordered = [catalog[k] for k in sorted(catalog.keys())]
        snapshot = json.dumps(
            [
                {
                    "name": e.name,
                    "description": e.description,
                    "path": str(e.path),
                    "source": e.source,
                }
                for e in ordered
                if e.model_invocable
            ],
            sort_keys=True,
        )
        return _sha256_str(snapshot), {e.name: e for e in ordered}

    def get_delta_context(
        self,
        cwd: str,
        mode: str,
        sandbox_workspace_dir: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Returns only changed context fields (project_rules, available_skills) for the tool payload."""
        if force:
            self.reset()

        delta: dict[str, Any] = {}
        cache_key = (cwd, mode, sandbox_workspace_dir)
        git_root_holder: list[Path | None] = []
        git_watch_paths_holder: list[str] = []

        rules_fast_hit = (
            not force
            and self._rules_cache_key == cache_key
            and not self._rules_cache_racy
            and (
                (
                    self._rules_inotify_snap is not None
                    and _INOTIFY.is_clean(self._rules_inotify_snap)
                )
                or _watch_list_valid(self._rules_watches)
            )
        )
        if rules_fast_hit:
            if self._cached_git_branch:
                delta["git_branch"] = self._cached_git_branch
        else:
            read_start_ns = time.time_ns()
            raw_rule_paths: list[str] = []
            rules_hash, rules_payload, git_branch = self.collect_rules(
                cwd,
                mode,
                sandbox_workspace_dir,
                _watch_paths=raw_rule_paths,
                _git_root_out=git_root_holder,
                _git_watch_paths_out=git_watch_paths_holder,
            )
            dedup_rule_paths = list(dict.fromkeys(raw_rule_paths))
            rule_watches: list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]] = []
            rule_racy = False
            for p in dedup_rule_paths:
                lsig, ssig = _watch_probe(p)
                if _is_racy_sig(lsig, read_start_ns) or _is_racy_sig(ssig, read_start_ns):
                    rule_racy = True
                rule_watches.append((p, lsig, ssig))
            self._rules_cache_key = cache_key
            self._rules_watches = rule_watches
            self._rules_cache_racy = rule_racy
            self._rules_inotify_snap = (
                None if rule_racy else _INOTIFY.snapshot_for_paths(dedup_rule_paths)
            )
            self._cached_git_branch = git_branch

            if git_branch:
                delta["git_branch"] = git_branch

            if rules_hash != self._last_rules_hash:
                self._last_rules_hash = rules_hash
                if rules_payload or self._had_rules:
                    delta["project_rules"] = rules_payload
                self._had_rules = bool(rules_payload)

        skills_fast_hit = (
            not force
            and self._skills_cache_key == cache_key
            and not self._skills_cache_racy
            and (
                (
                    self._skills_inotify_snap is not None
                    and _INOTIFY.is_clean(self._skills_inotify_snap)
                )
                or _watch_list_valid(self._skills_watches)
            )
        )
        if not skills_fast_hit:
            skills_read_start_ns = time.time_ns()
            raw_skill_paths: list[str] = []
            if cwd:
                raw_skill_paths.append(cwd)
            if sandbox_workspace_dir:
                raw_skill_paths.append(sandbox_workspace_dir)
            raw_skill_paths.append(str(self.global_agents_dir))
            if self.gemini_dir is not None:
                raw_skill_paths.append(str(self.gemini_dir))
            for extra_dir in self.extra_global_skill_dirs:
                raw_skill_paths.append(str(extra_dir))
            pre_git = (True, git_root_holder[0]) if git_root_holder else None
            if pre_git is not None and git_watch_paths_holder:
                raw_skill_paths.extend(git_watch_paths_holder)
            skills_hash, catalog = self.collect_skills(
                cwd,
                mode,
                sandbox_workspace_dir,
                _watch_paths=raw_skill_paths,
                _precomputed_git_root=pre_git,
            )
            dedup_skill_paths = list(dict.fromkeys(raw_skill_paths))
            skill_watches: list[tuple[str, _STAT_SIG | None, _STAT_SIG | None]] = []
            skill_racy = False
            for p in dedup_skill_paths:
                lsig, ssig = _watch_probe(p)
                if _is_racy_sig(lsig, skills_read_start_ns) or _is_racy_sig(ssig, skills_read_start_ns):
                    skill_racy = True
                skill_watches.append((p, lsig, ssig))
            self._skills_cache_key = cache_key
            self._skills_watches = skill_watches
            self._skills_cache_racy = skill_racy
            self._skills_inotify_snap = (
                None if skill_racy else _INOTIFY.snapshot_for_paths(dedup_skill_paths)
            )
            self._catalog_by_name = catalog
            has_hidden_skills = any(not e.model_invocable for e in catalog.values())
            self._cached_has_hidden_skills = has_hidden_skills
            skills_changed = skills_hash != self._last_skills_hash
            if skills_changed:
                self._last_skills_hash = skills_hash
                skill_list = [
                    catalog[k].to_catalog_dict()
                    for k in sorted(catalog.keys())
                    if catalog[k].model_invocable
                ]
                if skill_list or self._had_skills:
                    delta["available_skills"] = skill_list
                self._had_skills = bool(skill_list)

            if has_hidden_skills and (skills_changed or not self._last_has_hidden_skills):
                delta["skills_note"] = HIDDEN_SKILLS_NOTE
            self._last_has_hidden_skills = has_hidden_skills

        return delta

    def load_skill(
        self,
        name: str,
        *,
        cwd: str,
        mode: str,
        sandbox_workspace_dir: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Loads a skill's full SKILL.md body lazily with SHA-256 deduplication and containment checks."""
        _, catalog = self.collect_skills(cwd, mode, sandbox_workspace_dir)
        self._catalog_by_name = catalog

        entry = catalog.get(name)
        if entry is None:
            lower_target = name.strip().lower()
            for k, v in catalog.items():
                if k.lower() == lower_target:
                    entry = v
                    break

        if entry is None:
            return {
                "name": name,
                "status": "not_found",
                "error": f"Skill '{name}' not found in available skills.",
                "available_skill_names": sorted(
                    k for k, v in catalog.items() if v.model_invocable
                ),
            }

        raw, exceeded = _read_regular_bounded(
            entry.path,
            max_bytes=MAX_SKILL_FILE_BYTES,
            boundary=entry.root_boundary,
        )
        if raw is None:
            return {
                "name": entry.name,
                "status": "error",
                "error": f"Skill '{entry.name}' could not be read safely (outside allowed root or non-regular file).",
            }
        if exceeded:
            return {
                "name": entry.name,
                "status": "error",
                "error": (
                    f"Skill '{entry.name}' exceeds maximum safe file size "
                    f"({MAX_SKILL_FILE_BYTES} bytes) and was not loaded."
                ),
            }

        content = raw.decode("utf-8", errors="replace")
        digest = _sha256_str(content)
        prev_digest = self._loaded_skills.get(entry.name)
        if not force and prev_digest == digest:
            return {
                "name": entry.name,
                "status": "already_loaded",
                "sha256": digest,
                "note": (
                    f"Skill '{entry.name}' is unchanged and already loaded in this workspace. "
                    "Pass force=True to reload full instructions."
                ),
            }

        self._loaded_skills[entry.name] = digest
        _, boundary = self._resolve_host_cwd(cwd, mode, sandbox_workspace_dir)
        display_path = self._format_display_path(
            entry.path, entry.source, mode, boundary
        )
        return {
            "name": entry.name,
            "status": "loaded",
            "source": entry.source,
            "sha256": digest,
            "path": display_path,
            "content": content,
        }
