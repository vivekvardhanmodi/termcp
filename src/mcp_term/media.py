"""In-memory single-use ephemeral media store and streaming POSIX ustar bundle writer."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
import math
from pathlib import PurePosixPath
import re
import secrets
import tarfile
import threading
import time
from typing import Literal

IMAGE_MIME_TO_EXT: dict[str, str] = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
}

_ARCHIVE_NAME_STEM_MAX = 64
_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_REPEAT_SEP_RE = re.compile(r"[._-]{2,}")
_TAR_BLOCK_SIZE = 512
_TAR_STREAM_CHUNK_BYTES = 256 * 1024
_TAR_EOF_BYTES = b"\x00" * 1024
_TAR_NAME_MAX_BYTES = 100
_ARCHIVE_BUNDLE_FILENAME = "images.tar"


class MediaStoreError(ValueError):
    """Raised when media items are invalid or cannot fit within store limits."""


@dataclass(frozen=True)
class MediaItem:
    """Single media payload stored inside an ephemeral entry."""

    filename: str
    data: bytes
    mime_type: str


@dataclass(frozen=True)
class StoredMedia:
    """Self-describing payload returned by EphemeralMediaStore.put() and pop()."""

    items: tuple[MediaItem, ...]
    content_type: str
    filename: str
    disposition: Literal["inline", "attachment"]
    content_length: int
    kind: Literal["image", "tar"]

    @property
    def is_archive(self) -> bool:
        return self.kind == "tar"


@dataclass(frozen=True)
class _MediaEntry:
    stored: StoredMedia
    resident_bytes: int
    expires_at: float


def _validate_ttl(ttl: float, label: str) -> float:
    if isinstance(ttl, bool):
        raise MediaStoreError(
            f"{label} must be a finite positive number, got {ttl!r}."
        )
    value = float(ttl)
    if not math.isfinite(value) or value <= 0:
        raise MediaStoreError(
            f"{label} must be a finite positive number, got {ttl!r}."
        )
    return value


def _validate_archive_filename(filename: str) -> None:
    if not isinstance(filename, str) or not filename:
        raise MediaStoreError("Media filename must be a non-empty string.")
    if not filename.isascii():
        raise MediaStoreError(f"Media filename must be ASCII: {filename!r}.")
    if filename[0] in (".", "-"):
        raise MediaStoreError(f"Media filename must not start with '.' or '-': {filename!r}.")
    if "/" in filename or "\\" in filename or ".." in filename:
        raise MediaStoreError(f"Media filename must be a flat basename: {filename!r}.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in ('"', "'", ";") for ch in filename):
        raise MediaStoreError(f"Media filename contains unsafe characters: {filename!r}.")
    if len(filename) > _TAR_NAME_MAX_BYTES:
        raise MediaStoreError(
            f"Media filename exceeds ustar limit ({_TAR_NAME_MAX_BYTES} bytes): {filename!r}."
        )


def sanitize_archive_filename(display_path: str, index: int, mime_type: str) -> str:
    """Builds a flat POSIX ustar filename prefixed 1-based from 0-based index."""
    if index < 0:
        raise MediaStoreError("Archive filename index must be non-negative.")
    ext = IMAGE_MIME_TO_EXT.get(mime_type)
    if ext is None:
        raise MediaStoreError(f"Unsupported image MIME type for archive: '{mime_type}'.")
    base = PurePosixPath(display_path.replace("\\", "/")).name
    stem = PurePosixPath(base).stem if base else ""
    stem = _SAFE_STEM_RE.sub("_", stem)
    stem = _REPEAT_SEP_RE.sub("_", stem)
    stem = stem.strip("._-")[:_ARCHIVE_NAME_STEM_MAX].rstrip("._-")
    if not stem:
        stem = "image"
    return f"{index + 1:02d}-{stem}{ext}"


def compute_tar_content_length(items: Sequence[MediaItem]) -> int:
    """Returns exact byte length emitted by iter_tar_bytes for uncompressed ustar framing."""
    total = len(_TAR_EOF_BYTES)
    for item in items:
        size = len(item.data)
        padded = ((size + _TAR_BLOCK_SIZE - 1) // _TAR_BLOCK_SIZE) * _TAR_BLOCK_SIZE
        total += _TAR_BLOCK_SIZE + padded
    return total


def iter_tar_bytes(items: Sequence[MediaItem]) -> Iterator[bytes]:
    """Streams an uncompressed POSIX ustar archive from in-memory MediaItems without double-buffering."""
    for item in items:
        info = tarfile.TarInfo(name=item.filename)
        info.type = tarfile.REGTYPE
        info.size = len(item.data)
        info.mode = 0o600
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = 0
        yield info.tobuf(format=tarfile.USTAR_FORMAT)
        view = memoryview(item.data)
        for offset in range(0, len(view), _TAR_STREAM_CHUNK_BYTES):
            yield bytes(view[offset : offset + _TAR_STREAM_CHUNK_BYTES])
        rem = (-len(item.data)) % _TAR_BLOCK_SIZE
        if rem:
            yield b"\x00" * rem
    yield _TAR_EOF_BYTES


class EphemeralMediaStore:
    """Thread-safe, bounded, single-use in-memory store keyed by 256-bit URL-safe tokens.

    max_total_bytes bounds resident bytes across unclaimed entries.
    """

    def __init__(
        self,
        *,
        default_ttl_seconds: float = 30.0,
        max_items: int = 32,
        max_total_bytes: int = 128 * 1024 * 1024,
    ) -> None:
        self.default_ttl_seconds = _validate_ttl(
            default_ttl_seconds, "Default ephemeral media TTL"
        )
        self.max_items = max_items
        self.max_total_bytes = max_total_bytes
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _MediaEntry] = OrderedDict()
        self._total_bytes = 0

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if v.expires_at <= now]
        for key in expired:
            entry = self._entries.pop(key)
            self._total_bytes -= entry.resident_bytes

    def put(
        self,
        items: Sequence[MediaItem],
        *,
        ttl_seconds: float | None = None,
    ) -> tuple[str, StoredMedia]:
        """Stores 1..N validated MediaItems under a single-use 256-bit token."""
        ttl = (
            self.default_ttl_seconds
            if ttl_seconds is None
            else _validate_ttl(ttl_seconds, "Ephemeral media TTL")
        )
        if self.max_items < 1:
            raise MediaStoreError("Ephemeral media store capacity must be >= 1.")
        if not items:
            raise MediaStoreError("Cannot store an empty media item sequence.")

        items_tuple = tuple(items)
        seen_filenames: set[str] = set()
        for item in items_tuple:
            if not item.data:
                raise MediaStoreError(
                    f"Media item '{item.filename}' must contain non-empty bytes."
                )
            if not item.mime_type or any(ch in item.mime_type for ch in ("\r", "\n")):
                raise MediaStoreError(
                    f"Invalid media MIME type for '{item.filename}': {item.mime_type!r}."
                )
            _validate_archive_filename(item.filename)
            if item.filename in seen_filenames:
                raise MediaStoreError(
                    f"Duplicate media filename in batch: {item.filename!r}."
                )
            seen_filenames.add(item.filename)

        resident_bytes = sum(len(item.data) for item in items_tuple)
        if resident_bytes > self.max_total_bytes:
            raise MediaStoreError(
                f"Media payload ({resident_bytes} bytes) exceeds store limit "
                f"({self.max_total_bytes} bytes)."
            )

        if len(items_tuple) == 1:
            only = items_tuple[0]
            stored = StoredMedia(
                items=items_tuple,
                content_type=only.mime_type,
                filename=only.filename,
                disposition="inline",
                content_length=len(only.data),
                kind="image",
            )
        else:
            stored = StoredMedia(
                items=items_tuple,
                content_type="application/x-tar",
                filename=_ARCHIVE_BUNDLE_FILENAME,
                disposition="attachment",
                content_length=compute_tar_content_length(items_tuple),
                kind="tar",
            )

        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        entry = _MediaEntry(
            stored=stored,
            resident_bytes=resident_bytes,
            expires_at=now + ttl,
        )

        with self._lock:
            self._prune_locked(now)
            while self._entries and (
                len(self._entries) >= self.max_items
                or self._total_bytes + resident_bytes > self.max_total_bytes
            ):
                _, oldest = self._entries.popitem(last=False)
                self._total_bytes -= oldest.resident_bytes
            self._entries[token] = entry
            self._total_bytes += resident_bytes
        return token, stored

    def pop(self, token: str) -> StoredMedia | None:
        """Atomically retrieves and deletes an unexpired entry (single-use)."""
        if not token:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
            if entry is None:
                return None
            self._total_bytes -= entry.resident_bytes
            return entry.stored

    def clear(self) -> None:
        """Drops all stored entries."""
        with self._lock:
            self._entries.clear()
            self._total_bytes = 0
