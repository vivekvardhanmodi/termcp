"""Raster image magic sniffing and batched safe reading."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import os
import stat
import time

from mcp_term.config import Config
from mcp_term.fs import (
    MAX_READ_FILE_BYTES,
    FileSizeLimitError,
    FsError,
    canonical_display_path,
    open_validated_target_fd,
    resolve_and_validate_path,
)

MAX_READ_IMAGE_BATCH_ITEMS = 16
MAX_READ_IMAGE_BATCH_BYTES = 64 * 1024 * 1024
_IMAGE_MAGIC_PEEK_BYTES = 12


@dataclass(frozen=True)
class ImageReadOk:
    """Validated image payload returned by read_images()."""

    index: int
    requested_path: str
    path: str
    mime_type: str
    data: bytes
    sha256: str
    duration_ms: float


@dataclass(frozen=True)
class ImageReadDuplicate:
    """Canonical duplicate referencing an earlier ImageReadOk entry."""

    index: int
    requested_path: str
    path: str
    duplicate_of: int
    duration_ms: float


@dataclass(frozen=True)
class ImageReadError:
    """Per-item validation, policy, budget, or I/O error from read_images()."""

    index: int
    requested_path: str
    error: str
    blocked: bool
    duration_ms: float


ImageReadOutcome = ImageReadOk | ImageReadDuplicate | ImageReadError


def sniff_image_mime_type(header: bytes) -> str | None:
    """Detects a supported raster image MIME type from up to 12 magic bytes."""
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if header.startswith((b"GIF89a", b"GIF87a")):
        return "image/gif"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    return None


def determine_mime_type(data: bytes) -> str:
    """Detects a supported raster image MIME type from magic bytes or raises FsError."""
    if not data:
        raise FsError("The file is empty.")
    mime = sniff_image_mime_type(data[:_IMAGE_MAGIC_PEEK_BYTES])
    if mime is None:
        raise FsError(
            "Unsupported or invalid image file (expected PNG, JPEG, GIF, or WebP)."
        )
    return mime


def _batch_budget_error(
    raw_path_str: str,
    *,
    max_total_bytes: int,
    remaining_bytes: int,
    actual_size: int | None,
) -> str:
    can_retry = (
        remaining_bytes < max_total_bytes
        and actual_size is not None
        and actual_size <= min(max_total_bytes, MAX_READ_FILE_BYTES)
    )
    if remaining_bytes <= 0:
        if can_retry:
            return (
                f"Batch byte budget ({max_total_bytes} bytes) exhausted; "
                f"retry '{raw_path_str}' in a separate call."
            )
        return (
            f"Batch byte budget ({max_total_bytes} bytes) exhausted "
            f"for '{raw_path_str}'."
        )
    msg = (
        f"Batch byte budget ({max_total_bytes} bytes) exceeded by "
        f"'{raw_path_str}' (remaining: {remaining_bytes} bytes)"
    )
    if can_retry:
        return f"{msg}; retry it in a separate call."
    return f"{msg}."


def _limit_exceeded_error(
    display_path: str,
    raw_path_str: str,
    *,
    total: int,
    actual_size: int,
    effective_cap: int,
    remaining_bytes: int,
    max_total_bytes: int,
) -> FileSizeLimitError:
    if (
        total > MAX_READ_FILE_BYTES
        or actual_size > MAX_READ_FILE_BYTES
        or remaining_bytes >= MAX_READ_FILE_BYTES
    ):
        return FileSizeLimitError(
            f"File '{display_path}' exceeds maximum readable size ({MAX_READ_FILE_BYTES} bytes).",
            limit_bytes=MAX_READ_FILE_BYTES,
            actual_size=actual_size,
        )
    return FileSizeLimitError(
        _batch_budget_error(
            raw_path_str,
            max_total_bytes=max_total_bytes,
            remaining_bytes=remaining_bytes,
            actual_size=actual_size,
        ),
        limit_bytes=effective_cap,
        actual_size=actual_size,
    )


def _read_image_fd(
    fd: int,
    display_path: str,
    raw_path_str: str,
    *,
    remaining_bytes: int,
    max_total_bytes: int,
) -> tuple[str, bytes]:
    st = os.fstat(fd)
    if stat.S_ISFIFO(st.st_mode):
        raise FsError(
            f"Blocked: '{display_path}' is a FIFO/named pipe, not a regular file."
        )
    if stat.S_ISDIR(st.st_mode):
        raise FsError(f"Path '{display_path}' is a directory, not a regular file.")
    if not stat.S_ISREG(st.st_mode):
        raise FsError(f"Target '{display_path}' is not a regular file.")
    if st.st_size > MAX_READ_FILE_BYTES:
        raise FileSizeLimitError(
            f"File '{display_path}' exceeds maximum readable size ({MAX_READ_FILE_BYTES} bytes).",
            limit_bytes=MAX_READ_FILE_BYTES,
            actual_size=st.st_size,
        )

    prefix_parts: list[bytes] = []
    peeked = 0
    while peeked < _IMAGE_MAGIC_PEEK_BYTES:
        chunk = os.read(fd, _IMAGE_MAGIC_PEEK_BYTES - peeked)
        if not chunk:
            break
        prefix_parts.append(chunk)
        peeked += len(chunk)
    prefix = prefix_parts[0] if len(prefix_parts) == 1 else b"".join(prefix_parts)
    mime_type = determine_mime_type(prefix)

    if st.st_size > remaining_bytes:
        raise FileSizeLimitError(
            _batch_budget_error(
                raw_path_str,
                max_total_bytes=max_total_bytes,
                remaining_bytes=remaining_bytes,
                actual_size=st.st_size,
            ),
            limit_bytes=remaining_bytes,
            actual_size=st.st_size,
        )

    effective_cap = min(MAX_READ_FILE_BYTES, remaining_bytes)
    total = len(prefix)
    if total > effective_cap:
        actual = max(total, os.fstat(fd).st_size)
        raise _limit_exceeded_error(
            display_path,
            raw_path_str,
            total=total,
            actual_size=actual,
            effective_cap=effective_cap,
            remaining_bytes=remaining_bytes,
            max_total_bytes=max_total_bytes,
        )

    chunks = [prefix]
    if st.st_size > 0:
        to_read = max(0, st.st_size - total) + 1
        to_read = min(to_read, max(1, (effective_cap - total) + 1))
        read_size = max(65536, to_read)
    else:
        read_size = 65536

    while True:
        chunk = os.read(fd, read_size)
        if not chunk:
            break
        total += len(chunk)
        if total > effective_cap:
            actual = max(total, os.fstat(fd).st_size)
            raise _limit_exceeded_error(
                display_path,
                raw_path_str,
                total=total,
                actual_size=actual,
                effective_cap=effective_cap,
                remaining_bytes=remaining_bytes,
                max_total_bytes=max_total_bytes,
            )
        chunks.append(chunk)
        if st.st_size > 0 and total >= st.st_size:
            read_size = 65536

    data = chunks[0] if len(chunks) == 1 else b"".join(chunks)
    return mime_type, data


def read_images(
    paths: Sequence[str],
    *,
    cwd: str,
    config: Config,
    max_items: int = MAX_READ_IMAGE_BATCH_ITEMS,
    max_total_bytes: int = MAX_READ_IMAGE_BATCH_BYTES,
) -> list[ImageReadOutcome]:
    """Reads 1..N raster images with per-item policy checks, canonical dedupe, and byte budget."""
    if isinstance(paths, (str, bytes, bytearray)) or not isinstance(paths, Sequence) or not paths:
        raise FsError("paths must be a non-empty list of image paths.")
    if len(paths) > max_items:
        raise FsError(
            f"Too many image paths ({len(paths)}); maximum is {max_items}."
        )

    outcomes: list[ImageReadOutcome] = []
    seen_by_canonical: dict[str, int] = {}
    remaining_bytes = max_total_bytes

    for idx, raw_path in enumerate(paths):
        t0 = time.perf_counter()
        raw_path_str = raw_path if isinstance(raw_path, str) else repr(raw_path)
        try:
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise FsError("Each entry in 'paths' must be a non-empty string.")
            target = resolve_and_validate_path(
                raw_path,
                cwd=cwd,
                config=config,
                allow_symlinks=True,
                required_allowlist_commands=None,
                tool_label="read_image",
            )
            display_path, ws_root = canonical_display_path(target, config)
            if display_path in seen_by_canonical:
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                outcomes.append(
                    ImageReadDuplicate(
                        index=idx,
                        requested_path=raw_path,
                        path=display_path,
                        duplicate_of=seen_by_canonical[display_path],
                        duration_ms=elapsed_ms,
                    )
                )
                continue
            with open_validated_target_fd(target, display_path, ws_root) as fd:
                mime_type, raw_bytes = _read_image_fd(
                    fd,
                    display_path,
                    raw_path_str,
                    remaining_bytes=remaining_bytes,
                    max_total_bytes=max_total_bytes,
                )
            sha256 = hashlib.sha256(raw_bytes).hexdigest()
            remaining_bytes -= len(raw_bytes)
            seen_by_canonical[display_path] = idx
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            outcomes.append(
                ImageReadOk(
                    index=idx,
                    requested_path=raw_path,
                    path=display_path,
                    mime_type=mime_type,
                    data=raw_bytes,
                    sha256=sha256,
                    duration_ms=elapsed_ms,
                )
            )
        except (FsError, OSError) as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            msg = str(exc)
            outcomes.append(
                ImageReadError(
                    index=idx,
                    requested_path=raw_path_str,
                    error=msg,
                    blocked=msg.startswith("Blocked:"),
                    duration_ms=elapsed_ms,
                )
            )

    return outcomes
