"""In-memory single-use ephemeral media store for clients that strip MCP ImageContent."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import secrets
import threading
import time


@dataclass(frozen=True)
class _MediaEntry:
    data: bytes
    mime_type: str
    expires_at: float


class EphemeralMediaStore:
    """Thread-safe, bounded, single-use in-memory store keyed by 256-bit URL-safe tokens."""

    def __init__(
        self,
        *,
        default_ttl_seconds: float = 30.0,
        max_items: int = 32,
        max_total_bytes: int = 64 * 1024 * 1024,
    ) -> None:
        self.default_ttl_seconds = float(default_ttl_seconds)
        self.max_items = max_items
        self.max_total_bytes = max_total_bytes
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _MediaEntry] = OrderedDict()
        self._total_bytes = 0

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if v.expires_at <= now]
        for key in expired:
            entry = self._entries.pop(key)
            self._total_bytes -= len(entry.data)

    def put(
        self,
        data: bytes,
        mime_type: str,
        *,
        ttl_seconds: float | None = None,
    ) -> str:
        """Stores bytes under a fresh 256-bit token and returns the token."""
        ttl = self.default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        entry = _MediaEntry(data=data, mime_type=mime_type, expires_at=now + ttl)

        with self._lock:
            self._prune_locked(now)
            while self._entries and (
                len(self._entries) >= self.max_items
                or self._total_bytes + len(data) > self.max_total_bytes
            ):
                _, oldest = self._entries.popitem(last=False)
                self._total_bytes -= len(oldest.data)
            self._entries[token] = entry
            self._total_bytes += len(data)
        return token

    def pop(self, token: str) -> tuple[bytes, str] | None:
        """Atomically retrieves and deletes an unexpired entry (single-use)."""
        if not token:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
            if entry is None:
                return None
            self._total_bytes -= len(entry.data)
            return entry.data, entry.mime_type

    def clear(self) -> None:
        """Drops all stored entries."""
        with self._lock:
            self._entries.clear()
            self._total_bytes = 0
