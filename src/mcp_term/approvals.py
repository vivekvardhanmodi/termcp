"""Interactive Allowlist approval queue shared between MCP tools and ControlSocketServer."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import inspect
import os
import shutil
import time
from typing import Any, Awaitable, Callable, Literal
import uuid

ApprovalDecision = Literal["deny", "allow_once", "allow_workspace", "always_allow"]
ApprovalNotifier = Callable[["PendingApproval"], Awaitable[None] | None]


@dataclass
class PendingApproval:
    """Represents a single in-flight Mode 1 allowlist command awaiting user decision."""

    approval_id: str
    workspace_id: str
    cwd: str
    command: str
    reason: str
    missing_commands: tuple[str, ...]
    created_at: float
    expires_at: float
    user: str | None
    future: asyncio.Future[ApprovalDecision]
    _loop: asyncio.AbstractEventLoop = field(repr=False)

    def to_public_dict(self, *, now: float | None = None) -> dict[str, Any]:
        current = time.time() if now is None else now
        remaining = max(0.0, self.expires_at - current)
        return {
            "approval_id": self.approval_id,
            "workspace_id": self.workspace_id,
            "cwd": self.cwd,
            "command": self.command,
            "reason": self.reason,
            "missing_commands": list(self.missing_commands),
            "can_always_allow": len(self.missing_commands) > 0,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "remaining_seconds": round(remaining, 1),
            "user": self.user,
        }


async def send_desktop_notification(item: PendingApproval) -> None:
    """Best-effort Linux desktop notification via notify-send when an approval is queued."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    if not (
        os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        or os.environ.get("WAYLAND_DISPLAY")
        or os.environ.get("DISPLAY")
    ):
        return
    notify_bin = shutil.which("notify-send")
    if not notify_bin:
        return
    cmd_preview = item.command.strip().replace("\n", " ")
    if len(cmd_preview) > 120:
        cmd_preview = cmd_preview[:117] + "..."
    timeout_ms = max(5000, min(int((item.expires_at - item.created_at) * 1000), 15000))
    title = "mcp-term: Allowlist Approval Required"
    body = f"[{item.workspace_id}] {cmd_preview}\nOpen Control Plane UI to approve or deny."
    try:
        proc = await asyncio.create_subprocess_exec(
            notify_bin,
            "-a",
            "mcp-term",
            "-u",
            "critical",
            "-t",
            str(timeout_ms),
            "--",
            title,
            body,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except TimeoutError:
            proc.kill()
            await proc.wait()
    except Exception:
        pass


class ApprovalManager:
    """Tracks Control Plane UI liveness and coordinates interactive allowlist approvals."""

    def __init__(
        self,
        *,
        ui_active_ttl_seconds: float = 6.0,
        notifier: ApprovalNotifier | None = send_desktop_notification,
    ) -> None:
        self._ui_active_ttl_seconds = max(1.0, float(ui_active_ttl_seconds))
        self._last_ui_seen: float | None = None
        self._pending: dict[str, PendingApproval] = {}
        self._notifier = notifier
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    def mark_ui_active(self) -> None:
        """Records that a live Control Plane UI client is polling/connected."""
        self._last_ui_seen = time.monotonic()

    def is_ui_active(self) -> bool:
        """Returns True if a Control Plane UI client was seen within the liveness TTL."""
        if self._last_ui_seen is None:
            return False
        return (time.monotonic() - self._last_ui_seen) <= self._ui_active_ttl_seconds

    def _prune_expired(self, *, now: float | None = None) -> None:
        current = time.time() if now is None else now
        expired_ids = [
            aid
            for aid, item in self._pending.items()
            if item.future.done() or item.expires_at <= current
        ]
        for aid in expired_ids:
            self._pending.pop(aid, None)

    def list_pending(self) -> list[dict[str, Any]]:
        """Returns all active pending approval requests ordered oldest-first."""
        now = time.time()
        self._prune_expired(now=now)
        items = sorted(self._pending.values(), key=lambda x: x.created_at)
        return [item.to_public_dict(now=now) for item in items]

    def get_pending(self, approval_id: str) -> PendingApproval | None:
        """Looks up a live pending approval by ID."""
        self._prune_expired()
        return self._pending.get(approval_id)

    async def request_approval(
        self,
        *,
        workspace_id: str,
        cwd: str,
        command: str,
        reason: str,
        missing_commands: tuple[str, ...],
        timeout_seconds: float,
        user: str | None = None,
        notify: bool = True,
    ) -> tuple[ApprovalDecision, bool]:
        """Registers a pending approval and awaits a user decision or timeout.

        Returns:
            (decision, timed_out) where timed_out is True if the timeout elapsed before a decision.
        """
        loop = asyncio.get_running_loop()
        future: asyncio.Future[ApprovalDecision] = loop.create_future()
        now = time.time()
        timeout = max(1.0, float(timeout_seconds))
        approval_id = f"apr_{uuid.uuid4().hex[:10]}"
        item = PendingApproval(
            approval_id=approval_id,
            workspace_id=workspace_id,
            cwd=cwd,
            command=command,
            reason=reason,
            missing_commands=tuple(missing_commands),
            created_at=now,
            expires_at=now + timeout,
            user=user,
            future=future,
            _loop=loop,
        )
        self._pending[approval_id] = item
        if notify and self._notifier is not None:
            async def _run_notify() -> None:
                try:
                    res = self._notifier(item)
                    if inspect.isawaitable(res):
                        await res
                except Exception:
                    pass

            task = loop.create_task(_run_notify())
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        try:
            decision = await asyncio.wait_for(future, timeout=timeout)
            return decision, False
        except asyncio.TimeoutError:
            return "deny", True
        finally:
            self._pending.pop(approval_id, None)

    def claim(self, approval_id: str, decision: ApprovalDecision) -> PendingApproval | None:
        """Atomically validates and removes a live pending approval prior to resolution.

        Call ``complete(item, decision)`` after any side effects (such as saving config.toml).
        """
        self._prune_expired()
        item = self._pending.get(approval_id)
        if item is None:
            return None
        if decision in ("allow_workspace", "always_allow") and not item.missing_commands:
            raise ValueError(
                "Allow for Workspace and Always Allow are only available when the command is blocked solely by unlisted command names."
            )
        if item.future.done():
            self._pending.pop(approval_id, None)
            return None
        self._pending.pop(approval_id, None)
        return item

    def complete(self, item: PendingApproval, decision: ApprovalDecision) -> None:
        """Completes a previously claimed PendingApproval future."""
        if not item.future.done():
            item.future.set_result(decision)

    def resolve(self, approval_id: str, decision: ApprovalDecision) -> PendingApproval | None:
        """Resolves a pending approval request with the user's decision."""
        item = self.claim(approval_id, decision)
        if item is not None:
            self.complete(item, decision)
        return item

    def cancel_all(self) -> int:
        """Denies and clears all pending approvals (used during server shutdown)."""
        items = list(self._pending.values())
        self._pending.clear()
        count = 0
        for item in items:
            if not item.future.done():
                item.future.set_result("deny")
                count += 1
        return count
