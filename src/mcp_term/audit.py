"""Structured JSONL audit logger for mcp-term command execution."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any

from mcp_term.config import get_data_dir

_AUDIT_LOCK = threading.Lock()


def get_audit_path() -> Path:
    override = os.environ.get("MCP_TERM_AUDIT_PATH")
    if override:
        return Path(override).expanduser().resolve()
    return get_data_dir() / "audit.jsonl"


def log_audit(
    *,
    command: str,
    mode: str,
    allowed: bool,
    exit_code: int | None = None,
    cwd: str = "",
    timed_out: bool = False,
    session_reset: bool = False,
    error: str | None = None,
    user: str | None = None,
    audit_file: Path | None = None,
) -> dict[str, Any]:
    """Appends a structured JSONL audit record to audit.jsonl with 0600 permissions."""
    path = audit_file or get_audit_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "command": command,
        "mode": mode,
        "allowed": allowed,
        "exit_code": exit_code,
        "cwd": cwd,
        "timed_out": timed_out,
        "session_reset": session_reset,
        "error": error,
        "user": user,
    }

    line = json.dumps(record, ensure_ascii=False) + "\n"

    with _AUDIT_LOCK:
        file_existed = path.exists()
        with open(path, "a", encoding="utf-8") as f:
            if not file_existed:
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    return record


def read_audit_records(
    tail: int = 20, audit_file: Path | None = None
) -> list[dict[str, Any]]:
    """Reads the last N records from the audit log."""
    path = audit_file or get_audit_path()
    if not path.exists():
        return []

    records: list[dict[str, Any]] = []
    with _AUDIT_LOCK:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []

    for line in lines[-tail:]:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records
