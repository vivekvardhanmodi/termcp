"""Structured JSONL audit logger for mcp-term command execution."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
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
    session_id: str = "sess_unknown",
    workspace_id: str | None = None,
    duration_ms: float | None = None,
    output: str = "",
    exit_code: int | None = None,
    cwd: str = "",
    timed_out: bool = False,
    session_reset: bool = False,
    error: str | None = None,
    user: str | None = None,
    audit_file: Path | None = None,
    tool: str | None = None,
    total_bytes: int | None = None,
    truncated: bool = False,
    spillover_id: str | None = None,
    running: bool = False,
) -> dict[str, Any]:
    """Appends a structured JSONL audit record to audit.jsonl with 0600 permissions."""
    path = audit_file or get_audit_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    # Cap audit output string to 16 KB max to prevent log bloating
    audit_output = output
    if len(audit_output) > 16384:
        audit_output = audit_output[:8192] + f"\n[... audit truncated {len(audit_output) - 16384} chars ...]\n" + audit_output[-8192:]

    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "workspace_id": workspace_id,
        "session_id": session_id,
        "tool": tool,
        "command": command,
        "mode": mode,
        "allowed": allowed,
        "exit_code": exit_code,
        "cwd": cwd,
        "duration_ms": duration_ms,
        "output": audit_output,
        "total_bytes": total_bytes,
        "truncated": truncated,
        "spillover_id": spillover_id,
        "running": running,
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
    tail: int | None = 20, audit_file: Path | None = None
) -> list[dict[str, Any]]:
    """Reads the last N records (or all records when tail is None) from the audit log."""
    path = audit_file or get_audit_path()
    if not path.exists():
        return []

    records: list[dict[str, Any]] = []
    with _AUDIT_LOCK:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []

    if tail is None:
        selected_lines = lines
    elif tail <= 0:
        selected_lines = []
    else:
        selected_lines = lines[-tail:]

    for line in selected_lines:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def _infer_tool_name(record: dict[str, Any]) -> str:
    """Returns explicit tool name or infers it from legacy command markers."""
    explicit = record.get("tool")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()

    cmd = str(record.get("command") or "").strip()
    if not cmd:
        return "unknown"
    if cmd.startswith("<") and (">" in cmd):
        tag = cmd[1 : cmd.index(">")]
        tool_name = tag.split(":", 1)[0].strip()
        if tool_name == "reset":
            return "exec_command"
        if tool_name:
            return tool_name
    return "exec_command"


def _percentile(sorted_vals: list[float], pct: float) -> float | None:
    """Computes linear-interpolated percentile over an already-sorted list."""
    n = len(sorted_vals)
    if n == 0:
        return None
    pos = (pct / 100.0) * (n - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return round(sorted_vals[lo], 2)
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)
    return round(val, 2)


def summarize_audit_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregates tool/command counts, errors, drops/resets, truncations, yields, and latency percentiles."""
    tool_counts: dict[str, int] = {}
    command_counts: dict[str, int] = {}
    allowed_count = 0
    blocked_count = 0
    error_count = 0
    nonzero_exit_count = 0
    timed_out_count = 0
    session_reset_count = 0
    truncation_count = 0
    yield_count = 0
    durations: list[float] = []

    for r in records:
        tool_name = _infer_tool_name(r)
        tool_counts[tool_name] = tool_counts.get(tool_name, 0) + 1

        cmd = str(r.get("command") or "").strip()
        if cmd:
            command_counts[cmd] = command_counts.get(cmd, 0) + 1

        if r.get("allowed") is True:
            allowed_count += 1
        elif r.get("allowed") is False:
            blocked_count += 1

        if r.get("error"):
            error_count += 1
        exit_code = r.get("exit_code")
        if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0:
            nonzero_exit_count += 1
        if r.get("timed_out"):
            timed_out_count += 1
        if r.get("session_reset"):
            session_reset_count += 1

        output_str = str(r.get("output") or "")
        has_spillover = bool(r.get("spillover_id")) and tool_name != "read_file"
        if r.get("truncated") or has_spillover or "[... truncated" in output_str:
            truncation_count += 1
        if r.get("running"):
            yield_count += 1

        dur = r.get("duration_ms")
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur >= 0:
            durations.append(float(dur))

    durations.sort()
    sorted_tools = dict(
        sorted(tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    sorted_commands = dict(
        sorted(command_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    )

    return {
        "total_records": len(records),
        "allowed": allowed_count,
        "blocked": blocked_count,
        "errors": error_count,
        "nonzero_exits": nonzero_exit_count,
        "timed_out": timed_out_count,
        "drops_resets": session_reset_count,
        "truncations": truncation_count,
        "yields": yield_count,
        "p50_duration_ms": _percentile(durations, 50.0),
        "p95_duration_ms": _percentile(durations, 95.0),
        "tool_counts": sorted_tools,
        "command_counts": sorted_commands,
    }
