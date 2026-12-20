"""Structured JSONL audit logger for mcp-term command execution."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import threading
from typing import Any, NotRequired, Sequence, TypedDict

from mcp_term.config import get_data_dir

_AUDIT_LOCK = threading.Lock()
_ENSURED_AUDIT_DIRS: set[str] = set()
_ENSURED_AUDIT_FILES: set[str] = set()
_MAX_ENSURED_CACHE = 256
_TAIL_CHUNK_BYTES = 65536
_CANONICAL_UTC_ISO_RE = re.compile(
    r"^(?!0000)\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T"
    r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{6})?\+00:00$"
)


def get_audit_path() -> Path:
    override = os.environ.get("MCP_TERM_AUDIT_PATH")
    if override:
        return Path(override).expanduser().resolve()
    return get_data_dir() / "audit.jsonl"


def _build_audit_record(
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
    tool: str | None = None,
    total_bytes: int | None = None,
    truncated: bool = False,
    spillover_id: str | None = None,
    running: bool = False,
) -> dict[str, Any]:
    # Cap audit output string to 16 KB max to prevent log bloating
    audit_output = output
    if len(audit_output) > 16384:
        audit_output = (
            audit_output[:8192]
            + f"\n[... audit truncated {len(audit_output) - 16384} chars ...]\n"
            + audit_output[-8192:]
        )

    return {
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


def _append_audit_records(
    records: Sequence[dict[str, Any]],
    *,
    audit_file: Path | None = None,
) -> None:
    if not records:
        return
    path = audit_file or get_audit_path()
    parent = path.parent
    parent_key = os.path.abspath(parent)
    file_key = os.path.abspath(path)
    payload = "".join(
        json.dumps(record, ensure_ascii=False) + "\n" for record in records
    ).encode("utf-8")

    with _AUDIT_LOCK:
        if parent_key not in _ENSURED_AUDIT_DIRS:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
            if len(_ENSURED_AUDIT_DIRS) >= _MAX_ENSURED_CACHE:
                _ENSURED_AUDIT_DIRS.clear()
            _ENSURED_AUDIT_DIRS.add(parent_key)
        recreated = False
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        except FileNotFoundError:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            recreated = True
        try:
            if recreated or file_key not in _ENSURED_AUDIT_FILES:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                if len(_ENSURED_AUDIT_FILES) >= _MAX_ENSURED_CACHE:
                    _ENSURED_AUDIT_FILES.clear()
                _ENSURED_AUDIT_FILES.add(file_key)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)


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
    record = _build_audit_record(
        command=command,
        mode=mode,
        allowed=allowed,
        session_id=session_id,
        workspace_id=workspace_id,
        duration_ms=duration_ms,
        output=output,
        exit_code=exit_code,
        cwd=cwd,
        timed_out=timed_out,
        session_reset=session_reset,
        error=error,
        user=user,
        tool=tool,
        total_bytes=total_bytes,
        truncated=truncated,
        spillover_id=spillover_id,
        running=running,
    )
    _append_audit_records([record], audit_file=audit_file)
    return record


class AuditRecordInput(TypedDict):
    command: str
    mode: str
    allowed: bool
    session_id: NotRequired[str]
    workspace_id: NotRequired[str | None]
    duration_ms: NotRequired[float | None]
    output: NotRequired[str]
    exit_code: NotRequired[int | None]
    cwd: NotRequired[str]
    timed_out: NotRequired[bool]
    session_reset: NotRequired[bool]
    error: NotRequired[str | None]
    user: NotRequired[str | None]
    tool: NotRequired[str | None]
    total_bytes: NotRequired[int | None]
    truncated: NotRequired[bool]
    spillover_id: NotRequired[str | None]
    running: NotRequired[bool]


def log_audit_batch(
    records: Sequence[AuditRecordInput],
    *,
    audit_file: Path | None = None,
) -> list[dict[str, Any]]:
    """Appends multiple structured JSONL audit records under a single lock and fsync."""
    if not records:
        return []
    built = [_build_audit_record(**entry) for entry in records]
    _append_audit_records(built, audit_file=audit_file)
    return built


def _read_tail_lines_bytes(path: Path, tail: int) -> list[bytes]:
    """Reads the last `tail` non-empty lines by seeking backward from EOF in 64 KB chunks."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        if pos == 0:
            return []
        collected_rev: list[bytes] = []
        carry = b""
        while pos > 0:
            read_size = min(_TAIL_CHUNK_BYTES, pos)
            pos -= read_size
            f.seek(pos)
            chunk = f.read(read_size)
            buf = chunk + carry if carry else chunk
            lines = buf.split(b"\n")
            if pos > 0:
                carry = lines[0]
                complete = lines[1:]
            else:
                carry = b""
                complete = lines
            for ln in reversed(complete):
                if ln.strip():
                    collected_rev.append(ln)
                    if len(collected_rev) >= tail:
                        collected_rev.reverse()
                        return collected_rev
        collected_rev.reverse()
        return collected_rev[-tail:]


def read_audit_records(
    tail: int | None = 20, audit_file: Path | None = None
) -> list[dict[str, Any]]:
    """Reads the last N records (or all records when tail is None) from the audit log."""
    path = audit_file or get_audit_path()
    if tail is not None and tail <= 0:
        return []

    records: list[dict[str, Any]] = []
    loads = json.loads
    with _AUDIT_LOCK:
        try:
            if tail is not None:
                selected_bytes = _read_tail_lines_bytes(path, tail)
            else:
                selected_bytes = None
                with open(path, "rb") as f:
                    for raw_line in f:
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        try:
                            records.append(loads(stripped))
                        except (json.JSONDecodeError, UnicodeDecodeError):
                            continue
                return records
        except OSError:
            return []

    for raw_line in selected_bytes:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            records.append(loads(stripped))
        except (json.JSONDecodeError, UnicodeDecodeError):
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


def _parse_audit_timestamp(raw: Any) -> datetime | None:
    """Parses an ISO-8601 audit timestamp into a UTC-aware datetime, or None."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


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


def summarize_audit_records(
    records: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Aggregates tool/command counts, time-windowed rates, per-workspace counts, errors, and latencies."""
    current_now = (
        now.replace(tzinfo=timezone.utc)
        if now is not None and now.tzinfo is None
        else now.astimezone(timezone.utc)
        if now is not None
        else datetime.now(timezone.utc)
    )
    now_epoch = current_now.timestamp()
    cutoff_dt = current_now - timedelta(seconds=3605)
    cutoff_epoch = cutoff_dt.timestamp()
    cutoff_prefix = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S")
    fromisoformat = datetime.fromisoformat
    utc = timezone.utc
    canonical_utc_match = _CANONICAL_UTC_ISO_RE.match

    tool_counts: dict[str, int] = {}
    command_counts: dict[str, int] = {}
    workspace_stats: dict[str, dict[str, Any]] = {}
    total_commands = 0
    commands_last_hour = 0
    commands_last_5m = 0
    commands_last_minute = 0
    commands_per_minute_buckets = [0] * 60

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

        raw_cmd = r.get("command")
        if isinstance(raw_cmd, str):
            cmd = raw_cmd.strip()
        elif raw_cmd is not None:
            cmd = str(raw_cmd).strip()
        else:
            cmd = ""
        if cmd:
            command_counts[cmd] = command_counts.get(cmd, 0) + 1

        if tool_name == "exec_command":
            total_commands += 1
            raw_ws_id = r.get("workspace_id")
            ws_key = (
                raw_ws_id.strip()
                if isinstance(raw_ws_id, str) and raw_ws_id.strip()
                else "(unassigned)"
            )
            ws_entry = workspace_stats.get(ws_key)
            if ws_entry is None:
                ws_entry = {
                    "workspace_id": ws_key,
                    "total_commands": 0,
                    "allowed_commands": 0,
                    "blocked_commands": 0,
                    "commands_last_hour": 0,
                    "commands_last_minute": 0,
                    "last_cwd": "",
                    "last_command_at": None,
                    "_last_ts": None,
                    "_last_epoch": None,
                    "_last_utc_raw": None,
                    "_last_utc_norm": None,
                }
                workspace_stats[ws_key] = ws_entry

            ws_entry["total_commands"] += 1
            allowed_val = r.get("allowed")
            if allowed_val is True:
                ws_entry["allowed_commands"] += 1
            elif allowed_val is False:
                ws_entry["blocked_commands"] += 1

            raw_cwd = r.get("cwd")
            cwd_val = raw_cwd.strip() if isinstance(raw_cwd, str) else (str(raw_cwd).strip() if raw_cwd else "")
            raw_ts = r.get("timestamp")
            ts_epoch: float | None = None
            ts_dt: datetime | None = None
            fast_old_utc = False
            if isinstance(raw_ts, str) and raw_ts:
                # Fast path for standard UTC ISO timestamps older than the 1-hour window
                if (
                    len(raw_ts) in (25, 32)
                    and raw_ts.endswith("+00:00")
                    and raw_ts[10] == "T"
                    and raw_ts[:19] < cutoff_prefix
                    and canonical_utc_match(raw_ts) is not None
                ):
                    # Verify calendar validity for days 29-31 (e.g. reject Feb 30 / Apr 31)
                    valid_cal = True
                    if raw_ts[8:10] > "28":
                        try:
                            fromisoformat(raw_ts)
                        except ValueError:
                            valid_cal = False
                    if valid_cal:
                        fast_old_utc = True
                        norm_ts = raw_ts if len(raw_ts) == 32 else f"{raw_ts[:19]}.000000+00:00"
                        prev_epoch = ws_entry["_last_epoch"]
                        if prev_epoch is None:
                            prev_norm = ws_entry["_last_utc_norm"]
                            if prev_norm is None or norm_ts >= prev_norm:
                                ws_entry["_last_utc_raw"] = raw_ts
                                ws_entry["_last_utc_norm"] = norm_ts
                                if cwd_val:
                                    ws_entry["last_cwd"] = cwd_val
                        elif prev_epoch < cutoff_epoch:
                            # Prior timestamp was also old (from slow path, e.g. 'Z' or non-UTC offset);
                            # parse this record to compare exact instants cleanly.
                            fast_old_utc = False
                            try:
                                dt = fromisoformat(raw_ts)
                                ts_dt = dt
                                ts_epoch = dt.timestamp()
                            except ValueError:
                                pass
                else:
                    try:
                        dt = fromisoformat(raw_ts.strip())
                        tz = dt.tzinfo
                        if tz is None:
                            dt = dt.replace(tzinfo=utc)
                        elif tz is not utc:
                            dt = dt.astimezone(utc)
                        ts_dt = dt
                        ts_epoch = dt.timestamp()
                    except ValueError:
                        pass
            if fast_old_utc:
                pass
            elif ts_epoch is not None:
                prev_epoch = ws_entry["_last_epoch"]
                if prev_epoch is None and ws_entry["_last_utc_raw"] is not None:
                    prev_dt = _parse_audit_timestamp(ws_entry["_last_utc_raw"])
                    if prev_dt is not None:
                        prev_epoch = prev_dt.timestamp()
                        ws_entry["_last_epoch"] = prev_epoch
                        ws_entry["_last_ts"] = prev_dt
                        ws_entry["_last_utc_raw"] = None
                        ws_entry["_last_utc_norm"] = None
                if prev_epoch is None or ts_epoch >= prev_epoch:
                    ws_entry["_last_epoch"] = ts_epoch
                    ws_entry["_last_ts"] = ts_dt
                    ws_entry["_last_utc_raw"] = None
                    ws_entry["_last_utc_norm"] = None
                    if cwd_val:
                        ws_entry["last_cwd"] = cwd_val
                age_sec = now_epoch - ts_epoch
                # Allow minor clock skew (-5s) while counting commands in the past 60 minutes.
                if -5.0 <= age_sec <= 3600.0:
                    commands_last_hour += 1
                    ws_entry["commands_last_hour"] += 1
                    if age_sec <= 300.0:
                        commands_last_5m += 1
                    if age_sec <= 60.0:
                        commands_last_minute += 1
                        ws_entry["commands_last_minute"] += 1
                    clamped_age = max(0.0, min(3599.999, age_sec))
                    bucket_idx = 59 - int(clamped_age // 60)
                    commands_per_minute_buckets[bucket_idx] += 1
            elif cwd_val and not ws_entry["last_cwd"]:
                ws_entry["last_cwd"] = cwd_val

        allowed_v = r.get("allowed")
        if allowed_v is True:
            allowed_count += 1
        elif allowed_v is False:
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

        has_spillover = bool(r.get("spillover_id")) and tool_name != "read_file"
        if r.get("truncated") or has_spillover:
            truncation_count += 1
        else:
            raw_out = r.get("output")
            if raw_out and "[... truncated" in (raw_out if isinstance(raw_out, str) else str(raw_out)):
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
    sorted_ws_stats = sorted(
        workspace_stats.values(),
        key=lambda item: (-item["commands_last_hour"], -item["total_commands"], item["workspace_id"]),
    )
    workspace_command_stats = []
    for item in sorted_ws_stats:
        last_ts = item["_last_ts"]
        if last_ts is None and item["_last_utc_raw"] is not None:
            last_ts = _parse_audit_timestamp(item["_last_utc_raw"])
        workspace_command_stats.append(
            {
                "workspace_id": item["workspace_id"],
                "total_commands": item["total_commands"],
                "allowed_commands": item["allowed_commands"],
                "blocked_commands": item["blocked_commands"],
                "commands_last_hour": item["commands_last_hour"],
                "commands_last_minute": item["commands_last_minute"],
                "commands_per_minute": round(item["commands_last_hour"] / 60.0, 2),
                "last_cwd": item["last_cwd"],
                "last_command_at": last_ts.isoformat() if last_ts is not None else None,
            }
        )
    workspace_command_counts = {
        item["workspace_id"]: item["total_commands"]
        for item in sorted(
            workspace_stats.values(),
            key=lambda entry: (-entry["total_commands"], entry["workspace_id"]),
        )
    }

    return {
        "total_records": len(records),
        "total_commands": total_commands,
        "commands_last_hour": commands_last_hour,
        "commands_last_5m": commands_last_5m,
        "commands_last_minute": commands_last_minute,
        "commands_per_minute": round(commands_last_hour / 60.0, 2),
        "commands_per_minute_5m": round(commands_last_5m / 5.0, 2),
        "commands_per_minute_1h": round(commands_last_hour / 60.0, 2),
        "commands_per_minute_buckets": commands_per_minute_buckets,
        "workspace_command_counts": workspace_command_counts,
        "workspace_command_stats": workspace_command_stats,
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
