import type {
  AuditRecord,
  AuditSummary,
  SecurityMode,
  WorkspaceCommandStat,
  WorkspaceInfo,
} from "../types.ts";

export interface CommandTelemetry {
  total_commands: number;
  commands_last_hour: number;
  commands_last_5m: number;
  commands_last_minute: number;
  commands_per_minute: number;
  commands_per_minute_5m: number;
  commands_per_minute_1h: number;
  commands_per_minute_buckets: number[];
  workspace_command_stats: WorkspaceCommandStat[];
  fromFallback: boolean;
}

export interface MergedWorkspaceCommandRow {
  workspace_id: string;
  is_active: boolean;
  effective_mode: SecurityMode | null;
  key: string | null;
  directory: string;
  total_commands: number;
  allowed_commands: number;
  blocked_commands: number;
  commands_last_hour: number;
  commands_last_minute: number;
  commands_per_minute: number;
  last_command_at: string | null;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function inferAuditToolName(record: Pick<AuditRecord, "tool" | "command">): string {
  const explicit = typeof record.tool === "string" ? record.tool.trim() : "";
  if (explicit) return explicit;

  const cmd = String(record.command ?? "").trim();
  if (!cmd) return "unknown";
  if (cmd.startsWith("<") && cmd.includes(">")) {
    const tag = cmd.slice(1, cmd.indexOf(">"));
    const colonIdx = tag.indexOf(":");
    const toolName = (colonIdx >= 0 ? tag.slice(0, colonIdx) : tag).trim();
    if (toolName === "reset") return "exec_command";
    if (toolName) return toolName;
  }
  return "exec_command";
}

export function parseAuditTimestampMs(raw: string | null | undefined): number | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // Normalize bare/space-separated UTC timestamps to ISO-8601 UTC.
  let normalized = trimmed.includes(" ") && !trimmed.includes("T")
    ? trimmed.replace(" ", "T")
    : trimmed;
  if (!/[zZ]$|[+-]\d{2}:?\d{2}$/.test(normalized)) {
    normalized += "Z";
  }

  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

export function hasBackendCommandTelemetry(summary: AuditSummary): boolean {
  return (
    typeof summary.commands_last_hour === "number" &&
    Array.isArray(summary.workspace_command_stats)
  );
}

export function computeCommandTelemetryFromRecords(
  records: AuditRecord[],
  nowMs: number = Date.now(),
): CommandTelemetry {
  const buckets = new Array<number>(60).fill(0);
  const byWorkspace = new Map<string, WorkspaceCommandStat & { _lastMs: number | null }>();
  let totalCommands = 0;
  let commandsLastHour = 0;
  let commandsLast5m = 0;
  let commandsLastMinute = 0;

  for (const r of records) {
    if (inferAuditToolName(r) !== "exec_command") continue;
    totalCommands += 1;

    const wsKey =
      typeof r.workspace_id === "string" && r.workspace_id.trim()
        ? r.workspace_id.trim()
        : "(unassigned)";

    let entry = byWorkspace.get(wsKey);
    if (!entry) {
      entry = {
        workspace_id: wsKey,
        total_commands: 0,
        allowed_commands: 0,
        blocked_commands: 0,
        commands_last_hour: 0,
        commands_last_minute: 0,
        commands_per_minute: 0,
        last_cwd: "",
        last_command_at: null,
        _lastMs: null,
      };
      byWorkspace.set(wsKey, entry);
    }

    entry.total_commands += 1;
    if (r.allowed === true) entry.allowed_commands += 1;
    else if (r.allowed === false) entry.blocked_commands += 1;

    const cwdVal = typeof r.cwd === "string" ? r.cwd.trim() : "";
    const tsMs = parseAuditTimestampMs(r.timestamp);
    if (tsMs !== null) {
      if (entry._lastMs === null || tsMs >= entry._lastMs) {
        entry._lastMs = tsMs;
        entry.last_command_at = new Date(tsMs).toISOString();
        if (cwdVal) entry.last_cwd = cwdVal;
      }

      const ageSec = (nowMs - tsMs) / 1000;
      if (ageSec >= -5 && ageSec <= 3600) {
        commandsLastHour += 1;
        entry.commands_last_hour += 1;
        if (ageSec <= 300) commandsLast5m += 1;
        if (ageSec <= 60) {
          commandsLastMinute += 1;
          entry.commands_last_minute += 1;
        }
        const clamped = Math.max(0, Math.min(3599.999, ageSec));
        const bucketIdx = 59 - Math.floor(clamped / 60);
        buckets[bucketIdx] += 1;
      }
    } else if (cwdVal && !entry.last_cwd) {
      entry.last_cwd = cwdVal;
    }
  }

  const stats: WorkspaceCommandStat[] = Array.from(byWorkspace.values())
    .map(({ _lastMs: _ignored, ...rest }) => ({
      ...rest,
      commands_per_minute: round2(rest.commands_last_hour / 60),
    }))
    .sort((a, b) => {
      if (b.commands_last_hour !== a.commands_last_hour) {
        return b.commands_last_hour - a.commands_last_hour;
      }
      if (b.total_commands !== a.total_commands) {
        return b.total_commands - a.total_commands;
      }
      return a.workspace_id.localeCompare(b.workspace_id);
    });

  const cpm1h = round2(commandsLastHour / 60);
  return {
    total_commands: totalCommands,
    commands_last_hour: commandsLastHour,
    commands_last_5m: commandsLast5m,
    commands_last_minute: commandsLastMinute,
    commands_per_minute: cpm1h,
    commands_per_minute_5m: round2(commandsLast5m / 5),
    commands_per_minute_1h: cpm1h,
    commands_per_minute_buckets: buckets,
    workspace_command_stats: stats,
    fromFallback: true,
  };
}

export function resolveCommandTelemetry(
  summary: AuditSummary,
  fallbackRecords: AuditRecord[] | null = null,
  nowMs: number = Date.now(),
): CommandTelemetry {
  if (hasBackendCommandTelemetry(summary)) {
    const lastHour = summary.commands_last_hour ?? 0;
    const last5m = summary.commands_last_5m ?? 0;
    const lastMin = summary.commands_last_minute ?? 0;
    const cpm1h = summary.commands_per_minute_1h ?? summary.commands_per_minute ?? round2(lastHour / 60);
    const buckets =
      summary.commands_per_minute_buckets && summary.commands_per_minute_buckets.length === 60
        ? summary.commands_per_minute_buckets
        : new Array<number>(60).fill(0);

    return {
      total_commands: summary.total_commands ?? summary.tool_counts.exec_command ?? 0,
      commands_last_hour: lastHour,
      commands_last_5m: last5m,
      commands_last_minute: lastMin,
      commands_per_minute: cpm1h,
      commands_per_minute_5m: summary.commands_per_minute_5m ?? round2(last5m / 5),
      commands_per_minute_1h: cpm1h,
      commands_per_minute_buckets: buckets,
      workspace_command_stats: summary.workspace_command_stats ?? [],
      fromFallback: false,
    };
  }

  return computeCommandTelemetryFromRecords(fallbackRecords ?? [], nowMs);
}

export function mergeWorkspaceCommandRows(
  activeWorkspaces: WorkspaceInfo[],
  stats: WorkspaceCommandStat[],
): MergedWorkspaceCommandRow[] {
  const activeMap = new Map<string, WorkspaceInfo>();
  for (const ws of activeWorkspaces) {
    activeMap.set(ws.workspace_id, ws);
  }

  const statMap = new Map<string, WorkspaceCommandStat>();
  for (const st of stats) {
    statMap.set(st.workspace_id, st);
  }

  const seen = new Set<string>();
  const rows: MergedWorkspaceCommandRow[] = [];

  for (const ws of activeWorkspaces) {
    seen.add(ws.workspace_id);
    const st = statMap.get(ws.workspace_id);
    rows.push({
      workspace_id: ws.workspace_id,
      is_active: true,
      effective_mode: ws.effective_mode,
      key: ws.key,
      directory: ws.host_root_path || ws.root_path || ws.cwd || st?.last_cwd || "",
      total_commands: st?.total_commands ?? 0,
      allowed_commands: st?.allowed_commands ?? 0,
      blocked_commands: st?.blocked_commands ?? 0,
      commands_last_hour: st?.commands_last_hour ?? 0,
      commands_last_minute: st?.commands_last_minute ?? 0,
      commands_per_minute: st?.commands_per_minute ?? 0,
      last_command_at: st?.last_command_at ?? null,
    });
  }

  for (const st of stats) {
    if (seen.has(st.workspace_id)) continue;
    rows.push({
      workspace_id: st.workspace_id,
      is_active: false,
      effective_mode: null,
      key: null,
      directory: st.last_cwd || "",
      total_commands: st.total_commands,
      allowed_commands: st.allowed_commands,
      blocked_commands: st.blocked_commands,
      commands_last_hour: st.commands_last_hour,
      commands_last_minute: st.commands_last_minute,
      commands_per_minute: st.commands_per_minute,
      last_command_at: st.last_command_at,
    });
  }

  rows.sort((a, b) => {
    if (a.is_active !== b.is_active) return a.is_active ? -1 : 1;
    if (b.commands_last_hour !== a.commands_last_hour) {
      return b.commands_last_hour - a.commands_last_hour;
    }
    if (b.total_commands !== a.total_commands) {
      return b.total_commands - a.total_commands;
    }
    return a.workspace_id.localeCompare(b.workspace_id);
  });

  return rows;
}
