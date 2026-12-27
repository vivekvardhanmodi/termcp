import type { AuditRecord, AuditSummary } from "../types.ts";

export type AuditStatusTone = "danger" | "warning" | "info" | "success";

export interface AuditStatusDisplay {
  label: string;
  tone: AuditStatusTone;
}

export function getAuditStatus(
  rec: Pick<AuditRecord, "allowed" | "timed_out" | "running" | "exit_code">,
): AuditStatusDisplay {
  if (!rec.allowed) {
    return { label: "BLOCKED", tone: "danger" };
  }
  if (rec.timed_out) {
    return { label: "TIMEOUT", tone: "warning" };
  }
  if (rec.running) {
    return { label: "RUNNING", tone: "info" };
  }
  if (rec.exit_code !== null && rec.exit_code !== 0) {
    return { label: `EXIT ${rec.exit_code}`, tone: "warning" };
  }
  if (rec.exit_code === 0) {
    return { label: "OK (0)", tone: "success" };
  }
  return { label: "ALLOWED", tone: "success" };
}

export function extractCompactTime(formattedDateTime: string): string {
  const match = formattedDateTime.match(/(\d{2}:\d{2}:\d{2})$/);
  return match ? match[1] : formattedDateTime;
}

export interface AuditFilterCriteria {
  mode?: string;
  allowed?: "all" | "true" | "false";
  workspace_id?: string;
  tool?: string;
  q?: string;
}

export function filterAuditRecords(
  records: AuditRecord[],
  criteria: AuditFilterCriteria,
): AuditRecord[] {
  const q = (criteria.q ?? "").trim().toLowerCase();
  const mode = criteria.mode && criteria.mode !== "all" ? criteria.mode : null;
  const tool = criteria.tool && criteria.tool !== "all" ? criteria.tool : null;
  const wsId =
    criteria.workspace_id && criteria.workspace_id !== "all"
      ? criteria.workspace_id
      : null;

  return records.filter((rec) => {
    if (mode && rec.mode !== mode) return false;
    if (tool && (rec.tool || "exec_command") !== tool) return false;
    if (wsId && rec.workspace_id !== wsId) return false;
    if (criteria.allowed === "true" && !rec.allowed) return false;
    if (criteria.allowed === "false" && rec.allowed) return false;
    if (q) {
      const hay = [
        rec.command,
        rec.output,
        rec.error ?? "",
        rec.cwd,
        rec.workspace_id ?? "",
        rec.tool ?? "",
        rec.mode,
      ]
        .join("\n")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function percentile(sorted: number[], p: number): number | null {
  if (sorted.length === 0) return null;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

export function computeAuditSummary(records: AuditRecord[]): AuditSummary {
  let allowed = 0;
  let blocked = 0;
  let errors = 0;
  let nonzero_exits = 0;
  let timed_out = 0;
  let truncations = 0;
  let yields = 0;
  let drops_resets = 0;
  const durations: number[] = [];
  const tool_counts: Record<string, number> = {};
  const command_counts: Record<string, number> = {};

  for (const rec of records) {
    if (rec.allowed) allowed += 1;
    else blocked += 1;
    if (rec.error) errors += 1;
    if (rec.truncated) truncations += 1;
    if (rec.running) yields += 1;
    if (rec.session_reset) drops_resets += 1;
    if (rec.timed_out) timed_out += 1;
    else if (rec.allowed && rec.exit_code !== null && rec.exit_code !== 0) nonzero_exits += 1;
    if (typeof rec.duration_ms === "number" && Number.isFinite(rec.duration_ms)) {
      durations.push(rec.duration_ms);
    }
    const tool = rec.tool || "exec_command";
    tool_counts[tool] = (tool_counts[tool] ?? 0) + 1;
    if (tool === "exec_command" && rec.command.trim()) {
      const bin = rec.command.trim().split(/\s+/)[0];
      command_counts[bin] = (command_counts[bin] ?? 0) + 1;
    }
  }

  durations.sort((a, b) => a - b);

  return {
    total_records: records.length,
    allowed,
    blocked,
    errors,
    nonzero_exits,
    timed_out,
    drops_resets,
    truncations,
    yields,
    p50_duration_ms: percentile(durations, 0.5),
    p95_duration_ms: percentile(durations, 0.95),
    tool_counts,
    command_counts,
  };
}
