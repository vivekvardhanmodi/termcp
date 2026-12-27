import type { AuditRecord } from "../types.ts";

function csvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  // Prevent spreadsheet formula execution when exporting untrusted command strings.
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function auditRecordsToCsv(records: AuditRecord[]): string {
  const headers = [
    "timestamp",
    "workspace_id",
    "session_id",
    "tool",
    "mode",
    "allowed",
    "exit_code",
    "timed_out",
    "duration_ms",
    "cwd",
    "command",
    "error",
    "total_bytes",
    "truncated",
    "user",
  ];
  const lines = [headers.join(",")];
  for (const r of records) {
    lines.push(
      [
        r.timestamp,
        r.workspace_id,
        r.session_id,
        r.tool || "exec_command",
        r.mode,
        r.allowed,
        r.exit_code,
        Boolean(r.timed_out),
        r.duration_ms,
        r.cwd,
        r.command,
        r.error,
        r.total_bytes,
        Boolean(r.truncated),
        r.user,
      ]
        .map(csvCell)
        .join(","),
    );
  }
  return lines.join("\r\n");
}

export function auditRecordsToJsonl(records: AuditRecord[]): string {
  return records.map((r) => JSON.stringify(r)).join("\n");
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
