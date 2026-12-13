import type { AuditRecord } from "../types";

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
