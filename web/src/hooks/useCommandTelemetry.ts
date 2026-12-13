import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { AuditRecord, OverviewSnapshot } from "../types";
import {
  type CommandTelemetry,
  hasBackendCommandTelemetry,
  resolveCommandTelemetry,
} from "../utils/telemetry";

export function useCommandTelemetry(snapshot: OverviewSnapshot | null): CommandTelemetry | null {
  const [fallbackRecords, setFallbackRecords] = useState<AuditRecord[] | null>(null);
  const [tick, setTick] = useState(0);

  const hasBackend = snapshot ? hasBackendCommandTelemetry(snapshot.audit_summary) : true;
  const totalRecords = snapshot?.audit_summary.total_records ?? 0;

  useEffect(() => {
    if (!snapshot || hasBackend) {
      return;
    }

    let cancelled = false;
    const controller = new AbortController();

    async function loadFallback() {
      try {
        const res = await api.getAudit({ tail: 1000 }, controller.signal);
        if (!cancelled) {
          setFallbackRecords(res.records);
        }
      } catch (err) {
        if ((err as Error).name !== "AbortError" && !cancelled) {
          // Keep last known fallback records or recent_audit on transient errors.
          setFallbackRecords((prev) => prev ?? snapshot?.recent_audit ?? []);
        }
      }
    }

    loadFallback();
    const intervalId = window.setInterval(() => {
      setTick((t) => t + 1);
    }, 15000);

    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(intervalId);
    };
  }, [hasBackend, totalRecords, snapshot !== null]);

  return useMemo(() => {
    if (!snapshot) return null;
    if (hasBackend) {
      return resolveCommandTelemetry(snapshot.audit_summary);
    }
    return resolveCommandTelemetry(
      snapshot.audit_summary,
      fallbackRecords ?? snapshot.recent_audit,
      Date.now(),
    );
  }, [snapshot, hasBackend, fallbackRecords, tick]);
}
