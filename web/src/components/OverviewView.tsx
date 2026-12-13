import { useEffect, useId, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Copy,
  OctagonAlert,
  Play,
  Power,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { api } from "../api";
import type { OverviewSnapshot } from "../types";
import { type CommandTelemetry, mergeWorkspaceCommandRows } from "../utils/telemetry";
import { ConfirmDialog } from "./ConfirmDialog";

interface OverviewViewProps {
  snapshot: OverviewSnapshot;
  telemetry: CommandTelemetry | null;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: (refreshTunnel?: boolean) => Promise<boolean>;
  onNavigate: (
    tab: "overview" | "workspaces" | "policy" | "audit" | "setup",
    options?: { auditAllowed?: "all" | "true" | "false" },
  ) => void;
}

export function OverviewView({
  snapshot,
  telemetry,
  onNotify,
  onRefresh,
  onNavigate,
}: OverviewViewProps) {
  const cmdHeadingId = useId();
  const wsTableCaptionId = useId();
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [killConfirmOpen, setKillConfirmOpen] = useState(false);
  const [servePort, setServePort] = useState(String(snapshot.serve.port || 8000));
  const [portEdited, setPortEdited] = useState(false);
  const [logsToggle, setLogsToggle] = useState<boolean | null>(null);

  const { serve, tunnel, secrets, config, workspaces, audit_summary } = snapshot;
  const anyActiveForKill = serve.running || tunnel.active;
  const logsOpen = logsToggle ?? (serve.running && snapshot.serve_logs.length > 0);

  const mergedWorkspaces = useMemo(
    () => mergeWorkspaceCommandRows(workspaces, telemetry?.workspace_command_stats ?? []),
    [workspaces, telemetry],
  );
  const buckets = telemetry?.commands_per_minute_buckets ?? [];
  const peakBucket = useMemo(() => Math.max(0, ...buckets), [buckets]);
  const serveHost = serve.host || "127.0.0.1";
  const uiPort =
    Number(window.location.port) || (window.location.protocol === "https:" ? 443 : 80);
  const portCollidesWithUi = !serve.running && servePort.trim() === String(uiPort);

  useEffect(() => {
    if (serve.running) {
      setPortEdited(false);
    }
  }, [serve.running]);

  useEffect(() => {
    if (!portEdited && serve.port) {
      setServePort(String(serve.port));
    }
  }, [serve.port, portEdited]);

  function parsedServePort(): number {
    const n = Number(servePort.trim());
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      throw new Error(`Invalid port '${servePort}'. Enter an integer between 1 and 65535.`);
    }
    return n;
  }

  function assertNoUiPortCollision(port: number) {
    if (port === uiPort) {
      throw new Error(
        `Port ${port} is currently in use by the Control Plane UI. Choose a different port (e.g. 8000).`,
      );
    }
  }

  async function runAction(label: string, fn: () => Promise<string | void>) {
    setBusyAction(label);
    try {
      const msg = await fn();
      const refreshed = await onRefresh(true);
      if (!refreshed) {
        onNotify("Action completed, but failed to refresh Control Plane state.", true);
      } else if (msg) {
        onNotify(msg);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyAction(null);
    }
  }

  function copyText(label: string, text: string) {
    navigator.clipboard
      .writeText(text)
      .then(() => onNotify(`Copied ${label} to clipboard.`))
      .catch(() => onNotify(`Could not copy ${label}.`, true));
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Overview</h1>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            Server lifecycle, Tailscale Funnel connectivity, and command throughput.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!anyActiveForKill || busyAction !== null}
            onClick={() => setKillConfirmOpen(true)}
            title={
              anyActiveForKill
                ? "Disable Tailscale Funnel and terminate all mcp-term serve processes"
                : "MCP Server and Tailscale Funnel are already stopped"
            }
            className={anyActiveForKill ? "btn-danger text-xs min-h-8 px-3 py-1" : "btn-secondary text-xs min-h-8 px-3 py-1"}
          >
            <OctagonAlert className="w-3.5 h-3.5" aria-hidden="true" />
            Kill Server + Funnel
          </button>
        </div>
      </div>

      {serve.restart_required_for_secrets && (
        <div
          role="alert"
          className="card p-4 bg-warning-surface flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-warning shrink-0" aria-hidden="true" />
            <div>
              <p className="font-semibold text-sm">Server restart required</p>
              <p className="text-xs" style={{ color: "var(--muted)" }}>
                <code>secrets.env</code> was updated after <code>mcp-term serve</code> started.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn-primary text-sm"
            disabled={busyAction !== null}
            onClick={() =>
              runAction("restart", async () => {
                const targetPort = serve.running ? serve.port : parsedServePort();
                assertNoUiPortCollision(targetPort);
                const res = await api.restartServe(serveHost, targetPort);
                if (!res.serve.running) {
                  throw new Error(
                    `MCP Server failed to restart on ${serveHost}:${targetPort}. Check Server Log Tail.`,
                  );
                }
                setPortEdited(false);
                return "MCP Server restarted with updated secrets.";
              })
            }
          >
            {busyAction === "restart" ? "Restarting..." : "Restart Server Now"}
          </button>
        </div>
      )}

      {/* Top Lifecycle Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* MCP Server Card */}
        <section className="card p-5 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div>
              <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                MCP Server
              </p>
              <div className="flex items-center gap-2 mt-1">
                <span
                  aria-hidden="true"
                  className={`inline-block w-2.5 h-2.5 rounded-full ${
                    serve.running ? "bg-emerald-500" : "bg-zinc-500"
                  }`}
                />
                <h2 className="text-base font-semibold tracking-tight">
                  {serve.running ? "Running" : "Stopped"}
                </h2>
              </div>
            </div>

            <dl
              className="divide-y border-y text-xs"
              style={{ borderColor: "var(--border)" }}
            >
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>Endpoint</dt>
                <dd className="mono font-medium tabular-nums">
                  {serve.host}:{serve.port}
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>PID / Auth</dt>
                <dd className="mono font-medium tabular-nums">
                  {serve.pid ?? "—"} /{" "}
                  {serve.auth_enabled ? "OAuth" : serve.running ? "Loopback" : "—"}
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>Default Mode</dt>
                <dd className="mono font-medium">{config.mode}</dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>Control Socket</dt>
                <dd className="font-medium">
                  {serve.control_socket_connected ? "Connected" : "Offline"}
                </dd>
              </div>
            </dl>
          </div>

          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              {!serve.running ? (
                <>
                  <div className="flex items-center gap-1.5">
                    <label
                      htmlFor="overview-serve-port"
                      className="text-xs font-medium shrink-0"
                      style={{ color: "var(--muted)" }}
                    >
                      Port
                    </label>
                    <input
                      id="overview-serve-port"
                      type="text"
                      inputMode="numeric"
                      className="input-ctrl w-20 mono text-sm tabular-nums"
                      value={servePort}
                      onChange={(e) => {
                        setPortEdited(true);
                        setServePort(e.target.value);
                      }}
                      disabled={busyAction !== null}
                      title="Loopback port for mcp-term serve"
                    />
                  </div>
                  <button
                    type="button"
                    className="btn-primary text-sm"
                    disabled={busyAction !== null}
                    onClick={() =>
                      runAction("start", async () => {
                        const targetPort = parsedServePort();
                        assertNoUiPortCollision(targetPort);
                        const res = await api.startServe(serveHost, targetPort);
                        if (!res.serve.running) {
                          throw new Error(
                            `MCP Server did not stay running on ${serveHost}:${targetPort}. Check Server Log Tail.`,
                          );
                        }
                        setPortEdited(false);
                        return res.serve.control_socket_connected
                          ? "MCP Server started."
                          : "MCP Server started (control socket still connecting).";
                      })
                    }
                  >
                    <Play className="w-4 h-4" aria-hidden="true" />
                    {busyAction === "start" ? "Starting..." : "Start Server"}
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    className="btn-secondary text-sm"
                    disabled={busyAction !== null}
                    onClick={() =>
                      runAction("restart", async () => {
                        const targetPort = serve.port || parsedServePort();
                        assertNoUiPortCollision(targetPort);
                        const res = await api.restartServe(serveHost, targetPort);
                        if (!res.serve.running) {
                          throw new Error(
                            `MCP Server failed to restart on ${serveHost}:${targetPort}. Check Server Log Tail.`,
                          );
                        }
                        setPortEdited(false);
                        return "MCP Server restarted.";
                      })
                    }
                  >
                    <RefreshCw className="w-4 h-4" aria-hidden="true" />
                    {busyAction === "restart" ? "Restarting..." : "Restart"}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary text-sm"
                    disabled={busyAction !== null}
                    onClick={() =>
                      runAction("stop", async () => {
                        const res = await api.stopServe();
                        if (res.serve.running) {
                          throw new Error("MCP Server is still running.");
                        }
                        return res.stopped > 0
                          ? "MCP Server stopped."
                          : "MCP Server is already stopped.";
                      })
                    }
                  >
                    <Power className="w-4 h-4" aria-hidden="true" />
                    {busyAction === "stop" ? "Stopping..." : "Stop"}
                  </button>
                </>
              )}
            </div>
            {portCollidesWithUi && (
              <p className="text-xs text-warning">
                Port {uiPort} is in use by the Control Plane UI itself. Use another port (e.g. 8000).
              </p>
            )}
          </div>
        </section>

        {/* Tunnel Card */}
        <section className="card p-5 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div>
              <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                Tailscale Tunnel
              </p>
              <div className="flex items-center gap-2 mt-1">
                <span
                  aria-hidden="true"
                  className={`inline-block w-2.5 h-2.5 rounded-full ${
                    tunnel.active ? "bg-emerald-500" : "bg-amber-500"
                  }`}
                />
                <h2 className="text-base font-semibold tracking-tight">
                  {tunnel.active ? "Funnel Active" : tunnel.available ? "Inactive" : "Unavailable"}
                </h2>
              </div>
            </div>

            <dl
              className="divide-y border-y text-xs"
              style={{ borderColor: "var(--border)" }}
            >
              <div className="py-2 flex items-center justify-between gap-3">
                <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                  Tailscale DNS
                </dt>
                <dd className="mono font-medium truncate text-right">
                  {tunnel.dns_name ?? "Not connected"}
                </dd>
              </div>
              {tunnel.mcp_url && (
                <div className="py-2 flex items-center justify-between gap-2">
                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                    Gemini MCP URL
                  </dt>
                  <dd className="min-w-0 flex items-center gap-1.5">
                    <span className="mono font-medium truncate">{tunnel.mcp_url}</span>
                    <button
                      type="button"
                      className="btn-secondary px-2 py-1 min-h-7 h-7 text-xs shrink-0"
                      aria-label="Copy Gemini MCP URL"
                      onClick={() => copyText("MCP URL", tunnel.mcp_url!)}
                    >
                      <Copy className="w-3 h-3" aria-hidden="true" />
                    </button>
                  </dd>
                </div>
              )}
            </dl>

            {tunnel.raw && (
              <details className="text-xs group">
                <summary
                  className="cursor-pointer select-none inline-flex items-center gap-1 list-none [&::-webkit-details-marker]:hidden"
                  style={{ color: "var(--muted)" }}
                >
                  <ChevronRight
                    className="w-3.5 h-3.5 shrink-0 transition-transform group-open:rotate-90"
                    aria-hidden="true"
                  />
                  <span>Details</span>
                </summary>
                <pre
                  className="mt-1.5 p-2 rounded border text-[11px] mono whitespace-pre-wrap break-all"
                  style={{
                    backgroundColor: "var(--bg)",
                    borderColor: "var(--border)",
                    color: "var(--muted)",
                  }}
                >
                  {tunnel.raw}
                </pre>
              </details>
            )}
          </div>

          <div className="flex flex-wrap gap-2">
            {!tunnel.active ? (
              <button
                type="button"
                className="btn-primary text-sm"
                disabled={busyAction !== null || !tunnel.dns_name}
                onClick={() =>
                  runAction("tunnel-up", async () => {
                    const targetPort = serve.running ? serve.port : parsedServePort();
                    const res = await api.tunnelUp(targetPort);
                    if (!res.status.active) {
                      throw new Error("Tailscale Funnel did not report active status.");
                    }
                    return "Tailscale Funnel enabled.";
                  })
                }
              >
                {busyAction === "tunnel-up" ? "Enabling..." : "Enable Funnel"}
              </button>
            ) : (
              <button
                type="button"
                className="btn-secondary text-sm"
                disabled={busyAction !== null}
                onClick={() =>
                  runAction("tunnel-down", async () => {
                    const res = await api.tunnelDown();
                    if (res.status.active) {
                      throw new Error("Tailscale Funnel is still active.");
                    }
                    return "Tailscale Funnel disabled.";
                  })
                }
              >
                {busyAction === "tunnel-down" ? "Disabling..." : "Disable Funnel"}
              </button>
            )}
            <button
              type="button"
              className="btn-secondary text-sm"
              disabled={busyAction !== null}
              onClick={() => runAction("refresh-tunnel", async () => {})}
            >
              Refresh
            </button>
          </div>
        </section>

        {/* Runtime Summary Card */}
        <section className="card p-5 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div>
              <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                Runtime &amp; Safety
              </p>
              <h2 className="text-base font-semibold tracking-tight mt-1 tabular-nums">
                {workspaces.length} Active Task Workspace{workspaces.length === 1 ? "" : "s"}
              </h2>
            </div>

            <dl
              className="divide-y border-y text-xs"
              style={{ borderColor: "var(--border)" }}
            >
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>Audit Calls</dt>
                <dd>
                  <button
                    type="button"
                    onClick={() => onNavigate("audit", { auditAllowed: "all" })}
                    className="font-semibold tabular-nums hover:underline cursor-pointer"
                  >
                    {audit_summary.total_records} →
                  </button>
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>Blocked Calls</dt>
                <dd>
                  <button
                    type="button"
                    onClick={() => onNavigate("audit", { auditAllowed: "false" })}
                    className={`font-semibold tabular-nums hover:underline cursor-pointer ${
                      audit_summary.blocked > 0 ? "text-danger" : ""
                    }`}
                  >
                    {audit_summary.blocked} →
                  </button>
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3">
                <dt style={{ color: "var(--muted)" }}>OAuth Status</dt>
                <dd>
                  {secrets.oauth_configured ? (
                    <span className="text-success font-medium">Configured</span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onNavigate("setup")}
                      className="text-warning font-medium hover:underline cursor-pointer"
                    >
                      Incomplete · Configure →
                    </button>
                  )}
                </dd>
              </div>
            </dl>
          </div>

          <div className="space-y-2">
            <button
              type="button"
              onClick={() => onNavigate("workspaces")}
              className="btn-secondary w-full text-xs min-h-8"
            >
              Manage Workspaces
            </button>
          </div>
        </section>
      </div>

      {/* Command Activity & Workspace Breakdown */}
      <section className="card p-5 space-y-4" aria-labelledby={cmdHeadingId}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id={cmdHeadingId} className="text-base font-semibold tracking-tight">
              Command Activity
            </h2>
            <p className="text-xs" style={{ color: "var(--muted)" }}>
              Shell command throughput and per-workspace totals (<code>exec_command</code>)
              {telemetry?.fromFallback && audit_summary.total_records > 1000
                ? " · Sampled from latest 1,000 audit records"
                : ""}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("audit", { auditAllowed: "all" })}
            className="btn-secondary text-xs px-3 py-1.5 min-h-8"
          >
            View Audit Log
          </button>
        </div>

        <div
          className="border rounded-lg grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[var(--border)]"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="p-3.5">
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Commands (Past 1h)
            </div>
            <div className="text-xl font-semibold mt-0.5 tabular-nums">
              {telemetry?.commands_last_hour ?? 0}
            </div>
            <div className="text-xs mt-1 tabular-nums" style={{ color: "var(--muted)" }}>
              All-time: {telemetry?.total_commands ?? 0}
            </div>
          </div>

          <div className="p-3.5">
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Throughput (1h avg)
            </div>
            <div className="text-xl font-semibold mt-0.5 tabular-nums">
              {(telemetry?.commands_per_minute_1h ?? 0).toFixed(2)}
              <span className="text-xs font-normal ml-1" style={{ color: "var(--muted)" }}>
                /min
              </span>
            </div>
            <div className="text-xs mt-1 tabular-nums" style={{ color: "var(--muted)" }}>
              1m: {telemetry?.commands_last_minute ?? 0}/min · 5m:{" "}
              {(telemetry?.commands_per_minute_5m ?? 0).toFixed(1)}/min
            </div>
          </div>

          <div className="p-3.5 flex flex-col justify-between">
            <div className="flex items-center justify-between text-xs" style={{ color: "var(--muted)" }}>
              <span>60-Min Activity</span>
              <span className="tabular-nums">Peak: {peakBucket}/m</span>
            </div>
            <div
              role="img"
              aria-label={`Commands per minute over the past 60 minutes, peak ${peakBucket} commands per minute`}
              className="mt-2 h-9 flex items-end gap-px"
            >
              {(buckets.length === 60 ? buckets : new Array<number>(60).fill(0)).map((count, idx) => {
                const heightPct = peakBucket > 0 && count > 0 ? Math.max(12, Math.round((count / peakBucket) * 100)) : 0;
                const minsAgo = 59 - idx;
                const label = minsAgo === 0 ? "Current minute" : `${minsAgo}m ago`;
                return (
                  <div
                    key={idx}
                    title={`${label}: ${count} command${count === 1 ? "" : "s"}`}
                    className="flex-1 rounded-t-xs transition-[height]"
                    style={{
                      height: heightPct > 0 ? `${heightPct}%` : "2px",
                      backgroundColor: count > 0 ? "var(--accent)" : "var(--border)",
                      opacity: count > 0 ? 0.9 : 0.65,
                    }}
                  />
                );
              })}
            </div>
          </div>
        </div>

        <div className="space-y-2">
          <h3
            id={wsTableCaptionId}
            className="text-xs uppercase tracking-wider font-semibold"
            style={{ color: "var(--muted)" }}
          >
            Commands by Workspace ({mergedWorkspaces.length})
          </h3>
          {mergedWorkspaces.length === 0 ? (
            <p className="text-xs pt-1" style={{ color: "var(--muted)" }}>
              No workspace commands recorded yet.
            </p>
          ) : (
            <div
              role="region"
              aria-labelledby={wsTableCaptionId}
              className="table-wrapper table-flush scroller -mx-5 -mb-5"
              style={{ maxBlockSize: "min(360px, 50vh)" }}
            >
              <table className="audit-table">
                <caption className="sr-only">Commands run from each workspace</caption>
                <thead>
                  <tr>
                    <th scope="col">Workspace</th>
                    <th scope="col">Directory</th>
                    <th scope="col">Past 1h</th>
                    <th scope="col">Cmd / min (1h)</th>
                    <th scope="col">Total</th>
                    <th scope="col">Blocked</th>
                  </tr>
                </thead>
                <tbody>
                  {mergedWorkspaces.map((row) => (
                    <tr key={row.workspace_id}>
                      <th scope="row" className="mono text-xs whitespace-nowrap font-semibold">
                        <div className="flex flex-wrap items-center gap-2">
                          <span>{row.workspace_id}</span>
                          {row.is_active ? (
                            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-success">
                              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                              Active
                            </span>
                          ) : (
                            <span
                              className="inline-flex items-center gap-1 text-[11px] font-normal"
                              style={{ color: "var(--muted)" }}
                            >
                              <span className="w-1.5 h-1.5 rounded-full bg-current opacity-50" aria-hidden="true" />
                              Closed
                            </span>
                          )}
                          {row.key && (
                            <span className="text-[11px] font-normal" style={{ color: "var(--muted)" }}>
                              key={row.key}
                            </span>
                          )}
                        </div>
                      </th>
                      <td data-label="Directory" className="mono text-xs">
                        <div className="max-w-xs truncate" title={row.directory || undefined}>
                          {row.directory || "—"}
                        </div>
                      </td>
                      <td
                        data-label="Past 1h"
                        className="mono text-xs font-semibold tabular-nums whitespace-nowrap"
                      >
                        {row.commands_last_hour}
                      </td>
                      <td
                        data-label="Cmd / min (1h)"
                        className="mono text-xs tabular-nums whitespace-nowrap"
                      >
                        {row.commands_per_minute.toFixed(2)}/m
                        {row.commands_last_minute > 0 && (
                          <span style={{ color: "var(--muted)" }}>
                            {" "}
                            ({row.commands_last_minute} in 1m)
                          </span>
                        )}
                      </td>
                      <td
                        data-label="Total"
                        className="mono text-xs font-semibold tabular-nums whitespace-nowrap"
                      >
                        {row.total_commands}
                      </td>
                      <td
                        data-label="Blocked"
                        className={`mono text-xs tabular-nums whitespace-nowrap ${
                          row.blocked_commands > 0 ? "text-danger font-semibold" : ""
                        }`}
                        style={row.blocked_commands === 0 ? { color: "var(--muted)" } : undefined}
                      >
                        {row.blocked_commands}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* Live Server Logs (collapsed by default when stopped or empty) */}
      <section className="card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="flex flex-wrap items-baseline gap-2">
              <h2 className="text-base font-semibold tracking-tight">MCP Server Log Tail</h2>
              <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
                {snapshot.serve_logs.length} lines · Auto-updating via SSE
              </span>
            </div>
            {logsOpen && (
              <p className="text-xs mono truncate" style={{ color: "var(--muted)" }}>
                {serve.log_path}
              </p>
            )}
          </div>
          <button
            type="button"
            aria-expanded={logsOpen}
            onClick={() => setLogsToggle(!logsOpen)}
            className="btn-secondary min-h-8 h-8 px-2.5 py-1 text-xs"
          >
            {logsOpen ? (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            {logsOpen ? "Hide Logs" : "Show Logs"}
          </button>
        </div>
        {logsOpen && (
          <pre
            className="scroller p-3 rounded-lg border text-xs mono overflow-auto max-h-72 whitespace-pre-wrap break-words"
            style={{
              backgroundColor: "var(--bg)",
              borderColor: "var(--border)",
            }}
            aria-live="off"
          >
            {snapshot.serve_logs.length > 0
              ? snapshot.serve_logs.join("\n")
              : "No server log output recorded yet."}
          </pre>
        )}
      </section>

      <ConfirmDialog
        open={killConfirmOpen}
        title="Kill MCP Server and Tailscale Funnel?"
        description="This immediately turns off Tailscale Funnel and terminates all running mcp-term serve processes and active PTY sessions."
        confirmLabel="Kill Server + Funnel"
        busy={busyAction === "panic-kill"}
        onCancel={() => {
          if (busyAction !== "panic-kill") setKillConfirmOpen(false);
        }}
        onConfirm={async () => {
          await runAction("panic-kill", async () => {
            const res = await api.panicKill();
            if (res.serve.running || res.tunnel.active) {
              throw new Error(
                "Panic kill completed partially; check MCP Server and Tunnel status.",
              );
            }
            return `Funnel disabled and ${res.killed_count} serve process(es) terminated.`;
          });
          setKillConfirmOpen(false);
        }}
      />
    </div>
  );
}
