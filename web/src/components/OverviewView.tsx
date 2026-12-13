import { useEffect, useId, useMemo, useState } from "react";
import {
  Activity,
  Copy,
  Globe,
  OctagonAlert,
  Play,
  Power,
  RefreshCw,
  ShieldAlert,
  Terminal,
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
  onNavigate: (tab: "overview" | "workspaces" | "policy" | "audit" | "setup") => void;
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

  const { serve, tunnel, secrets, config, workspaces, audit_summary } = snapshot;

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
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Overview</h1>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            Server lifecycle, Tailscale Funnel connectivity, and command throughput.
          </p>
        </div>
      </div>

      {serve.restart_required_for_secrets && (
        <div
          role="alert"
          className="card p-4 border-amber-500/60 bg-amber-500/10 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0" />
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
        <section className="card p-5 space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                MCP Server
              </p>
              <div className="flex items-center gap-2 mt-1">
                <span
                  className={`inline-block w-2.5 h-2.5 rounded-full ${
                    serve.running ? "bg-emerald-500" : "bg-slate-400"
                  }`}
                />
                <h2 className="text-lg font-bold">
                  {serve.running ? "Running" : "Stopped"}
                </h2>
              </div>
            </div>
            <Terminal className="w-5 h-5" style={{ color: "var(--muted)" }} />
          </div>

          <dl className="grid grid-cols-2 gap-2 text-xs">
            <div className="surface-sub p-2.5">
              <dt style={{ color: "var(--muted)" }}>Endpoint</dt>
              <dd className="mono font-semibold mt-0.5">
                {serve.host}:{serve.port}
              </dd>
            </div>
            <div className="surface-sub p-2.5">
              <dt style={{ color: "var(--muted)" }}>PID / Auth</dt>
              <dd className="mono font-semibold mt-0.5">
                {serve.pid ?? "—"} / {serve.auth_enabled ? "OAuth" : serve.running ? "Loopback" : "—"}
              </dd>
            </div>
            <div className="surface-sub p-2.5">
              <dt style={{ color: "var(--muted)" }}>Default Mode</dt>
              <dd className="mono font-semibold mt-0.5">{config.mode}</dd>
            </div>
            <div className="surface-sub p-2.5">
              <dt style={{ color: "var(--muted)" }}>Control Socket</dt>
              <dd className="font-semibold mt-0.5">
                {serve.control_socket_connected ? "Connected" : "Offline"}
              </dd>
            </div>
          </dl>

          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="overview-serve-port" className="sr-only">
                Server Port
              </label>
              <input
                id="overview-serve-port"
                type="text"
                inputMode="numeric"
                className="input-ctrl w-24 mono text-sm"
                value={servePort}
                onChange={(e) => {
                  setPortEdited(true);
                  setServePort(e.target.value);
                }}
                disabled={serve.running || busyAction !== null}
                title="Loopback port for mcp-term serve"
              />
              {!serve.running ? (
                <button
                  type="button"
                  className="btn-primary inline-flex items-center gap-1.5 text-sm"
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
                  <Play className="w-4 h-4" />
                  {busyAction === "start" ? "Starting..." : "Start Server"}
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    className="btn-secondary inline-flex items-center gap-1.5 text-sm"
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
                    <RefreshCw className="w-4 h-4" />
                    {busyAction === "restart" ? "Restarting..." : "Restart"}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary inline-flex items-center gap-1.5 text-sm"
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
                    <Power className="w-4 h-4" />
                    {busyAction === "stop" ? "Stopping..." : "Stop"}
                  </button>
                </>
              )}
            </div>
            {portCollidesWithUi && (
              <p className="text-xs text-amber-500">
                Port {uiPort} is in use by the Control Plane UI itself. Use another port (e.g. 8000).
              </p>
            )}
          </div>
        </section>

        {/* Tunnel Card */}
        <section className="card p-5 space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                Tailscale Tunnel
              </p>
              <div className="flex items-center gap-2 mt-1">
                <span
                  className={`inline-block w-2.5 h-2.5 rounded-full ${
                    tunnel.active ? "bg-emerald-500" : "bg-amber-500"
                  }`}
                />
                <h2 className="text-lg font-bold">
                  {tunnel.active ? "Funnel Active" : tunnel.available ? "Inactive" : "Unavailable"}
                </h2>
              </div>
            </div>
            <Globe className="w-5 h-5" style={{ color: "var(--muted)" }} />
          </div>

          <div className="space-y-2 text-xs">
            <div className="surface-sub p-2.5">
              <div style={{ color: "var(--muted)" }}>Tailscale DNS</div>
              <div className="mono font-semibold truncate mt-0.5">
                {tunnel.dns_name ?? "Not connected"}
              </div>
            </div>
            {tunnel.mcp_url && (
              <div className="surface-sub p-2.5 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div style={{ color: "var(--muted)" }}>Gemini MCP URL</div>
                  <div className="mono truncate">{tunnel.mcp_url}</div>
                </div>
                <button
                  type="button"
                  className="btn-secondary px-2 py-1 min-h-8 text-xs shrink-0"
                  aria-label="Copy Gemini MCP URL"
                  onClick={() => copyText("MCP URL", tunnel.mcp_url!)}
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
            <p className="text-xs truncate" style={{ color: "var(--muted)" }} title={tunnel.raw}>
              {tunnel.raw}
            </p>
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

        {/* Runtime Summary & Panic Card */}
        <section className="card p-5 space-y-4 flex flex-col justify-between">
          <div className="space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                  Runtime & Safety
                </p>
                <h2 className="text-lg font-bold mt-1">
                  {workspaces.length} Active Task Workspace{workspaces.length === 1 ? "" : "s"}
                </h2>
              </div>
              <Activity className="w-5 h-5" style={{ color: "var(--muted)" }} />
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                type="button"
                onClick={() => onNavigate("audit")}
                className="surface-sub p-2.5 text-left hover:opacity-90 cursor-pointer"
              >
                <div style={{ color: "var(--muted)" }}>Audit Calls</div>
                <div className="text-base font-bold mt-0.5">{audit_summary.total_records}</div>
              </button>
              <button
                type="button"
                onClick={() => onNavigate("audit")}
                className="surface-sub p-2.5 text-left hover:opacity-90 cursor-pointer"
              >
                <div style={{ color: "var(--muted)" }}>Blocked</div>
                <div className="text-base font-bold mt-0.5 tabular-nums text-danger">
                  {audit_summary.blocked}
                </div>
              </button>
            </div>

            {!secrets.oauth_configured && (
              <button
                type="button"
                onClick={() => onNavigate("setup")}
                className="w-full text-left text-xs p-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 cursor-pointer"
              >
                OAuth setup incomplete — click to configure Google Client ID & allowed email.
              </button>
            )}
          </div>

          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => setKillConfirmOpen(true)}
            className="w-full py-2.5 px-4 rounded-lg font-semibold text-sm bg-red-600 hover:bg-red-700 text-white inline-flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <OctagonAlert className="w-4 h-4" />
            Kill Server + Funnel
          </button>
        </section>
      </div>

      {/* Command Activity & Workspace Breakdown */}
      <section className="card p-5 space-y-4" aria-labelledby={cmdHeadingId}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id={cmdHeadingId} className="text-base font-semibold">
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
            onClick={() => onNavigate("audit")}
            className="btn-secondary text-xs px-3 py-1.5 min-h-8"
          >
            View Audit Log
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="surface-sub p-3.5">
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Commands (Past 1h)
            </div>
            <div className="text-2xl font-bold mt-0.5 tabular-nums">
              {telemetry?.commands_last_hour ?? 0}
            </div>
            <div className="text-xs mt-1 tabular-nums" style={{ color: "var(--muted)" }}>
              All-time: {telemetry?.total_commands ?? 0}
            </div>
          </div>

          <div className="surface-sub p-3.5">
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Commands / min (1m)
            </div>
            <div className="text-2xl font-bold mt-0.5 tabular-nums">
              {telemetry?.commands_last_minute ?? 0}
              <span className="text-xs font-normal ml-1" style={{ color: "var(--muted)" }}>
                /min
              </span>
            </div>
            <div className="text-xs mt-1 tabular-nums" style={{ color: "var(--muted)" }}>
              5m avg: {(telemetry?.commands_per_minute_5m ?? 0).toFixed(1)}/min
            </div>
          </div>

          <div className="surface-sub p-3.5">
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Commands / min (1h avg)
            </div>
            <div className="text-2xl font-bold mt-0.5 tabular-nums">
              {(telemetry?.commands_per_minute_1h ?? 0).toFixed(2)}
              <span className="text-xs font-normal ml-1" style={{ color: "var(--muted)" }}>
                /min
              </span>
            </div>
            <div className="text-xs mt-1" style={{ color: "var(--muted)" }}>
              Past 60 min average
            </div>
          </div>

          <div className="surface-sub p-3.5 flex flex-col justify-between">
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
            <div className="surface-sub p-4 text-xs text-center" style={{ color: "var(--muted)" }}>
              No workspace commands recorded yet.
            </div>
          ) : (
            <div
              tabIndex={0}
              role="region"
              aria-labelledby={wsTableCaptionId}
              className="table-wrapper scroller"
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
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span>{row.workspace_id}</span>
                          {row.is_active ? (
                            <span className="px-1.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-500 border border-emerald-500/30">
                              Active
                            </span>
                          ) : (
                            <span
                              className="px-1.5 py-0.5 rounded-full text-[11px] font-medium border"
                              style={{ color: "var(--muted)", borderColor: "var(--border)" }}
                            >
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

      {/* Live Server Logs */}
      <section className="card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">MCP Server Log Tail</h2>
            <p className="text-xs mono" style={{ color: "var(--muted)" }}>
              {serve.log_path}
            </p>
          </div>
          <span className="text-xs" style={{ color: "var(--muted)" }}>
            Auto-updating via SSE ({snapshot.serve_logs.length} lines)
          </span>
        </div>
        <pre
          className="scroller surface-sub p-3 text-xs mono overflow-auto max-h-72 whitespace-pre-wrap break-words"
          aria-live="off"
        >
          {snapshot.serve_logs.length > 0
            ? snapshot.serve_logs.join("\n")
            : "No server log output recorded yet."}
        </pre>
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
