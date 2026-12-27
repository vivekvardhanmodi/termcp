import { useEffect, useId, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  ChevronRight,
  Globe,
  Laptop,
  Layers,
  OctagonAlert,
  Play,
  Power,
  RefreshCw,
  Server,
  ShieldAlert,
} from "lucide-react";
import { api } from "../api";
import type { OverviewSnapshot } from "../types";
import { getAuditStatus } from "../utils/audit";
import { formatDuration } from "../utils/duration";
import { type CommandTelemetry, mergeWorkspaceCommandRows } from "../utils/telemetry";
import type { NavOptions, NavTabId } from "./CommandPalette";
import { ConfirmDialog } from "./ConfirmDialog";
import { LogViewer } from "./LogViewer";
import { ThroughputChart } from "./ThroughputChart";
import { CopyButton, ModeBadge, StatusDot } from "./ui";

interface OverviewViewProps {
  snapshot: OverviewSnapshot;
  telemetry: CommandTelemetry | null;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: (refreshTunnel?: boolean) => Promise<boolean>;
  onNavigate: (tab: NavTabId, options?: NavOptions) => void;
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
  const [snapshotAtMs, setSnapshotAtMs] = useState(() => Date.now());
  const [nowMs, setNowMs] = useState(() => Date.now());

  const { serve, tunnel, secrets, config, workspaces, audit_summary } = snapshot;
  const anyActiveForKill = serve.running || tunnel.active;

  useEffect(() => {
    const now = Date.now();
    setSnapshotAtMs(now);
    setNowMs(now);
  }, [snapshot]);

  useEffect(() => {
    if (!serve.running || typeof serve.uptime_seconds !== "number") return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [serve.running, serve.uptime_seconds]);

  const liveUptime =
    serve.running && typeof serve.uptime_seconds === "number"
      ? serve.uptime_seconds + Math.max(0, (nowMs - snapshotAtMs) / 1000)
      : null;

  const mergedWorkspaces = useMemo(
    () => mergeWorkspaceCommandRows(workspaces, telemetry?.workspace_command_stats ?? []),
    [workspaces, telemetry],
  );
  const maxWsCmds = useMemo(
    () => Math.max(0, ...mergedWorkspaces.map((w) => w.total_commands)),
    [mergedWorkspaces],
  );

  const riskyAllowed = useMemo(() => {
    const set = new Set(snapshot.escape_binaries);
    return config.allowlist.commands.filter((cmd) => set.has(cmd));
  }, [config.allowlist.commands, snapshot.escape_binaries]);

  const serveHost = serve.host || "127.0.0.1";
  const uiPort =
    Number(window.location.port) || (window.location.protocol === "https:" ? 443 : 80);
  const portCollidesWithUi = !serve.running && servePort.trim() === String(uiPort);

  const blockedRate =
    audit_summary.total_records > 0
      ? Math.round((audit_summary.blocked / audit_summary.total_records) * 100)
      : 0;

  useEffect(() => {
    if (serve.running) setPortEdited(false);
  }, [serve.running]);

  useEffect(() => {
    if (!portEdited && serve.port) setServePort(String(serve.port));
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

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">Overview</h1>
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
            className="btn-secondary text-xs min-h-8 h-8 px-3"
            style={
              anyActiveForKill
                ? { color: "var(--danger)", borderColor: "var(--danger-border)" }
                : undefined
            }
          >
            <OctagonAlert className="w-3.5 h-3.5" aria-hidden="true" />
            Kill server + funnel
          </button>
        </div>
      </div>

      {/* Restart required alert */}
      {serve.restart_required_for_secrets && (
        <div
          role="alert"
          className="card p-3.5 bg-warning-surface flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3 min-w-0">
            <ShieldAlert className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
            <div className="text-xs">
              <p className="font-semibold">Server restart required</p>
              <p style={{ color: "var(--muted)" }}>
                <code className="mono">secrets.env</code> changed after{" "}
                <code className="mono">mcp-term serve</code> started.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn-primary text-xs min-h-8 h-8 px-3 shrink-0"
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
            {busyAction === "restart" ? "Restarting..." : "Restart server now"}
          </button>
        </div>
      )}

      {/* System Topology Strip */}
      <section
        aria-label="Traffic path"
        className="card px-4 py-3 flex flex-wrap items-center gap-x-2 gap-y-2 text-xs"
      >
        <div className="flex items-center gap-2 px-2 py-1 rounded-md">
          <Laptop className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
          <span className="font-medium">AI Client</span>
          <span className="text-[11px]" style={{ color: "var(--muted)" }}>
            {secrets.oauth_configured ? "OAuth ready" : "Auth pending"}
          </span>
        </div>

        <ArrowRight className="w-3.5 h-3.5 shrink-0 hidden sm:block" style={{ color: "var(--subtle)" }} aria-hidden="true" />

        <button
          type="button"
          onClick={() => onNavigate("setup")}
          className="flex items-center gap-2 px-2 py-1 rounded-md hover:bg-[var(--surface-2)] cursor-pointer transition-colors"
        >
          <StatusDot tone={tunnel.active ? "success" : tunnel.available ? "warning" : "muted"} size="xs" />
          <Globe className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
          <span className="font-medium">Funnel</span>
          <span className="mono text-[11px] truncate max-w-[14rem]" style={{ color: "var(--muted)" }}>
            {tunnel.active ? tunnel.dns_name ?? "Active" : tunnel.available ? "Inactive" : "Unavailable"}
          </span>
        </button>

        <ArrowRight className="w-3.5 h-3.5 shrink-0 hidden sm:block" style={{ color: "var(--subtle)" }} aria-hidden="true" />

        <div className="flex items-center gap-2 px-2 py-1 rounded-md">
          <StatusDot tone={serve.running ? "success" : "muted"} size="xs" />
          <Server className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
          <span className="font-medium">MCP Server</span>
          <span className="mono text-[11px] tabular-nums" style={{ color: "var(--muted)" }}>
            {serve.host}:{serve.port}
          </span>
        </div>

        <ArrowRight className="w-3.5 h-3.5 shrink-0 hidden sm:block" style={{ color: "var(--subtle)" }} aria-hidden="true" />

        <button
          type="button"
          onClick={() => onNavigate("workspaces")}
          className="flex items-center gap-2 px-2 py-1 rounded-md hover:bg-[var(--surface-2)] cursor-pointer transition-colors"
        >
          <Layers className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
          <span className="font-medium tabular-nums">
            {workspaces.length} Workspace{workspaces.length === 1 ? "" : "s"}
          </span>
          <ModeBadge mode={config.mode} compact />
        </button>
      </section>

      {/* Top Lifecycle Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* MCP Server Card */}
        <section className="card p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3.5">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="section-eyebrow">MCP server</p>
                <div className="flex items-center gap-2 mt-1">
                  <StatusDot tone={serve.running ? "success" : "muted"} size="sm" />
                  <h2 className="text-base font-semibold tracking-tight">
                    {serve.running ? "Running" : "Stopped"}
                  </h2>
                </div>
              </div>
              {liveUptime !== null && (
                <span className="chip mono text-[11px] tabular-nums" title="Process uptime">
                  up {formatDuration(liveUptime)}
                </span>
              )}
            </div>

            <dl className="divide-y border-y text-xs" style={{ borderColor: "var(--border)" }}>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>Endpoint</dt>
                <dd className="inline-flex items-center gap-1.5 mono font-medium tabular-nums">
                  <span>{serve.host}:{serve.port}</span>
                  <CopyButton
                    value={`http://${serve.host}:${serve.port}/mcp`}
                    label="local MCP endpoint"
                    className="min-h-6 h-6 px-1.5"
                    onNotify={onNotify}
                  />
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>PID / Auth</dt>
                <dd className="mono font-medium tabular-nums">
                  {serve.pid ?? "—"} / {serve.auth_enabled ? "OAuth" : serve.running ? "Loopback" : "—"}
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>Default mode</dt>
                <dd>
                  <ModeBadge mode={config.mode} />
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>Control socket</dt>
                <dd className="inline-flex items-center gap-1.5 font-medium">
                  <StatusDot tone={serve.control_socket_connected ? "success" : "muted"} size="xs" />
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
                      className="input-ctrl w-20 mono text-xs tabular-nums min-h-8 h-8 py-1"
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
                    className="btn-primary text-xs min-h-8 h-8 px-3"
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
                    <Play className="w-3.5 h-3.5" aria-hidden="true" />
                    {busyAction === "start" ? "Starting..." : "Start server"}
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    className="btn-secondary text-xs min-h-8 h-8 px-3"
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
                    <RefreshCw
                      className={`w-3.5 h-3.5 ${busyAction === "restart" ? "animate-spin" : ""}`}
                      aria-hidden="true"
                    />
                    {busyAction === "restart" ? "Restarting..." : "Restart"}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary text-xs min-h-8 h-8 px-3"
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
                    <Power className="w-3.5 h-3.5" aria-hidden="true" />
                    {busyAction === "stop" ? "Stopping..." : "Stop"}
                  </button>
                </>
              )}
            </div>
            {portCollidesWithUi && (
              <p className="text-[11px] text-warning">
                Port {uiPort} is in use by this Control Plane UI. Use another port (e.g. 8000).
              </p>
            )}
          </div>
        </section>

        {/* Tunnel Card */}
        <section className="card p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3.5">
            <div>
              <p className="section-eyebrow">Tailscale tunnel</p>
              <div className="flex items-center gap-2 mt-1">
                <StatusDot
                  tone={tunnel.active ? "success" : tunnel.available ? "warning" : "muted"}
                  size="sm"
                />
                <h2 className="text-base font-semibold tracking-tight">
                  {tunnel.active ? "Funnel active" : tunnel.available ? "Inactive" : "Unavailable"}
                </h2>
              </div>
            </div>

            <dl className="divide-y border-y text-xs" style={{ borderColor: "var(--border)" }}>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                  Tailscale DNS
                </dt>
                <dd className="mono font-medium truncate text-right" title={tunnel.dns_name ?? undefined}>
                  {tunnel.dns_name ?? "Not connected"}
                </dd>
              </div>
              {tunnel.mcp_url && (
                <div className="py-2 flex items-center justify-between gap-2" style={{ borderColor: "var(--border)" }}>
                  <div className="min-w-0">
                    <dt className="text-[11px]" style={{ color: "var(--muted)" }}>
                      MCP server URL
                    </dt>
                    <dd className="mono font-medium truncate mt-0.5" title={tunnel.mcp_url}>
                      {tunnel.mcp_url}
                    </dd>
                  </div>
                  <CopyButton
                    value={tunnel.mcp_url}
                    label="MCP server URL"
                    onNotify={onNotify}
                  />
                </div>
              )}
              {tunnel.callback_url && (
                <div className="py-2 flex items-center justify-between gap-2" style={{ borderColor: "var(--border)" }}>
                  <div className="min-w-0">
                    <dt className="text-[11px]" style={{ color: "var(--muted)" }}>
                      OAuth callback URL
                    </dt>
                    <dd className="mono font-medium truncate mt-0.5" title={tunnel.callback_url}>
                      {tunnel.callback_url}
                    </dd>
                  </div>
                  <CopyButton
                    value={tunnel.callback_url}
                    label="OAuth callback URL"
                    onNotify={onNotify}
                  />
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
                  <span>Raw funnel status</span>
                </summary>
                <pre
                  className="mt-1.5 p-2.5 rounded-md border text-[11px] mono whitespace-pre-wrap break-all"
                  style={{
                    backgroundColor: "var(--code-bg)",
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
                className="btn-primary text-xs min-h-8 h-8 px-3"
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
                {busyAction === "tunnel-up" ? "Enabling..." : "Enable funnel"}
              </button>
            ) : (
              <button
                type="button"
                className="btn-secondary text-xs min-h-8 h-8 px-3"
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
                {busyAction === "tunnel-down" ? "Disabling..." : "Disable funnel"}
              </button>
            )}
            <button
              type="button"
              className="btn-secondary text-xs min-h-8 h-8 px-3"
              disabled={busyAction !== null}
              onClick={() => runAction("refresh-tunnel", async () => "Tunnel status refreshed.")}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${busyAction === "refresh-tunnel" ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              Refresh
            </button>
          </div>
        </section>

        {/* Security Posture Card */}
        <section className="card p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3.5">
            <div>
              <p className="section-eyebrow">Security posture</p>
              <h2 className="text-base font-semibold tracking-tight mt-1 tabular-nums">
                {workspaces.length} active workspace{workspaces.length === 1 ? "" : "s"}
              </h2>
            </div>

            <dl className="divide-y border-y text-xs" style={{ borderColor: "var(--border)" }}>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>Audit calls</dt>
                <dd>
                  <button
                    type="button"
                    onClick={() => onNavigate("audit", { auditAllowed: "all", auditWorkspace: "all" })}
                    className="inline-flex items-center gap-1 font-semibold tabular-nums hover:underline cursor-pointer"
                  >
                    {audit_summary.total_records}
                    <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                  </button>
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>Blocked calls</dt>
                <dd>
                  <button
                    type="button"
                    onClick={() => onNavigate("audit", { auditAllowed: "false", auditWorkspace: "all" })}
                    className={`inline-flex items-center gap-1 font-semibold tabular-nums hover:underline cursor-pointer ${
                      audit_summary.blocked > 0 ? "text-danger" : ""
                    }`}
                  >
                    {audit_summary.blocked}
                    {audit_summary.total_records > 0 && (
                      <span className="font-normal" style={{ color: "var(--muted)" }}>
                        ({blockedRate}%)
                      </span>
                    )}
                    <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                  </button>
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>Mode rules / allowlist</dt>
                <dd>
                  <button
                    type="button"
                    onClick={() => onNavigate("policy")}
                    className="inline-flex items-center gap-1 font-medium tabular-nums hover:underline cursor-pointer"
                  >
                    {config.mode_rules.length} rules · {config.allowlist.commands.length} cmds
                    <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                  </button>
                </dd>
              </div>
              <div className="py-2 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                <dt style={{ color: "var(--muted)" }}>OAuth status</dt>
                <dd>
                  {secrets.oauth_configured ? (
                    <span className="inline-flex items-center gap-1.5 text-success font-medium">
                      <StatusDot tone="success" size="xs" />
                      Configured
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onNavigate("setup")}
                      className="inline-flex items-center gap-1 text-warning font-medium hover:underline cursor-pointer"
                    >
                      Incomplete · Setup
                      <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                    </button>
                  )}
                </dd>
              </div>
            </dl>

            {riskyAllowed.length > 0 && (
              <button
                type="button"
                onClick={() => onNavigate("policy", { policySection: "allowlist" })}
                className="w-full px-3 py-2 rounded-lg border bg-warning-surface flex items-start gap-2 text-left text-[11px] cursor-pointer hover:opacity-90 transition-opacity"
              >
                <AlertTriangle className="w-3.5 h-3.5 text-warning shrink-0 mt-0.5" aria-hidden="true" />
                <span className="min-w-0">
                  <strong className="font-semibold">Shell-escape binaries allowed:</strong>{" "}
                  <span className="mono">{riskyAllowed.slice(0, 4).join(", ")}{riskyAllowed.length > 4 ? ` +${riskyAllowed.length - 4}` : ""}</span>
                </span>
              </button>
            )}
          </div>

          <button
            type="button"
            onClick={() => onNavigate("workspaces")}
            className="btn-secondary w-full text-xs min-h-8 h-8"
          >
            Manage workspaces
          </button>
        </section>
      </div>

      {/* Command Activity & Workspace Breakdown */}
      <section className="card overflow-hidden" aria-labelledby={cmdHeadingId}>
        <div className="p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id={cmdHeadingId} className="text-base font-semibold tracking-tight">
              Command activity
            </h2>
            <button
              type="button"
              onClick={() => onNavigate("audit", { auditAllowed: "all", auditWorkspace: "all" })}
              className="btn-secondary text-xs min-h-8 h-8 px-3"
            >
              Open audit log
            </button>
          </div>

          <ThroughputChart
            buckets={telemetry?.commands_per_minute_buckets ?? []}
            totalCommands={telemetry?.total_commands ?? 0}
            commandsLastHour={telemetry?.commands_last_hour ?? 0}
            commandsLastMinute={telemetry?.commands_last_minute ?? 0}
            commandsPerMinute1h={telemetry?.commands_per_minute_1h ?? 0}
            commandsPerMinute5m={telemetry?.commands_per_minute_5m ?? 0}
            toolCounts={audit_summary.tool_counts}
            commandCounts={audit_summary.command_counts}
            fromFallback={telemetry?.fromFallback}
            totalRecords={audit_summary.total_records}
            onSelectTool={(tool) =>
              onNavigate("audit", {
                auditAllowed: "all",
                auditWorkspace: "all",
                auditTool: tool,
                auditQuery: "",
              })
            }
            onSelectCommand={(cmd) =>
              onNavigate("audit", {
                auditAllowed: "all",
                auditWorkspace: "all",
                auditTool: "all",
                auditQuery: cmd,
              })
            }
          />
        </div>

        {/* Embedded Workspace Breakdown Table — no fragile negative margins */}
        <div>
          <div className="px-5 pt-1 pb-2.5 flex items-center justify-between gap-2">
            <h3 id={wsTableCaptionId} className="section-eyebrow">
              Commands by workspace ({mergedWorkspaces.length})
            </h3>
            {mergedWorkspaces.length > 0 && (
              <span className="text-[11px]" style={{ color: "var(--muted)" }}>
                Click a row to filter Audit Log
              </span>
            )}
          </div>

          {mergedWorkspaces.length === 0 ? (
            <div
              className="px-5 py-6 border-t text-xs text-center"
              style={{ borderColor: "var(--border)", color: "var(--muted)" }}
            >
              No workspace commands recorded yet.
            </div>
          ) : (
            <div
              role="region"
              aria-labelledby={wsTableCaptionId}
              className="table-wrapper table-embedded scroller"
              style={{ maxBlockSize: "min(340px, 46vh)" }}
            >
              <table className="audit-table">
                <caption className="sr-only">Commands run from each workspace</caption>
                <thead>
                  <tr>
                    <th scope="col">Workspace</th>
                    <th scope="col">Directory</th>
                    <th scope="col">Past 1h</th>
                    <th scope="col">Cmd/min (1h)</th>
                    <th scope="col">Volume</th>
                    <th scope="col">Blocked</th>
                  </tr>
                </thead>
                <tbody>
                  {mergedWorkspaces.map((row) => {
                    const sharePct =
                      maxWsCmds > 0 ? Math.max(row.total_commands > 0 ? 4 : 0, Math.round((row.total_commands / maxWsCmds) * 100)) : 0;
                    return (
                      <tr
                        key={row.workspace_id}
                        className="audit-row cursor-pointer"
                        onClick={() =>
                          onNavigate("audit", {
                            auditAllowed: "all",
                            auditWorkspace: row.workspace_id,
                          })
                        }
                      >
                        <th scope="row" className="mono whitespace-nowrap font-semibold">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusDot tone={row.is_active ? "success" : "muted"} size="xs" />
                            <span>{row.workspace_id}</span>
                            {row.effective_mode && <ModeBadge mode={row.effective_mode} compact />}
                            {row.key && (
                              <span className="chip px-1.5 py-0 text-[11px] font-normal" style={{ color: "var(--muted)" }}>
                                {row.key}
                              </span>
                            )}
                          </div>
                        </th>
                        <td data-label="Directory" className="mono text-xs">
                          <div className="max-w-xs truncate" style={{ color: "var(--muted)" }} title={row.directory || undefined}>
                            {row.directory || "—"}
                          </div>
                        </td>
                        <td data-label="Past 1h" className="mono text-xs font-semibold tabular-nums whitespace-nowrap">
                          {row.commands_last_hour}
                        </td>
                        <td data-label="Cmd/min (1h)" className="mono text-xs tabular-nums whitespace-nowrap">
                          {row.commands_per_minute.toFixed(2)}/m
                          {row.commands_last_minute > 0 && (
                            <span style={{ color: "var(--muted)" }}> ({row.commands_last_minute}/1m)</span>
                          )}
                        </td>
                        <td data-label="Volume" className="mono text-xs tabular-nums whitespace-nowrap">
                          <div className="flex items-center gap-2.5">
                            <span className="font-semibold w-8">{row.total_commands}</span>
                            <div
                              className="hidden sm:block h-1.5 w-20 rounded-full overflow-hidden"
                              style={{ backgroundColor: "var(--surface-2)" }}
                              aria-hidden="true"
                            >
                              <div
                                className="h-full rounded-full"
                                style={{
                                  width: `${sharePct}%`,
                                  backgroundColor: row.is_active ? "var(--accent)" : "var(--subtle)",
                                }}
                              />
                            </div>
                          </div>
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
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* Recent events hairline list */}
      {snapshot.recent_audit.length > 0 && (
        <section className="card overflow-hidden" aria-label="Recent audit events">
          <div className="px-5 py-3 flex items-center justify-between gap-2 border-b" style={{ borderColor: "var(--border)" }}>
            <h2 className="text-sm font-semibold tracking-tight">
              Recent events
            </h2>
            <button
              type="button"
              onClick={() => onNavigate("audit", { auditAllowed: "all", auditWorkspace: "all" })}
              className="btn-ghost text-xs min-h-7 h-7 px-2"
            >
              View all
              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="divide-y" style={{ borderColor: "var(--border)" }}>
            {snapshot.recent_audit.slice(0, 5).map((rec, idx) => {
              const status = getAuditStatus(rec);
              const badgeClass =
                status.tone === "danger"
                  ? "badge-danger"
                  : status.tone === "warning"
                    ? "badge-warning"
                    : status.tone === "info"
                      ? "badge-info"
                      : "badge-neutral";
              const timePart = rec.timestamp.includes("T")
                ? rec.timestamp.split("T")[1].slice(0, 8)
                : rec.timestamp;
              return (
                <button
                  key={`${rec.timestamp}-${rec.session_id ?? ""}-${idx}`}
                  type="button"
                  onClick={() =>
                    onNavigate("audit", {
                      auditAllowed: rec.allowed ? "all" : "false",
                      auditWorkspace: rec.workspace_id || "all",
                    })
                  }
                  className="w-full px-5 py-2.5 flex items-center justify-between gap-3 text-left text-xs hover:bg-[var(--surface-2)] cursor-pointer transition-colors"
                  style={{ borderColor: "var(--border)" }}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className={`${badgeClass} shrink-0 tabular-nums`}>{status.label}</span>
                    <span className="mono font-medium truncate" title={rec.command}>
                      {rec.command || rec.tool || "—"}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 shrink-0 mono text-[11px] tabular-nums" style={{ color: "var(--muted)" }}>
                    <span className="hidden sm:inline truncate max-w-[8rem]">{rec.workspace_id || "—"}</span>
                    <span>{timePart}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* Upgraded Log Viewer */}
      <LogViewer
        lines={snapshot.serve_logs}
        logPath={serve.log_path}
        serverRunning={serve.running}
        onLoadMore={async () => {
          const res = await api.getServeLogs(500);
          return res.lines;
        }}
        onNotify={onNotify}
      />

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
