import { useEffect, useState } from "react";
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
import { ConfirmDialog } from "./ConfirmDialog";

interface OverviewViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: (refreshTunnel?: boolean) => Promise<void>;
  onNavigate: (tab: "overview" | "workspaces" | "policy" | "audit" | "setup") => void;
}

export function OverviewView({
  snapshot,
  onNotify,
  onRefresh,
  onNavigate,
}: OverviewViewProps) {
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [killConfirmOpen, setKillConfirmOpen] = useState(false);
  const [servePort, setServePort] = useState(String(snapshot.serve.port || 8000));
  const [portEdited, setPortEdited] = useState(false);

  const { serve, tunnel, secrets, config, workspaces, audit_summary } = snapshot;
  const serveHost = serve.host || "127.0.0.1";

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

  async function runAction(label: string, fn: () => Promise<void>) {
    setBusyAction(label);
    try {
      await fn();
      await onRefresh(true);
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
                await api.restartServe(serveHost, parsedServePort());
                onNotify("MCP Server restarted with updated secrets.");
              })
            }
          >
            Restart Server Now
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
              disabled={serve.running}
              title="Loopback port for mcp-term serve"
            />
            {!serve.running ? (
              <button
                type="button"
                className="btn-primary inline-flex items-center gap-1.5 text-sm"
                disabled={busyAction !== null}
                onClick={() =>
                  runAction("start", async () => {
                    await api.startServe(serveHost, parsedServePort());
                    setPortEdited(false);
                    onNotify("MCP Server started.");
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
                      await api.restartServe(serveHost, parsedServePort());
                      onNotify("MCP Server restarted.");
                    })
                  }
                >
                  <RefreshCw className="w-4 h-4" />
                  Restart
                </button>
                <button
                  type="button"
                  className="btn-secondary inline-flex items-center gap-1.5 text-sm"
                  disabled={busyAction !== null}
                  onClick={() =>
                    runAction("stop", async () => {
                      await api.stopServe();
                      onNotify("MCP Server stopped.");
                    })
                  }
                >
                  <Power className="w-4 h-4" />
                  Stop
                </button>
              </>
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
                    await api.tunnelUp(parsedServePort());
                    onNotify("Tailscale Funnel enabled.");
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
                    await api.tunnelDown();
                    onNotify("Tailscale Funnel disabled.");
                  })
                }
              >
                Disable Funnel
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
                <div className="text-base font-bold mt-0.5 text-red-500">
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
            className="w-full py-2.5 px-4 rounded-lg font-semibold text-sm bg-red-600 hover:bg-red-700 text-white inline-flex items-center justify-center gap-2 cursor-pointer"
          >
            <OctagonAlert className="w-4 h-4" />
            Kill Server + Funnel
          </button>
        </section>
      </div>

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
        onCancel={() => setKillConfirmOpen(false)}
        onConfirm={() => {
          setKillConfirmOpen(false);
          runAction("panic-kill", async () => {
            const res = await api.panicKill();
            onNotify(
              `Funnel disabled and ${res.killed_count} serve process(es) terminated.`,
            );
          });
        }}
      />
    </div>
  );
}
