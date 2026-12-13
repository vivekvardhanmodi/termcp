import { useEffect, useMemo, useState } from "react";
import { FolderLock, RefreshCw, Skull, TerminalSquare, Trash2 } from "lucide-react";
import { api } from "../api";
import type { OverviewSnapshot, WorkspaceCommandStat, WorkspaceInfo } from "../types";
import { formatDuration } from "../utils/duration";
import type { CommandTelemetry } from "../utils/telemetry";
import { ConfirmDialog } from "./ConfirmDialog";

interface WorkspacesViewProps {
  snapshot: OverviewSnapshot;
  telemetry: CommandTelemetry | null;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
}

const MODE_BADGE: Record<string, string> = {
  allowlist: "bg-sky-500/15 text-sky-500 border-sky-500/30",
  sandbox: "bg-emerald-500/15 text-emerald-500 border-emerald-500/30",
  unrestricted: "bg-rose-500/15 text-rose-500 border-rose-500/30",
};

export function WorkspacesView({
  snapshot,
  telemetry,
  onNotify,
  onRefresh,
}: WorkspacesViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [resetAllOpen, setResetAllOpen] = useState(false);
  const [snapshotAtMs, setSnapshotAtMs] = useState<number>(() => Date.now());
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  useEffect(() => {
    const now = Date.now();
    setSnapshotAtMs(now);
    setNowMs(now);
  }, [snapshot]);

  useEffect(() => {
    if (snapshot.workspaces.length === 0) return;
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(id);
  }, [snapshot.workspaces.length]);

  const elapsedSec = Math.max(0, (nowMs - snapshotAtMs) / 1000);

  const commandStatsByWorkspace = useMemo(() => {
    const map = new Map<string, WorkspaceCommandStat>();
    for (const st of telemetry?.workspace_command_stats ?? []) {
      map.set(st.workspace_id, st);
    }
    return map;
  }, [telemetry]);

  async function runOp(key: string, fn: () => Promise<string | void>) {
    setBusyId(key);
    try {
      const msg = await fn();
      const refreshed = await onRefresh();
      if (!refreshed) {
        onNotify("Operation completed, but failed to refresh workspace state.", true);
      } else if (msg) {
        onNotify(msg);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyId(null);
    }
  }

  async function handleModeChange(
    ws: WorkspaceInfo,
    next: "allowlist" | "unrestricted" | "rule",
  ) {
    const modePayload = next === "rule" ? null : next;
    await runOp(`mode:${ws.workspace_id}`, async () => {
      await api.setWorkspaceMode(ws.workspace_id, modePayload);
      return modePayload
        ? `Workspace ${ws.workspace_id} overridden to ${modePayload}.`
        : `Workspace ${ws.workspace_id} reverted to config rule (${ws.config_mode}).`;
    });
  }

  if (!snapshot.serve.running || !snapshot.ipc_connected) {
    return (
      <div className="card p-8 text-center space-y-2">
        <TerminalSquare className="w-8 h-8 mx-auto" style={{ color: "var(--muted)" }} />
        <h1 className="text-xl font-semibold tracking-tight">Workspaces</h1>
        <h2 className="text-base font-semibold">MCP Server Control Socket Offline</h2>
        <p className="text-sm max-w-md mx-auto" style={{ color: "var(--muted)" }}>
          Start <code>mcp-term serve</code> from the Overview tab to inspect live Task Workspaces,
          toggle per-workspace Mode Overrides, or kill running PTY Sessions.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight tabular-nums">
            Workspaces ({snapshot.workspaces.length})
          </h1>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            Non-sandbox Task Workspaces can switch live between <code>allowlist</code> and{" "}
            <code>unrestricted</code>. Sandbox Task Workspaces must be closed and reopened to change isolation.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            className="btn-secondary text-sm inline-flex items-center gap-1.5"
            disabled={busyId !== null}
            onClick={() => runOp("refresh", async () => {})}
          >
            <RefreshCw className={`w-4 h-4 ${busyId === "refresh" ? "animate-spin" : ""}`} />
            Refresh
          </button>
          <button
            type="button"
            disabled={snapshot.workspaces.length === 0 || busyId !== null}
            onClick={() => setResetAllOpen(true)}
            className="px-3 py-2 rounded-lg text-sm font-semibold bg-red-600 hover:bg-red-700 text-white disabled:opacity-50 cursor-pointer"
          >
            Close All Workspaces
          </button>
        </div>
      </div>

      {snapshot.workspaces.length === 0 ? (
        <div className="card p-8 text-center text-sm" style={{ color: "var(--muted)" }}>
          No active Task Workspaces right now. They appear automatically when an AI client calls{" "}
          <code>create_workspace</code>.
        </div>
      ) : (
        <div className="space-y-4">
          {snapshot.workspaces.map((ws) => {
            const cmdStat = commandStatsByWorkspace.get(ws.workspace_id);
            const totalCmds = cmdStat?.total_commands ?? 0;
            const cmds1h = cmdStat?.commands_last_hour ?? 0;
            const cmds1m = cmdStat?.commands_last_minute ?? 0;
            const blockedCmds = cmdStat?.blocked_commands ?? 0;
            const hasRunningSession = ws.sessions.some((s) => s.running);
            const isBusy = ws.in_flight > 0 || hasRunningSession;
            const wsAge =
              typeof ws.age_seconds === "number" ? ws.age_seconds + elapsedSec : null;
            const wsIdle = isBusy ? ws.idle_seconds : ws.idle_seconds + elapsedSec;
            const wsTtl = isBusy
              ? ws.ttl_remaining_seconds
              : Math.max(0, ws.ttl_remaining_seconds - elapsedSec);
            return (
            <article key={ws.workspace_id} className="card p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="mono font-bold text-base">{ws.workspace_id}</span>
                    <span
                      className={`text-xs px-2 py-0.5 rounded-md border font-semibold ${
                        MODE_BADGE[ws.effective_mode] ?? ""
                      }`}
                    >
                      {ws.effective_mode}
                    </span>
                    {ws.mode_override && (
                      <span className="text-xs px-2 py-0.5 rounded-md border border-amber-500/40 bg-amber-500/10 text-warning">
                        Override (rule: {ws.config_mode})
                      </span>
                    )}
                    {ws.key && (
                      <span className="text-xs mono surface-sub px-2 py-0.5">
                        key={ws.key}
                      </span>
                    )}
                  </div>
                  <p className="text-xs mono break-all" style={{ color: "var(--muted)" }}>
                    cwd: {ws.cwd}
                    {ws.is_sandbox && ws.sandbox_root
                      ? ` (Sandbox Root: ${ws.sandbox_root})`
                      : ""}
                  </p>
                  <p className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
                    <span title={wsAge !== null ? `Workspace age: ${formatDuration(wsAge, "long")}` : undefined}>
                      Age {formatDuration(wsAge)}
                    </span>{" "}
                    · Idle {formatDuration(wsIdle)} · TTL left {formatDuration(wsTtl)} · In-flight:{" "}
                    {ws.in_flight} · Commands:{" "}
                    <span className="font-semibold" style={{ color: "var(--text)" }}>
                      {totalCmds}
                    </span>{" "}
                    total ({cmds1h} in 1h, {cmds1m}/min)
                    {blockedCmds > 0 && (
                      <span className="text-danger font-semibold">
                        {" "}
                        · {blockedCmds} blocked
                      </span>
                    )}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {ws.is_sandbox || ws.config_mode === "sandbox" ? (
                    <span
                      className="text-xs inline-flex items-center gap-1.5 px-2.5 py-1.5 surface-sub"
                      title={
                        ws.is_sandbox
                          ? "Sandbox containers isolate /workspace via Bubblewrap and cannot switch mid-flight."
                          : "This workspace directory is pinned to sandbox by a Mode Rule. Close and reopen to enter sandbox."
                      }
                    >
                      <FolderLock className="w-3.5 h-3.5" />
                      Sandbox locked
                    </span>
                  ) : (
                    <div className="flex items-center gap-1.5">
                      <label htmlFor={`mode-${ws.workspace_id}`} className="text-xs font-medium">
                        Mode:
                      </label>
                      <select
                        id={`mode-${ws.workspace_id}`}
                        className="input-ctrl w-auto text-xs py-1 min-h-8"
                        disabled={busyId !== null}
                        value={ws.mode_override ?? "rule"}
                        onChange={(e) =>
                          handleModeChange(
                            ws,
                            e.target.value as "allowlist" | "unrestricted" | "rule",
                          )
                        }
                      >
                        <option value="rule">Auto ({ws.config_mode})</option>
                        <option value="allowlist">Override: allowlist</option>
                        <option value="unrestricted">Override: unrestricted</option>
                      </select>
                    </div>
                  )}

                  <button
                    type="button"
                    className="btn-secondary text-xs inline-flex items-center gap-1.5 text-danger"
                    disabled={busyId !== null}
                    onClick={() =>
                      runOp(`close:${ws.workspace_id}`, async () => {
                        await api.closeWorkspace(ws.workspace_id);
                        return `Closed workspace ${ws.workspace_id}.`;
                      })
                    }
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Close
                  </button>
                </div>
              </div>

              {ws.loaded_skills.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <span style={{ color: "var(--muted)" }}>Loaded skills:</span>
                  {ws.loaded_skills.map((skill) => (
                    <span key={skill} className="surface-sub px-2 py-0.5 mono">
                      {skill}
                    </span>
                  ))}
                </div>
              )}

              {/* Active PTY Sessions */}
              <div className="space-y-2">
                <h3 className="text-xs uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
                  PTY Sessions ({ws.sessions.length})
                </h3>
                {ws.sessions.length === 0 ? (
                  <p className="text-xs" style={{ color: "var(--muted)" }}>
                    No spawned PTY yet (spawns lazily on first <code>exec_command</code>).
                  </p>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {ws.sessions.map((sess) => {
                      const sessAge =
                        typeof sess.age_seconds === "number"
                          ? sess.age_seconds + elapsedSec
                          : null;
                      return (
                      <div
                        key={sess.session_id}
                        className="surface-sub p-3 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="mono font-semibold">{sess.session_id}</span>
                            {sess.is_primary && (
                              <span
                                className="px-1.5 py-0.5 rounded text-info font-medium"
                                style={{ backgroundColor: "color-mix(in oklab, var(--info) 14%, transparent)" }}
                              >
                                primary
                              </span>
                            )}
                            <span
                              className={
                                sess.running ? "text-amber-500 font-semibold" : "text-emerald-500"
                              }
                            >
                              {sess.running ? "running" : sess.alive ? "idle" : "exited"}
                            </span>
                            <span
                              className="tabular-nums"
                              style={{ color: "var(--muted)" }}
                              title={sessAge !== null ? `Session age: ${formatDuration(sessAge, "long")}` : undefined}
                            >
                              · age {formatDuration(sessAge)}
                            </span>
                          </div>
                          <div className="mono truncate" style={{ color: "var(--muted)" }}>
                            pid={sess.pid ?? "—"} · {sess.spawned_mode} · {sess.cwd}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            className="btn-secondary px-2 py-1 min-h-8 text-xs"
                            title="Send SIGTERM"
                            disabled={busyId !== null}
                            onClick={() =>
                              runOp(`kill:${sess.session_id}`, async () => {
                                await api.killSession(ws.workspace_id, sess.session_id, "SIGTERM");
                                return `Sent SIGTERM to ${sess.session_id}.`;
                              })
                            }
                          >
                            TERM
                          </button>
                          <button
                            type="button"
                            className="px-2 py-1 min-h-8 rounded-md bg-red-600 hover:bg-red-700 text-white text-xs inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            title="Send SIGKILL"
                            disabled={busyId !== null}
                            onClick={() =>
                              runOp(`kill:${sess.session_id}`, async () => {
                                await api.killSession(ws.workspace_id, sess.session_id, "SIGKILL");
                                return `Killed PTY session ${sess.session_id}.`;
                              })
                            }
                          >
                            <Skull className="w-3 h-3" />
                            KILL
                          </button>
                        </div>
                      </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </article>
            );
          })}
        </div>
      )}

      <ConfirmDialog
        open={resetAllOpen}
        title="Close All Active Workspaces?"
        description="This terminates every active Task Workspace and PTY session across all connected AI clients."
        confirmLabel="Close All"
        busy={busyId === "reset-all"}
        onCancel={() => {
          if (busyId !== "reset-all") setResetAllOpen(false);
        }}
        onConfirm={async () => {
          await runOp("reset-all", async () => {
            const res = await api.resetAllWorkspaces();
            return `Closed ${res.closed_count} active workspace(s).`;
          });
          setResetAllOpen(false);
        }}
      />
    </div>
  );
}
