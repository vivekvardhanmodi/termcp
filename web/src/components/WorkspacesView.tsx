import { useEffect, useMemo, useState } from "react";
import {
  FolderLock,
  FolderPlus,
  OctagonX,
  Play,
  RefreshCw,
  ScrollText,
  Search,
  SlidersHorizontal,
  TerminalSquare,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  OverviewSnapshot,
  SecurityMode,
  WorkspaceCommandStat,
  WorkspaceInfo,
  WorkspacePolicyOverride,
} from "../types";
import { formatDuration } from "../utils/duration";
import type { CommandTelemetry } from "../utils/telemetry";
import type { NavOptions, NavTabId } from "./CommandPalette";
import { ConfirmDialog } from "./ConfirmDialog";
import { CreateWorkspaceDialog } from "./CreateWorkspaceDialog";
import {
  WorkspacePolicyEditor,
  applyPolicyOverrideToConfig,
  compactPolicyOverride,
  countPolicyOverrides,
  hasPolicyOverride,
  mergePolicyOverrides,
} from "./WorkspacePolicyEditor";
import { CopyButton, ModeBadge, SegmentedControl, StatusDot } from "./ui";

interface WorkspacesViewProps {
  snapshot: OverviewSnapshot;
  telemetry: CommandTelemetry | null;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
  onNavigate?: (tab: NavTabId, options?: NavOptions) => void;
  openCreateSeq?: number;
}

type PendingConfirm =
  | { kind: "close-ws"; ws: WorkspaceInfo }
  | { kind: "kill-pty"; workspaceId: string; sessionId: string }
  | null;

export function WorkspacesView({
  snapshot,
  telemetry,
  onNotify,
  onRefresh,
  onNavigate,
  openCreateSeq = 0,
}: WorkspacesViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [resetAllOpen, setResetAllOpen] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm>(null);
  const [snapshotAtMs, setSnapshotAtMs] = useState<number>(() => Date.now());
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const [createOpen, setCreateOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [modeFilter, setModeFilter] = useState<"all" | SecurityMode>("all");
  const [sortBy, setSortBy] = useState<"active" | "commands" | "ttl" | "newest">("active");

  const [editingWsId, setEditingWsId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<WorkspacePolicyOverride>({});

  const online = snapshot.serve.running && snapshot.ipc_connected;
  const serveHost = snapshot.serve.host || "127.0.0.1";
  const uiPort =
    Number(window.location.port) || (window.location.protocol === "https:" ? 443 : 80);

  useEffect(() => {
    if (openCreateSeq > 0 && online) {
      setCreateOpen(true);
    }
  }, [openCreateSeq, online]);

  useEffect(() => {
    const now = Date.now();
    setSnapshotAtMs(now);
    setNowMs(now);
  }, [snapshot]);

  useEffect(() => {
    if (snapshot.workspaces.length === 0) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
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

  const wsSummary = useMemo(() => {
    let sessions = 0;
    let running = 0;
    let expiring = 0;
    for (const ws of snapshot.workspaces) {
      sessions += ws.sessions.length;
      if (ws.in_flight > 0 || ws.sessions.some((s) => s.running)) running += 1;
      else if (Math.max(0, ws.ttl_remaining_seconds - elapsedSec) < 300 && snapshot.config.workspace.idle_ttl_seconds > 0) {
        expiring += 1;
      }
    }
    return { sessions, running, expiring };
  }, [snapshot.workspaces, elapsedSec, snapshot.config.workspace.idle_ttl_seconds]);

  const recentClosedStats = useMemo(() => {
    const activeIds = new Set(snapshot.workspaces.map((w) => w.workspace_id));
    return (telemetry?.workspace_command_stats ?? [])
      .filter((st) => !activeIds.has(st.workspace_id))
      .slice(0, 6);
  }, [snapshot.workspaces, telemetry]);

  const filteredWorkspaces = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = snapshot.workspaces.filter((ws) => {
      if (modeFilter !== "all" && ws.effective_mode !== modeFilter) return false;
      if (!q) return true;
      const hay = `${ws.workspace_id} ${ws.key ?? ""} ${ws.cwd} ${ws.host_root_path ?? ""} ${ws.loaded_skills.join(" ")}`.toLowerCase();
      return hay.includes(q);
    });
    return [...list].sort((a, b) => {
      if (sortBy === "commands") {
        return (commandStatsByWorkspace.get(b.workspace_id)?.total_commands ?? 0) -
          (commandStatsByWorkspace.get(a.workspace_id)?.total_commands ?? 0);
      }
      if (sortBy === "ttl") {
        return a.ttl_remaining_seconds - b.ttl_remaining_seconds;
      }
      if (sortBy === "newest") {
        return (a.age_seconds ?? Number.MAX_SAFE_INTEGER) - (b.age_seconds ?? Number.MAX_SAFE_INTEGER);
      }
      const aActive = a.in_flight > 0 || a.sessions.some((s) => s.running) ? 1 : 0;
      const bActive = b.in_flight > 0 || b.sessions.some((s) => s.running) ? 1 : 0;
      if (bActive !== aActive) return bActive - aActive;
      if (b.sessions.length !== a.sessions.length) return b.sessions.length - a.sessions.length;
      const aIdle = a.age_seconds ?? Number.MAX_SAFE_INTEGER;
      const bIdle = b.age_seconds ?? Number.MAX_SAFE_INTEGER;
      if (aIdle !== bIdle) return aIdle - bIdle;
      return a.workspace_id.localeCompare(b.workspace_id);
    });
  }, [snapshot.workspaces, search, modeFilter, sortBy, commandStatsByWorkspace]);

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

  function openWorkspaceSettings(ws: WorkspaceInfo) {
    if (editingWsId === ws.workspace_id) {
      setEditingWsId(null);
      return;
    }
    setEditDraft(structuredClone(ws.policy_override ?? {}));
    setEditingWsId(ws.workspace_id);
  }

  async function handleApplyWorkspacePolicy(ws: WorkspaceInfo, saveAsRule: boolean) {
    const compacted = saveAsRule
      ? compactPolicyOverride(mergePolicyOverrides(ws.rule_overrides, editDraft))
      : compactPolicyOverride(editDraft);
    const isSandboxLocked = ws.is_sandbox || ws.config_mode === "sandbox";
    const modePayload = isSandboxLocked ? undefined : ws.mode_override;
    await runOp(`policy:${ws.workspace_id}`, async () => {
      await api.setWorkspacePolicy(ws.workspace_id, {
        ...(modePayload !== undefined ? { mode: modePayload } : {}),
        policy_override: compacted,
        save_as_rule: saveAsRule,
      });
      setEditingWsId(null);
      return saveAsRule
        ? `Saved path rule and updated ${ws.workspace_id}.`
        : `Updated live settings for ${ws.workspace_id}.`;
    });
  }

  async function handleResetWorkspacePolicy(ws: WorkspaceInfo) {
    const isSandboxLocked = ws.is_sandbox || ws.config_mode === "sandbox";
    await runOp(`policy-reset:${ws.workspace_id}`, async () => {
      await api.setWorkspacePolicy(ws.workspace_id, {
        ...(!isSandboxLocked ? { mode: null } : {}),
        policy_override: null,
        save_as_rule: false,
      });
      setEditingWsId(null);
      return `Reset live overrides for ${ws.workspace_id}.`;
    });
  }

  async function handleStartServer() {
    await runOp("start-serve", async () => {
      const configuredPort = snapshot.serve.port || 8000;
      const targetPort = configuredPort === uiPort ? 8000 : configuredPort;
      if (targetPort === uiPort) {
        throw new Error(
          `Port ${targetPort} is in use by the Control Plane UI. Start the server on another port from Overview.`,
        );
      }
      const res = await api.startServe(serveHost, targetPort);
      if (!res.serve.running) {
        throw new Error(
          `MCP Server did not stay running on ${serveHost}:${targetPort}. Check Overview logs.`,
        );
      }
      return res.serve.control_socket_connected
        ? "MCP Server started."
        : "MCP Server started (control socket still connecting).";
    });
  }

  const idleTtlTotal = Math.max(0, snapshot.config.workspace.idle_ttl_seconds);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight tabular-nums">
            {online ? `Workspaces (${snapshot.workspaces.length})` : "Workspaces"}
          </h1>
          {online && snapshot.workspaces.length > 0 && (
            <p className="text-xs mt-0.5 mono tabular-nums" style={{ color: "var(--muted)" }}>
              {wsSummary.sessions} PTY{wsSummary.sessions === 1 ? "" : "s"} · {wsSummary.running} running
              {wsSummary.expiring > 0 ? (
                <span className="text-warning"> · {wsSummary.expiring} expiring &lt; 5m</span>
              ) : null}
            </p>
          )}
        </div>
        {online && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="btn-primary text-xs min-h-8 h-8 px-3"
              disabled={busyId !== null}
              onClick={() => setCreateOpen(true)}
            >
              <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
              New workspace
            </button>
            <button
              type="button"
              className="btn-secondary text-xs min-h-8 h-8 px-3"
              disabled={busyId !== null}
              onClick={() => runOp("refresh", async () => "Workspaces refreshed.")}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${busyId === "refresh" ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              Refresh
            </button>
            <button
              type="button"
              disabled={snapshot.workspaces.length === 0 || busyId !== null}
              onClick={() => setResetAllOpen(true)}
              className="btn-secondary text-xs min-h-8 h-8 px-3 text-danger"
            >
              Close all
            </button>
          </div>
        )}
      </div>

      {/* Filter & sort toolbar */}
      {online && snapshot.workspaces.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="relative flex-1 min-w-48 max-w-sm">
            <Search
              className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <input
              type="text"
              aria-label="Filter workspaces"
              placeholder="Filter by ID, key, directory, or skill..."
              className="input-ctrl min-h-8 h-8 py-0 pl-8 pr-7 text-xs"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {search && (
              <button
                type="button"
                aria-label="Clear workspace filter"
                onClick={() => setSearch("")}
                className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
                style={{ color: "var(--muted)" }}
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl<"all" | SecurityMode>
              ariaLabel="Filter workspaces by security mode"
              value={modeFilter}
              onChange={setModeFilter}
              options={[
                { value: "all", label: "All" },
                { value: "allowlist", label: "allowlist" },
                { value: "sandbox", label: "sandbox" },
                { value: "unrestricted", label: "unrestricted" },
              ]}
            />
            <select
              aria-label="Sort workspaces"
              className="input-ctrl w-auto min-h-8 h-8 py-0 pl-2.5 pr-7 text-xs"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as "active" | "commands" | "ttl" | "newest")}
            >
              <option value="active">Sort: Active first</option>
              <option value="commands">Sort: Most commands</option>
              <option value="ttl">Sort: Expiring soonest</option>
              <option value="newest">Sort: Newest</option>
            </select>
          </div>
        </div>
      )}

      {!online ? (
        <div className="space-y-4">
          <div className="card p-10 text-center space-y-3">
            <TerminalSquare className="w-8 h-8 mx-auto" style={{ color: "var(--subtle)" }} aria-hidden="true" />
            <h2 className="text-base font-semibold tracking-tight">
              MCP Server Control Socket Offline
            </h2>
            <p className="text-xs sm:text-sm max-w-md mx-auto" style={{ color: "var(--muted)" }}>
              Start <code className="mono">mcp-term serve</code> to inspect live Task Workspaces, toggle per-workspace
              Mode Overrides, or manage running PTY sessions.
            </p>
            <div className="pt-1">
              <button
                type="button"
                className="btn-primary text-xs"
                disabled={busyId !== null}
                onClick={handleStartServer}
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                {busyId === "start-serve" ? "Starting..." : "Start MCP server"}
              </button>
            </div>
          </div>

          {recentClosedStats.length > 0 && (
            <section className="card overflow-hidden">
              <div className="px-5 py-3.5 border-b" style={{ borderColor: "var(--border)" }}>
                <h2 className="text-sm font-semibold tracking-tight">
                  Recent closed workspaces ({recentClosedStats.length})
                </h2>
              </div>
              <div className="divide-y text-xs" style={{ borderColor: "var(--border)" }}>
                {recentClosedStats.map((st) => (
                  <div
                    key={st.workspace_id}
                    className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2 hover:bg-[var(--surface-2)] transition-colors"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <div className="min-w-0 flex items-center gap-2.5">
                      <StatusDot tone="muted" size="xs" />
                      <span className="mono font-semibold">{st.workspace_id}</span>
                      <span className="mono truncate" style={{ color: "var(--muted)" }}>
                        {st.last_cwd || "—"}
                      </span>
                    </div>
                    <div className="mono tabular-nums flex items-center gap-3 shrink-0">
                      <span>{st.total_commands} cmds</span>
                      {st.blocked_commands > 0 && (
                        <span className="text-danger font-semibold">
                          {st.blocked_commands} blocked
                        </span>
                      )}
                      {onNavigate && (
                        <button
                          type="button"
                          onClick={() =>
                            onNavigate("audit", {
                              auditAllowed: "all",
                              auditWorkspace: st.workspace_id,
                            })
                          }
                          className="btn-ghost min-h-6 h-6 px-2 py-0 text-[11px]"
                        >
                          Audit
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      ) : snapshot.workspaces.length === 0 ? (
        <div className="space-y-4">
          <div className="card p-10 text-center space-y-3 text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            <TerminalSquare className="w-7 h-7 mx-auto" style={{ color: "var(--subtle)" }} aria-hidden="true" />
            <p className="max-w-md mx-auto">
              No active Task Workspaces right now. Create one here or let an AI client invoke{" "}
              <code className="mono">create_workspace</code>.
            </p>
            <div>
              <button
                type="button"
                className="btn-primary text-xs"
                onClick={() => setCreateOpen(true)}
              >
                <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
                New workspace
              </button>
            </div>
          </div>

          {recentClosedStats.length > 0 && (
            <section className="card overflow-hidden">
              <div className="px-5 py-3.5 border-b" style={{ borderColor: "var(--border)" }}>
                <h2 className="text-sm font-semibold tracking-tight">
                  Recent closed workspaces ({recentClosedStats.length})
                </h2>
              </div>
              <div className="divide-y text-xs" style={{ borderColor: "var(--border)" }}>
                {recentClosedStats.map((st) => (
                  <div
                    key={st.workspace_id}
                    className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <div className="min-w-0 flex items-center gap-2.5">
                      <StatusDot tone="muted" size="xs" />
                      <span className="mono font-semibold">{st.workspace_id}</span>
                      <span className="mono truncate" style={{ color: "var(--muted)" }}>
                        {st.last_cwd || "—"}
                      </span>
                    </div>
                    <div className="mono tabular-nums flex items-center gap-3 shrink-0">
                      <span>{st.total_commands} cmds</span>
                      {st.blocked_commands > 0 && (
                        <span className="text-danger font-semibold">
                          {st.blocked_commands} blocked
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      ) : filteredWorkspaces.length === 0 ? (
        <div className="card p-8 text-center space-y-2 text-xs" style={{ color: "var(--muted)" }}>
          <p>No active workspaces match the current filter.</p>
          <button
            type="button"
            className="btn-secondary text-xs min-h-7 h-7 px-2.5"
            onClick={() => {
              setSearch("");
              setModeFilter("all");
            }}
          >
            Clear filters
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {filteredWorkspaces.map((ws) => {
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
            const ttlLow = wsTtl < 300;
            const ttlPct =
              idleTtlTotal > 0 ? Math.max(0, Math.min(100, (wsTtl / idleTtlTotal) * 100)) : 100;
            const liveOverrideCount = countPolicyOverrides(ws.policy_override);
            const ruleOverrideCount = countPolicyOverrides(ws.rule_overrides);
            const hasCustomPolicy =
              hasPolicyOverride(ws.policy_override) || hasPolicyOverride(ws.rule_overrides);
            const isEditing = editingWsId === ws.workspace_id;
            const isSandboxLocked = ws.is_sandbox || ws.config_mode === "sandbox";

            return (
              <article key={ws.workspace_id} className="card overflow-hidden">
                <div className="p-5 space-y-4">
                  {/* Top row */}
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusDot tone={isBusy ? "warning" : "success"} size="sm" title={isBusy ? "Command executing" : "Idle / Ready"} />
                        <span className="mono font-semibold text-sm">{ws.workspace_id}</span>
                        <ModeBadge mode={ws.effective_mode} />
                        {ws.mode_override && (
                          <span className="badge-warning">
                            override (rule: {ws.config_mode})
                          </span>
                        )}
                        {hasCustomPolicy && (
                          <span className="badge-neutral tabular-nums">
                            {liveOverrideCount > 0
                              ? `${liveOverrideCount} live override${liveOverrideCount === 1 ? "" : "s"}`
                              : `${ruleOverrideCount} rule override${ruleOverrideCount === 1 ? "" : "s"}`}
                          </span>
                        )}
                        {ws.key && (
                          <span className="chip mono py-0.5">{ws.key}</span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-xs mono" style={{ color: "var(--muted)" }}>
                        <span className="break-all">{ws.cwd}</span>
                        <CopyButton
                          value={ws.cwd}
                          label="workspace path"
                          className="min-h-6 h-6 px-1.5"
                          onNotify={onNotify}
                        />
                        {ws.is_sandbox && ws.sandbox_root && (
                          <span className="text-[11px]">
                            (host root: {ws.sandbox_root})
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {isSandboxLocked ? (
                        <span
                          className="chip py-1.5 px-2.5"
                          title={
                            ws.is_sandbox
                              ? "Sandbox containers isolate /workspace via Bubblewrap and cannot switch mid-flight."
                              : "This workspace directory is pinned to sandbox by a Mode Rule. Close and reopen to enter sandbox."
                          }
                        >
                          <FolderLock className="w-3.5 h-3.5" aria-hidden="true" />
                          Sandbox locked
                        </span>
                      ) : (
                        <SegmentedControl<"rule" | "allowlist" | "unrestricted">
                          ariaLabel={`Security mode override for ${ws.workspace_id}`}
                          disabled={busyId !== null}
                          value={ws.mode_override ?? "rule"}
                          onChange={(next) => handleModeChange(ws, next)}
                          options={[
                            {
                              value: "rule",
                              label: `Auto (${ws.config_mode})`,
                              title: `Follow configured rule (${ws.config_mode})`,
                            },
                            { value: "allowlist", label: "allowlist" },
                            { value: "unrestricted", label: "unrestricted" },
                          ]}
                        />
                      )}

                      {onNavigate && (
                        <button
                          type="button"
                          className="btn-secondary min-h-8 h-8 px-2.5 py-0 text-xs"
                          onClick={() =>
                            onNavigate("audit", {
                              auditAllowed: "all",
                              auditWorkspace: ws.workspace_id,
                            })
                          }
                        >
                          <ScrollText className="w-3.5 h-3.5" aria-hidden="true" />
                          Audit
                        </button>
                      )}

                      <button
                        type="button"
                        className="btn-secondary min-h-8 h-8 px-2.5 py-0 text-xs"
                        aria-expanded={isEditing}
                        disabled={busyId !== null}
                        onClick={() => openWorkspaceSettings(ws)}
                      >
                        <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
                        Settings
                      </button>

                      <button
                        type="button"
                        className="btn-ghost min-h-8 h-8 px-2 py-0 text-xs text-danger"
                        disabled={busyId !== null}
                        aria-label={`Close workspace ${ws.workspace_id}`}
                        onClick={() => {
                          if (isBusy) {
                            setPendingConfirm({ kind: "close-ws", ws });
                          } else {
                            runOp(`close:${ws.workspace_id}`, async () => {
                              await api.closeWorkspace(ws.workspace_id);
                              return `Closed workspace ${ws.workspace_id}.`;
                            });
                          }
                        }}
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        <span className="hidden sm:inline">Close</span>
                      </button>
                    </div>
                  </div>

                  {/* Inline Settings Drawer */}
                  {isEditing && (
                    <div
                      className="p-4 rounded-lg border space-y-4 view-enter"
                      style={{ backgroundColor: "var(--surface-2)", borderColor: "var(--border-strong)" }}
                    >
                      <div>
                        <h3 className="text-sm font-semibold">
                          Workspace permissions &amp; overrides
                        </h3>
                        <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
                          Changes apply live to <code className="mono">{ws.workspace_id}</code>, or persist as a mode rule for{" "}
                          <code className="mono">{ws.host_root_path || ws.root_path}</code>.
                        </p>
                      </div>

                      <WorkspacePolicyEditor
                        effectiveMode={ws.effective_mode}
                        baseConfig={applyPolicyOverrideToConfig(snapshot.config, ws.rule_overrides)}
                        escapeBinaries={snapshot.escape_binaries}
                        value={editDraft}
                        onChange={setEditDraft}
                        disabled={busyId !== null}
                        idPrefix={`ws-${ws.workspace_id}`}
                      />

                      <div
                        className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t"
                        style={{ borderColor: "var(--border)" }}
                      >
                        <button
                          type="button"
                          className="btn-ghost text-xs min-h-8 h-8 px-2.5"
                          disabled={busyId !== null}
                          onClick={() => handleResetWorkspacePolicy(ws)}
                        >
                          Reset live overrides
                        </button>
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            className="btn-secondary text-xs min-h-8 h-8 px-3"
                            disabled={busyId !== null}
                            onClick={() => handleApplyWorkspacePolicy(ws, true)}
                          >
                            Save as path rule
                          </button>
                          <button
                            type="button"
                            className="btn-primary text-xs min-h-8 h-8 px-3"
                            disabled={busyId !== null}
                            onClick={() => handleApplyWorkspacePolicy(ws, false)}
                          >
                            Apply to workspace
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* 4-cell telemetry strip with TTL progress bar */}
                  <div
                    className="border rounded-lg grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x text-xs"
                    style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}
                  >
                    <div
                      className="px-3.5 py-2.5"
                      style={{ borderColor: "var(--border)" }}
                      title={wsAge !== null ? `Workspace age: ${formatDuration(wsAge, "long")}` : undefined}
                    >
                      <div className="text-[11px]" style={{ color: "var(--muted)" }}>Age / idle</div>
                      <div className="font-semibold tabular-nums mt-0.5 mono">
                        {formatDuration(wsAge)} / {formatDuration(wsIdle)}
                      </div>
                    </div>

                    <div className="px-3.5 py-2.5 space-y-1.5" style={{ borderColor: "var(--border)" }}>
                      <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: "var(--muted)" }}>
                        <span className="sm:hidden">TTL</span>
                        <span className="hidden sm:inline">TTL remaining</span>
                        <span className={`font-semibold mono tabular-nums shrink-0 ${ttlLow ? "text-warning" : ""}`} style={!ttlLow ? { color: "var(--text)" } : undefined}>
                          {idleTtlTotal === 0 ? "∞" : formatDuration(wsTtl)}
                        </span>
                      </div>
                      <div className="h-1 w-full rounded-full overflow-hidden" style={{ backgroundColor: "var(--surface-2)" }} aria-hidden="true">
                        <div
                          className="h-full rounded-full transition-[width] duration-500"
                          style={{
                            width: idleTtlTotal === 0 ? "100%" : `${ttlPct}%`,
                            backgroundColor: ttlLow ? "var(--warning)" : "var(--success)",
                          }}
                        />
                      </div>
                    </div>

                    <div className="px-3.5 py-2.5" style={{ borderColor: "var(--border)" }}>
                      <div className="text-[11px]" style={{ color: "var(--muted)" }}>In-flight</div>
                      <div
                        className={`font-semibold mono tabular-nums mt-0.5 ${ws.in_flight > 0 ? "text-warning" : ""}`}
                      >
                        {ws.in_flight}
                      </div>
                    </div>

                    <div className="px-3.5 py-2.5" style={{ borderColor: "var(--border)" }}>
                      <div className="text-[11px]" style={{ color: "var(--muted)" }}>Commands / blocked</div>
                      <div className="font-semibold mono tabular-nums mt-0.5 flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
                        <span>{totalCmds}</span>
                        <span className="font-normal text-[11px]" style={{ color: "var(--muted)" }}>
                          ({cmds1h} 1h · {cmds1m}/m)
                        </span>
                        {blockedCmds > 0 && (
                          <span className="text-danger text-[11px]">{blockedCmds} blk</span>
                        )}
                      </div>
                    </div>
                  </div>

                  {ws.loaded_skills.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <span style={{ color: "var(--muted)" }}>Loaded skills:</span>
                      {ws.loaded_skills.map((skill) => (
                        <span key={skill} className="chip mono">
                          {skill}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {/* PTY Sessions footer */}
                <div
                  className="border-t"
                  style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}
                >
                  <div className="px-5 py-2 flex items-center justify-between">
                    <h2 className="section-eyebrow">
                      PTY sessions ({ws.sessions.length})
                    </h2>
                  </div>
                  {ws.sessions.length === 0 ? (
                    <p className="px-5 pb-3.5 text-xs" style={{ color: "var(--muted)" }}>
                      No spawned PTY yet (spawns lazily on first <code className="mono">exec_command</code>).
                    </p>
                  ) : (
                    <div className="divide-y border-t" style={{ borderColor: "var(--border)" }}>
                      {ws.sessions.map((sess) => {
                        const sessAge =
                          typeof sess.age_seconds === "number"
                            ? sess.age_seconds + elapsedSec
                            : null;
                        const statusTone = sess.running
                          ? "warning"
                          : sess.alive
                            ? "success"
                            : "muted";
                        return (
                          <div
                            key={sess.session_id}
                            className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                            style={{ borderColor: "var(--border)" }}
                          >
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <StatusDot tone={statusTone} size="xs" />
                                <span className="mono font-semibold">{sess.session_id}</span>
                                {sess.is_primary && (
                                  <span className="badge-info">primary</span>
                                )}
                                <span
                                  className={
                                    sess.running
                                      ? "text-warning font-semibold"
                                      : sess.alive
                                        ? "text-success font-medium"
                                        : ""
                                  }
                                  style={
                                    !sess.running && !sess.alive
                                      ? { color: "var(--muted)" }
                                      : undefined
                                  }
                                >
                                  {sess.running ? "running" : sess.alive ? "idle" : "exited"}
                                </span>
                                <span
                                  className="mono tabular-nums"
                                  style={{ color: "var(--muted)" }}
                                  title={
                                    sessAge !== null
                                      ? `Session age: ${formatDuration(sessAge, "long")}`
                                      : undefined
                                  }
                                >
                                  age {formatDuration(sessAge)}
                                </span>
                              </div>
                              <div className="mono text-[11px] truncate" style={{ color: "var(--muted)" }}>
                                pid={sess.pid ?? "—"} · {sess.spawned_mode} · {sess.cwd}
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                className="btn-secondary px-2.5 py-0 min-h-7 h-7 text-xs"
                                title="Send SIGTERM"
                                disabled={busyId !== null}
                                onClick={() =>
                                  runOp(`kill:${sess.session_id}`, async () => {
                                    await api.killSession(ws.workspace_id, sess.session_id, "SIGTERM");
                                    return `Sent SIGTERM to ${sess.session_id}.`;
                                  })
                                }
                              >
                                SIGTERM
                              </button>
                              <button
                                type="button"
                                className="btn-secondary px-2.5 py-0 min-h-7 h-7 text-xs"
                                style={{ color: "var(--danger)", borderColor: "var(--danger-border)" }}
                                title="Send SIGKILL"
                                disabled={busyId !== null}
                                onClick={() => {
                                  if (sess.running) {
                                    setPendingConfirm({
                                      kind: "kill-pty",
                                      workspaceId: ws.workspace_id,
                                      sessionId: sess.session_id,
                                    });
                                  } else {
                                    runOp(`kill:${sess.session_id}`, async () => {
                                      await api.killSession(
                                        ws.workspace_id,
                                        sess.session_id,
                                        "SIGKILL",
                                      );
                                      return `Killed PTY session ${sess.session_id}.`;
                                    });
                                  }
                                }}
                              >
                                <OctagonX className="w-3.5 h-3.5" aria-hidden="true" />
                                SIGKILL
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

      <CreateWorkspaceDialog
        open={createOpen}
        config={snapshot.config}
        escapeBinaries={snapshot.escape_binaries}
        onClose={() => setCreateOpen(false)}
        onNotify={onNotify}
        onCreated={async (msg) => {
          const refreshed = await onRefresh();
          if (!refreshed) {
            onNotify("Workspace created, but failed to refresh state.", true);
          } else {
            onNotify(msg);
          }
        }}
      />

      <ConfirmDialog
        open={resetAllOpen}
        title="Close all active workspaces?"
        description="This terminates every active Task Workspace and PTY session across all connected AI clients."
        confirmLabel="Close all"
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

      <ConfirmDialog
        open={pendingConfirm !== null}
        title={
          pendingConfirm?.kind === "close-ws"
            ? `Close Active Workspace ${pendingConfirm.ws.workspace_id}?`
            : pendingConfirm?.kind === "kill-pty"
              ? `Force-Kill PTY Session ${pendingConfirm.sessionId}?`
              : ""
        }
        description={
          pendingConfirm?.kind === "close-ws"
            ? `This workspace currently has ${pendingConfirm.ws.in_flight} in-flight command(s) or running PTY session(s). Closing it terminates active processes immediately.`
            : pendingConfirm?.kind === "kill-pty"
              ? `Session ${pendingConfirm.sessionId} is currently running a command. Sending SIGKILL terminates the process immediately without cleanup.`
              : ""
        }
        confirmLabel={
          pendingConfirm?.kind === "close-ws" ? "Close Workspace" : "Send SIGKILL"
        }
        busy={
          pendingConfirm?.kind === "close-ws"
            ? busyId === `close:${pendingConfirm.ws.workspace_id}`
            : pendingConfirm?.kind === "kill-pty"
              ? busyId === `kill:${pendingConfirm.sessionId}`
              : false
        }
        onCancel={() => {
          if (busyId === null) setPendingConfirm(null);
        }}
        onConfirm={async () => {
          if (!pendingConfirm) return;
          if (pendingConfirm.kind === "close-ws") {
            const targetId = pendingConfirm.ws.workspace_id;
            await runOp(`close:${targetId}`, async () => {
              await api.closeWorkspace(targetId);
              return `Closed workspace ${targetId}.`;
            });
          } else {
            const { workspaceId, sessionId } = pendingConfirm;
            await runOp(`kill:${sessionId}`, async () => {
              await api.killSession(workspaceId, sessionId, "SIGKILL");
              return `Killed PTY session ${sessionId}.`;
            });
          }
          setPendingConfirm(null);
        }}
      />
    </div>
  );
}
