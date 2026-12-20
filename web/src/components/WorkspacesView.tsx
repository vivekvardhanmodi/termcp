import { useEffect, useMemo, useState } from "react";
import {
  FolderLock,
  FolderPlus,
  OctagonX,
  Play,
  RefreshCw,
  SlidersHorizontal,
  TerminalSquare,
  Trash2,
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
import { ConfirmDialog } from "./ConfirmDialog";
import {
  WorkspacePolicyEditor,
  compactPolicyOverride,
  hasPolicyOverride,
} from "./WorkspacePolicyEditor";

interface WorkspacesViewProps {
  snapshot: OverviewSnapshot;
  telemetry: CommandTelemetry | null;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
}

const MODE_BADGE: Record<string, string> = {
  allowlist: "badge-info",
  sandbox: "badge-success",
  unrestricted: "badge-danger",
};

type PendingConfirm =
  | { kind: "close-ws"; ws: WorkspaceInfo }
  | { kind: "kill-pty"; workspaceId: string; sessionId: string }
  | null;

export function WorkspacesView({
  snapshot,
  telemetry,
  onNotify,
  onRefresh,
}: WorkspacesViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [resetAllOpen, setResetAllOpen] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm>(null);
  const [snapshotAtMs, setSnapshotAtMs] = useState<number>(() => Date.now());
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const [createOpen, setCreateOpen] = useState(false);
  const [createPath, setCreatePath] = useState("");
  const [createKey, setCreateKey] = useState("");
  const [createMode, setCreateMode] = useState<SecurityMode | "auto">("auto");
  const [createSaveRule, setCreateSaveRule] = useState(false);
  const [createShowSettings, setCreateShowSettings] = useState(false);
  const [createOverride, setCreateOverride] = useState<WorkspacePolicyOverride>({});

  const [editingWsId, setEditingWsId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<WorkspacePolicyOverride>({});
  const [editModeDraft, setEditModeDraft] = useState<"allowlist" | "unrestricted" | "rule">("rule");

  const online = snapshot.serve.running && snapshot.ipc_connected;
  const serveHost = snapshot.serve.host || "127.0.0.1";
  const uiPort =
    Number(window.location.port) || (window.location.protocol === "https:" ? 443 : 80);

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

  const recentClosedStats = useMemo(() => {
    const activeIds = new Set(snapshot.workspaces.map((w) => w.workspace_id));
    return (telemetry?.workspace_command_stats ?? [])
      .filter((st) => !activeIds.has(st.workspace_id))
      .slice(0, 6);
  }, [snapshot.workspaces, telemetry]);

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
      if (editingWsId === ws.workspace_id) {
        setEditModeDraft(next);
      }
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
    const initial: WorkspacePolicyOverride = structuredClone(
      ws.policy_override ?? ws.rule_overrides ?? {},
    );
    setEditDraft(initial);
    setEditModeDraft(ws.mode_override ?? "rule");
    setEditingWsId(ws.workspace_id);
  }

  async function handleCreateWorkspace() {
    const cleanedPath = createPath.trim();
    if (!cleanedPath) {
      onNotify("Enter an absolute directory path (e.g. /home/user/project).", true);
      return;
    }
    const modeVal = createMode === "auto" ? null : createMode;
    const needsRuleForSandbox =
      modeVal === "sandbox" && snapshot.config.mode !== "sandbox";
    const saveAsRule = createSaveRule || needsRuleForSandbox;
    const compacted = compactPolicyOverride(createOverride);

    await runOp("create-workspace", async () => {
      const res = await api.createWorkspace({
        path: cleanedPath,
        key: createKey.trim() || null,
        reuse_existing: false,
        mode: modeVal,
        policy_override: compacted,
        save_as_rule: saveAsRule,
      });
      setCreateOpen(false);
      setCreatePath("");
      setCreateKey("");
      setCreateMode("auto");
      setCreateSaveRule(false);
      setCreateShowSettings(false);
      setCreateOverride({});
      const wid = res.workspace?.workspace_id ?? "workspace";
      return saveAsRule
        ? `Created workspace ${wid} and saved path rule.`
        : `Created workspace ${wid}.`;
    });
  }

  async function handleApplyWorkspacePolicy(ws: WorkspaceInfo, saveAsRule: boolean) {
    const compacted = compactPolicyOverride(editDraft);
    const isSandboxLocked = ws.is_sandbox || ws.config_mode === "sandbox";
    const modePayload = isSandboxLocked
      ? undefined
      : editModeDraft === "rule"
        ? null
        : editModeDraft;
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

  const createEffectiveMode: SecurityMode =
    createMode === "auto" ? snapshot.config.mode : createMode;
  const createSandboxRequiresRule =
    createMode === "sandbox" && snapshot.config.mode !== "sandbox";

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

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight tabular-nums">
            {online ? `Workspaces (${snapshot.workspaces.length})` : "Workspaces"}
          </h1>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            Non-sandbox Task Workspaces can switch live between <code>allowlist</code> and{" "}
            <code>unrestricted</code>. Sandbox Task Workspaces must be closed and reopened to change isolation.
          </p>
        </div>
        {online && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn-primary text-sm"
              disabled={busyId !== null}
              onClick={() => setCreateOpen((prev) => !prev)}
            >
              <FolderPlus className="w-4 h-4" aria-hidden="true" />
              New Workspace
            </button>
            <button
              type="button"
              className="btn-secondary text-sm"
              disabled={busyId !== null}
              onClick={() => runOp("refresh", async () => {})}
            >
              <RefreshCw
                className={`w-4 h-4 ${busyId === "refresh" ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              Refresh
            </button>
            <button
              type="button"
              disabled={snapshot.workspaces.length === 0 || busyId !== null}
              onClick={() => setResetAllOpen(true)}
              className="btn-danger text-sm"
            >
              Close All Workspaces
            </button>
          </div>
        )}
      </div>

      {online && createOpen && (
        <section
          aria-label="Create Workspace"
          className="card p-5 space-y-4 border-2"
          style={{ borderColor: "var(--border-strong)" }}
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold tracking-tight">Create Workspace</h2>
              <p className="text-xs" style={{ color: "var(--muted)" }}>
                Create an isolated workspace with its own mode and permissions without changing
                global defaults or other workspaces.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2 space-y-1">
              <label htmlFor="create-ws-path" className="block text-xs font-medium">
                Directory Path
              </label>
              <input
                id="create-ws-path"
                type="text"
                placeholder="/home/user/Projects/my-app"
                className="input-ctrl mono text-sm"
                disabled={busyId !== null}
                value={createPath}
                onChange={(e) => setCreatePath(e.target.value)}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="create-ws-key" className="block text-xs font-medium">
                Optional Key
              </label>
              <input
                id="create-ws-key"
                type="text"
                placeholder="e.g. my-app"
                className="input-ctrl mono text-sm"
                disabled={busyId !== null}
                value={createKey}
                onChange={(e) => setCreateKey(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-end gap-4">
            <div className="space-y-1">
              <label htmlFor="create-ws-mode" className="block text-xs font-medium">
                Security Mode
              </label>
              <select
                id="create-ws-mode"
                className="input-ctrl w-auto min-w-52 text-xs py-1.5 min-h-9 h-9 mono"
                disabled={busyId !== null}
                value={createMode}
                onChange={(e) => {
                  const next = e.target.value as SecurityMode | "auto";
                  setCreateMode(next);
                  if (next === "sandbox" && snapshot.config.mode !== "sandbox") {
                    setCreateSaveRule(true);
                  }
                }}
              >
                <option value="auto">Auto (default: {snapshot.config.mode})</option>
                <option value="allowlist">allowlist</option>
                <option value="sandbox">sandbox</option>
                <option value="unrestricted">unrestricted</option>
              </select>
            </div>

            <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer pb-2">
              <input
                type="checkbox"
                disabled={busyId !== null || createSandboxRequiresRule}
                checked={createSaveRule || createSandboxRequiresRule}
                onChange={(e) => setCreateSaveRule(e.target.checked)}
              />
              <span>
                Save as persistent Path Rule
                {createSandboxRequiresRule ? " (required for sandbox)" : ""}
              </span>
            </label>

            <button
              type="button"
              className="btn-secondary text-xs min-h-8 h-8 px-2.5 ml-auto"
              onClick={() => setCreateShowSettings((prev) => !prev)}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
              {createShowSettings ? "Hide Custom Settings" : "Custom Settings"}
            </button>
          </div>

          {createShowSettings && (
            <div
              className="p-4 rounded-lg border"
              style={{ backgroundColor: "var(--surface-2)", borderColor: "var(--border)" }}
            >
              <WorkspacePolicyEditor
                effectiveMode={createEffectiveMode}
                baseConfig={snapshot.config}
                escapeBinaries={snapshot.escape_binaries}
                value={createOverride}
                onChange={setCreateOverride}
                disabled={busyId !== null}
                idPrefix="create-ws"
              />
            </div>
          )}

          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <button
              type="button"
              className="btn-secondary text-sm"
              disabled={busyId !== null}
              onClick={() => setCreateOpen(false)}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn-primary text-sm"
              disabled={busyId !== null || !createPath.trim()}
              onClick={handleCreateWorkspace}
            >
              {busyId === "create-workspace" ? "Creating..." : "Create Workspace"}
            </button>
          </div>
        </section>
      )}

      {!online ? (
        <div className="space-y-4">
          <div className="card p-8 text-center space-y-3">
            <TerminalSquare className="w-8 h-8 mx-auto" style={{ color: "var(--muted)" }} aria-hidden="true" />
            <h2 className="text-base font-semibold tracking-tight">
              MCP Server Control Socket Offline
            </h2>
            <p className="text-sm max-w-md mx-auto" style={{ color: "var(--muted)" }}>
              Start <code>mcp-term serve</code> to inspect live Task Workspaces, toggle per-workspace
              Mode Overrides, or manage running PTY sessions.
            </p>
            <div className="pt-1">
              <button
                type="button"
                className="btn-primary text-sm"
                disabled={busyId !== null}
                onClick={handleStartServer}
              >
                <Play className="w-4 h-4" aria-hidden="true" />
                {busyId === "start-serve" ? "Starting..." : "Start MCP Server"}
              </button>
            </div>
          </div>

          {recentClosedStats.length > 0 && (
            <section className="card p-5 space-y-3">
              <h2 className="text-base font-semibold tracking-tight">
                Recent Closed Workspaces ({recentClosedStats.length})
              </h2>
              <div
                className="border rounded-lg divide-y divide-[var(--border)] text-xs"
                style={{ borderColor: "var(--border)" }}
              >
                {recentClosedStats.map((st) => (
                  <div
                    key={st.workspace_id}
                    className="px-3 py-2 flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="min-w-0 flex items-center gap-2">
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
      ) : snapshot.workspaces.length === 0 ? (
        <div className="card p-8 text-center space-y-3 text-sm" style={{ color: "var(--muted)" }}>
          <p>
            No active Task Workspaces right now. Create one here or let an AI client call{" "}
            <code>create_workspace</code>.
          </p>
          <button
            type="button"
            className="btn-primary text-sm"
            onClick={() => setCreateOpen(true)}
          >
            <FolderPlus className="w-4 h-4" aria-hidden="true" />
            New Workspace
          </button>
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
            const ttlLow = wsTtl < 300;
            const hasCustomPolicy =
              hasPolicyOverride(ws.policy_override) || hasPolicyOverride(ws.rule_overrides);
            const isEditing = editingWsId === ws.workspace_id;
            return (
              <article key={ws.workspace_id} className="card p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="mono font-semibold text-base">{ws.workspace_id}</span>
                      <span
                        className={`px-2 py-0.5 ${MODE_BADGE[ws.effective_mode] ?? "badge-info"}`}
                      >
                        {ws.effective_mode}
                      </span>
                      {ws.mode_override && (
                        <span className="badge-warning px-2 py-0.5">
                          Override (rule: {ws.config_mode})
                        </span>
                      )}
                      {hasCustomPolicy && (
                        <span className="badge-info px-2 py-0.5">
                          {hasPolicyOverride(ws.policy_override)
                            ? "Custom live policy"
                            : "Custom rule policy"}
                        </span>
                      )}
                      {ws.key && (
                        <span className="chip px-2 py-0.5 mono">key={ws.key}</span>
                      )}
                    </div>
                    <p className="text-xs mono break-all" style={{ color: "var(--muted)" }}>
                      cwd: {ws.cwd}
                      {ws.is_sandbox && ws.sandbox_root
                        ? ` (Sandbox Root: ${ws.sandbox_root})`
                        : ""}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {ws.is_sandbox || ws.config_mode === "sandbox" ? (
                      <span
                        className="chip px-2.5 py-1.5"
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
                      <div className="flex items-center gap-1.5">
                        <label htmlFor={`mode-${ws.workspace_id}`} className="text-xs font-medium">
                          Mode:
                        </label>
                        <select
                          id={`mode-${ws.workspace_id}`}
                          className="input-ctrl w-auto text-xs py-1 min-h-8 h-8"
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
                      className={`btn-secondary min-h-8 h-8 px-2.5 py-1 text-xs ${
                        isEditing ? "border-strong" : ""
                      }`}
                      disabled={busyId !== null}
                      onClick={() => openWorkspaceSettings(ws)}
                    >
                      <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
                      Settings
                    </button>

                    <button
                      type="button"
                      className="btn-secondary min-h-8 h-8 px-2.5 py-1 text-xs text-danger"
                      disabled={busyId !== null}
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
                      Close
                    </button>
                  </div>
                </div>

                {isEditing && (
                  <div
                    className="p-4 rounded-lg border space-y-4"
                    style={{ backgroundColor: "var(--surface-2)", borderColor: "var(--border)" }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold">
                          Workspace Permissions &amp; Settings
                        </h3>
                        <p className="text-xs" style={{ color: "var(--muted)" }}>
                          Applies only to <code className="mono">{ws.workspace_id}</code> (or save
                          as a Path Rule for{" "}
                          <code className="mono">{ws.host_root_path || ws.root_path}</code>).
                        </p>
                      </div>
                    </div>

                    <WorkspacePolicyEditor
                      effectiveMode={
                        ws.is_sandbox || ws.config_mode === "sandbox"
                          ? "sandbox"
                          : editModeDraft === "rule"
                            ? ws.config_mode
                            : editModeDraft
                      }
                      baseConfig={snapshot.config}
                      escapeBinaries={snapshot.escape_binaries}
                      value={editDraft}
                      onChange={setEditDraft}
                      disabled={busyId !== null}
                      idPrefix={`ws-${ws.workspace_id}`}
                    />

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t" style={{ borderColor: "var(--border)" }}>
                      <button
                        type="button"
                        className="btn-secondary text-xs min-h-8 h-8 px-2.5"
                        disabled={busyId !== null}
                        onClick={() => handleResetWorkspacePolicy(ws)}
                      >
                        Reset Live Overrides
                      </button>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          className="btn-secondary text-xs min-h-8 h-8 px-3"
                          disabled={busyId !== null}
                          onClick={() => handleApplyWorkspacePolicy(ws, true)}
                        >
                          Save as Path Rule
                        </button>
                        <button
                          type="button"
                          className="btn-primary text-xs min-h-8 h-8 px-3"
                          disabled={busyId !== null}
                          onClick={() => handleApplyWorkspacePolicy(ws, false)}
                        >
                          Apply to Workspace
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* 4-Cell Telemetry Strip */}
                <div
                  className="border rounded-lg grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--border)] text-xs"
                  style={{ borderColor: "var(--border)" }}
                >
                  <div
                    className="px-3 py-2"
                    title={wsAge !== null ? `Workspace age: ${formatDuration(wsAge, "long")}` : undefined}
                  >
                    <div style={{ color: "var(--muted)" }}>Age / Idle</div>
                    <div className="font-semibold tabular-nums mt-0.5">
                      {formatDuration(wsAge)} / {formatDuration(wsIdle)}
                    </div>
                  </div>
                  <div className="px-3 py-2">
                    <div style={{ color: "var(--muted)" }}>TTL Remaining</div>
                    <div
                      className={`font-semibold tabular-nums mt-0.5 ${
                        ttlLow ? "text-warning" : ""
                      }`}
                    >
                      {formatDuration(wsTtl)}
                    </div>
                  </div>
                  <div className="px-3 py-2">
                    <div style={{ color: "var(--muted)" }}>In-Flight</div>
                    <div
                      className={`font-semibold tabular-nums mt-0.5 ${
                        ws.in_flight > 0 ? "text-warning" : ""
                      }`}
                    >
                      {ws.in_flight}
                    </div>
                  </div>
                  <div className="px-3 py-2">
                    <div style={{ color: "var(--muted)" }}>Commands / Blocked</div>
                    <div className="font-semibold tabular-nums mt-0.5">
                      <span>{totalCmds}</span>{" "}
                      <span className="font-normal" style={{ color: "var(--muted)" }}>
                        ({cmds1h} in 1h, {cmds1m}/m)
                      </span>
                      {blockedCmds > 0 && (
                        <span className="text-danger"> · {blockedCmds} blocked</span>
                      )}
                    </div>
                  </div>
                </div>

                {ws.loaded_skills.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <span style={{ color: "var(--muted)" }}>Loaded skills:</span>
                    {ws.loaded_skills.map((skill) => (
                      <span key={skill} className="chip px-2 py-0.5 mono">
                        {skill}
                      </span>
                    ))}
                  </div>
                )}

                {/* Active PTY Sessions */}
                <div className="space-y-2">
                  <h2
                    className="text-xs uppercase tracking-wider font-semibold"
                    style={{ color: "var(--muted)" }}
                  >
                    PTY Sessions ({ws.sessions.length})
                  </h2>
                  {ws.sessions.length === 0 ? (
                    <p className="text-xs" style={{ color: "var(--muted)" }}>
                      No spawned PTY yet (spawns lazily on first <code>exec_command</code>).
                    </p>
                  ) : (
                    <div
                      className="border rounded-lg divide-y divide-[var(--border)]"
                      style={{ borderColor: "var(--border)" }}
                    >
                      {ws.sessions.map((sess) => {
                        const sessAge =
                          typeof sess.age_seconds === "number"
                            ? sess.age_seconds + elapsedSec
                            : null;
                        return (
                          <div
                            key={sess.session_id}
                            className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                          >
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="mono font-semibold">{sess.session_id}</span>
                                {sess.is_primary && (
                                  <span className="badge-info px-1.5 py-0.5 text-[11px] font-medium">
                                    primary
                                  </span>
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
                                  className="tabular-nums"
                                  style={{ color: "var(--muted)" }}
                                  title={
                                    sessAge !== null
                                      ? `Session age: ${formatDuration(sessAge, "long")}`
                                      : undefined
                                  }
                                >
                                  · age {formatDuration(sessAge)}
                                </span>
                              </div>
                              <div className="mono truncate" style={{ color: "var(--muted)" }}>
                                pid={sess.pid ?? "—"} · {sess.spawned_mode} · {sess.cwd}
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                className="btn-secondary px-2.5 py-1 min-h-8 h-8 text-xs"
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
                                className="btn-danger px-2.5 py-1 min-h-8 h-8 text-xs"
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
