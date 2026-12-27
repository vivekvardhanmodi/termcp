import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Keyboard,
  Layers,
  Monitor,
  Moon,
  ScrollText,
  Search,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { api } from "./api";
import { ApprovalDialog } from "./components/ApprovalDialog";
import { AuditView } from "./components/AuditView";
import {
  CommandPalette,
  type NavOptions,
  type NavTabId,
  ShortcutsDialog,
} from "./components/CommandPalette";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { OverviewView } from "./components/OverviewView";
import { PolicyView } from "./components/PolicyView";
import { SetupView } from "./components/SetupView";
import { BrandMark, Kbd, SkeletonOverview, StatusDot } from "./components/ui";
import { WorkspacesView } from "./components/WorkspacesView";
import { useCommandTelemetry } from "./hooks/useCommandTelemetry";
import type { OverviewSnapshot } from "./types";

type ThemePref = "system" | "light" | "dark";

const VALID_TABS: NavTabId[] = ["overview", "workspaces", "audit", "policy", "setup"];

function readInitialTab(): NavTabId {
  const hash = window.location.hash.replace(/^#/, "").trim().toLowerCase();
  return VALID_TABS.includes(hash as NavTabId) ? (hash as NavTabId) : "overview";
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    target.isContentEditable
  );
}

export function App() {
  const [tab, setTab] = useState<NavTabId>(readInitialTab);
  const [snapshot, setSnapshot] = useState<OverviewSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<{ msg: string; isError: boolean; id: number } | null>(null);
  const [toastPaused, setToastPaused] = useState(false);
  const [policyDirty, setPolicyDirty] = useState(false);
  const [staleBundle, setStaleBundle] = useState(false);
  const [pendingNav, setPendingNav] = useState<{ tab: NavTabId; options?: NavOptions } | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [createWorkspaceSeq, setCreateWorkspaceSeq] = useState(0);
  const [auditFilterPreset, setAuditFilterPreset] = useState<{
    allowed?: "all" | "true" | "false";
    workspaceId?: string;
    tool?: string;
    query?: string;
    seq: number;
  } | null>(null);
  const [policySectionPreset, setPolicySectionPreset] = useState<{
    section: "allowlist" | "sandbox" | "tools" | "limits" | "emails";
    seq: number;
  } | null>(null);
  const [theme, setTheme] = useState<ThemePref>(() => {
    const saved = localStorage.getItem("mcp_term_theme");
    return saved === "light" || saved === "dark" ? saved : "system";
  });

  const refreshReqIdRef = useRef(0);
  const refreshInFlightRef = useRef(0);
  const initialBuildIdRef = useRef<string | null>(null);
  const policyDirtyRef = useRef(false);
  const toastSeqRef = useRef(0);
  const chordRef = useRef<{ key: string; at: number } | null>(null);
  const commandTelemetry = useCommandTelemetry(snapshot);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") {
      root.removeAttribute("data-theme");
      localStorage.removeItem("mcp_term_theme");
    } else {
      root.setAttribute("data-theme", theme);
      localStorage.setItem("mcp_term_theme", theme);
    }
  }, [theme]);

  useEffect(() => {
    policyDirtyRef.current = policyDirty;
  }, [policyDirty]);

  useEffect(() => {
    if (!policyDirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [policyDirty]);

  useEffect(() => {
    if (window.location.hash !== `#${tab}`) {
      window.history.replaceState(null, "", `#${tab}`);
    }
    window.scrollTo(0, 0);
    document.documentElement.scrollTop = 0;
    document.body.scrollTop = 0;
    const raf = window.requestAnimationFrame(() => {
      window.scrollTo(0, 0);
      document.documentElement.scrollTop = 0;
    });
    return () => window.cancelAnimationFrame(raf);
  }, [tab]);

  useEffect(() => {
    const onHash = () => {
      const next = readInitialTab();
      if (next !== tab) {
        if (tab === "policy" && policyDirtyRef.current) {
          window.history.replaceState(null, "", "#policy");
          setPendingNav({ tab: next });
        } else {
          setTab(next);
        }
      }
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [tab]);

  useEffect(() => {
    if (!policyDirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [policyDirty]);

  const notify = useCallback((msg: string, isError = false) => {
    toastSeqRef.current += 1;
    setToast({ msg, isError, id: toastSeqRef.current });
    setToastPaused(false);
  }, []);

  useEffect(() => {
    if (!toast || toastPaused) return;
    const id = window.setTimeout(() => setToast(null), toast.isError ? 6000 : 4200);
    return () => window.clearTimeout(id);
  }, [toast, toastPaused]);

  const checkBuildId = useCallback((data: OverviewSnapshot) => {
    const bid = data.ui_build_id;
    if (!bid || bid === "none") return;
    if (initialBuildIdRef.current === null) {
      initialBuildIdRef.current = bid;
    } else if (initialBuildIdRef.current !== bid) {
      let alreadyReloaded = false;
      try {
        alreadyReloaded = sessionStorage.getItem("mcp_term_reloaded_build_id") === bid;
      } catch {
        alreadyReloaded = true;
      }
      if (!policyDirtyRef.current && !alreadyReloaded) {
        try {
          sessionStorage.setItem("mcp_term_reloaded_build_id", bid);
        } catch {
          // ignore storage quota errors
        }
        window.location.reload();
      } else {
        setStaleBundle(true);
      }
    }
  }, []);

  const refresh = useCallback(async (refreshTunnel = false): Promise<boolean> => {
    const reqId = ++refreshReqIdRef.current;
    refreshInFlightRef.current += 1;
    try {
      const data = await api.getOverview(refreshTunnel);
      if (reqId === refreshReqIdRef.current) {
        checkBuildId(data);
        setSnapshot(data);
        setLoadError(null);
      }
      return true;
    } catch (err) {
      if (reqId === refreshReqIdRef.current) {
        setLoadError(err instanceof Error ? err.message : String(err));
      }
      return false;
    } finally {
      refreshInFlightRef.current = Math.max(0, refreshInFlightRef.current - 1);
    }
  }, [checkBuildId]);

  useEffect(() => {
    refresh();
    const es = new EventSource("/api/events");
    es.addEventListener("snapshot", (ev) => {
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as OverviewSnapshot;
        checkBuildId(parsed);
        if (refreshInFlightRef.current === 0) {
          setSnapshot(parsed);
        }
        setLoadError(null);
        setSseConnected(true);
      } catch {
        // ignore malformed chunk
      }
    });
    es.addEventListener("error", (ev) => {
      const raw = "data" in ev ? (ev as MessageEvent).data : undefined;
      if (typeof raw === "string" && raw) {
        try {
          const parsed = JSON.parse(raw) as { error?: string };
          if (parsed.error) {
            setLoadError(parsed.error);
            return;
          }
        } catch {
          // fall through to connection error
        }
      }
      setSseConnected(false);
    });
    es.onopen = () => setSseConnected(true);
    return () => es.close();
  }, [refresh, checkBuildId]);

  const applyNavOptions = useCallback((nextTab: NavTabId, options?: NavOptions) => {
    if (
      nextTab === "audit" &&
      (options?.auditAllowed !== undefined ||
        options?.auditWorkspace !== undefined ||
        options?.auditTool !== undefined ||
        options?.auditQuery !== undefined)
    ) {
      setAuditFilterPreset((prev) => ({
        allowed: options?.auditAllowed,
        workspaceId: options?.auditWorkspace,
        tool: options?.auditTool,
        query: options?.auditQuery,
        seq: (prev?.seq ?? 0) + 1,
      }));
    }
    if (nextTab === "workspaces" && options?.openCreateWorkspace) {
      setCreateWorkspaceSeq((n) => n + 1);
    }
    if (nextTab === "policy" && options?.policySection) {
      setPolicySectionPreset((prev) => ({
        section: options.policySection!,
        seq: (prev?.seq ?? 0) + 1,
      }));
    }
  }, []);

  const navigateTo = useCallback(
    (nextTab: NavTabId, options?: NavOptions) => {
      if (nextTab === tab) {
        applyNavOptions(nextTab, options);
        return;
      }
      if (tab === "policy" && policyDirtyRef.current) {
        setPendingNav({ tab: nextTab, options });
        return;
      }
      applyNavOptions(nextTab, options);
      setTab(nextTab);
    },
    [tab, applyNavOptions],
  );

  const cycleTheme = useCallback(() => {
    setTheme((prev) => (prev === "system" ? "dark" : prev === "dark" ? "light" : "system"));
  }, []);

  const handleQuickAction = useCallback(
    async (
      action: "start-serve" | "stop-serve" | "restart-serve" | "tunnel-up" | "tunnel-down",
    ) => {
      if (!snapshot) return;
      const host = snapshot.serve.host || "127.0.0.1";
      const port = snapshot.serve.port || 8000;
      try {
        if (action === "start-serve") {
          const res = await api.startServe(host, port);
          notify(res.serve.running ? "MCP Server started." : "Server did not stay running.", !res.serve.running);
        } else if (action === "stop-serve") {
          await api.stopServe();
          notify("MCP Server stopped.");
        } else if (action === "restart-serve") {
          const res = await api.restartServe(host, port);
          notify(res.serve.running ? "MCP Server restarted." : "Server failed to restart.", !res.serve.running);
        } else if (action === "tunnel-up") {
          const res = await api.tunnelUp(port);
          notify(res.status.active ? "Tailscale Funnel enabled." : "Funnel did not report active.", !res.status.active);
        } else {
          await api.tunnelDown();
          notify("Tailscale Funnel disabled.");
        }
        await refresh(true);
      } catch (err) {
        notify(err instanceof Error ? err.message : String(err), true);
      }
    },
    [snapshot, notify, refresh],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      if (paletteOpen || shortcutsOpen || (snapshot?.pending_approvals.length ?? 0) > 0) {
        return;
      }
      if (isEditableElement(e.target) || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      const key = e.key.toLowerCase();
      if (key === "?") {
        e.preventDefault();
        setShortcutsOpen(true);
        return;
      }
      const now = Date.now();
      if (chordRef.current && chordRef.current.key === "g" && now - chordRef.current.at < 900) {
        chordRef.current = null;
        const map: Record<string, NavTabId> = {
          o: "overview",
          w: "workspaces",
          a: "audit",
          p: "policy",
          s: "setup",
        };
        if (map[key]) {
          e.preventDefault();
          navigateTo(map[key]);
        }
        return;
      }
      if (key === "g") {
        chordRef.current = { key: "g", at: now };
      } else {
        chordRef.current = null;
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [paletteOpen, shortcutsOpen, snapshot?.pending_approvals.length, navigateTo]);

  const pendingApprovalsCount = snapshot?.pending_approvals.length ?? 0;
  const setupIncomplete = snapshot ? !snapshot.secrets.oauth_configured : false;

  const navItems: {
    id: NavTabId;
    label: string;
    group: "ops" | "cfg";
    icon: React.ReactNode;
    badge?: number;
    dot?: "warning" | "danger";
  }[] = [
    {
      id: "overview",
      label: "Overview",
      group: "ops",
      icon: <Activity className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "workspaces",
      label: "Workspaces",
      group: "ops",
      icon: <Layers className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
      badge: snapshot?.workspaces.length || undefined,
    },
    {
      id: "audit",
      label: "Audit",
      group: "ops",
      icon: <ScrollText className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "policy",
      label: "Policy & Rules",
      group: "cfg",
      icon: <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
      dot: policyDirty ? "warning" : undefined,
    },
    {
      id: "setup",
      label: "Setup & Secrets",
      group: "cfg",
      icon: <KeyRound className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
      dot: setupIncomplete ? "warning" : undefined,
    },
  ];

  const themeIcon =
    theme === "light" ? (
      <Sun className="w-3.5 h-3.5" aria-hidden="true" />
    ) : theme === "dark" ? (
      <Moon className="w-3.5 h-3.5" aria-hidden="true" />
    ) : (
      <Monitor className="w-3.5 h-3.5" aria-hidden="true" />
    );

  return (
    <div className="min-h-screen flex flex-col">
      <header
        className="sticky top-0 z-30 border-b backdrop-blur-md"
        style={{
          backgroundColor: "var(--surface-header)",
          borderColor: "var(--border)",
        }}
      >
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-auto md:h-14 py-2 md:py-0 flex flex-wrap md:flex-nowrap items-center justify-between gap-x-5 gap-y-2">
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => navigateTo("overview")}
              className="flex items-center gap-2.5 cursor-pointer rounded-md focus-visible:outline-offset-4"
              aria-label="mcp-term Control Plane Home"
            >
              <BrandMark className="w-7 h-7 shrink-0" />
              <div className="text-left leading-none">
                <span className="text-sm font-semibold tracking-tight block">
                  mcp-term
                </span>
                <span
                  className="text-[11px] font-medium block mt-0.5"
                  style={{ color: "var(--muted)" }}
                >
                  Control Plane
                </span>
              </div>
            </button>
          </div>

          <nav
            aria-label="Primary"
            className="order-3 md:order-2 w-full md:w-auto flex flex-wrap md:flex-nowrap items-center gap-0.5 py-0.5"
          >
            {navItems.map((item, idx) => {
              const active = tab === item.id;
              const prevGroup = idx > 0 ? navItems[idx - 1].group : item.group;
              return (
                <div key={item.id} className="inline-flex items-center">
                  {idx > 0 && item.group !== prevGroup && (
                    <span
                      aria-hidden="true"
                      className="hidden md:block w-px h-4 mx-2"
                      style={{ backgroundColor: "var(--border-strong)" }}
                    />
                  )}
                  <button
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => navigateTo(item.id)}
                    className="nav-tab"
                  >
                    <span style={{ color: active ? "var(--text)" : "var(--subtle)" }}>
                      {item.icon}
                    </span>
                    <span>{item.label}</span>
                    {item.badge !== undefined && (
                      <span
                        className="px-1.5 py-0.5 rounded text-[11px] leading-none font-semibold tabular-nums"
                        style={{
                          backgroundColor: active
                            ? "var(--nav-badge-active-bg)"
                            : "var(--nav-badge-bg)",
                          color: "var(--text)",
                        }}
                      >
                        {item.badge}
                      </span>
                    )}
                    {item.dot && (
                      <StatusDot
                        tone={item.dot}
                        size="xs"
                        title={item.id === "policy" ? "Unsaved changes" : "Incomplete setup"}
                      />
                    )}
                  </button>
                </div>
              );
            })}
          </nav>

          <div className="order-2 md:order-3 md:ml-auto flex items-center gap-1.5 shrink-0">
            {snapshot && (
              <button
                type="button"
                onClick={() => navigateTo("overview")}
                title={
                  snapshot.serve.running
                    ? `MCP Server running on ${snapshot.serve.host}:${snapshot.serve.port}${snapshot.tunnel.active ? " · Funnel active" : ""}`
                    : "MCP Server stopped — click to manage"
                }
                className="hidden xl:inline-flex items-center gap-2 h-8 px-2.5 rounded-lg border text-xs cursor-pointer transition-colors hover:bg-[var(--surface-2)]"
                style={{
                  borderColor: "var(--border)",
                  backgroundColor: "var(--surface)",
                  color: "var(--muted)",
                }}
              >
                <span className="inline-flex items-center gap-1.5">
                  <StatusDot tone={snapshot.serve.running ? "success" : "muted"} size="xs" />
                  <span className="mono tabular-nums" style={{ color: "var(--text)" }}>
                    {snapshot.serve.running ? `:${snapshot.serve.port}` : "offline"}
                  </span>
                </span>
                {snapshot.tunnel.active && (
                  <>
                    <span aria-hidden="true" style={{ color: "var(--border-strong)" }}>|</span>
                    <span className="inline-flex items-center gap-1 text-success font-medium">
                      Funnel
                    </span>
                  </>
                )}
              </button>
            )}

            {pendingApprovalsCount > 0 && (
              <span className="badge-warning mono tabular-nums">
                {pendingApprovalsCount} pending
              </span>
            )}

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
              className="btn-secondary min-h-8 h-8 px-2.5 py-0 text-xs gap-2"
              style={{ color: "var(--muted)" }}
            >
              <Search className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="hidden lg:inline">Search</span>
              <span className="hidden sm:inline-flex items-center gap-0.5">
                <Kbd>⌘K</Kbd>
              </span>
            </button>

            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              aria-label="Keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              className="btn-ghost hidden sm:inline-flex min-h-8 h-8 w-8 p-0"
            >
              <Keyboard className="w-3.5 h-3.5" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={cycleTheme}
              className="btn-secondary min-h-8 h-8 px-2 py-0 text-xs"
              title={`Theme: ${theme} (click to cycle)`}
              aria-label={`Color theme: ${theme}. Click to cycle.`}
            >
              {themeIcon}
              <span className="hidden sm:inline capitalize">{theme}</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full max-w-7xl mx-auto p-4 sm:p-6">
        {staleBundle && (
          <div
            role="alert"
            className="card p-3 mb-4 bg-warning-surface flex flex-wrap items-center justify-between gap-3 text-xs"
          >
            <span>
              Control Plane UI was updated on disk. Save or discard unsaved Policy changes, then reload.
            </span>
            <button
              type="button"
              className="btn-primary px-2.5 py-1 min-h-7 h-7 text-xs shrink-0"
              onClick={() => window.location.reload()}
            >
              Reload UI
            </button>
          </div>
        )}
        {loadError && snapshot && (
          <div
            role="alert"
            className="card p-3 mb-4 bg-danger-surface flex flex-wrap items-center justify-between gap-3 text-xs"
          >
            <div className="min-w-0">
              <span className="font-semibold text-danger">Refresh error:</span>{" "}
              <span className="mono break-all">{loadError}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                className="btn-secondary px-2.5 py-1 min-h-7 h-7 text-xs"
                onClick={() => refresh()}
              >
                Retry
              </button>
              <button
                type="button"
                className="btn-ghost px-2 py-1 min-h-7 h-7 text-xs"
                onClick={() => setLoadError(null)}
              >
                Dismiss
              </button>
            </div>
          </div>
        )}
        {loadError && !snapshot ? (
          <div className="card p-8 text-center space-y-3 max-w-md mx-auto mt-10">
            <AlertCircle className="w-7 h-7 text-danger mx-auto" aria-hidden="true" />
            <p className="font-semibold text-sm">Failed to load Control Plane state</p>
            <p className="text-xs mono break-all" style={{ color: "var(--muted)" }}>
              {loadError}
            </p>
            <button type="button" className="btn-primary" onClick={() => refresh()}>
              Retry connection
            </button>
          </div>
        ) : !snapshot ? (
          <SkeletonOverview />
        ) : (
          <div key={tab} className="view-enter">
            {tab === "overview" && (
              <OverviewView
                snapshot={snapshot}
                telemetry={commandTelemetry}
                onNotify={notify}
                onRefresh={refresh}
                onNavigate={navigateTo}
              />
            )}
            {tab === "workspaces" && (
              <WorkspacesView
                snapshot={snapshot}
                telemetry={commandTelemetry}
                onNotify={notify}
                onRefresh={refresh}
                onNavigate={navigateTo}
                openCreateSeq={createWorkspaceSeq}
              />
            )}
            {tab === "policy" && (
              <PolicyView
                snapshot={snapshot}
                onNotify={notify}
                onRefresh={refresh}
                onDirtyChange={setPolicyDirty}
                sectionPreset={policySectionPreset}
              />
            )}
            {tab === "audit" && (
              <AuditView
                snapshot={snapshot}
                onNotify={notify}
                filterPreset={auditFilterPreset}
              />
            )}
            {tab === "setup" && (
              <SetupView
                snapshot={snapshot}
                onNotify={notify}
                onRefresh={refresh}
                onNavigate={navigateTo}
              />
            )}
          </div>
        )}
      </main>

      <footer
        className="border-t mt-8"
        style={{ borderColor: "var(--border)" }}
      >
        <div
          className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-2 text-[11px]"
          style={{ color: "var(--muted)" }}
        >
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <StatusDot tone={sseConnected ? "success" : "warning"} size="xs" />
              <span>{sseConnected ? "SSE connected" : "Reconnecting"}</span>
            </span>
            <span aria-hidden="true">·</span>
            <span>Loopback only</span>
            {snapshot?.config_path && (
              <>
                <span aria-hidden="true" className="hidden sm:inline">·</span>
                <span className="hidden sm:inline mono truncate max-w-sm" title={snapshot.config_path}>
                  {snapshot.config_path}
                </span>
              </>
            )}
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hover:underline cursor-pointer"
            >
              Search <Kbd>⌘K</Kbd>
            </button>
            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              className="hover:underline cursor-pointer"
            >
              Shortcuts <Kbd>?</Kbd>
            </button>
          </div>
        </div>
      </footer>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        snapshot={snapshot}
        onNavigate={navigateTo}
        onCycleTheme={cycleTheme}
        onNotify={notify}
        onQuickAction={handleQuickAction}
      />

      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />

      <ApprovalDialog
        pendingApprovals={snapshot?.pending_approvals ?? []}
        escapeBinaries={snapshot?.escape_binaries ?? []}
        desktopNotificationsEnabled={snapshot?.config.allowlist.desktop_notifications ?? true}
        onNotify={notify}
        onRefresh={refresh}
      />

      <ConfirmDialog
        open={pendingNav !== null}
        title="Discard unsaved policy changes?"
        description="You have unsaved changes in Policy & Rules. Leaving this tab will discard them."
        confirmLabel="Discard & switch"
        danger={false}
        onCancel={() => setPendingNav(null)}
        onConfirm={() => {
          if (pendingNav) {
            policyDirtyRef.current = false;
            setPolicyDirty(false);
            applyNavOptions(pendingNav.tab, pendingNav.options);
            setTab(pendingNav.tab);
          }
          setPendingNav(null);
        }}
      />

      <div
        role="region"
        aria-label="Notifications"
        className="fixed bottom-4 right-4 z-50 pointer-events-none max-w-sm w-[calc(100vw-2rem)] sm:w-auto"
      >
        {toast && (
          <div
            key={toast.id}
            role="status"
            aria-live={toast.isError ? "assertive" : "polite"}
            onMouseEnter={() => setToastPaused(true)}
            onMouseLeave={() => setToastPaused(false)}
            onFocusCapture={() => setToastPaused(true)}
            onBlurCapture={() => setToastPaused(false)}
            className="pointer-events-auto toast-enter surface-elevated overflow-hidden"
            style={{
              borderColor: toast.isError ? "var(--danger-border)" : "var(--border-strong)",
            }}
          >
            <div className="px-3.5 py-2.5 flex items-start gap-2.5 text-xs">
              {toast.isError ? (
                <AlertCircle className="w-4 h-4 text-danger shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-success shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <span className="min-w-0 flex-1 font-medium leading-snug break-words" style={{ color: "var(--text)" }}>
                {toast.msg}
              </span>
              <button
                type="button"
                onClick={() => setToast(null)}
                aria-label="Dismiss notification"
                className="btn-ghost min-h-5 h-5 w-5 p-0 shrink-0"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
            <div className="h-[2px] w-full" style={{ backgroundColor: "var(--border)" }} aria-hidden="true">
              <div
                className="h-full toast-progress"
                style={{
                  backgroundColor: toast.isError ? "var(--danger)" : "var(--success)",
                  animationDuration: toast.isError ? "6000ms" : "4200ms",
                  animationPlayState: toastPaused ? "paused" : "running",
                }}
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
