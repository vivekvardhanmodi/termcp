import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Moon,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { api } from "./api";
import { ApprovalDialog } from "./components/ApprovalDialog";
import { AuditView } from "./components/AuditView";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { OverviewView } from "./components/OverviewView";
import { PolicyView } from "./components/PolicyView";
import { SetupView } from "./components/SetupView";
import { WorkspacesView } from "./components/WorkspacesView";
import { useCommandTelemetry } from "./hooks/useCommandTelemetry";
import type { OverviewSnapshot } from "./types";

type TabId = "overview" | "workspaces" | "policy" | "audit" | "setup";
type ThemePref = "system" | "light" | "dark";

export function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [snapshot, setSnapshot] = useState<OverviewSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<{ msg: string; isError: boolean } | null>(null);
  const [toastPaused, setToastPaused] = useState(false);
  const [policyDirty, setPolicyDirty] = useState(false);
  const [staleBundle, setStaleBundle] = useState(false);
  const [pendingTab, setPendingTab] = useState<TabId | null>(null);
  const [auditFilterPreset, setAuditFilterPreset] = useState<{
    allowed: "all" | "true" | "false";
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

  const notify = useCallback((msg: string, isError = false) => {
    setToast({ msg, isError });
    setToastPaused(false);
  }, []);

  useEffect(() => {
    if (!toast || toastPaused) return;
    const id = window.setTimeout(() => setToast(null), 4500);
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

  const navigateTo = useCallback(
    (nextTab: TabId, options?: { auditAllowed?: "all" | "true" | "false" }) => {
      if (nextTab === "audit" && options?.auditAllowed !== undefined) {
        const nextAllowed = options.auditAllowed;
        setAuditFilterPreset((prev) => ({
          allowed: nextAllowed,
          seq: (prev?.seq ?? 0) + 1,
        }));
      }
      if (nextTab === tab) return;
      if (tab === "policy" && policyDirty) {
        setPendingTab(nextTab);
        return;
      }
      setTab(nextTab);
    },
    [tab, policyDirty],
  );

  const navItems: { id: TabId; label: string; group: "ops" | "cfg"; badge?: number }[] = [
    { id: "overview", label: "Overview", group: "ops" },
    {
      id: "workspaces",
      label: "Workspaces",
      group: "ops",
      badge: snapshot?.workspaces.length || undefined,
    },
    { id: "audit", label: "Audit", group: "ops" },
    { id: "policy", label: "Policy & Rules", group: "cfg" },
    { id: "setup", label: "Setup & Secrets", group: "cfg" },
  ];

  function cycleTheme() {
    setTheme((prev) => (prev === "system" ? "dark" : prev === "dark" ? "light" : "system"));
  }

  return (
    <div className="min-h-screen flex flex-col">
      <header
        className="border-b px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-x-6 gap-y-2.5"
        style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
      >
        <div className="flex items-center gap-2.5">
          <div
            className="w-8 h-8 rounded-lg flex items-center justify-center border shrink-0"
            style={{
              backgroundColor: "var(--surface-2)",
              borderColor: "var(--border)",
              color: "var(--text)",
            }}
          >
            <Terminal className="w-4 h-4" aria-hidden="true" />
          </div>
          <div>
            <span className="text-sm font-semibold tracking-tight leading-tight block">
              mcp-term Control Plane
            </span>
            <p className="text-xs flex items-center gap-2" style={{ color: "var(--muted)" }}>
              <span>Loopback only</span>
              <span aria-hidden="true">·</span>
              <span className="inline-flex items-center gap-1">
                <span
                  aria-hidden="true"
                  className={`w-2 h-2 rounded-full ${
                    sseConnected ? "bg-emerald-500" : "bg-amber-500"
                  }`}
                />
                {sseConnected ? "Live" : "Reconnecting"}
              </span>
            </p>
          </div>
        </div>

        <nav
          aria-label="Primary"
          className="order-3 sm:order-2 w-full sm:w-auto flex flex-wrap items-center gap-1"
        >
          {navItems.map((item, idx) => {
            const active = tab === item.id;
            const prevGroup = idx > 0 ? navItems[idx - 1].group : item.group;
            return (
              <div key={item.id} className="inline-flex items-center">
                {idx > 0 && item.group !== prevGroup && (
                  <span
                    aria-hidden="true"
                    className="hidden sm:block w-px h-4 mx-1.5"
                    style={{ backgroundColor: "var(--border)" }}
                  />
                )}
                <button
                  type="button"
                  aria-current={active ? "page" : undefined}
                  onClick={() => navigateTo(item.id)}
                  className="nav-tab"
                >
                  <span>{item.label}</span>
                  {item.badge !== undefined && (
                    <span
                      className="px-1.5 py-0.5 rounded text-[11px] leading-none font-medium tabular-nums"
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
                </button>
              </div>
            );
          })}
        </nav>

        <div className="order-2 sm:order-3 sm:ml-auto flex items-center gap-2">
          <button
            type="button"
            onClick={cycleTheme}
            className="btn-secondary h-8 min-h-8 px-2.5 py-0 text-xs"
            title={`Theme: ${theme}`}
            aria-label={`Color theme: ${theme}. Click to cycle.`}
          >
            {theme === "light" ? (
              <Sun className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Moon className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span className="capitalize">{theme}</span>
          </button>
        </div>
      </header>

      <main className="flex-1 w-full max-w-7xl mx-auto p-4 sm:p-6">
        {staleBundle && (
          <div
            role="alert"
            className="card p-3 mb-4 bg-warning-surface flex flex-wrap items-center justify-between gap-3 text-sm"
          >
            <span>
              Control Plane UI was updated on disk. Save or discard unsaved Policy changes, then reload.
            </span>
            <button
              type="button"
              className="btn-primary px-2.5 py-1 min-h-8 text-xs shrink-0"
              onClick={() => window.location.reload()}
            >
              Reload UI
            </button>
          </div>
        )}
        {loadError && snapshot && (
          <div
            role="alert"
            className="card p-3 mb-4 bg-danger-surface flex flex-wrap items-center justify-between gap-3 text-sm"
          >
            <div className="min-w-0">
              <span className="font-semibold text-danger">Refresh error:</span>{" "}
              <span className="mono text-xs break-all">{loadError}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                className="btn-secondary px-2.5 py-1 min-h-8 text-xs"
                onClick={() => refresh()}
              >
                Retry
              </button>
              <button
                type="button"
                className="btn-secondary px-2.5 py-1 min-h-8 text-xs"
                onClick={() => setLoadError(null)}
              >
                Dismiss
              </button>
            </div>
          </div>
        )}
        {loadError && !snapshot ? (
          <div className="card p-6 text-center space-y-3">
            <p className="text-danger font-semibold">Failed to load Control Plane state</p>
            <p className="text-sm mono" style={{ color: "var(--muted)" }}>
              {loadError}
            </p>
            <button type="button" className="btn-primary text-sm" onClick={() => refresh()}>
              Retry
            </button>
          </div>
        ) : !snapshot ? (
          <div className="card p-8 text-center text-sm" style={{ color: "var(--muted)" }}>
            Connecting to Control Plane...
          </div>
        ) : (
          <>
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
              />
            )}
            {tab === "policy" && (
              <PolicyView
                snapshot={snapshot}
                onNotify={notify}
                onRefresh={refresh}
                onDirtyChange={setPolicyDirty}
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
          </>
        )}
      </main>

      <ApprovalDialog
        pendingApprovals={snapshot?.pending_approvals ?? []}
        escapeBinaries={snapshot?.escape_binaries ?? []}
        desktopNotificationsEnabled={snapshot?.config.allowlist.desktop_notifications ?? true}
        onNotify={notify}
        onRefresh={refresh}
      />

      <ConfirmDialog
        open={pendingTab !== null}
        title="Discard Unsaved Policy Changes?"
        description="You have unsaved changes in Policy & Rules. Leaving this tab will discard them."
        confirmLabel="Discard & Switch"
        danger={false}
        onCancel={() => setPendingTab(null)}
        onConfirm={() => {
          if (pendingTab) {
            setPolicyDirty(false);
            setTab(pendingTab);
          }
          setPendingTab(null);
        }}
      />

      <div
        role="region"
        aria-label="Notifications"
        className="fixed bottom-4 right-4 z-50 pointer-events-none max-w-sm w-[calc(100vw-2rem)] sm:w-auto"
      >
        {toast && (
          <div
            role="status"
            aria-live={toast.isError ? "assertive" : "polite"}
            onMouseEnter={() => setToastPaused(true)}
            onMouseLeave={() => setToastPaused(false)}
            onFocusCapture={() => setToastPaused(true)}
            onBlurCapture={() => setToastPaused(false)}
            className="pointer-events-auto surface-elevated px-3.5 py-2.5 shadow-xl flex items-start gap-2.5 text-sm"
            style={{
              borderColor: toast.isError ? "var(--danger-border)" : "var(--border-strong)",
            }}
          >
            {toast.isError ? (
              <AlertCircle className="w-4 h-4 text-danger shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-success shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <span className="min-w-0 flex-1 font-medium leading-snug" style={{ color: "var(--text)" }}>
              {toast.msg}
            </span>
            <button
              type="button"
              onClick={() => setToast(null)}
              aria-label="Dismiss notification"
              className="shrink-0 p-0.5 rounded hover:bg-white/10 cursor-pointer"
              style={{ color: "var(--muted)" }}
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
