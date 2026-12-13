import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  FileSearch,
  KeyRound,
  Moon,
  Shield,
  Sun,
  Terminal,
  TerminalSquare,
} from "lucide-react";
import { api } from "./api";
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
  const [policyDirty, setPolicyDirty] = useState(false);
  const [pendingTab, setPendingTab] = useState<TabId | null>(null);
  const [theme, setTheme] = useState<ThemePref>(() => {
    const saved = localStorage.getItem("mcp_term_theme");
    return saved === "light" || saved === "dark" ? saved : "system";
  });

  const refreshReqIdRef = useRef(0);
  const refreshInFlightRef = useRef(0);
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
  }, []);

  useEffect(() => {
    if (!toast) return;
    const id = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(id);
  }, [toast]);

  const refresh = useCallback(async (refreshTunnel = false): Promise<boolean> => {
    const reqId = ++refreshReqIdRef.current;
    refreshInFlightRef.current += 1;
    try {
      const data = await api.getOverview(refreshTunnel);
      if (reqId === refreshReqIdRef.current) {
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
  }, []);

  useEffect(() => {
    refresh();
    const es = new EventSource("/api/events");
    es.addEventListener("snapshot", (ev) => {
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as OverviewSnapshot;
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
  }, [refresh]);

  const navigateTo = useCallback(
    (nextTab: TabId) => {
      if (nextTab === tab) return;
      if (tab === "policy" && policyDirty) {
        setPendingTab(nextTab);
        return;
      }
      setTab(nextTab);
    },
    [tab, policyDirty],
  );

  const navItems: { id: TabId; label: string; icon: typeof Terminal; badge?: number }[] = [
    { id: "overview", label: "Overview", icon: Activity },
    {
      id: "workspaces",
      label: "Workspaces",
      icon: TerminalSquare,
      badge: snapshot?.workspaces.length || undefined,
    },
    { id: "policy", label: "Policy & Rules", icon: Shield },
    { id: "audit", label: "Audit", icon: FileSearch },
    { id: "setup", label: "Setup & Secrets", icon: KeyRound },
  ];

  function cycleTheme() {
    setTheme((prev) => (prev === "system" ? "dark" : prev === "dark" ? "light" : "system"));
  }

  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg flex items-center justify-center" style={{ backgroundColor: "var(--accent)", color: "var(--accent-text)" }}>
            <Terminal className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-base font-bold leading-tight">mcp-term Control Plane</h1>
            <p className="text-xs flex items-center gap-2" style={{ color: "var(--muted)" }}>
              <span>Loopback only</span>
              <span>·</span>
              <span className="inline-flex items-center gap-1">
                <span
                  className={`w-2 h-2 rounded-full ${
                    sseConnected ? "bg-emerald-500" : "bg-amber-500"
                  }`}
                />
                {sseConnected ? "Live" : "Reconnecting"}
              </span>
            </p>
          </div>
        </div>

        <nav aria-label="Primary" className="flex flex-wrap items-center gap-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => navigateTo(item.id)}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  active ? "" : "hover:opacity-85"
                }`}
                style={
                  active
                    ? { backgroundColor: "var(--accent)", color: "var(--accent-text)" }
                    : { backgroundColor: "var(--surface-2)", color: "var(--text)" }
                }
              >
                <Icon className="w-4 h-4" />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span className="ml-0.5 px-1.5 py-0.5 rounded-full text-xs bg-black/20">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
          <button
            type="button"
            onClick={cycleTheme}
            className="btn-secondary px-2.5 py-1.5 min-h-9 text-xs inline-flex items-center gap-1"
            title={`Theme: ${theme}`}
          >
            {theme === "light" ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span className="capitalize">{theme}</span>
          </button>
        </nav>
      </header>

      <main className="flex-1 w-full max-w-7xl mx-auto p-4 sm:p-6">
        {loadError && snapshot && (
          <div
            role="alert"
            className="card p-3 mb-4 border-red-500/50 bg-red-500/10 flex flex-wrap items-center justify-between gap-3 text-sm"
          >
            <div className="min-w-0">
              <span className="font-semibold text-red-500">Refresh error:</span>{" "}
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
            <p className="text-red-500 font-semibold">Failed to load Control Plane state</p>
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
            {tab === "audit" && <AuditView snapshot={snapshot} onNotify={notify} />}
            {tab === "setup" && (
              <SetupView snapshot={snapshot} onNotify={notify} onRefresh={refresh} />
            )}
          </>
        )}
      </main>

      <ConfirmDialog
        open={pendingTab !== null}
        title="Discard Unsaved Policy Changes?"
        description="You have unsaved changes in Policy & Rules. Leaving this tab will discard them."
        confirmLabel="Discard & Switch"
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
        role="status"
        aria-live="polite"
        className="fixed bottom-4 right-4 z-50 pointer-events-none"
      >
        {toast && (
          <div
            className={`pointer-events-auto px-4 py-2.5 rounded-lg shadow-lg border text-sm font-medium ${
              toast.isError
                ? "bg-red-600 text-white border-red-700"
                : "bg-slate-900 text-white border-slate-700"
            }`}
          >
            {toast.msg}
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
