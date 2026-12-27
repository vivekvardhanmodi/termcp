import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Activity,
  Contrast,
  Copy,
  CornerDownLeft,
  FolderPlus,
  KeyRound,
  Layers,
  Play,
  Power,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type { OverviewSnapshot } from "../types";
import { Kbd, ModeBadge } from "./ui";

export type NavTabId = "overview" | "workspaces" | "audit" | "policy" | "setup";

export interface NavOptions {
  auditAllowed?: "all" | "true" | "false";
  auditWorkspace?: string;
  auditTool?: string;
  auditQuery?: string;
  policySection?: "allowlist" | "sandbox" | "tools" | "limits" | "emails";
  openCreateWorkspace?: boolean;
}

interface CommandItem {
  id: string;
  group: "Navigate" | "Actions" | "Workspaces" | "Audit filters";
  label: string;
  description?: string;
  shortcut?: string[];
  keywords?: string;
  icon: React.ReactNode;
  badge?: React.ReactNode;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  snapshot: OverviewSnapshot | null;
  onNavigate: (tab: NavTabId, options?: NavOptions) => void;
  onCycleTheme: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onQuickAction: (action: "start-serve" | "stop-serve" | "restart-serve" | "tunnel-up" | "tunnel-down") => void;
}

export function CommandPalette({
  open,
  onClose,
  snapshot,
  onNavigate,
  onCycleTheme,
  onNotify,
  onQuickAction,
}: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open && !el.open) {
      el.showModal();
      setQuery("");
      setActiveIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 0);
    } else if (!open && el.open) {
      el.close();
    }
  }, [open]);

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [
      {
        id: "nav-overview",
        group: "Navigate",
        label: "Overview",
        description: "Server lifecycle, Funnel, and command throughput",
        shortcut: ["G", "O"],
        icon: <Activity className="w-4 h-4" aria-hidden="true" />,
        onSelect: () => onNavigate("overview"),
      },
      {
        id: "nav-workspaces",
        group: "Navigate",
        label: "Workspaces",
        description: "Inspect active Task Workspaces and PTY sessions",
        shortcut: ["G", "W"],
        icon: <Layers className="w-4 h-4" aria-hidden="true" />,
        onSelect: () => onNavigate("workspaces"),
      },
      {
        id: "nav-audit",
        group: "Navigate",
        label: "Audit Log",
        description: "Search allowed, blocked, and timed-out invocations",
        shortcut: ["G", "A"],
        icon: <ScrollText className="w-4 h-4" aria-hidden="true" />,
        onSelect: () => onNavigate("audit", { auditAllowed: "all", auditWorkspace: "all" }),
      },
      {
        id: "nav-audit-blocked",
        group: "Navigate",
        label: "Audit: Blocked Calls",
        description: "Filter Audit Log to denied commands only",
        keywords: "denied security blocked",
        icon: <ShieldAlert className="w-4 h-4 text-danger" aria-hidden="true" />,
        onSelect: () => onNavigate("audit", { auditAllowed: "false", auditWorkspace: "all" }),
      },
      {
        id: "nav-policy",
        group: "Navigate",
        label: "Policy & Rules",
        description: "Default Security Mode, Mode Rules, allowlist, and limits",
        shortcut: ["G", "P"],
        icon: <ShieldCheck className="w-4 h-4" aria-hidden="true" />,
        onSelect: () => onNavigate("policy"),
      },
      {
        id: "nav-setup",
        group: "Navigate",
        label: "Setup & Secrets",
        description: "Initialize runtime, Google OAuth, and crypto keys",
        shortcut: ["G", "S"],
        icon: <KeyRound className="w-4 h-4" aria-hidden="true" />,
        onSelect: () => onNavigate("setup"),
      },
    ];

    if (snapshot?.serve.running && snapshot.ipc_connected) {
      list.push({
        id: "act-new-ws",
        group: "Actions",
        label: "New Workspace",
        description: "Open the Create Task Workspace dialog",
        keywords: "create spawn directory",
        icon: <FolderPlus className="w-4 h-4" aria-hidden="true" />,
        onSelect: () => onNavigate("workspaces", { openCreateWorkspace: true }),
      });
    }

    if (snapshot) {
      if (snapshot.serve.running) {
        list.push(
          {
            id: "act-restart",
            group: "Actions",
            label: "Restart MCP Server",
            description: `Restart on ${snapshot.serve.host}:${snapshot.serve.port}`,
            icon: <RefreshCw className="w-4 h-4" aria-hidden="true" />,
            onSelect: () => onQuickAction("restart-serve"),
          },
          {
            id: "act-stop",
            group: "Actions",
            label: "Stop MCP Server",
            description: "Terminate running mcp-term serve process",
            icon: <Power className="w-4 h-4 text-danger" aria-hidden="true" />,
            onSelect: () => onQuickAction("stop-serve"),
          },
        );
      } else {
        list.push({
          id: "act-start",
          group: "Actions",
          label: "Start MCP Server",
          description: `Start on ${snapshot.serve.host}:${snapshot.serve.port || 8000}`,
          icon: <Play className="w-4 h-4 text-success" aria-hidden="true" />,
          onSelect: () => onQuickAction("start-serve"),
        });
      }

      if (snapshot.tunnel.mcp_url) {
        const url = snapshot.tunnel.mcp_url;
        list.push({
          id: "act-copy-mcp",
          group: "Actions",
          label: "Copy MCP Server URL",
          description: url,
          icon: <Copy className="w-4 h-4" aria-hidden="true" />,
          onSelect: () => {
            navigator.clipboard
              .writeText(url)
              .then(() => onNotify("Copied MCP Server URL to clipboard."))
              .catch(() => onNotify("Could not copy MCP Server URL.", true));
          },
        });
      }

      if (snapshot.tunnel.active) {
        list.push({
          id: "act-tunnel-down",
          group: "Actions",
          label: "Disable Tailscale Funnel",
          icon: <Power className="w-4 h-4" aria-hidden="true" />,
          onSelect: () => onQuickAction("tunnel-down"),
        });
      } else if (snapshot.tunnel.dns_name) {
        list.push({
          id: "act-tunnel-up",
          group: "Actions",
          label: "Enable Tailscale Funnel",
          description: `Expose port ${snapshot.serve.port || 8000} over HTTPS`,
          icon: <Play className="w-4 h-4" aria-hidden="true" />,
          onSelect: () => onQuickAction("tunnel-up"),
        });
      }
    }

    list.push({
      id: "act-theme",
      group: "Actions",
      label: "Cycle Color Theme",
      description: "Switch between System, Dark, and Light",
      keywords: "dark light appearance mode",
      icon: <Contrast className="w-4 h-4" aria-hidden="true" />,
      onSelect: onCycleTheme,
    });

    for (const ws of snapshot?.workspaces ?? []) {
      list.push({
        id: `ws-${ws.workspace_id}`,
        group: "Workspaces",
        label: ws.workspace_id,
        description: ws.host_root_path || ws.root_path || ws.cwd,
        keywords: `${ws.key ?? ""} ${ws.effective_mode} audit`,
        icon: <Layers className="w-4 h-4" aria-hidden="true" />,
        badge: <ModeBadge mode={ws.effective_mode} compact />,
        onSelect: () =>
          onNavigate("audit", {
            auditAllowed: "all",
            auditWorkspace: ws.workspace_id,
          }),
      });
    }

    if (snapshot) {
      const topTools = Object.entries(snapshot.audit_summary.tool_counts)
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4);
      for (const [tool, count] of topTools) {
        list.push({
          id: `tool-${tool}`,
          group: "Audit filters",
          label: `Audit tool: ${tool}`,
          description: `${count} recorded call${count === 1 ? "" : "s"}`,
          keywords: `audit filter tool ${tool}`,
          icon: <ScrollText className="w-4 h-4" aria-hidden="true" />,
          onSelect: () =>
            onNavigate("audit", {
              auditAllowed: "all",
              auditWorkspace: "all",
              auditTool: tool,
              auditQuery: "",
            }),
        });
      }

      const topBins = Object.entries(snapshot.audit_summary.command_counts ?? {})
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4);
      for (const [cmd, count] of topBins) {
        list.push({
          id: `cmd-${cmd}`,
          group: "Audit filters",
          label: `Audit command: ${cmd}`,
          description: `${count} exec_command call${count === 1 ? "" : "s"}`,
          keywords: `audit filter command binary ${cmd}`,
          icon: <Search className="w-4 h-4" aria-hidden="true" />,
          onSelect: () =>
            onNavigate("audit", {
              auditAllowed: "all",
              auditWorkspace: "all",
              auditTool: "all",
              auditQuery: cmd,
            }),
        });
      }
    }

    return list;
  }, [snapshot, onNavigate, onCycleTheme, onNotify, onQuickAction]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const hay = `${item.group} ${item.label} ${item.description ?? ""} ${item.keywords ?? ""}`.toLowerCase();
      return q.split(/\s+/).every((term) => hay.includes(term));
    });
  }, [items, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const activeEl = listRef.current?.querySelector(`[data-idx="${activeIndex}"]`);
    if (activeEl instanceof HTMLElement) {
      activeEl.scrollIntoView({ block: "nearest" });
    }
  }, [activeIndex, open]);

  function runSelected(idx: number) {
    const item = filtered[idx];
    if (!item) return;
    onClose();
    item.onSelect();
  }

  let runningIdx = 0;
  const groups: ("Navigate" | "Actions" | "Workspaces" | "Audit filters")[] = [
    "Navigate",
    "Actions",
    "Workspaces",
    "Audit filters",
  ];

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className="dialog-palette"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
    >
      <div className="flex flex-col max-h-[min(32rem,75vh)]">
        <div
          className="flex items-center gap-2.5 px-4 py-3 border-b"
          style={{ borderColor: "var(--border)" }}
        >
          <Search className="w-4 h-4 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
          <label id={titleId} htmlFor="cmd-palette-input" className="sr-only">
            Command palette
          </label>
          <input
            ref={inputRef}
            id="cmd-palette-input"
            type="text"
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="Jump to view, workspace, or action..."
            className="flex-1 bg-transparent border-0 outline-none focus:outline-none focus-visible:outline-none text-sm"
            style={{ color: "var(--text)" }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex((i) => Math.min(filtered.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                runSelected(activeIndex);
              }
            }}
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="btn-ghost min-h-7 h-7 w-7 p-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div ref={listRef} role="listbox" aria-label="Commands" className="overflow-y-auto scroller p-2 space-y-2">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs" style={{ color: "var(--muted)" }}>
              No commands match <span className="mono">{query}</span>.
            </div>
          ) : (
            groups.map((group) => {
              const groupItems = filtered.filter((i) => i.group === group);
              if (groupItems.length === 0) return null;
              return (
                <div key={group} className="space-y-0.5">
                  <div className="section-eyebrow px-2.5 pt-1 pb-1">{group}</div>
                  {groupItems.map((item) => {
                    const idx = runningIdx++;
                    const active = idx === activeIndex;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="option"
                        data-idx={idx}
                        aria-selected={active}
                        onMouseMove={() => setActiveIndex(idx)}
                        onClick={() => runSelected(idx)}
                        className="w-full px-2.5 py-2 rounded-lg flex items-center gap-3 text-left cursor-pointer transition-colors"
                        style={{
                          backgroundColor: active ? "var(--surface-2)" : "transparent",
                          color: "var(--text)",
                        }}
                      >
                        <span className="shrink-0" style={{ color: active ? "var(--text)" : "var(--muted)" }}>
                          {item.icon}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="text-sm font-medium block truncate">{item.label}</span>
                          {item.description && (
                            <span className="text-xs block truncate mono" style={{ color: "var(--muted)" }}>
                              {item.description}
                            </span>
                          )}
                        </span>
                        {item.badge}
                        {item.shortcut && (
                          <span className="hidden sm:inline-flex items-center gap-1 shrink-0">
                            {item.shortcut.map((k) => (
                              <Kbd key={k}>{k}</Kbd>
                            ))}
                          </span>
                        )}
                        {active && !item.shortcut && (
                          <CornerDownLeft className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
                        )}
                      </button>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>

        <div
          className="px-4 py-2 border-t flex items-center justify-between text-[11px]"
          style={{ borderColor: "var(--border)", color: "var(--muted)" }}
        >
          <span className="inline-flex items-center gap-2">
            <span className="inline-flex items-center gap-1">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> navigate
            </span>
            <span className="inline-flex items-center gap-1">
              <Kbd>↵</Kbd> run
            </span>
          </span>
          <span className="inline-flex items-center gap-1">
            <Kbd>Esc</Kbd> close
          </span>
        </div>
      </div>
    </dialog>
  );
}

export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open && !el.open) el.showModal();
    else if (!open && el.open) el.close();
  }, [open]);

  const rows: { keys: string[]; label: string }[] = [
    { keys: ["⌘", "K"], label: "Open command palette (or Ctrl+K)" },
    { keys: ["G", "O"], label: "Go to overview" },
    { keys: ["G", "W"], label: "Go to workspaces" },
    { keys: ["G", "A"], label: "Go to audit log" },
    { keys: ["G", "P"], label: "Go to policy & rules" },
    { keys: ["G", "S"], label: "Go to setup & secrets" },
    { keys: ["⌘", "S"], label: "Save policy changes (when dirty)" },
    { keys: ["J", "K"], label: "Move between audit rows" },
    { keys: ["/"], label: "Focus audit search input" },
    { keys: ["Esc"], label: "Close dialog or collapse expanded audit row" },
    { keys: ["?"], label: "Show this keyboard shortcut guide" },
  ];

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
    >
      <div className="p-5 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h1 id={titleId} className="text-base font-semibold tracking-tight">
            Keyboard shortcuts
          </h1>
          <button
            type="button"
            className="btn-ghost min-h-7 h-7 w-7 p-0"
            aria-label="Close shortcuts dialog"
            onClick={onClose}
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
        <dl className="divide-y text-xs" style={{ borderColor: "var(--border)" }}>
          {rows.map((row) => (
            <div
              key={row.label}
              className="py-2 flex items-center justify-between gap-4"
              style={{ borderColor: "var(--border)" }}
            >
              <dt style={{ color: "var(--muted)" }}>{row.label}</dt>
              <dd className="inline-flex items-center gap-1 shrink-0">
                {row.keys.map((k) => (
                  <Kbd key={k}>{k}</Kbd>
                ))}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </dialog>
  );
}
