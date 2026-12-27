import { type FormEvent, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDownAZ,
  Box,
  ChevronRight,
  FileDiff,
  Plus,
  Save,
  Search,
  SearchCheck,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  McpTermConfig,
  OverviewSnapshot,
  SecurityMode,
  ToolMetadata,
  WorkspacePolicyOverride,
} from "../types";
import { computeConfigDiff } from "../utils/diff";
import { formatDuration } from "../utils/duration";
import { formatBytes, resolveDraftModeRule } from "../utils/policy";
import { PolicyDiffDialog } from "./PolicyDiffDialog";
import {
  WorkspacePolicyEditor,
  compactPolicyOverride,
  countPolicyOverrides,
} from "./WorkspacePolicyEditor";
import { CopyButton, Kbd, ModeBadge, StatusDot, Switch } from "./ui";

interface PolicyViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
  onDirtyChange?: (dirty: boolean) => void;
  sectionPreset?: {
    section: SectionKey;
    seq: number;
  } | null;
}

const MODE_META: Record<
  SecurityMode,
  { description: string; boundary: string; Icon: typeof ShieldCheck }
> = {
  allowlist: {
    description:
      "AST-validated command allowlist via tree-sitter-bash. Blocks subshells, expansions, and unlisted binaries.",
    boundary: "Host FS (allowed roots) · Prompt on deny",
    Icon: ShieldCheck,
  },
  sandbox: {
    description:
      "Bubblewrap (bwrap) container isolation with virtual /workspace and unmounted host $HOME / ~/.ssh.",
    boundary: "Isolated mount · Configurable network",
    Icon: Box,
  },
  unrestricted: {
    description:
      "Direct host bash execution with optional sudo block. Use only for trusted repositories.",
    boundary: "Full host access · High trust",
    Icon: ShieldOff,
  },
};

const FALLBACK_TOOL_METADATA: ToolMetadata[] = [
  { name: "create_workspace", default_read_only: false, category: "workspace" },
  { name: "exec_command", default_read_only: false, category: "shell" },
  { name: "write_stdin", default_read_only: false, category: "shell" },
  { name: "kill_session", default_read_only: false, category: "shell" },
  { name: "write_file", default_read_only: false, category: "filesystem" },
  { name: "apply_patch", default_read_only: false, category: "filesystem" },
  { name: "read_file", default_read_only: true, category: "filesystem" },
  { name: "read_image", default_read_only: true, category: "filesystem" },
  { name: "load_skill", default_read_only: true, category: "context" },
];

type SectionKey = "allowlist" | "sandbox" | "tools" | "limits" | "emails";

function LimitNumberInput({
  id,
  value,
  min,
  step = 1,
  integer = true,
  invalid = false,
  describedBy,
  onCommit,
}: {
  id: string;
  value: number;
  min: number;
  step?: number;
  integer?: boolean;
  invalid?: boolean;
  describedBy?: string;
  onCommit: (next: number) => void;
}) {
  const [text, setText] = useState(String(value));
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    if (!focused) setText(String(value));
  }, [value, focused]);

  function parseValid(raw: string): number | null {
    if (raw.trim() === "") return null;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed < min) return null;
    return integer ? Math.round(parsed) : parsed;
  }

  const typedNumber = text.trim() === "" ? null : Number(text);
  const localInvalid =
    focused && (typedNumber === null || !Number.isFinite(typedNumber) || typedNumber < min);
  const isInvalid = invalid || localInvalid;

  return (
    <input
      id={id}
      type="number"
      min={min}
      step={step}
      aria-invalid={isInvalid || undefined}
      aria-describedby={describedBy}
      className="input-ctrl mono tabular-nums text-xs"
      style={isInvalid ? { borderColor: "var(--danger)" } : undefined}
      value={text}
      onFocus={() => setFocused(true)}
      onChange={(e) => {
        const raw = e.target.value;
        setText(raw);
        const valid = parseValid(raw);
        if (valid !== null) onCommit(valid);
      }}
      onKeyDown={(e) => {
        if (e.key === "Enter") {
          const valid = parseValid(text);
          if (valid === null) {
            e.preventDefault();
            setText(String(value));
          } else {
            onCommit(valid);
            setText(String(valid));
          }
        }
      }}
      onBlur={() => {
        setFocused(false);
        const valid = parseValid(text);
        if (valid === null) {
          setText(String(value));
        } else {
          onCommit(valid);
          setText(String(valid));
        }
      }}
    />
  );
}

export function PolicyView({
  snapshot,
  onNotify,
  onRefresh,
  onDirtyChange,
  sectionPreset,
}: PolicyViewProps) {
  const defaultModeHeadingId = useId();
  const stickySentinelRef = useRef<HTMLDivElement | null>(null);
  const formRef = useRef<HTMLFormElement | null>(null);
  const [isSticky, setIsSticky] = useState(false);
  const prevSavedAllowlistRef = useRef<string[]>(snapshot.config.allowlist.commands);
  const [draft, setDraft] = useState<McpTermConfig>(() => structuredClone(snapshot.config));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<string>("policy-mode");

  const [openSections, setOpenSections] = useState<Record<SectionKey, boolean>>(() => ({
    allowlist: snapshot.config.mode === "allowlist",
    sandbox: snapshot.config.mode !== "allowlist",
    tools: false,
    limits: false,
    emails: false,
  }));

  const [newCommand, setNewCommand] = useState("");
  const [cmdSearch, setCmdSearch] = useState("");
  const [cmdOnlyRisky, setCmdOnlyRisky] = useState(false);
  const [newRoot, setNewRoot] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newRulePath, setNewRulePath] = useState("");
  const [newRuleMode, setNewRuleMode] = useState<SecurityMode>("unrestricted");
  const [expandedRuleIdx, setExpandedRuleIdx] = useState<number | null>(null);

  const [browserNotifPerm, setBrowserNotifPerm] = useState<NotificationPermission | "unsupported">(
    () => (typeof Notification === "undefined" ? "unsupported" : Notification.permission),
  );

  const [testPath, setTestPath] = useState("");
  const [testResult, setTestResult] = useState<{
    effective_mode: string;
    matched_rule_root: string | null;
    source: string;
    evaluatedOn: "draft" | "saved";
  } | null>(null);

  const pendingChanges = useMemo(
    () => (dirty ? computeConfigDiff(snapshot.config, draft) : []),
    [dirty, snapshot.config, draft],
  );

  const stickyBarRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const ids = [
      "policy-mode",
      "policy-rules",
      "policy-allowlist",
      "policy-sandbox",
      "policy-tools",
      "policy-limits",
      "policy-emails",
    ];
    const updateActive = () => {
      const stickyBottom = stickyBarRef.current?.getBoundingClientRect().bottom ?? 180;
      const marker = stickyBottom + 48;
      let current = ids[0];
      for (const id of ids) {
        const el = document.getElementById(id);
        if (!el) continue;
        if (el.getBoundingClientRect().top <= marker) {
          current = id;
        }
      }
      setActiveSection(current);
    };
    updateActive();
    document.addEventListener("scroll", updateActive, { passive: true, capture: true });
    window.addEventListener("resize", updateActive, { passive: true });
    return () => {
      document.removeEventListener("scroll", updateActive, { capture: true });
      window.removeEventListener("resize", updateActive);
    };
  }, []);

  useEffect(() => {
    if (!sectionPreset) return;
    const targetId = `policy-${sectionPreset.section}`;
    setOpenSections((prev) => ({ ...prev, [sectionPreset.section]: true }));
    setActiveSection(targetId);
    const id = window.setTimeout(() => {
      document.getElementById(targetId)?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 60);
    return () => window.clearTimeout(id);
  }, [sectionPreset]);

  useEffect(() => {
    onDirtyChange?.(dirty);
  }, [dirty, onDirtyChange]);

  useEffect(() => {
    return () => onDirtyChange?.(false);
  }, [onDirtyChange]);

  useEffect(() => {
    if (!dirty) {
      setDraft(structuredClone(snapshot.config));
    } else {
      const prevSet = new Set(prevSavedAllowlistRef.current);
      const newlyAdded = snapshot.config.allowlist.commands.filter((cmd) => !prevSet.has(cmd));
      if (newlyAdded.length > 0) {
        setDraft((prev) => {
          const next = structuredClone(prev);
          const draftSet = new Set(next.allowlist.commands);
          for (const cmd of newlyAdded) {
            if (!draftSet.has(cmd)) {
              next.allowlist.commands.push(cmd);
              draftSet.add(cmd);
            }
          }
          return next;
        });
      }
    }
    prevSavedAllowlistRef.current = snapshot.config.allowlist.commands;
  }, [snapshot.config, dirty]);

  useEffect(() => {
    const el = stickySentinelRef.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(
      ([entry]) => setIsSticky(!entry.isIntersecting),
      { threshold: 0 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const escapeSet = useMemo(() => new Set(snapshot.escape_binaries), [snapshot.escape_binaries]);
  const riskyAllowed = useMemo(
    () => draft.allowlist.commands.filter((c) => escapeSet.has(c)),
    [draft.allowlist.commands, escapeSet],
  );

  const filteredCommands = useMemo(() => {
    const q = cmdSearch.trim().toLowerCase();
    return draft.allowlist.commands.filter((cmd) => {
      if (cmdOnlyRisky && !escapeSet.has(cmd)) return false;
      if (q && !cmd.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [draft.allowlist.commands, cmdSearch, cmdOnlyRisky, escapeSet]);

  const toolMetadata =
    snapshot.tool_metadata && snapshot.tool_metadata.length > 0
      ? snapshot.tool_metadata
      : FALLBACK_TOOL_METADATA;

  const toolOverrides = draft.tools?.read_only_overrides ?? {};
  const effectiveReadOnly = (tool: ToolMetadata): boolean =>
    Object.prototype.hasOwnProperty.call(toolOverrides, tool.name)
      ? Boolean(toolOverrides[tool.name])
      : tool.default_read_only;
  const readOnlyCount = toolMetadata.filter(effectiveReadOnly).length;
  const overrideCount = toolMetadata.filter(
    (tool) => effectiveReadOnly(tool) !== tool.default_read_only,
  ).length;

  const timeoutOrderInvalid =
    draft.shell.default_timeout_seconds > draft.shell.max_timeout_seconds;
  const defaultTimeoutError =
    draft.shell.default_timeout_seconds < 1
      ? "Must be at least 1s."
      : timeoutOrderInvalid
        ? `Cannot exceed Max Timeout (${draft.shell.max_timeout_seconds}s).`
        : null;
  const maxTimeoutError =
    draft.shell.max_timeout_seconds < 1 ? "Must be at least 1s." : null;
  const maxOutputBytesError =
    draft.shell.max_output_bytes < 256 ? "Must be at least 256 B." : null;
  const maxWorkspacesError =
    draft.workspace.max_workspaces < 1 ? "Must be at least 1." : null;
  const idleTtlError =
    draft.workspace.idle_ttl_seconds < 0 ? "Must be 0s or greater." : null;
  const approvalTimeoutError =
    draft.allowlist.approval_timeout_seconds < 5 ||
    draft.allowlist.approval_timeout_seconds > 300
      ? "Must be between 5s and 300s."
      : null;
  const hasShellWorkspaceLimitErrors = Boolean(
    defaultTimeoutError ||
      maxTimeoutError ||
      maxOutputBytesError ||
      maxWorkspacesError ||
      idleTtlError,
  );
  const hasLimitErrors = Boolean(hasShellWorkspaceLimitErrors || approvalTimeoutError);

  function updateDraft(updater: (prev: McpTermConfig) => McpTermConfig) {
    setDirty(true);
    setDraft((prev) => updater(structuredClone(prev)));
  }

  async function submitSave() {
    if (!dirty || saving) return;
    if (hasLimitErrors) {
      setOpenSections((prev) => ({
        ...prev,
        allowlist: approvalTimeoutError ? true : prev.allowlist,
        limits: hasShellWorkspaceLimitErrors ? true : prev.limits,
      }));
      onNotify(
        defaultTimeoutError ||
          maxTimeoutError ||
          maxOutputBytesError ||
          maxWorkspacesError ||
          idleTtlError ||
          approvalTimeoutError ||
          "Fix validation errors before saving.",
        true,
      );
      return;
    }

    setSaving(true);
    try {
      const res = await api.saveConfig(draft);
      setDraft(structuredClone(res.config));
      setDirty(false);
      const refreshed = await onRefresh();
      if (!refreshed) {
        onNotify("Saved config.toml, but failed to refresh Control Plane state.", true);
        return;
      }
      onNotify("Saved config.toml (hot-reloaded on next tool call).");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSaving(false);
    }
  }

  function handleSave(e: FormEvent) {
    e.preventDefault();
    submitSave();
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        if (dirty && !saving) submitSave();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  function jumpToSection(id: string, sectionKey?: SectionKey) {
    setActiveSection(id);
    if (sectionKey) {
      setOpenSections((prev) => ({ ...prev, [sectionKey]: true }));
    }
    window.setTimeout(() => {
      document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 30);
  }

  function addCommand() {
    const items = newCommand
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (items.length === 0) return;
    updateDraft((c) => {
      const existing = new Set(c.allowlist.commands);
      for (const cmd of items) {
        if (!existing.has(cmd)) {
          c.allowlist.commands.push(cmd);
          existing.add(cmd);
        }
      }
      return c;
    });
    setNewCommand("");
  }

  function sortCommands() {
    updateDraft((c) => {
      c.allowlist.commands.sort((a, b) => a.localeCompare(b));
      return c;
    });
  }

  function removeRiskyCommands() {
    updateDraft((c) => {
      c.allowlist.commands = c.allowlist.commands.filter((cmd) => !escapeSet.has(cmd));
      return c;
    });
    setCmdOnlyRisky(false);
    onNotify("Removed shell-escape binaries from draft allowlist. Save to apply.");
  }

  function addPresetCommands(label: string, commands: string[]) {
    const existing = new Set(draft.allowlist.commands);
    const toAdd = commands.filter((cmd) => !existing.has(cmd));
    const added = toAdd.length;
    if (added === 0) {
      onNotify(`${label} commands are already in the allowlist.`);
      return;
    }
    updateDraft((c) => {
      const set = new Set(c.allowlist.commands);
      for (const cmd of toAdd) {
        if (!set.has(cmd)) {
          c.allowlist.commands.push(cmd);
          set.add(cmd);
        }
      }
      return c;
    });
    const riskyAdded = toAdd.filter((cmd) => escapeSet.has(cmd));
    onNotify(
      riskyAdded.length > 0
        ? `Added ${added} ${label} command(s) (includes shell-escape: ${riskyAdded.join(", ")}). Save to apply.`
        : `Added ${added} ${label} command(s) to draft allowlist. Save to apply.`,
    );
  }

  function addModeRule() {
    const cleaned = newRulePath.trim();
    if (!cleaned) return;
    if (!(cleaned.startsWith("/") || cleaned === "~" || cleaned.startsWith("~/"))) {
      onNotify("Mode Rule path must be an absolute path or start with '~/'.", true);
      return;
    }
    updateDraft((c) => {
      c.mode_rules = [
        ...c.mode_rules.filter((r) => r.path.trim() !== cleaned),
        { path: cleaned, mode: newRuleMode },
      ];
      return c;
    });
    setNewRulePath("");
  }

  function updateRuleOverrides(idx: number, next: WorkspacePolicyOverride) {
    const compacted = compactPolicyOverride(next);
    updateDraft((c) => {
      c.mode_rules[idx] = {
        ...c.mode_rules[idx],
        overrides: compacted,
      };
      return c;
    });
  }

  function addAllowedRoot() {
    const v = newRoot.trim();
    if (!v) return;
    updateDraft((c) => {
      if (!c.allowlist.allowed_roots.includes(v)) c.allowlist.allowed_roots.push(v);
      return c;
    });
    setNewRoot("");
  }

  function addAllowedEmail() {
    const v = newEmail.trim().toLowerCase();
    if (!v) return;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) {
      onNotify(`Invalid email address '${v}'.`, true);
      return;
    }
    updateDraft((c) => {
      if (!c.allowed_emails.includes(v)) c.allowed_emails.push(v);
      return c;
    });
    setNewEmail("");
  }

  function setToolReadOnly(tool: ToolMetadata, checked: boolean) {
    updateDraft((c) => {
      const next = { ...(c.tools?.read_only_overrides ?? {}) };
      if (checked === tool.default_read_only) delete next[tool.name];
      else next[tool.name] = checked;
      c.tools = { read_only_overrides: next };
      return c;
    });
  }

  function setAllToolsReadOnly(checked: boolean) {
    updateDraft((c) => {
      const next: Record<string, boolean> = {};
      for (const tool of toolMetadata) {
        if (checked !== tool.default_read_only) next[tool.name] = checked;
      }
      c.tools = { read_only_overrides: next };
      return c;
    });
  }

  function resetToolReadOnlyDefaults() {
    updateDraft((c) => {
      c.tools = { read_only_overrides: {} };
      return c;
    });
  }

  async function runPathTest() {
    const trimmed = testPath.trim();
    if (!trimmed) return;
    if (dirty) {
      const res = resolveDraftModeRule(trimmed, draft);
      if (res) setTestResult({ ...res, evaluatedOn: "draft" });
      return;
    }
    try {
      const res = await api.resolvePath(trimmed);
      setTestResult({ ...res, evaluatedOn: "saved" });
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  const liveDraftResult =
    dirty && testPath.trim() ? resolveDraftModeRule(testPath.trim(), draft) : null;
  const displayedTestResult = liveDraftResult
    ? { ...liveDraftResult, evaluatedOn: "draft" as const }
    : testResult;

  const matchedRulePath =
    displayedTestResult?.source === "mode_rule"
      ? displayedTestResult.matched_rule_root
      : null;

  return (
    <>
      <form
        ref={formRef}
        onSubmit={handleSave}
        className="space-y-5"
        aria-label="Security Policy and Configuration"
      >
      <div ref={stickySentinelRef} className="h-px -mb-5 pointer-events-none" aria-hidden="true" />

      {/* Sticky save & jump bar */}
      <div
        ref={stickyBarRef}
        className={`sticky top-14 z-20 -mx-4 sm:-mx-6 px-4 sm:px-6 py-3 transition-colors space-y-2.5 ${
          isSticky ? "border-b backdrop-blur-md" : ""
        }`}
        style={{
          backgroundColor: isSticky ? "var(--surface-header)" : "transparent",
          borderColor: isSticky ? "var(--border)" : "transparent",
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-semibold tracking-tight">Policy &amp; Rules</h1>
              {dirty && <span className="badge-warning">Unsaved changes</span>}
              {hasLimitErrors && <span className="badge-danger">Validation error</span>}
            </div>
            <div className="flex items-center gap-1.5 mt-0.5">
              <p className="text-xs mono truncate" style={{ color: "var(--muted)" }} title={snapshot.config_path}>
                {snapshot.config_path}
              </p>
              <CopyButton
                value={snapshot.config_path}
                label="config path"
                className="min-h-5 h-5 px-1"
                onNotify={onNotify}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {dirty && (
              <button
                type="button"
                className="btn-secondary text-xs min-h-8 h-8 px-3"
                onClick={() => {
                  setDraft(structuredClone(snapshot.config));
                  setDirty(false);
                }}
              >
                Discard
              </button>
            )}
            <button
              type="button"
              className="btn-secondary text-xs min-h-8 h-8 px-3"
              onClick={() => setDiffOpen(true)}
            >
              <FileDiff className="w-3.5 h-3.5" aria-hidden="true" />
              {dirty ? `Review (${pendingChanges.length})` : "Preview TOML"}
            </button>
            <button
              type="submit"
              disabled={saving || !dirty}
              className={dirty ? "btn-primary text-xs min-h-8 h-8 px-3" : "btn-secondary text-xs min-h-8 h-8 px-3"}
            >
              <Save className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{saving ? "Saving..." : dirty ? "Save changes" : "Saved"}</span>
              {dirty && <span className="hidden sm:inline opacity-75"><Kbd>⌘S</Kbd></span>}
            </button>
          </div>
        </div>

        {/* Section jump rail with scroll-spy highlight */}
        <nav aria-label="Policy sections" className="flex flex-wrap items-center gap-1.5 pb-0.5">
          {[
            { id: "policy-mode", label: "Mode" },
            { id: "policy-rules", label: `Rules (${draft.mode_rules.length})` },
            {
              id: "policy-allowlist",
              label: `Allowlist (${draft.allowlist.commands.length})`,
              section: "allowlist" as SectionKey,
              dot: approvalTimeoutError ? "danger" : riskyAllowed.length > 0 ? "warning" : undefined,
              dotTitle: approvalTimeoutError
                ? "Validation error in approval timeout"
                : riskyAllowed.length > 0
                  ? `${riskyAllowed.length} shell-escape binary warning`
                  : undefined,
            },
            { id: "policy-sandbox", label: "Sandbox", section: "sandbox" as SectionKey },
            {
              id: "policy-tools",
              label: `Tools (${toolMetadata.length})`,
              section: "tools" as SectionKey,
              dot: overrideCount > 0 ? "info" : undefined,
              dotTitle: overrideCount > 0 ? `${overrideCount} custom tool override(s)` : undefined,
            },
            {
              id: "policy-limits",
              label: "Limits",
              section: "limits" as SectionKey,
              dot: hasShellWorkspaceLimitErrors ? "danger" : undefined,
              dotTitle: hasShellWorkspaceLimitErrors ? "Validation error in limits" : undefined,
            },
            { id: "policy-emails", label: `Emails (${draft.allowed_emails.length})`, section: "emails" as SectionKey },
          ].map((item) => {
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={item.dotTitle}
                aria-current={isActive ? "location" : undefined}
                onClick={() => jumpToSection(item.id, item.section)}
                className="chip shrink-0 cursor-pointer hover:bg-[var(--surface)] transition-colors py-1 px-2.5 text-xs font-medium tabular-nums"
                style={{
                  color: isActive ? "var(--text)" : "var(--muted)",
                  backgroundColor: isActive ? "var(--surface)" : "var(--surface-2)",
                  borderColor: isActive ? "var(--border-strong)" : "var(--border)",
                }}
              >
                {item.dot && <StatusDot tone={item.dot as "danger" | "warning" | "info"} size="xs" title={item.dotTitle} />}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Default security mode */}
      <section
        id="policy-mode"
        className="card p-5 space-y-3 scroll-mt-48"
        aria-labelledby={defaultModeHeadingId}
      >
        <div>
          <h2 id={defaultModeHeadingId} className="text-base font-semibold tracking-tight">
            Default security mode
          </h2>
          <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
            Applied to new Task Workspaces that do not match a directory Mode Rule below.
          </p>
        </div>

        <div
          role="radiogroup"
          aria-labelledby={defaultModeHeadingId}
          className="grid grid-cols-1 md:grid-cols-3 gap-3"
        >
          {(["allowlist", "sandbox", "unrestricted"] as SecurityMode[]).map((m) => {
            const selected = draft.mode === m;
            const meta = MODE_META[m];
            const Icon = meta.Icon;
            const activeColor =
              m === "sandbox"
                ? "var(--success)"
                : m === "unrestricted"
                  ? "var(--danger)"
                  : "var(--accent)";
            return (
              <label
                key={m}
                className="p-4 rounded-xl cursor-pointer flex flex-col justify-between gap-3 border transition-colors"
                style={{
                  backgroundColor: selected
                    ? `color-mix(in oklab, ${activeColor} 7%, var(--surface))`
                    : "var(--bg)",
                  borderColor: selected ? activeColor : "var(--border)",
                }}
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 font-semibold mono text-sm">
                      <Icon
                        className="w-4 h-4 shrink-0"
                        style={{ color: selected ? activeColor : "var(--muted)" }}
                        aria-hidden="true"
                      />
                      {m}
                    </span>
                    <input
                      type="radio"
                      name="default-mode"
                      value={m}
                      checked={selected}
                      onChange={() => {
                        updateDraft((c) => ({ ...c, mode: m }));
                        setOpenSections((prev) => ({
                          ...prev,
                          allowlist: m === "allowlist" ? true : prev.allowlist,
                          sandbox: m !== "allowlist" ? true : prev.sandbox,
                        }));
                      }}
                    />
                  </div>
                  <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
                    {meta.description}
                  </p>
                </div>
                <div
                  className="text-[11px] font-medium pt-2 border-t"
                  style={{ borderColor: "var(--border)", color: selected ? "var(--text)" : "var(--subtle)" }}
                >
                  {meta.boundary}
                </div>
              </label>
            );
          })}
        </div>
      </section>

      {/* Per-Folder Mode Rules */}
      <section id="policy-rules" className="card p-5 space-y-4 scroll-mt-48">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Mode rules</h2>
          <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
            Pin directories to a Security Mode and optional policy overrides (longest matching path wins).
            Folders pinned to <code className="mono">sandbox</code> mount as <code className="mono">/workspace</code>.
          </p>
        </div>

        {draft.mode_rules.length > 0 && (
          <div className="border rounded-lg divide-y overflow-hidden" style={{ borderColor: "var(--border)" }}>
            {draft.mode_rules.map((rule, idx) => {
              const ruleOverridesCount = countPolicyOverrides(rule.overrides);
              const isExpanded = expandedRuleIdx === idx;
              const isMatched =
                matchedRulePath !== null &&
                (rule.path.trim().replace(/\/+$/, "") || "/") ===
                  (matchedRulePath.trim().replace(/\/+$/, "") || "/");
              return (
                <div
                  key={`${rule.path}-${idx}`}
                  style={{
                    borderColor: "var(--border)",
                    backgroundColor: isMatched
                      ? "color-mix(in oklab, var(--accent) 8%, var(--surface))"
                      : "var(--surface)",
                  }}
                >
                  <div className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <ModeBadge mode={rule.mode} compact />
                      <span className="mono text-xs font-medium break-all">{rule.path}</span>
                      {ruleOverridesCount > 0 && (
                        <span className="badge-neutral tabular-nums">
                          {ruleOverridesCount} override{ruleOverridesCount === 1 ? "" : "s"}
                        </span>
                      )}
                      {isMatched && (
                        <span className="badge-info">Matched</span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <select
                        aria-label={`Security mode for ${rule.path}`}
                        className="input-ctrl w-auto min-w-36 text-xs py-1 min-h-8 h-8 mono"
                        value={rule.mode}
                        onChange={(e) =>
                          updateDraft((c) => {
                            c.mode_rules[idx].mode = e.target.value as SecurityMode;
                            return c;
                          })
                        }
                      >
                        <option value="allowlist">allowlist</option>
                        <option value="sandbox">sandbox</option>
                        <option value="unrestricted">unrestricted</option>
                      </select>
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        className="btn-secondary px-2 py-0 min-h-8 h-8 text-xs"
                        onClick={() => setExpandedRuleIdx(isExpanded ? null : idx)}
                        title="Edit per-rule policy overrides"
                      >
                        <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
                        <span className="hidden sm:inline">Overrides</span>
                      </button>
                      <button
                        type="button"
                        aria-label={`Remove rule ${rule.path}`}
                        className="btn-ghost px-2 py-0 min-h-8 h-8 text-danger shrink-0"
                        onClick={() => {
                          if (expandedRuleIdx === idx) setExpandedRuleIdx(null);
                          else if (expandedRuleIdx !== null && expandedRuleIdx > idx) {
                            setExpandedRuleIdx(expandedRuleIdx - 1);
                          }
                          updateDraft((c) => {
                            c.mode_rules.splice(idx, 1);
                            return c;
                          });
                        }}
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                  {isExpanded && (
                    <div
                      className="p-4 border-t"
                      style={{
                        borderColor: "var(--border)",
                        backgroundColor: "var(--surface-2)",
                      }}
                    >
                      <WorkspacePolicyEditor
                        effectiveMode={rule.mode}
                        baseConfig={draft}
                        escapeBinaries={snapshot.escape_binaries}
                        value={rule.overrides ?? {}}
                        onChange={(next) => updateRuleOverrides(idx, next)}
                        idPrefix={`rule-${idx}`}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <label htmlFor="new-rule-path" className="sr-only">
            Folder path for Mode Rule
          </label>
          <input
            id="new-rule-path"
            type="text"
            placeholder="/home/user/Projects/my-app or ~/scratch"
            className="input-ctrl flex-1 min-w-56 mono text-xs"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            value={newRulePath}
            onChange={(e) => setNewRulePath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                e.preventDefault();
                addModeRule();
              }
            }}
          />
          <select
            aria-label="New rule Security Mode"
            className="input-ctrl w-auto min-w-36 shrink-0 mono text-xs"
            value={newRuleMode}
            onChange={(e) => setNewRuleMode(e.target.value as SecurityMode)}
          >
            <option value="allowlist">allowlist</option>
            <option value="sandbox">sandbox</option>
            <option value="unrestricted">unrestricted</option>
          </select>
          <button
            type="button"
            className="btn-secondary text-xs shrink-0"
            onClick={addModeRule}
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            Add Rule
          </button>
        </div>

        {/* Live Path Resolution Tester */}
        <div
          className="pt-3 border-t flex flex-wrap items-center gap-2"
          style={{ borderColor: "var(--border)" }}
        >
          <label htmlFor="test-rule-path" className="text-xs font-medium shrink-0" style={{ color: "var(--muted)" }}>
            Test path ({dirty ? "draft" : "saved"}):
          </label>
          <input
            id="test-rule-path"
            type="text"
            placeholder="/home/user/Projects/termcp"
            className="input-ctrl flex-1 min-w-52 mono text-xs min-h-8 h-8 py-1"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            value={testPath}
            onChange={(e) => setTestPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                e.preventDefault();
                runPathTest();
              }
            }}
          />
          <button
            type="button"
            className="btn-secondary min-h-8 h-8 px-2.5 text-xs shrink-0"
            onClick={runPathTest}
          >
            <SearchCheck className="w-3.5 h-3.5" aria-hidden="true" />
            Check
          </button>
          {displayedTestResult && (
            <span className="inline-flex flex-wrap items-center gap-1.5 text-xs">
              <span style={{ color: "var(--muted)" }}>→</span>
              <ModeBadge mode={displayedTestResult.effective_mode} compact />
              <span className="mono text-[11px]" style={{ color: "var(--muted)" }}>
                ({displayedTestResult.source}
                {displayedTestResult.matched_rule_root
                  ? `: ${displayedTestResult.matched_rule_root}`
                  : ""}
                {displayedTestResult.evaluatedOn === "draft" ? " · draft" : ""})
              </span>
            </span>
          )}
        </div>
      </section>

      {/* Allowlist Policy */}
      <details
        id="policy-allowlist"
        className="card p-5 group scroll-mt-48"
        open={openSections.allowlist}
        onToggle={(e) => {
          const next = e.currentTarget.open;
          setOpenSections((prev) => (prev.allowlist === next ? prev : { ...prev, allowlist: next }));
        }}
      >
        <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
            <ChevronRight
              className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <span>Allowlist policy</span>
          </span>
          <span className="text-xs tabular-nums flex items-center gap-2" style={{ color: "var(--muted)" }}>
            <span>
              {draft.allowlist.commands.length} commands · {draft.allowlist.allowed_roots.length} roots
            </span>
            {riskyAllowed.length > 0 && (
              <span className="badge-warning">
                {riskyAllowed.length} shell-escape
              </span>
            )}
          </span>
        </summary>

        <div className="space-y-5 pt-4">
          {riskyAllowed.length > 0 && (
            <div className="p-3 rounded-lg border bg-warning-surface flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-start gap-2.5 min-w-0">
                <AlertTriangle className="w-4 h-4 text-warning shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <strong>Shell-escape binaries allowed:</strong>{" "}
                  <span className="mono">{riskyAllowed.join(", ")}</span> can invoke subshells or
                  arbitrary commands.
                </div>
              </div>
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 px-2.5 text-xs shrink-0"
                onClick={removeRiskyCommands}
              >
                Remove risky
              </button>
            </div>
          )}

          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium" style={{ color: "var(--muted)" }}>
                Allowed commands ({filteredCommands.length}
                {cmdSearch || cmdOnlyRisky ? ` of ${draft.allowlist.commands.length}` : ""})
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    className="w-3 h-3 absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none"
                    style={{ color: "var(--muted)" }}
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    aria-label="Filter allowlist commands"
                    placeholder="Filter..."
                    className="input-ctrl min-h-7 h-7 py-0 pl-7 pr-2 text-xs mono w-36"
                    value={cmdSearch}
                    onChange={(e) => setCmdSearch(e.target.value)}
                  />
                </div>
                {riskyAllowed.length > 0 && (
                  <button
                    type="button"
                    aria-pressed={cmdOnlyRisky}
                    className={`btn-secondary min-h-7 h-7 px-2 py-0 text-xs ${
                      cmdOnlyRisky ? "text-warning font-semibold" : ""
                    }`}
                    onClick={() => setCmdOnlyRisky((v) => !v)}
                  >
                    Risky only ({riskyAllowed.length})
                  </button>
                )}
                <button
                  type="button"
                  className="btn-ghost min-h-7 h-7 px-2 py-0 text-xs"
                  onClick={sortCommands}
                  title="Sort commands alphabetically"
                >
                  <ArrowDownAZ className="w-3.5 h-3.5" aria-hidden="true" />
                  Sort
                </button>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {filteredCommands.map((cmd) => {
                const risky = escapeSet.has(cmd);
                return (
                  <span
                    key={cmd}
                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs mono ${
                      risky ? "bg-warning-surface text-warning" : "chip"
                    }`}
                  >
                    <span>{cmd}</span>
                    <button
                      type="button"
                      aria-label={`Remove command ${cmd}`}
                      className="hover:text-[var(--danger)] cursor-pointer"
                      onClick={() =>
                        updateDraft((c) => {
                          c.allowlist.commands = c.allowlist.commands.filter((x) => x !== cmd);
                          return c;
                        })
                      }
                    >
                      <X className="w-3 h-3" aria-hidden="true" />
                    </button>
                  </span>
                );
              })}
              {filteredCommands.length === 0 && (
                <span className="text-xs" style={{ color: "var(--muted)" }}>
                  No matching commands.
                </span>
              )}
            </div>

            <div className="flex gap-2">
              <label htmlFor="add-allowlist-cmd" className="sr-only">
                Add allowlist command
              </label>
              <input
                id="add-allowlist-cmd"
                type="text"
                placeholder="e.g. pytest, rg, uv (space or comma separated)"
                className="input-ctrl mono text-xs"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={newCommand}
                onChange={(e) => setNewCommand(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    addCommand();
                  }
                }}
              />
              <button
                type="button"
                className="btn-secondary text-xs shrink-0"
                onClick={addCommand}
              >
                Add
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span style={{ color: "var(--muted)" }}>Quick add:</span>
              {[
                { label: "Inspection", cmds: ["ls", "cat", "head", "tail", "wc", "rg", "grep", "find", "stat", "file"] },
                { label: "Git", cmds: ["git"] },
                { label: "Python", cmds: ["python3", "pytest", "uv", "ruff"], risky: true },
                { label: "Node", cmds: ["node", "npm", "npx", "pnpm"], risky: true },
              ].map((pack) => (
                <button
                  key={pack.label}
                  type="button"
                  onClick={() => addPresetCommands(pack.label, pack.cmds)}
                  className="chip cursor-pointer hover:bg-[var(--surface)] transition-colors py-0.5 px-2"
                  title={`Add ${pack.cmds.join(", ")}${pack.risky ? " (contains shell-escape binaries)" : ""}`}
                >
                  <span>+ {pack.label}</span>
                  {pack.risky && (
                    <span className="text-warning" aria-label="contains shell-escape binaries">
                      *
                    </span>
                  )}
                </button>
              ))}
            </div>
          </div>

          {/* Allowed Roots */}
          <div className="space-y-2 pt-2 border-t" style={{ borderColor: "var(--border)" }}>
            <span className="text-xs font-medium" style={{ color: "var(--muted)" }}>
              Allowed roots (empty = all host directories except protected config/data dirs)
            </span>
            {draft.allowlist.allowed_roots.length > 0 && (
              <div className="border rounded-lg divide-y" style={{ borderColor: "var(--border)" }}>
                {draft.allowlist.allowed_roots.map((root, idx) => (
                  <div
                    key={`${root}-${idx}`}
                    className="px-3 py-2 flex items-center justify-between gap-2 text-xs mono"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <span className="break-all min-w-0">{root}</span>
                    <button
                      type="button"
                      aria-label={`Remove allowed root ${root}`}
                      className="text-danger cursor-pointer shrink-0 p-1"
                      onClick={() =>
                        updateDraft((c) => {
                          c.allowlist.allowed_roots.splice(idx, 1);
                          return c;
                        })
                      }
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                ))}
              </div>
            )}
            <div className="flex gap-2">
              <label htmlFor="add-allowed-root" className="sr-only">
                Add allowed root directory
              </label>
              <input
                id="add-allowed-root"
                type="text"
                placeholder="/home/user/Projects"
                className="input-ctrl mono text-xs"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={newRoot}
                onChange={(e) => setNewRoot(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    addAllowedRoot();
                  }
                }}
              />
              <button
                type="button"
                className="btn-secondary text-xs shrink-0"
                onClick={addAllowedRoot}
              >
                Add Root
              </button>
            </div>
          </div>

          <div
            className="pt-3 border-t grid grid-cols-1 sm:grid-cols-3 gap-4"
            style={{ borderColor: "var(--border)" }}
          >
            <Switch
              id="al-allow-cd"
              checked={draft.allowlist.allow_cd}
              label={<>Allow <code className="mono">cd</code></>}
              description="Permit directory changes within allowed roots."
              onChange={(checked) =>
                updateDraft((c) => {
                  c.allowlist.allow_cd = checked;
                  return c;
                })
              }
            />
            <Switch
              id="al-allow-redirects"
              checked={draft.allowlist.allow_redirects}
              label={<>Allow redirects (<code className="mono">&gt;</code>, <code className="mono">&gt;&gt;</code>)</>}
              description="Permit stdout file redirection operators."
              onChange={(checked) =>
                updateDraft((c) => {
                  c.allowlist.allow_redirects = checked;
                  return c;
                })
              }
            />
            <Switch
              id="al-block-sudo"
              checked={draft.allowlist.block_sudo}
              label={<>Block <code className="mono">sudo</code></>}
              description="Reject privilege escalation attempts."
              onChange={(checked) =>
                updateDraft((c) => {
                  c.allowlist.block_sudo = checked;
                  return c;
                })
              }
            />
          </div>

          <div
            className="pt-3 border-t space-y-3"
            style={{ borderColor: "var(--border)" }}
          >
            <Switch
              id="al-prompt-on-deny"
              checked={draft.allowlist.prompt_on_deny}
              label="Prompt in UI when a command is outside the allowlist"
              description="Holds blocked tool calls open for live operator approval."
              onChange={(checked) =>
                updateDraft((c) => {
                  c.allowlist.prompt_on_deny = checked;
                  return c;
                })
              }
            />
            {draft.allowlist.prompt_on_deny && (
              <div className="pl-11 flex flex-wrap items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-3">
                  <Switch
                    id="al-desktop-notif"
                    checked={draft.allowlist.desktop_notifications}
                    label="Desktop notifications when tab is hidden"
                    onChange={(checked) =>
                      updateDraft((c) => {
                        c.allowlist.desktop_notifications = checked;
                        return c;
                      })
                    }
                  />
                  {browserNotifPerm === "default" && (
                    <button
                      type="button"
                      className="btn-secondary min-h-7 h-7 px-2.5 text-xs"
                      onClick={async () => {
                        if (typeof Notification === "undefined") return;
                        const perm = await Notification.requestPermission();
                        setBrowserNotifPerm(perm);
                        onNotify(
                          perm === "granted"
                            ? "Browser approval notifications enabled."
                            : "Browser approval notifications were not enabled.",
                        );
                      }}
                    >
                      Enable browser alerts
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-2 text-xs">
                  <label
                    htmlFor="allowlist-approval-to"
                    className="font-medium shrink-0"
                    style={{ color: "var(--muted)" }}
                  >
                    Approval timeout (s)
                  </label>
                  <div className="w-24">
                    <LimitNumberInput
                      id="allowlist-approval-to"
                      min={5}
                      invalid={Boolean(approvalTimeoutError)}
                      describedBy={approvalTimeoutError ? "allowlist-approval-to-err" : undefined}
                      value={draft.allowlist.approval_timeout_seconds}
                      onCommit={(v) =>
                        updateDraft((c) => {
                          c.allowlist.approval_timeout_seconds = Math.round(v);
                          return c;
                        })
                      }
                    />
                  </div>
                </div>
              </div>
            )}
          </div>
          {approvalTimeoutError && (
            <p id="allowlist-approval-to-err" className="text-danger text-xs">
              {approvalTimeoutError}
            </p>
          )}
        </div>
      </details>

      {/* Sandbox & Unrestricted */}
      <details
        id="policy-sandbox"
        className="card p-5 group scroll-mt-48"
        open={openSections.sandbox}
        onToggle={(e) => {
          const next = e.currentTarget.open;
          setOpenSections((prev) => (prev.sandbox === next ? prev : { ...prev, sandbox: next }));
        }}
      >
        <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
            <ChevronRight
              className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <span>Sandbox &amp; unrestricted</span>
          </span>
          <span className="text-xs mono" style={{ color: "var(--muted)" }}>
            net {draft.sandbox.share_net ? "on" : "off"} · sudo{" "}
            {draft.sandbox.block_sudo ? "blocked" : "allowed"}
          </span>
        </summary>

        <div className="space-y-4 pt-4 max-w-2xl">
          <div className="space-y-1.5">
            <label htmlFor="sb-workspace-dir" className="text-xs font-medium block">
              Default Sandbox Root (<code className="mono">sandbox.workspace_dir</code>)
            </label>
            <input
              id="sb-workspace-dir"
              type="text"
              className="input-ctrl mono text-xs"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={draft.sandbox.workspace_dir}
              onChange={(e) =>
                updateDraft((c) => {
                  c.sandbox.workspace_dir = e.target.value;
                  return c;
                })
              }
            />
          </div>
          <div className="space-y-3 pt-1">
            <Switch
              id="sb-share-net"
              checked={draft.sandbox.share_net}
              label={<>Sandbox outbound network (<code className="mono">--share-net</code>)</>}
              description="Allows Bubblewrap containers to reach the network. Disable for strict air-gapped runs."
              onChange={(checked) =>
                updateDraft((c) => {
                  c.sandbox.share_net = checked;
                  return c;
                })
              }
            />
            <Switch
              id="sb-block-sudo"
              checked={draft.sandbox.block_sudo}
              label={<>Block <code className="mono">sudo</code> in Sandbox</>}
              onChange={(checked) =>
                updateDraft((c) => {
                  c.sandbox.block_sudo = checked;
                  return c;
                })
              }
            />
            <Switch
              id="un-block-sudo"
              checked={draft.unrestricted.block_sudo}
              label={<>Block <code className="mono">sudo</code> in Unrestricted</>}
              onChange={(checked) =>
                updateDraft((c) => {
                  c.unrestricted.block_sudo = checked;
                  return c;
                })
              }
            />
          </div>
        </div>
      </details>

      {/* MCP Tool Read-Only Hints */}
      <details
        id="policy-tools"
        className="card p-5 group scroll-mt-48"
        open={openSections.tools}
        onToggle={(e) => {
          const next = e.currentTarget.open;
          setOpenSections((prev) => (prev.tools === next ? prev : { ...prev, tools: next }));
        }}
      >
        <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
            <ChevronRight
              className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <span>MCP tool read-only hints</span>
          </span>
          <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
            {readOnlyCount} / {toolMetadata.length} read-only
            {overrideCount > 0 ? ` · ${overrideCount} custom` : ""}
          </span>
        </summary>

        <div className="space-y-4 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs max-w-2xl" style={{ color: "var(--muted)" }}>
              Controls each tool&apos;s <code className="mono">readOnlyHint</code> annotation in{" "}
              <code className="mono">tools/list</code>. Hot-reloaded on the server; reconnect MCP clients
              that cache tool manifests.
            </p>
            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 px-2.5 text-xs"
                onClick={() => setAllToolsReadOnly(true)}
              >
                All Read-Only
              </button>
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 px-2.5 text-xs"
                onClick={resetToolReadOnlyDefaults}
              >
                Defaults
              </button>
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 px-2.5 text-xs"
                onClick={() => setAllToolsReadOnly(false)}
              >
                All Read-Write
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {toolMetadata.map((tool) => {
              const checked = effectiveReadOnly(tool);
              const isOverridden = checked !== tool.default_read_only;
              return (
                <div
                  key={tool.name}
                  className="p-3 rounded-lg border flex items-start justify-between gap-3 transition-colors"
                  style={{
                    backgroundColor: "var(--bg)",
                    borderColor: isOverridden ? "var(--accent)" : "var(--border)",
                  }}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {isOverridden && <StatusDot tone="info" size="xs" title="Overridden from default" />}
                      <label htmlFor={`tool-ro-${tool.name}`} className="mono text-xs font-medium cursor-pointer">
                        {tool.name}
                      </label>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] mt-1" style={{ color: "var(--muted)" }}>
                      <span className="chip px-1.5 py-0 text-[11px]">{tool.category}</span>
                      <span>default: {tool.default_read_only ? "read-only" : "read-write"}</span>
                    </div>
                  </div>
                  <Switch
                    id={`tool-ro-${tool.name}`}
                    checked={checked}
                    onChange={(next) => setToolReadOnly(tool, next)}
                  />
                </div>
              );
            })}
          </div>
        </div>
      </details>

      {/* Shell & Workspace Limits */}
      <details
        id="policy-limits"
        className="card p-5 group scroll-mt-48"
        open={openSections.limits}
        onToggle={(e) => {
          const next = e.currentTarget.open;
          setOpenSections((prev) => (prev.limits === next ? prev : { ...prev, limits: next }));
        }}
      >
        <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
            <ChevronRight
              className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <span>Shell &amp; workspace limits</span>
          </span>
          <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
            {draft.shell.default_timeout_seconds}s / {draft.shell.max_timeout_seconds}s ·{" "}
            {formatBytes(draft.shell.max_output_bytes)} · {draft.workspace.max_workspaces} ws
          </span>
        </summary>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-4 pt-4 text-xs">
          <div className="space-y-1.5 lg:col-span-2">
            <div className="flex items-baseline justify-between gap-2">
              <label htmlFor="shell-default-to" className="font-medium">
                Default timeout (s)
              </label>
              <span className="mono tabular-nums text-[11px]" style={{ color: "var(--muted)" }}>
                {formatDuration(draft.shell.default_timeout_seconds)}
              </span>
            </div>
            <LimitNumberInput
              id="shell-default-to"
              min={1}
              invalid={Boolean(defaultTimeoutError)}
              describedBy={defaultTimeoutError ? "shell-default-to-err" : undefined}
              value={draft.shell.default_timeout_seconds}
              onCommit={(v) =>
                updateDraft((c) => {
                  c.shell.default_timeout_seconds = Math.round(v);
                  return c;
                })
              }
            />
            <div className="flex flex-wrap gap-1">
              {[30, 60, 120, 300].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() =>
                    updateDraft((c) => {
                      c.shell.default_timeout_seconds = preset;
                      return c;
                    })
                  }
                  className="chip cursor-pointer text-[11px] mono hover:bg-[var(--surface)]"
                >
                  {preset}s
                </button>
              ))}
            </div>
            {defaultTimeoutError && (
              <p id="shell-default-to-err" className="text-danger">{defaultTimeoutError}</p>
            )}
          </div>

          <div className="space-y-1.5 lg:col-span-2">
            <div className="flex items-baseline justify-between gap-2">
              <label htmlFor="shell-max-to" className="font-medium">
                Max timeout (s)
              </label>
              <span className="mono tabular-nums text-[11px]" style={{ color: "var(--muted)" }}>
                {formatDuration(draft.shell.max_timeout_seconds)}
              </span>
            </div>
            <LimitNumberInput
              id="shell-max-to"
              min={1}
              invalid={Boolean(maxTimeoutError)}
              describedBy={maxTimeoutError ? "shell-max-to-err" : undefined}
              value={draft.shell.max_timeout_seconds}
              onCommit={(v) =>
                updateDraft((c) => {
                  c.shell.max_timeout_seconds = Math.round(v);
                  return c;
                })
              }
            />
            <div className="flex flex-wrap gap-1">
              {[120, 300, 600, 1800].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() =>
                    updateDraft((c) => {
                      c.shell.max_timeout_seconds = preset;
                      return c;
                    })
                  }
                  className="chip cursor-pointer text-[11px] mono hover:bg-[var(--surface)]"
                >
                  {formatDuration(preset)}
                </button>
              ))}
            </div>
            {maxTimeoutError && (
              <p id="shell-max-to-err" className="text-danger">{maxTimeoutError}</p>
            )}
          </div>

          <div className="space-y-1.5 lg:col-span-2">
            <div className="flex items-baseline justify-between gap-2">
              <label htmlFor="shell-max-bytes" className="font-medium">
                Max output bytes
              </label>
              <span className="mono tabular-nums text-[11px]" style={{ color: "var(--muted)" }}>
                {formatBytes(draft.shell.max_output_bytes)}
              </span>
            </div>
            <LimitNumberInput
              id="shell-max-bytes"
              min={256}
              invalid={Boolean(maxOutputBytesError)}
              describedBy={maxOutputBytesError ? "shell-max-bytes-err" : undefined}
              value={draft.shell.max_output_bytes}
              onCommit={(v) =>
                updateDraft((c) => {
                  c.shell.max_output_bytes = Math.round(v);
                  return c;
                })
              }
            />
            <div className="flex flex-wrap gap-1">
              {[16384, 32768, 65536, 262144].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() =>
                    updateDraft((c) => {
                      c.shell.max_output_bytes = preset;
                      return c;
                    })
                  }
                  className="chip cursor-pointer text-[11px] mono hover:bg-[var(--surface)]"
                >
                  {formatBytes(preset).replace(" ", "")}
                </button>
              ))}
            </div>
            {maxOutputBytesError && (
              <p id="shell-max-bytes-err" className="text-danger">{maxOutputBytesError}</p>
            )}
          </div>

          <div className="space-y-1.5 lg:col-span-3">
            <label htmlFor="ws-max" className="font-medium block">
              Max workspaces
            </label>
            <LimitNumberInput
              id="ws-max"
              min={1}
              invalid={Boolean(maxWorkspacesError)}
              describedBy={maxWorkspacesError ? "ws-max-err" : undefined}
              value={draft.workspace.max_workspaces}
              onCommit={(v) =>
                updateDraft((c) => {
                  c.workspace.max_workspaces = Math.round(v);
                  return c;
                })
              }
            />
            <div className="flex flex-wrap gap-1">
              {[4, 8, 16, 32].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() =>
                    updateDraft((c) => {
                      c.workspace.max_workspaces = preset;
                      return c;
                    })
                  }
                  className="chip cursor-pointer text-[11px] mono hover:bg-[var(--surface)]"
                >
                  {preset}
                </button>
              ))}
            </div>
            {maxWorkspacesError && (
              <p id="ws-max-err" className="text-danger">{maxWorkspacesError}</p>
            )}
          </div>

          <div className="space-y-1.5 lg:col-span-3">
            <div className="flex items-baseline justify-between gap-2">
              <label htmlFor="ws-ttl" className="font-medium">
                Workspace idle TTL (s)
              </label>
              <span className="mono tabular-nums text-[11px]" style={{ color: "var(--muted)" }}>
                {draft.workspace.idle_ttl_seconds === 0
                  ? "never expires"
                  : formatDuration(draft.workspace.idle_ttl_seconds)}
              </span>
            </div>
            <LimitNumberInput
              id="ws-ttl"
              min={0}
              step={60}
              integer={false}
              invalid={Boolean(idleTtlError)}
              describedBy={idleTtlError ? "ws-ttl-err" : undefined}
              value={draft.workspace.idle_ttl_seconds}
              onCommit={(v) =>
                updateDraft((c) => {
                  c.workspace.idle_ttl_seconds = v;
                  return c;
                })
              }
            />
            <div className="flex flex-wrap gap-1">
              {[
                { label: "never", value: 0 },
                { label: "15m", value: 900 },
                { label: "30m", value: 1800 },
                { label: "1h", value: 3600 },
                { label: "4h", value: 14400 },
              ].map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() =>
                    updateDraft((c) => {
                      c.workspace.idle_ttl_seconds = preset.value;
                      return c;
                    })
                  }
                  className="chip cursor-pointer text-[11px] mono hover:bg-[var(--surface)]"
                >
                  {preset.label}
                </button>
              ))}
            </div>
            {idleTtlError && (
              <p id="ws-ttl-err" className="text-danger">{idleTtlError}</p>
            )}
          </div>
        </div>
      </details>

      {/* Extra Allowed Emails */}
      <details
        id="policy-emails"
        className="card p-5 group scroll-mt-48"
        open={openSections.emails}
        onToggle={(e) => {
          const next = e.currentTarget.open;
          setOpenSections((prev) => (prev.emails === next ? prev : { ...prev, emails: next }));
        }}
      >
        <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
            <ChevronRight
              className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <span>Additional allowed emails</span>
          </span>
          <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
            {draft.allowed_emails.length}{" "}
            {draft.allowed_emails.length === 1 ? "email" : "emails"}
          </span>
        </summary>

        <div className="space-y-3 pt-4">
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Combined with <code className="mono">ALLOWED_EMAIL</code> in{" "}
            <code className="mono">secrets.env</code> (<code className="mono">config.toml</code> is hot-reloaded on every tool call).
          </p>
          {draft.allowed_emails.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {draft.allowed_emails.map((email) => (
                <span key={email} className="chip mono">
                  {email}
                  <button
                    type="button"
                    aria-label={`Remove email ${email}`}
                    className="hover:text-[var(--danger)] cursor-pointer"
                    onClick={() =>
                      updateDraft((c) => {
                        c.allowed_emails = c.allowed_emails.filter((x) => x !== email);
                        return c;
                      })
                    }
                  >
                    <X className="w-3 h-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          )}
          <div className="flex gap-2 max-w-lg">
            <label htmlFor="add-allowed-email" className="sr-only">
              Add allowed email
            </label>
            <input
              id="add-allowed-email"
              type="text"
              inputMode="email"
              placeholder="user@gmail.com"
              className="input-ctrl text-xs"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  addAllowedEmail();
                }
              }}
            />
            <button
              type="button"
              className="btn-secondary text-xs shrink-0"
              onClick={addAllowedEmail}
            >
              Add Email
            </button>
          </div>
        </div>
      </details>
      </form>

      <PolicyDiffDialog
        open={diffOpen}
        before={snapshot.config}
        after={draft}
        configPath={snapshot.config_path}
        saving={saving}
        onClose={() => setDiffOpen(false)}
        onConfirmSave={async () => {
          await submitSave();
          setDiffOpen(false);
        }}
        onNotify={onNotify}
      />
    </>
  );
}
