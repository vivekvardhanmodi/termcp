import { type FormEvent, useEffect, useId, useRef, useState } from "react";
import { AlertTriangle, ChevronRight, Plus, Save, SearchCheck, Trash2, X } from "lucide-react";
import { api } from "../api";
import type { McpTermConfig, OverviewSnapshot, SecurityMode, ToolMetadata } from "../types";
import { formatDuration } from "../utils/duration";
import { formatBytes, resolveDraftModeRule } from "../utils/policy";
import { hasPolicyOverride } from "./WorkspacePolicyEditor";

interface PolicyViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
  onDirtyChange?: (dirty: boolean) => void;
}

const MODE_DESCRIPTIONS: Record<SecurityMode, string> = {
  allowlist:
    "AST-validated command allowlist via tree-sitter-bash. Blocks subshells, expansions, and unlisted binaries.",
  sandbox:
    "Bubblewrap (bwrap) container isolation with virtual /workspace and unmounted host $HOME / ~/.ssh.",
  unrestricted:
    "Direct host bash execution (with optional sudo block). Use only for trusted repositories.",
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
    if (!focused) {
      setText(String(value));
    }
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
      className="input-ctrl mono tabular-nums"
      style={isInvalid ? { borderColor: "var(--danger)" } : undefined}
      value={text}
      onFocus={() => setFocused(true)}
      onChange={(e) => {
        const raw = e.target.value;
        setText(raw);
        const valid = parseValid(raw);
        if (valid !== null) {
          onCommit(valid);
        }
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
}: PolicyViewProps) {
  const defaultModeHeadingId = useId();
  const stickySentinelRef = useRef<HTMLDivElement | null>(null);
  const [isSticky, setIsSticky] = useState(false);
  const prevSavedAllowlistRef = useRef<string[]>(snapshot.config.allowlist.commands);
  const [draft, setDraft] = useState<McpTermConfig>(() => structuredClone(snapshot.config));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  const [openSections, setOpenSections] = useState(() => ({
    allowlist: snapshot.config.mode === "allowlist",
    sandbox: snapshot.config.mode !== "allowlist",
    tools: false,
    limits: false,
    emails: false,
  }));

  const [newCommand, setNewCommand] = useState("");
  const [newRoot, setNewRoot] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newRulePath, setNewRulePath] = useState("");
  const [newRuleMode, setNewRuleMode] = useState<SecurityMode>("unrestricted");

  const [browserNotifPerm, setBrowserNotifPerm] = useState<NotificationPermission | "unsupported">(
    () =>
      typeof Notification === "undefined" ? "unsupported" : Notification.permission,
  );

  const [testPath, setTestPath] = useState("");
  const [testResult, setTestResult] = useState<{
    effective_mode: string;
    matched_rule_root: string | null;
    source: string;
    evaluatedOn: "draft" | "saved";
  } | null>(null);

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
      // Merge commands added externally (e.g., via Always Allow in ApprovalDialog) into a dirty draft.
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
      ([entry]) => {
        setIsSticky(!entry.isIntersecting);
      },
      { threshold: 0 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const escapeSet = new Set(snapshot.escape_binaries);
  const riskyAllowed = draft.allowlist.commands.filter((c) => escapeSet.has(c));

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

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    if (!dirty) return;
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

  function addAllowedRoot() {
    const v = newRoot.trim();
    if (!v) return;
    updateDraft((c) => {
      if (!c.allowlist.allowed_roots.includes(v)) {
        c.allowlist.allowed_roots.push(v);
      }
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
      if (checked === tool.default_read_only) {
        delete next[tool.name];
      } else {
        next[tool.name] = checked;
      }
      c.tools = { read_only_overrides: next };
      return c;
    });
  }

  function setAllToolsReadOnly(checked: boolean) {
    updateDraft((c) => {
      const next: Record<string, boolean> = {};
      for (const tool of toolMetadata) {
        if (checked !== tool.default_read_only) {
          next[tool.name] = checked;
        }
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
      if (res) {
        setTestResult({ ...res, evaluatedOn: "draft" });
      }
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

  return (
    <form onSubmit={handleSave} className="space-y-5" aria-label="Security Policy and Configuration">
      <div ref={stickySentinelRef} className="h-px -mb-5 pointer-events-none" aria-hidden="true" />
      <div
        className={`sticky top-0 z-10 py-3 flex flex-wrap items-center justify-between gap-3 transition-colors ${
          isSticky ? "border-b shadow-sm" : ""
        }`}
        style={{
          backgroundColor: "var(--bg)",
          borderColor: isSticky ? "var(--border)" : "transparent",
        }}
      >
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Policy &amp; Configuration</h1>
          <p className="text-xs mono" style={{ color: "var(--muted)" }}>
            {snapshot.config_path}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {dirty && (
            <button
              type="button"
              className="btn-secondary text-sm"
              onClick={() => {
                setDraft(structuredClone(snapshot.config));
                setDirty(false);
              }}
            >
              Discard
            </button>
          )}
          <button
            type="submit"
            disabled={saving || !dirty}
            className={dirty ? "btn-primary text-sm" : "btn-secondary text-sm"}
          >
            <Save className="w-4 h-4" aria-hidden="true" />
            {saving ? "Saving..." : dirty ? "Save Changes" : "Saved"}
          </button>
        </div>
      </div>

      {/* Default Security Mode */}
      <section className="card p-5 space-y-3 scroll-mt-24" aria-labelledby={defaultModeHeadingId}>
        <h2 id={defaultModeHeadingId} className="text-base font-semibold tracking-tight">
          Default Security Mode
        </h2>
        <div
          role="radiogroup"
          aria-labelledby={defaultModeHeadingId}
          className="grid grid-cols-1 md:grid-cols-3 gap-3"
        >
          {(["allowlist", "sandbox", "unrestricted"] as SecurityMode[]).map((m) => {
            const selected = draft.mode === m;
            return (
              <label
                key={m}
                className={`p-3.5 rounded-lg cursor-pointer flex items-start gap-2.5 border transition-colors ${
                  selected
                    ? "border-[var(--accent)] ring-1 ring-[var(--accent)]"
                    : "border-[var(--border)]"
                }`}
                style={{
                  backgroundColor: selected
                    ? "color-mix(in oklab, var(--accent) 8%, var(--surface-2))"
                    : "var(--surface-2)",
                }}
              >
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
                  className="mt-1"
                />
                <div>
                  <div className="font-semibold mono text-sm">{m}</div>
                  <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
                    {MODE_DESCRIPTIONS[m]}
                  </p>
                </div>
              </label>
            );
          })}
        </div>
      </section>

      {/* Per-Folder Mode Rules */}
      <section className="card p-5 space-y-4 scroll-mt-24">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Mode Rules</h2>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Pin specific directories to a Security Mode (longest matching path wins). Folders pinned
            to <code>sandbox</code> isolate that folder as <code>/workspace</code>.
          </p>
        </div>

        {draft.mode_rules.length > 0 && (
          <div
            className="border rounded-lg divide-y divide-[var(--border)]"
            style={{ borderColor: "var(--border)" }}
          >
            {draft.mode_rules.map((rule, idx) => (
              <div
                key={`${rule.path}-${idx}`}
                className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="mono text-sm break-all">{rule.path}</span>
                  {hasPolicyOverride(rule.overrides) && (
                    <span className="badge-info px-1.5 py-0.5 text-[11px]">
                      Custom policy
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <select
                    aria-label={`Security mode for ${rule.path}`}
                    className="input-ctrl w-auto min-w-40 shrink-0 text-xs py-1 min-h-8 mono"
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
                    aria-label={`Remove rule ${rule.path}`}
                    className="btn-secondary px-2 py-1 min-h-8 text-danger shrink-0"
                    onClick={() =>
                      updateDraft((c) => {
                        c.mode_rules.splice(idx, 1);
                        return c;
                      })
                    }
                  >
                    <Trash2 className="w-4 h-4" aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))}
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
            className="input-ctrl flex-1 min-w-56 mono text-sm"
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
            className="input-ctrl w-auto min-w-44 shrink-0 mono text-sm"
            value={newRuleMode}
            onChange={(e) => setNewRuleMode(e.target.value as SecurityMode)}
          >
            <option value="allowlist">allowlist</option>
            <option value="sandbox">sandbox</option>
            <option value="unrestricted">unrestricted</option>
          </select>
          <button
            type="button"
            className="btn-secondary text-sm shrink-0"
            onClick={addModeRule}
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Add Rule
          </button>
        </div>

        {/* Live Path Resolution Tester */}
        <div className="pt-3 border-t flex flex-wrap items-center gap-2" style={{ borderColor: "var(--border)" }}>
          <label htmlFor="test-rule-path" className="text-xs font-medium shrink-0">
            Test path ({dirty ? "draft" : "saved config"}):
          </label>
          <input
            id="test-rule-path"
            type="text"
            placeholder="/home/user/Projects/termcp"
            className="input-ctrl flex-1 min-w-52 mono text-xs"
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
            className="btn-secondary min-h-8 px-2.5 py-1 text-xs shrink-0"
            onClick={runPathTest}
          >
            <SearchCheck className="w-3.5 h-3.5" aria-hidden="true" />
            Check
          </button>
          {displayedTestResult && (
            <span className="text-xs mono break-all">
              → <strong>{displayedTestResult.effective_mode}</strong> ({displayedTestResult.source}
              {displayedTestResult.matched_rule_root
                ? `: ${displayedTestResult.matched_rule_root}`
                : ""}
              {displayedTestResult.evaluatedOn === "draft" ? " · draft" : ""})
            </span>
          )}
        </div>
      </section>

      {/* Allowlist Policy */}
      <details
        className="card p-5 group scroll-mt-24"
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
            <span>Allowlist Policy</span>
          </span>
          <span className="text-xs tabular-nums flex items-center gap-2" style={{ color: "var(--muted)" }}>
            <span>
              {draft.allowlist.commands.length} commands · {draft.allowlist.allowed_roots.length} roots
            </span>
            {riskyAllowed.length > 0 && (
              <span className="text-warning font-medium">
                · {riskyAllowed.length} shell-escape
              </span>
            )}
          </span>
        </summary>

        <div className="space-y-4 pt-4">
          {riskyAllowed.length > 0 && (
            <div className="p-3 rounded-lg border bg-warning-surface flex items-start gap-2.5 text-xs">
              <AlertTriangle className="w-4 h-4 text-warning shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <strong>Shell-escape binary warning:</strong>{" "}
                <span className="mono">{riskyAllowed.join(", ")}</span> can invoke subshells or
                arbitrary commands when allowlisted.
              </div>
            </div>
          )}

          <div className="space-y-2">
            <span className="text-xs font-medium" style={{ color: "var(--muted)" }}>
              Allowed Commands ({draft.allowlist.commands.length})
            </span>
            <div className="flex flex-wrap gap-1.5">
              {draft.allowlist.commands.map((cmd) => {
                const risky = escapeSet.has(cmd);
                return (
                  <span
                    key={cmd}
                    className={`chip px-2 py-0.5 mono ${
                      risky ? "bg-warning-surface text-warning" : ""
                    }`}
                  >
                    {cmd}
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
            </div>
            <div className="flex gap-2">
              <label htmlFor="add-allowlist-cmd" className="sr-only">
                Add allowlist command
              </label>
              <input
                id="add-allowlist-cmd"
                type="text"
                placeholder="e.g. pytest, rg, uv (space or comma separated)"
                className="input-ctrl mono text-sm"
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
                className="btn-secondary text-sm shrink-0"
                onClick={addCommand}
              >
                Add
              </button>
            </div>
          </div>

          {/* Allowed Roots */}
          <div className="space-y-2">
            <span className="text-xs font-medium" style={{ color: "var(--muted)" }}>
              Allowed Roots (empty = all host directories except protected config/data dirs)
            </span>
            {draft.allowlist.allowed_roots.length > 0 && (
              <div
                className="border rounded-lg divide-y divide-[var(--border)]"
                style={{ borderColor: "var(--border)" }}
              >
                {draft.allowlist.allowed_roots.map((root, idx) => (
                  <div
                    key={`${root}-${idx}`}
                    className="px-3 py-2 flex items-center justify-between gap-2 text-xs mono"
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
                className="input-ctrl mono text-sm"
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
                className="btn-secondary text-sm shrink-0"
                onClick={addAllowedRoot}
              >
                Add Root
              </button>
            </div>
          </div>

          <div className="flex flex-wrap gap-6 text-sm pt-1">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.allowlist.allow_cd}
                onChange={(e) =>
                  updateDraft((c) => {
                    c.allowlist.allow_cd = e.target.checked;
                    return c;
                  })
                }
              />
              <span>Allow <code>cd</code></span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.allowlist.allow_redirects}
                onChange={(e) =>
                  updateDraft((c) => {
                    c.allowlist.allow_redirects = e.target.checked;
                    return c;
                  })
                }
              />
              <span>Allow redirects (<code>&gt;</code>, <code>&gt;&gt;</code>)</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.allowlist.block_sudo}
                onChange={(e) =>
                  updateDraft((c) => {
                    c.allowlist.block_sudo = e.target.checked;
                    return c;
                  })
                }
              />
              <span>Block <code>sudo</code></span>
            </label>
          </div>

          <div
            className="pt-3 border-t flex flex-wrap items-center justify-between gap-4 text-sm"
            style={{ borderColor: "var(--border)" }}
          >
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={draft.allowlist.prompt_on_deny}
                  onChange={(e) =>
                    updateDraft((c) => {
                      c.allowlist.prompt_on_deny = e.target.checked;
                      return c;
                    })
                  }
                />
                <span>Prompt in UI when a command is outside the allowlist</span>
              </label>
              {draft.allowlist.prompt_on_deny && (
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={draft.allowlist.desktop_notifications}
                    onChange={(e) =>
                      updateDraft((c) => {
                        c.allowlist.desktop_notifications = e.target.checked;
                        return c;
                      })
                    }
                  />
                  <span>Desktop notifications</span>
                </label>
              )}
              {draft.allowlist.prompt_on_deny && browserNotifPerm === "default" && (
                <button
                  type="button"
                  className="btn-secondary min-h-7 px-2.5 py-1 text-xs"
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

            {draft.allowlist.prompt_on_deny && (
              <div className="flex items-center gap-2 text-xs">
                <label
                  htmlFor="allowlist-approval-to"
                  className="font-medium shrink-0"
                  style={{ color: "var(--muted)" }}
                >
                  Approval Timeout (s)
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
        className="card p-5 group scroll-mt-24"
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
            <span>Sandbox &amp; Unrestricted</span>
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
              className="input-ctrl mono text-sm"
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
          <div className="space-y-2 text-sm">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.sandbox.share_net}
                onChange={(e) =>
                  updateDraft((c) => {
                    c.sandbox.share_net = e.target.checked;
                    return c;
                  })
                }
              />
              <span>Sandbox outbound network (<code>--share-net</code>)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.sandbox.block_sudo}
                onChange={(e) =>
                  updateDraft((c) => {
                    c.sandbox.block_sudo = e.target.checked;
                    return c;
                  })
                }
              />
              <span>Block <code>sudo</code> in Sandbox</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.unrestricted.block_sudo}
                onChange={(e) =>
                  updateDraft((c) => {
                    c.unrestricted.block_sudo = e.target.checked;
                    return c;
                  })
                }
              />
              <span>Block <code>sudo</code> in Unrestricted</span>
            </label>
          </div>
        </div>
      </details>

      {/* MCP Tool Read-Only Hints */}
      <details
        className="card p-5 group scroll-mt-24"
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
            <span>MCP Tool Read-Only Hints</span>
          </span>
          <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
            {readOnlyCount} / {toolMetadata.length} read-only
            {overrideCount > 0 ? ` · ${overrideCount} custom` : ""}
          </span>
        </summary>

        <div className="space-y-4 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs max-w-2xl" style={{ color: "var(--muted)" }}>
              Controls each tool&apos;s <code>readOnlyHint</code> annotation in{" "}
              <code>tools/list</code> (used by clients like Gemini to expose tools to subagents).
              Hot-reloaded on the server; refresh or reconnect your MCP client if it caches tool
              manifests.
            </p>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                className="btn-secondary min-h-8 px-2.5 py-1 text-xs"
                onClick={() => setAllToolsReadOnly(true)}
              >
                Select All
              </button>
              <button
                type="button"
                className="btn-secondary min-h-8 px-2.5 py-1 text-xs"
                onClick={resetToolReadOnlyDefaults}
              >
                Defaults
              </button>
              <button
                type="button"
                className="btn-secondary min-h-8 px-2.5 py-1 text-xs"
                onClick={() => setAllToolsReadOnly(false)}
              >
                Clear All
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {toolMetadata.map((tool) => {
              const checked = effectiveReadOnly(tool);
              const isOverridden = checked !== tool.default_read_only;
              return (
                <label
                  key={tool.name}
                  className="p-3 rounded-lg border flex items-start gap-2.5 cursor-pointer transition-colors"
                  style={{
                    backgroundColor: "var(--surface-2)",
                    borderColor: isOverridden ? "var(--accent)" : "var(--border)",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => setToolReadOnly(tool, e.target.checked)}
                    className="mt-0.5"
                  />
                  <div className="min-w-0">
                    <div className="mono text-sm font-medium leading-tight break-all">
                      {tool.name}
                    </div>
                    <div className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
                      {tool.category} · default {tool.default_read_only ? "read-only" : "read-write"}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      </details>

      {/* Shell & Workspace Limits */}
      <details
        className="card p-5 group scroll-mt-24"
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
            <span>Shell &amp; Workspace Limits</span>
          </span>
          <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
            {draft.shell.default_timeout_seconds}s / {draft.shell.max_timeout_seconds}s ·{" "}
            {formatBytes(draft.shell.max_output_bytes)} · {draft.workspace.max_workspaces} workspaces
          </span>
        </summary>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 pt-4 text-xs">
          <div>
            <div className="flex items-baseline justify-between gap-2 mb-1">
              <label htmlFor="shell-default-to" className="font-medium">
                Default Timeout (s)
              </label>
              <span className="tabular-nums" style={{ color: "var(--muted)" }}>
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
            {defaultTimeoutError && (
              <p id="shell-default-to-err" className="text-danger mt-1">
                {defaultTimeoutError}
              </p>
            )}
          </div>
          <div>
            <div className="flex items-baseline justify-between gap-2 mb-1">
              <label htmlFor="shell-max-to" className="font-medium">
                Max Timeout (s)
              </label>
              <span className="tabular-nums" style={{ color: "var(--muted)" }}>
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
            {maxTimeoutError && (
              <p id="shell-max-to-err" className="text-danger mt-1">
                {maxTimeoutError}
              </p>
            )}
          </div>
          <div>
            <div className="flex items-baseline justify-between gap-2 mb-1">
              <label htmlFor="shell-max-bytes" className="font-medium">
                Max Output Bytes
              </label>
              <span className="tabular-nums" style={{ color: "var(--muted)" }}>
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
            {maxOutputBytesError && (
              <p id="shell-max-bytes-err" className="text-danger mt-1">
                {maxOutputBytesError}
              </p>
            )}
          </div>
          <div>
            <label htmlFor="ws-max" className="font-medium block mb-1">
              Max Workspaces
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
            {maxWorkspacesError && (
              <p id="ws-max-err" className="text-danger mt-1">
                {maxWorkspacesError}
              </p>
            )}
          </div>
          <div>
            <div className="flex items-baseline justify-between gap-2 mb-1">
              <label htmlFor="ws-ttl" className="font-medium">
                Workspace Idle TTL (s)
              </label>
              <span className="tabular-nums" style={{ color: "var(--muted)" }}>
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
            {idleTtlError && (
              <p id="ws-ttl-err" className="text-danger mt-1">
                {idleTtlError}
              </p>
            )}
          </div>
        </div>
      </details>

      {/* Extra Allowed Emails */}
      <details
        className="card p-5 group scroll-mt-24"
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
            <span>Additional Allowed Emails</span>
          </span>
          <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
            {draft.allowed_emails.length}{" "}
            {draft.allowed_emails.length === 1 ? "email" : "emails"}
          </span>
        </summary>

        <div className="space-y-3 pt-4">
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Combined with <code>ALLOWED_EMAIL</code> in <code>secrets.env</code> (<code>config.toml</code>{" "}
            is hot-reloaded on every tool call).
          </p>
          {draft.allowed_emails.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {draft.allowed_emails.map((email) => (
                <span
                  key={email}
                  className="chip px-2 py-0.5 mono"
                >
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
              className="input-ctrl text-sm"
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
              className="btn-secondary text-sm shrink-0"
              onClick={addAllowedEmail}
            >
              Add Email
            </button>
          </div>
        </div>
      </details>
    </form>
  );
}
