import { type FormEvent, useEffect, useState } from "react";
import { AlertTriangle, Plus, Save, SearchCheck, Trash2, X } from "lucide-react";
import { api } from "../api";
import type { McpTermConfig, OverviewSnapshot, SecurityMode } from "../types";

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

function LimitNumberInput({
  id,
  value,
  min,
  step = 1,
  integer = true,
  onCommit,
}: {
  id: string;
  value: number;
  min: number;
  step?: number;
  integer?: boolean;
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

  return (
    <input
      id={id}
      type="number"
      min={min}
      step={step}
      className="input-ctrl mono"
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
  const [draft, setDraft] = useState<McpTermConfig>(() => structuredClone(snapshot.config));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  const [newCommand, setNewCommand] = useState("");
  const [newRoot, setNewRoot] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newRulePath, setNewRulePath] = useState("");
  const [newRuleMode, setNewRuleMode] = useState<SecurityMode>("unrestricted");

  const [testPath, setTestPath] = useState("");
  const [testResult, setTestResult] = useState<{
    effective_mode: string;
    matched_rule_root: string | null;
    source: string;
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
    }
  }, [snapshot.config, dirty]);

  const escapeSet = new Set(snapshot.escape_binaries);
  const riskyAllowed = draft.allowlist.commands.filter((c) => escapeSet.has(c));

  function updateDraft(updater: (prev: McpTermConfig) => McpTermConfig) {
    setDirty(true);
    setDraft((prev) => updater(structuredClone(prev)));
  }

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    if (!dirty) return;
    const { shell, workspace } = draft;
    if (shell.default_timeout_seconds < 1 || shell.max_timeout_seconds < 1) {
      onNotify("Shell timeouts must be at least 1 second.", true);
      return;
    }
    if (shell.default_timeout_seconds > shell.max_timeout_seconds) {
      onNotify("Default Timeout cannot exceed Max Timeout.", true);
      return;
    }
    if (shell.max_output_bytes < 256) {
      onNotify("Max Output Bytes must be at least 256.", true);
      return;
    }
    if (workspace.max_workspaces < 1 || workspace.idle_ttl_seconds < 0) {
      onNotify("Workspace limits are out of range.", true);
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

  async function runPathTest() {
    if (!testPath.trim()) return;
    try {
      const res = await api.resolvePath(testPath.trim());
      setTestResult(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  return (
    <form onSubmit={handleSave} className="space-y-6" aria-label="Security Policy and Configuration">
      <div className="sticky top-0 z-10 py-2 flex flex-wrap items-center justify-between gap-3 backdrop-blur-sm" style={{ backgroundColor: "color-mix(in srgb, var(--bg) 88%, transparent)" }}>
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
            className="btn-primary text-sm inline-flex items-center gap-1.5"
          >
            <Save className="w-4 h-4" />
            {saving ? "Saving..." : dirty ? "Save Changes" : "Saved"}
          </button>
        </div>
      </div>

      {/* Default Security Mode */}
      <fieldset className="card p-5 space-y-3">
        <legend className="text-base font-semibold px-1">Default Security Mode</legend>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {(["allowlist", "sandbox", "unrestricted"] as SecurityMode[]).map((m) => (
            <label
              key={m}
              className={`surface-sub p-3.5 cursor-pointer flex items-start gap-2.5 border ${
                draft.mode === m ? "border-blue-500 ring-1 ring-blue-500" : ""
              }`}
            >
              <input
                type="radio"
                name="default-mode"
                value={m}
                checked={draft.mode === m}
                onChange={() => updateDraft((c) => ({ ...c, mode: m }))}
                className="mt-1"
              />
              <div>
                <div className="font-semibold mono text-sm">{m}</div>
                <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
                  {MODE_DESCRIPTIONS[m]}
                </p>
              </div>
            </label>
          ))}
        </div>
      </fieldset>

      {/* Per-Folder Mode Rules */}
      <section className="card p-5 space-y-4">
        <div>
          <h3 className="text-base font-semibold">Mode Rules</h3>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Pin specific directories to a Security Mode (longest matching path wins). Folders pinned
            to <code>sandbox</code> isolate that folder as <code>/workspace</code>.
          </p>
        </div>

        {draft.mode_rules.length > 0 && (
          <div className="space-y-2">
            {draft.mode_rules.map((rule, idx) => (
              <div
                key={`${rule.path}-${idx}`}
                className="surface-sub p-2.5 flex flex-wrap items-center justify-between gap-2"
              >
                <span className="mono text-sm break-all">{rule.path}</span>
                <div className="flex items-center gap-2">
                  <select
                    aria-label={`Security mode for ${rule.path}`}
                    className="input-ctrl w-auto text-xs py-1 min-h-8 mono"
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
                    className="btn-secondary px-2 py-1 min-h-8 text-danger"
                    onClick={() =>
                      updateDraft((c) => {
                        c.mode_rules.splice(idx, 1);
                        return c;
                      })
                    }
                  >
                    <Trash2 className="w-4 h-4" />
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
            className="input-ctrl w-36 mono text-sm"
            value={newRuleMode}
            onChange={(e) => setNewRuleMode(e.target.value as SecurityMode)}
          >
            <option value="allowlist">allowlist</option>
            <option value="sandbox">sandbox</option>
            <option value="unrestricted">unrestricted</option>
          </select>
          <button
            type="button"
            className="btn-secondary inline-flex items-center gap-1 text-sm"
            onClick={addModeRule}
          >
            <Plus className="w-4 h-4" />
            Add Rule
          </button>
        </div>

        {/* Live Path Resolution Tester */}
        <div className="pt-2 border-t flex flex-wrap items-center gap-2" style={{ borderColor: "var(--border)" }}>
          <label htmlFor="test-rule-path" className="text-xs font-medium">
            Test path (saved config):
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
            className="btn-secondary text-xs inline-flex items-center gap-1"
            onClick={runPathTest}
          >
            <SearchCheck className="w-3.5 h-3.5" />
            Check
          </button>
          {dirty && (
            <span className="text-xs text-amber-500">
              (unsaved edits not included until saved)
            </span>
          )}
          {testResult && (
            <span className="text-xs mono break-all">
              → <strong>{testResult.effective_mode}</strong> ({testResult.source}
              {testResult.matched_rule_root ? `: ${testResult.matched_rule_root}` : ""})
            </span>
          )}
        </div>
      </section>

      {/* Mode 1: Allowlist */}
      <section className="card p-5 space-y-4">
        <h3 className="text-base font-semibold">Allowlist Settings (Mode 1)</h3>

        {riskyAllowed.length > 0 && (
          <div className="p-3 rounded-lg border border-amber-500/50 bg-amber-500/10 flex items-start gap-2.5 text-xs">
            <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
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
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs mono border ${
                    risky
                      ? "border-amber-500/50 bg-amber-500/10 text-warning"
                      : "surface-sub"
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
                    <X className="w-3 h-3" />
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
            <button type="button" className="btn-secondary text-sm" onClick={addCommand}>
              Add
            </button>
          </div>
        </div>

        {/* Allowed Roots */}
        <div className="space-y-2">
          <span className="text-xs font-medium" style={{ color: "var(--muted)" }}>
            Allowed Roots (empty = all host directories except protected config/data dirs)
          </span>
          {draft.allowlist.allowed_roots.map((root, idx) => (
            <div key={`${root}-${idx}`} className="surface-sub px-3 py-1.5 flex items-center justify-between gap-2 text-xs mono">
              <span className="break-all min-w-0">{root}</span>
              <button
                type="button"
                aria-label={`Remove allowed root ${root}`}
                className="text-danger cursor-pointer shrink-0"
                onClick={() =>
                  updateDraft((c) => {
                    c.allowlist.allowed_roots.splice(idx, 1);
                    return c;
                  })
                }
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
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
              className="btn-secondary text-sm"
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
      </section>

      {/* Sandbox + Unrestricted + Limits + Allowed Emails */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="card p-5 space-y-4">
          <h3 className="text-base font-semibold">Sandbox &amp; Unrestricted</h3>
          <div className="space-y-1.5">
            <label htmlFor="sb-workspace-dir" className="text-xs font-medium">
              Default Sandbox Root (<code>sandbox.workspace_dir</code>)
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
        </section>

        <section className="card p-5 space-y-4">
          <h3 className="text-base font-semibold">Shell &amp; Workspace Limits</h3>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <label htmlFor="shell-default-to" className="font-medium block mb-1">
                Default Timeout (s)
              </label>
              <LimitNumberInput
                id="shell-default-to"
                min={1}
                value={draft.shell.default_timeout_seconds}
                onCommit={(v) =>
                  updateDraft((c) => {
                    c.shell.default_timeout_seconds = Math.round(v);
                    return c;
                  })
                }
              />
            </div>
            <div>
              <label htmlFor="shell-max-to" className="font-medium block mb-1">
                Max Timeout (s)
              </label>
              <LimitNumberInput
                id="shell-max-to"
                min={1}
                value={draft.shell.max_timeout_seconds}
                onCommit={(v) =>
                  updateDraft((c) => {
                    c.shell.max_timeout_seconds = Math.round(v);
                    return c;
                  })
                }
              />
            </div>
            <div>
              <label htmlFor="shell-max-bytes" className="font-medium block mb-1">
                Max Output Bytes
              </label>
              <LimitNumberInput
                id="shell-max-bytes"
                min={256}
                value={draft.shell.max_output_bytes}
                onCommit={(v) =>
                  updateDraft((c) => {
                    c.shell.max_output_bytes = Math.round(v);
                    return c;
                  })
                }
              />
            </div>
            <div>
              <label htmlFor="ws-max" className="font-medium block mb-1">
                Max Workspaces
              </label>
              <LimitNumberInput
                id="ws-max"
                min={1}
                value={draft.workspace.max_workspaces}
                onCommit={(v) =>
                  updateDraft((c) => {
                    c.workspace.max_workspaces = Math.round(v);
                    return c;
                  })
                }
              />
            </div>
            <div className="col-span-2">
              <label htmlFor="ws-ttl" className="font-medium block mb-1">
                Workspace Idle TTL (seconds)
              </label>
              <LimitNumberInput
                id="ws-ttl"
                min={0}
                step={60}
                integer={false}
                value={draft.workspace.idle_ttl_seconds}
                onCommit={(v) =>
                  updateDraft((c) => {
                    c.workspace.idle_ttl_seconds = v;
                    return c;
                  })
                }
              />
            </div>
          </div>
        </section>
      </div>

      {/* Extra Allowed Emails */}
      <section className="card p-5 space-y-3">
        <div>
          <h3 className="text-base font-semibold">Additional Allowed Emails (<code>config.toml</code>)</h3>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Combined with <code>ALLOWED_EMAIL</code> in <code>secrets.env</code>. Note: hot-reloaded on every tool call.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {draft.allowed_emails.map((email) => (
            <span key={email} className="surface-sub px-2 py-0.5 rounded-md text-xs mono inline-flex items-center gap-1.5">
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
                <X className="w-3 h-3" />
              </button>
            </span>
          ))}
        </div>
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
            className="btn-secondary text-sm"
            onClick={addAllowedEmail}
          >
            Add Email
          </button>
        </div>
      </section>
    </form>
  );
}
