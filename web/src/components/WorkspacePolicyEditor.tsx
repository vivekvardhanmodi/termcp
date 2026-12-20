import { useState } from "react";
import { AlertTriangle, Plus, X } from "lucide-react";
import type {
  AllowlistOverride,
  McpTermConfig,
  SandboxOverride,
  SecurityMode,
  ShellOverride,
  UnrestrictedOverride,
  WorkspacePolicyOverride,
} from "../types";

export function compactPolicyOverride(
  raw: WorkspacePolicyOverride | null | undefined,
): WorkspacePolicyOverride | null {
  if (!raw) return null;
  const cleanObj = <T extends object>(obj: T | null | undefined): T | undefined => {
    if (!obj) return undefined;
    const entries = Object.entries(obj).filter(([, v]) => v !== undefined && v !== null);
    if (entries.length === 0) return undefined;
    return Object.fromEntries(entries) as T;
  };
  const allowlist = cleanObj<AllowlistOverride>(raw.allowlist);
  const sandbox = cleanObj<SandboxOverride>(raw.sandbox);
  const unrestricted = cleanObj<UnrestrictedOverride>(raw.unrestricted);
  const shell = cleanObj<ShellOverride>(raw.shell);
  if (!allowlist && !sandbox && !unrestricted && !shell) return null;
  const out: WorkspacePolicyOverride = {};
  if (allowlist) out.allowlist = allowlist;
  if (sandbox) out.sandbox = sandbox;
  if (unrestricted) out.unrestricted = unrestricted;
  if (shell) out.shell = shell;
  return out;
}

export function hasPolicyOverride(raw: WorkspacePolicyOverride | null | undefined): boolean {
  return compactPolicyOverride(raw) !== null;
}

export function mergePolicyOverrides(
  base: WorkspacePolicyOverride | null | undefined,
  overlay: WorkspacePolicyOverride | null | undefined,
): WorkspacePolicyOverride {
  const mergeSection = <T extends object>(
    a: T | null | undefined,
    b: T | null | undefined,
  ): T | undefined => {
    const out: Record<string, unknown> = { ...(a ?? {}) };
    for (const [k, v] of Object.entries(b ?? {})) {
      if (v !== undefined && v !== null) out[k] = v;
    }
    return Object.keys(out).length > 0 ? (out as T) : undefined;
  };
  return {
    allowlist: mergeSection(base?.allowlist, overlay?.allowlist),
    sandbox: mergeSection(base?.sandbox, overlay?.sandbox),
    unrestricted: mergeSection(base?.unrestricted, overlay?.unrestricted),
    shell: mergeSection(base?.shell, overlay?.shell),
  };
}

export function applyPolicyOverrideToConfig(
  base: McpTermConfig,
  override: WorkspacePolicyOverride | null | undefined,
): McpTermConfig {
  const compacted = compactPolicyOverride(override);
  if (!compacted) return base;
  const next = structuredClone(base);
  if (compacted.allowlist) {
    for (const [k, v] of Object.entries(compacted.allowlist)) {
      if (v !== undefined && v !== null) (next.allowlist as unknown as Record<string, unknown>)[k] = v;
    }
  }
  if (compacted.sandbox) {
    for (const [k, v] of Object.entries(compacted.sandbox)) {
      if (v !== undefined && v !== null) (next.sandbox as unknown as Record<string, unknown>)[k] = v;
    }
  }
  if (compacted.unrestricted) {
    for (const [k, v] of Object.entries(compacted.unrestricted)) {
      if (v !== undefined && v !== null) (next.unrestricted as unknown as Record<string, unknown>)[k] = v;
    }
  }
  if (compacted.shell) {
    for (const [k, v] of Object.entries(compacted.shell)) {
      if (v !== undefined && v !== null) (next.shell as unknown as Record<string, unknown>)[k] = v;
    }
  }
  return next;
}

interface WorkspacePolicyEditorProps {
  effectiveMode: SecurityMode;
  baseConfig: McpTermConfig;
  escapeBinaries: string[];
  value: WorkspacePolicyOverride;
  onChange: (next: WorkspacePolicyOverride) => void;
  disabled?: boolean;
  idPrefix: string;
}

function TriStateBool({
  id,
  label,
  inherited,
  value,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  inherited: boolean;
  value: boolean | null | undefined;
  disabled?: boolean;
  onChange: (next: boolean | null) => void;
}) {
  const sel = value === true ? "true" : value === false ? "false" : "inherit";
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-xs font-medium">
        {label}
      </label>
      <select
        id={id}
        className="input-ctrl text-xs py-1 min-h-8 h-8"
        disabled={disabled}
        value={sel}
        onChange={(e) => {
          const v = e.target.value;
          onChange(v === "inherit" ? null : v === "true");
        }}
      >
        <option value="inherit">Inherit ({inherited ? "On" : "Off"})</option>
        <option value="true">On</option>
        <option value="false">Off</option>
      </select>
    </div>
  );
}

function OptionalNumberInput({
  id,
  label,
  inherited,
  min,
  max,
  value,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  inherited: number;
  min: number;
  max?: number;
  value: number | null | undefined;
  disabled?: boolean;
  onChange: (next: number | null) => void;
}) {
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-xs font-medium">
        {label}
      </label>
      <input
        id={id}
        type="number"
        min={min}
        max={max}
        disabled={disabled}
        placeholder={`Inherit (${inherited})`}
        className="input-ctrl mono tabular-nums text-xs py-1 min-h-8 h-8"
        value={value ?? ""}
        onChange={(e) => {
          const raw = e.target.value.trim();
          if (raw === "") {
            onChange(null);
            return;
          }
          const n = Math.round(Number(raw));
          if (Number.isFinite(n)) {
            onChange(n);
          }
        }}
      />
    </div>
  );
}

export function WorkspacePolicyEditor({
  effectiveMode,
  baseConfig,
  escapeBinaries,
  value,
  onChange,
  disabled = false,
  idPrefix,
}: WorkspacePolicyEditorProps) {
  const [newCmd, setNewCmd] = useState("");
  const [newRoot, setNewRoot] = useState("");

  const al = value.allowlist ?? {};
  const sb = value.sandbox ?? {};
  const un = value.unrestricted ?? {};
  const sh = value.shell ?? {};

  const escapeSet = new Set(escapeBinaries);
  const customCommands = al.commands ?? null;
  const customRoots = al.allowed_roots ?? null;
  const riskyCommands = (customCommands ?? []).filter((cmd) => escapeSet.has(cmd));

  function patchAllowlist(patch: Partial<AllowlistOverride>) {
    onChange({
      ...value,
      allowlist: { ...al, ...patch },
    });
  }

  function patchSandbox(patch: Partial<SandboxOverride>) {
    onChange({
      ...value,
      sandbox: { ...sb, ...patch },
    });
  }

  function patchUnrestricted(patch: Partial<UnrestrictedOverride>) {
    onChange({
      ...value,
      unrestricted: { ...un, ...patch },
    });
  }

  function patchShell(patch: Partial<ShellOverride>) {
    onChange({
      ...value,
      shell: { ...sh, ...patch },
    });
  }

  function addCommand() {
    const cleaned = newCmd.trim();
    if (!cleaned) return;
    const base = customCommands ?? [...baseConfig.allowlist.commands];
    if (!base.includes(cleaned)) {
      patchAllowlist({ commands: [...base, cleaned] });
    }
    setNewCmd("");
  }

  function addRoot() {
    const cleaned = newRoot.trim();
    if (!cleaned) return;
    const base = customRoots ?? [...baseConfig.allowlist.allowed_roots];
    if (!base.includes(cleaned)) {
      patchAllowlist({ allowed_roots: [...base, cleaned] });
    }
    setNewRoot("");
  }

  return (
    <div className="space-y-4">
      {effectiveMode === "allowlist" && (
        <div className="space-y-3">
          <div className="space-y-2">
            <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                disabled={disabled}
                checked={customCommands !== null}
                onChange={(e) => {
                  patchAllowlist({
                    commands: e.target.checked ? [...baseConfig.allowlist.commands] : null,
                  });
                }}
              />
              <span>Custom command allowlist for this workspace</span>
            </label>

            {customCommands === null ? (
              <p className="text-xs mono" style={{ color: "var(--muted)" }}>
                Inheriting global commands ({baseConfig.allowlist.commands.length}):{" "}
                {baseConfig.allowlist.commands.join(", ") || "none"}
              </p>
            ) : (
              <div className="space-y-2">
                <div className="flex flex-wrap gap-1.5">
                  {customCommands.map((cmd) => {
                    const risky = escapeSet.has(cmd);
                    return (
                      <span
                        key={cmd}
                        className={`inline-flex items-center gap-1 px-2 py-0.5 text-xs mono rounded border ${
                          risky ? "bg-warning-surface" : "chip"
                        }`}
                      >
                        <span>{cmd}</span>
                        <button
                          type="button"
                          disabled={disabled}
                          aria-label={`Remove ${cmd}`}
                          className="hover:text-danger cursor-pointer"
                          onClick={() =>
                            patchAllowlist({
                              commands: customCommands.filter((c) => c !== cmd),
                            })
                          }
                        >
                          <X className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </span>
                    );
                  })}
                  {customCommands.length === 0 && (
                    <span className="text-xs" style={{ color: "var(--muted)" }}>
                      No commands allowed (all commands will require approval or be blocked).
                    </span>
                  )}
                </div>

                {riskyCommands.length > 0 && (
                  <div className="p-2 rounded border bg-warning-surface flex items-start gap-2 text-xs">
                    <AlertTriangle className="w-3.5 h-3.5 text-warning shrink-0 mt-0.5" aria-hidden="true" />
                    <span>
                      Shell-escape binaries in workspace allowlist:{" "}
                      <code className="mono">{riskyCommands.join(", ")}</code>.
                    </span>
                  </div>
                )}

                <div className="flex gap-2">
                  <input
                    id={`${idPrefix}-add-cmd`}
                    type="text"
                    disabled={disabled}
                    placeholder="Add command (e.g. pytest, uv, npm)"
                    className="input-ctrl flex-1 mono text-xs py-1 min-h-8 h-8"
                    value={newCmd}
                    onChange={(e) => setNewCmd(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addCommand();
                      }
                    }}
                  />
                  <button
                    type="button"
                    disabled={disabled || !newCmd.trim()}
                    className="btn-secondary text-xs px-2.5 py-1 min-h-8 h-8"
                    onClick={addCommand}
                  >
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Add
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5">
            <TriStateBool
              id={`${idPrefix}-allow-cd`}
              label="Allow cd"
              inherited={baseConfig.allowlist.allow_cd}
              value={al.allow_cd}
              disabled={disabled}
              onChange={(next) => patchAllowlist({ allow_cd: next })}
            />
            <TriStateBool
              id={`${idPrefix}-allow-redirects`}
              label="Allow redirects"
              inherited={baseConfig.allowlist.allow_redirects}
              value={al.allow_redirects}
              disabled={disabled}
              onChange={(next) => patchAllowlist({ allow_redirects: next })}
            />
            <TriStateBool
              id={`${idPrefix}-al-block-sudo`}
              label="Block sudo"
              inherited={baseConfig.allowlist.block_sudo}
              value={al.block_sudo}
              disabled={disabled}
              onChange={(next) => patchAllowlist({ block_sudo: next })}
            />
            <TriStateBool
              id={`${idPrefix}-prompt-on-deny`}
              label="Prompt on deny"
              inherited={baseConfig.allowlist.prompt_on_deny}
              value={al.prompt_on_deny}
              disabled={disabled}
              onChange={(next) => patchAllowlist({ prompt_on_deny: next })}
            />
            <OptionalNumberInput
              id={`${idPrefix}-approval-timeout`}
              label="Prompt timeout (s)"
              inherited={baseConfig.allowlist.approval_timeout_seconds}
              min={5}
              max={300}
              value={al.approval_timeout_seconds}
              disabled={disabled}
              onChange={(next) => patchAllowlist({ approval_timeout_seconds: next })}
            />
          </div>

          <div className="space-y-2">
            <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                disabled={disabled}
                checked={customRoots !== null}
                onChange={(e) => {
                  patchAllowlist({
                    allowed_roots: e.target.checked
                      ? [...baseConfig.allowlist.allowed_roots]
                      : null,
                  });
                }}
              />
              <span>Custom allowed roots for this workspace</span>
            </label>
            {customRoots !== null && (
              <div className="space-y-2">
                {customRoots.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {customRoots.map((root) => (
                      <span
                        key={root}
                        className="chip inline-flex items-center gap-1 px-2 py-0.5 text-xs mono"
                      >
                        <span>{root}</span>
                        <button
                          type="button"
                          disabled={disabled}
                          aria-label={`Remove root ${root}`}
                          className="hover:text-danger cursor-pointer"
                          onClick={() =>
                            patchAllowlist({
                              allowed_roots: customRoots.filter((r) => r !== root),
                            })
                          }
                        >
                          <X className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
                <div className="flex gap-2">
                  <input
                    id={`${idPrefix}-add-root`}
                    type="text"
                    disabled={disabled}
                    placeholder="/home/user/Projects/my-app"
                    className="input-ctrl flex-1 mono text-xs py-1 min-h-8 h-8"
                    value={newRoot}
                    onChange={(e) => setNewRoot(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addRoot();
                      }
                    }}
                  />
                  <button
                    type="button"
                    disabled={disabled || !newRoot.trim()}
                    className="btn-secondary text-xs px-2.5 py-1 min-h-8 h-8"
                    onClick={addRoot}
                  >
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Add Root
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {effectiveMode === "sandbox" && (
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
          <TriStateBool
            id={`${idPrefix}-sb-share-net`}
            label="Sandbox network (share_net)"
            inherited={baseConfig.sandbox.share_net}
            value={sb.share_net}
            disabled={disabled}
            onChange={(next) => patchSandbox({ share_net: next })}
          />
          <TriStateBool
            id={`${idPrefix}-sb-block-sudo`}
            label="Block sudo"
            inherited={baseConfig.sandbox.block_sudo}
            value={sb.block_sudo}
            disabled={disabled}
            onChange={(next) => patchSandbox({ block_sudo: next })}
          />
        </div>
      )}

      {effectiveMode === "unrestricted" && (
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
          <TriStateBool
            id={`${idPrefix}-un-block-sudo`}
            label="Block sudo"
            inherited={baseConfig.unrestricted.block_sudo}
            value={un.block_sudo}
            disabled={disabled}
            onChange={(next) => patchUnrestricted({ block_sudo: next })}
          />
        </div>
      )}

      <details className="pt-1">
        <summary
          className="text-xs font-medium cursor-pointer select-none"
          style={{ color: "var(--muted)" }}
        >
          Shell Timeout &amp; Output Overrides
        </summary>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-2">
          <OptionalNumberInput
            id={`${idPrefix}-default-timeout`}
            label="Default timeout (s)"
            inherited={baseConfig.shell.default_timeout_seconds}
            min={1}
            max={86400}
            value={sh.default_timeout_seconds}
            disabled={disabled}
            onChange={(next) => patchShell({ default_timeout_seconds: next })}
          />
          <OptionalNumberInput
            id={`${idPrefix}-max-timeout`}
            label="Max timeout (s)"
            inherited={baseConfig.shell.max_timeout_seconds}
            min={1}
            max={86400}
            value={sh.max_timeout_seconds}
            disabled={disabled}
            onChange={(next) => patchShell({ max_timeout_seconds: next })}
          />
          <OptionalNumberInput
            id={`${idPrefix}-max-output`}
            label="Max output (bytes)"
            inherited={baseConfig.shell.max_output_bytes}
            min={256}
            value={sh.max_output_bytes}
            disabled={disabled}
            onChange={(next) => patchShell({ max_output_bytes: next })}
          />
        </div>
      </details>
    </div>
  );
}
