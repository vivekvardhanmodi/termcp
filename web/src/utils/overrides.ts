import type {
  AllowlistOverride,
  McpTermConfig,
  SandboxOverride,
  ShellOverride,
  UnrestrictedOverride,
  WorkspacePolicyOverride,
} from "../types.ts";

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

export function countPolicyOverrides(raw: WorkspacePolicyOverride | null | undefined): number {
  const c = compactPolicyOverride(raw);
  if (!c) return 0;
  return (
    Object.keys(c.allowlist ?? {}).length +
    Object.keys(c.sandbox ?? {}).length +
    Object.keys(c.unrestricted ?? {}).length +
    Object.keys(c.shell ?? {}).length
  );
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
