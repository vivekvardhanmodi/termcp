import type { AuditRecord, McpTermConfig } from "../types.ts";

export type DiffRowKind = "file" | "hunk" | "context" | "add" | "del";

export interface DiffRow {
  kind: DiffRowKind;
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

export interface ParsedDiff {
  rows: DiffRow[];
  additions: number;
  deletions: number;
  files: string[];
}

export function isUnifiedDiff(text: string | null | undefined): boolean {
  if (!text) return false;
  return (
    /(^|\n)@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/.test(text) ||
    /(^|\n)---\s+.+\n\+\+\+\s+.+/.test(text) ||
    text.includes("*** Begin Patch")
  );
}

export function parseUnifiedDiff(text: string): ParsedDiff {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const rows: DiffRow[] = [];
  const files: string[] = [];
  let additions = 0;
  let deletions = 0;
  let oldNum = 0;
  let newNum = 0;
  let inHunk = false;

  for (const raw of lines) {
    if (raw.startsWith("*** Update File:") || raw.startsWith("*** Add File:") || raw.startsWith("*** Delete File:")) {
      const f = raw.split(":", 2)[1]?.trim() ?? raw;
      if (f && !files.includes(f)) files.push(f);
      rows.push({ kind: "file", oldLine: null, newLine: null, text: raw });
      inHunk = false;
      continue;
    }
    if (raw.startsWith("+++ ") || raw.startsWith("--- ") || raw.startsWith("diff --git ")) {
      if (raw.startsWith("+++ ")) {
        const f = raw.slice(4).trim().replace(/^b\//, "");
        if (f && f !== "/dev/null" && !files.includes(f)) files.push(f);
      }
      rows.push({ kind: "file", oldLine: null, newLine: null, text: raw });
      inHunk = false;
      continue;
    }
    const hunkMatch = raw.match(/^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/);
    if (hunkMatch) {
      oldNum = Number(hunkMatch[1]);
      newNum = Number(hunkMatch[2]);
      inHunk = true;
      rows.push({ kind: "hunk", oldLine: null, newLine: null, text: raw });
      continue;
    }
    if (inHunk && raw.startsWith("+") && !raw.startsWith("+++")) {
      additions += 1;
      rows.push({ kind: "add", oldLine: null, newLine: newNum++, text: raw.slice(1) });
      continue;
    }
    if (inHunk && raw.startsWith("-") && !raw.startsWith("---")) {
      deletions += 1;
      rows.push({ kind: "del", oldLine: oldNum++, newLine: null, text: raw.slice(1) });
      continue;
    }
    if (inHunk && raw.startsWith(" ")) {
      rows.push({ kind: "context", oldLine: oldNum++, newLine: newNum++, text: raw.slice(1) });
      continue;
    }
    if (inHunk && raw.startsWith("\\")) {
      rows.push({ kind: "hunk", oldLine: null, newLine: null, text: raw });
      continue;
    }
    rows.push({ kind: "context", oldLine: inHunk ? oldNum++ : null, newLine: inHunk ? newNum++ : null, text: raw });
  }

  return { rows, additions, deletions, files };
}

export function formatAuditAsMarkdown(rec: AuditRecord): string {
  const status = !rec.allowed
    ? "BLOCKED"
    : rec.timed_out
      ? "TIMEOUT"
      : rec.running
        ? "RUNNING"
        : rec.exit_code !== null
          ? `EXIT ${rec.exit_code}`
          : "ALLOWED";
  const parts = [
    `### ${rec.tool || "exec_command"} — ${status}`,
    `- **Time:** ${rec.timestamp}`,
    `- **Workspace:** \`${rec.workspace_id || "—"}\` (\`${rec.mode}\`)`,
    `- **Session:** \`${rec.session_id || "—"}\``,
    `- **CWD:** \`${rec.cwd || "—"}\``,
    rec.duration_ms !== null ? `- **Duration:** ${rec.duration_ms}ms` : null,
    "",
    "```bash",
    rec.command,
    "```",
  ].filter((x): x is string => x !== null);
  if (rec.error) {
    parts.push("", `> Error: ${rec.error}`);
  }
  if (rec.output) {
    parts.push("", "```" + (isUnifiedDiff(rec.output) ? "diff" : ""), rec.output, "```");
  }
  return parts.join("\n");
}

export interface ConfigDiffEntry {
  section: string;
  key: string;
  before: string;
  after: string;
  kind: "changed" | "added" | "removed";
}

function fmtVal(v: unknown): string {
  if (Array.isArray(v)) return v.length === 0 ? "[]" : `[${v.join(", ")}]`;
  if (typeof v === "object" && v !== null) return JSON.stringify(v);
  return String(v);
}

export function computeConfigDiff(before: McpTermConfig, after: McpTermConfig): ConfigDiffEntry[] {
  const out: ConfigDiffEntry[] = [];

  if (before.mode !== after.mode) {
    out.push({ section: "General", key: "mode", before: before.mode, after: after.mode, kind: "changed" });
  }

  const prevRules = JSON.stringify(before.mode_rules);
  const nextRules = JSON.stringify(after.mode_rules);
  if (prevRules !== nextRules) {
    const prevMap = new Map(before.mode_rules.map((r) => [r.path, r]));
    const nextMap = new Map(after.mode_rules.map((r) => [r.path, r]));
    for (const [p, r] of nextMap) {
      const old = prevMap.get(p);
      if (!old) {
        out.push({ section: "Mode Rules", key: p, before: "—", after: fmtVal(r.mode), kind: "added" });
      } else if (JSON.stringify(old) !== JSON.stringify(r)) {
        out.push({
          section: "Mode Rules",
          key: p,
          before: `${old.mode}${old.overrides ? " +overrides" : ""}`,
          after: `${r.mode}${r.overrides ? " +overrides" : ""}`,
          kind: "changed",
        });
      }
    }
    for (const [p, old] of prevMap) {
      if (!nextMap.has(p)) {
        out.push({ section: "Mode Rules", key: p, before: old.mode, after: "—", kind: "removed" });
      }
    }
  }

  const compareFlat = <T extends Record<string, unknown>>(section: string, a: T, b: T) => {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of keys) {
      const va = a[k];
      const vb = b[k];
      if (JSON.stringify(va) === JSON.stringify(vb)) continue;
      if (Array.isArray(va) && Array.isArray(vb)) {
        const added = vb.filter((x) => !va.includes(x));
        const removed = va.filter((x) => !vb.includes(x));
        const delta: string[] = [];
        if (added.length) delta.push(`+${added.join(", +")}`);
        if (removed.length) delta.push(`-${removed.join(", -")}`);
        out.push({
          section,
          key: k,
          before: `${va.length} items`,
          after: `${vb.length} items (${delta.join(" · ")})`,
          kind: "changed",
        });
      } else {
        out.push({ section, key: k, before: fmtVal(va), after: fmtVal(vb), kind: "changed" });
      }
    }
  };

  compareFlat("Allowlist", before.allowlist as unknown as Record<string, unknown>, after.allowlist as unknown as Record<string, unknown>);
  compareFlat("Sandbox", before.sandbox as unknown as Record<string, unknown>, after.sandbox as unknown as Record<string, unknown>);
  compareFlat("Unrestricted", before.unrestricted as unknown as Record<string, unknown>, after.unrestricted as unknown as Record<string, unknown>);
  compareFlat("Shell", before.shell as unknown as Record<string, unknown>, after.shell as unknown as Record<string, unknown>);
  compareFlat("Workspace", before.workspace as unknown as Record<string, unknown>, after.workspace as unknown as Record<string, unknown>);

  const prevEmails = before.allowed_emails ?? [];
  const nextEmails = after.allowed_emails ?? [];
  if (JSON.stringify(prevEmails) !== JSON.stringify(nextEmails)) {
    const added = nextEmails.filter((x) => !prevEmails.includes(x));
    const removed = prevEmails.filter((x) => !nextEmails.includes(x));
    out.push({
      section: "Emails",
      key: "allowed_emails",
      before: `${prevEmails.length} emails`,
      after: `${nextEmails.length} emails (${[
        ...added.map((e) => `+${e}`),
        ...removed.map((e) => `-${e}`),
      ].join(", ")})`,
      kind: "changed",
    });
  }

  const prevTools = before.tools?.read_only_overrides ?? {};
  const nextTools = after.tools?.read_only_overrides ?? {};
  const toolKeys = new Set([...Object.keys(prevTools), ...Object.keys(nextTools)]);
  for (const tk of toolKeys) {
    if (prevTools[tk] === nextTools[tk]) continue;
    out.push({
      section: "Tool Hints",
      key: tk,
      before: prevTools[tk] === undefined ? "default" : prevTools[tk] ? "read-only" : "read-write",
      after: nextTools[tk] === undefined ? "default" : nextTools[tk] ? "read-only" : "read-write",
      kind: prevTools[tk] === undefined ? "added" : nextTools[tk] === undefined ? "removed" : "changed",
    });
  }

  return out;
}

function tomlScalar(v: unknown): string {
  if (typeof v === "boolean" || typeof v === "number") return String(v);
  if (Array.isArray(v)) {
    const encoded = v.map((x) => JSON.stringify(String(x)));
    const inline = `[${encoded.join(", ")}]`;
    if (encoded.length <= 6 && inline.length <= 68) return inline;
    const rows: string[] = [];
    let current = "  ";
    for (const item of encoded) {
      const next = current === "  " ? `  ${item},` : `${current} ${item},`;
      if (current !== "  " && next.length > 68) {
        rows.push(current);
        current = `  ${item},`;
      } else {
        current = next;
      }
    }
    if (current.trim()) rows.push(current);
    return `[\n${rows.join("\n")}\n]`;
  }
  return JSON.stringify(String(v ?? ""));
}

export function renderConfigTomlPreview(cfg: McpTermConfig): string {
  const lines: string[] = [
    `mode = ${tomlScalar(cfg.mode)}`,
    `allowed_emails = ${tomlScalar(cfg.allowed_emails)}`,
    "",
    "[allowlist]",
    `commands = ${tomlScalar(cfg.allowlist.commands)}`,
    `allow_cd = ${tomlScalar(cfg.allowlist.allow_cd)}`,
    `allow_redirects = ${tomlScalar(cfg.allowlist.allow_redirects)}`,
    `allowed_roots = ${tomlScalar(cfg.allowlist.allowed_roots)}`,
    `block_sudo = ${tomlScalar(cfg.allowlist.block_sudo)}`,
    `prompt_on_deny = ${tomlScalar(cfg.allowlist.prompt_on_deny)}`,
    `desktop_notifications = ${tomlScalar(cfg.allowlist.desktop_notifications)}`,
    `approval_timeout_seconds = ${tomlScalar(cfg.allowlist.approval_timeout_seconds)}`,
    "",
    "[sandbox]",
    `workspace_dir = ${tomlScalar(cfg.sandbox.workspace_dir)}`,
    `share_net = ${tomlScalar(cfg.sandbox.share_net)}`,
    `block_sudo = ${tomlScalar(cfg.sandbox.block_sudo)}`,
    "",
    "[unrestricted]",
    `block_sudo = ${tomlScalar(cfg.unrestricted.block_sudo)}`,
    "",
    "[shell]",
    `default_timeout_seconds = ${tomlScalar(cfg.shell.default_timeout_seconds)}`,
    `max_timeout_seconds = ${tomlScalar(cfg.shell.max_timeout_seconds)}`,
    `max_output_bytes = ${tomlScalar(cfg.shell.max_output_bytes)}`,
    "",
    "[workspace]",
    `max_workspaces = ${tomlScalar(cfg.workspace.max_workspaces)}`,
    `idle_ttl_seconds = ${tomlScalar(cfg.workspace.idle_ttl_seconds)}`,
  ];

  const toolEntries = Object.entries(cfg.tools?.read_only_overrides ?? {});
  if (toolEntries.length > 0) {
    lines.push("", "[tools.read_only_overrides]");
    for (const [k, v] of toolEntries) {
      lines.push(`${k} = ${tomlScalar(v)}`);
    }
  }

  for (const rule of cfg.mode_rules) {
    lines.push("", "[[mode_rules]]", `path = ${tomlScalar(rule.path)}`, `mode = ${tomlScalar(rule.mode)}`);
    if (rule.overrides && Object.keys(rule.overrides).length > 0) {
      for (const [sec, vals] of Object.entries(rule.overrides)) {
        if (!vals || typeof vals !== "object") continue;
        lines.push(`[mode_rules.overrides.${sec}]`);
        for (const [k, v] of Object.entries(vals as Record<string, unknown>)) {
          if (v !== null && v !== undefined) lines.push(`${k} = ${tomlScalar(v)}`);
        }
      }
    }
  }
  return lines.join("\n");
}
