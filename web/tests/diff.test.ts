import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AuditRecord, McpTermConfig } from "../src/types.ts";
import {
  computeConfigDiff,
  formatAuditAsMarkdown,
  isUnifiedDiff,
  parseUnifiedDiff,
  renderConfigTomlPreview,
} from "../src/utils/diff.ts";

function makeConfig(overrides: Partial<McpTermConfig> = {}): McpTermConfig {
  return {
    mode: "allowlist",
    allowed_emails: ["ops@example.com"],
    allowlist: {
      commands: ["ls", "cat", "git"],
      allow_cd: true,
      allow_redirects: false,
      allowed_roots: ["/srv/repo"],
      block_sudo: true,
      prompt_on_deny: true,
      desktop_notifications: false,
      approval_timeout_seconds: 60,
    },
    sandbox: {
      workspace_dir: "/tmp/sandbox",
      share_net: false,
      block_sudo: true,
    },
    unrestricted: {
      block_sudo: true,
    },
    shell: {
      default_timeout_seconds: 60,
      max_timeout_seconds: 600,
      max_output_bytes: 65536,
    },
    workspace: {
      max_workspaces: 8,
      idle_ttl_seconds: 3600,
    },
    mode_rules: [{ path: "/srv/repo", mode: "sandbox" }],
    tools: { read_only_overrides: {} },
    ...overrides,
  };
}

describe("isUnifiedDiff", () => {
  it("detects standard unified diffs and apply_patch payloads", () => {
    assert.equal(isUnifiedDiff(null), false);
    assert.equal(isUnifiedDiff("hello world"), false);
    assert.equal(
      isUnifiedDiff("--- a/foo.ts\n+++ b/foo.ts\n@@ -1,2 +1,2 @@\n-old\n+new"),
      true,
    );
    assert.equal(isUnifiedDiff("*** Begin Patch\n*** Update File: app.py\n*** End Patch"), true);
    assert.equal(isUnifiedDiff("@@ -10,3 +10,4 @@\n ctx\n+added"), true);
  });
});

describe("parseUnifiedDiff", () => {
  it("parses file headers, dual line numbers, and addition/deletion counts", () => {
    const sample = [
      "*** Begin Patch",
      "*** Update File: src/app.ts",
      "@@ -10,3 +10,4 @@ function greet() {",
      " const a = 1;",
      "-const b = 2;",
      "+const b = 3;",
      "+const c = 4;",
      " return a + b;",
    ].join("\n");

    const parsed = parseUnifiedDiff(sample);
    assert.deepEqual(parsed.files, ["src/app.ts"]);
    assert.equal(parsed.additions, 2);
    assert.equal(parsed.deletions, 1);

    const ctx = parsed.rows.find((r) => r.text === "const a = 1;");
    assert.equal(ctx?.oldLine, 10);
    assert.equal(ctx?.newLine, 10);

    const del = parsed.rows.find((r) => r.kind === "del");
    assert.equal(del?.oldLine, 11);
    assert.equal(del?.newLine, null);

    const adds = parsed.rows.filter((r) => r.kind === "add");
    assert.equal(adds[0].oldLine, null);
    assert.equal(adds[0].newLine, 11);
    assert.equal(adds[1].newLine, 12);
  });
});

describe("formatAuditAsMarkdown", () => {
  it("formats metadata, command, error, and diff fenced output", () => {
    const rec: AuditRecord = {
      timestamp: "2026-12-27T05:10:00Z",
      workspace_id: "ws-alpha",
      session_id: "sess-1",
      tool: "apply_patch",
      command: "*** Update File: README.md",
      cwd: "/srv/repo",
      mode: "sandbox",
      allowed: true,
      exit_code: 0,
      timed_out: false,
      running: false,
      duration_ms: 42,
      error: null,
      output: "@@ -1,1 +1,1 @@\n-old\n+new",
    };

    const md = formatAuditAsMarkdown(rec);
    assert.match(md, /### apply_patch — EXIT 0/);
    assert.match(md, /`ws-alpha` \(`sandbox`\)/);
    assert.match(md, /```bash\n\*\*\* Update File: README\.md\n```/);
    assert.match(md, /```diff\n@@ -1,1 \+1,1 @@/);
  });

  it("labels blocked records properly", () => {
    const rec: AuditRecord = {
      timestamp: "2026-12-27T05:10:00Z",
      workspace_id: "ws-beta",
      session_id: null,
      tool: "exec_command",
      command: "curl https://example.com",
      cwd: "/srv/repo",
      mode: "allowlist",
      allowed: false,
      exit_code: null,
      timed_out: false,
      running: false,
      duration_ms: null,
      error: "Command not in allowlist",
      output: "",
    };

    const md = formatAuditAsMarkdown(rec);
    assert.match(md, /### exec_command — BLOCKED/);
    assert.match(md, /> Error: Command not in allowlist/);
  });
});

describe("computeConfigDiff", () => {
  it("returns empty list when configs match", () => {
    assert.deepEqual(computeConfigDiff(makeConfig(), makeConfig()), []);
  });

  it("summarizes mode, allowlist deltas, mode rules, emails, and tool overrides", () => {
    const before = makeConfig();
    const after = makeConfig({
      mode: "sandbox",
      allowed_emails: ["ops@example.com", "dev@example.com"],
      allowlist: {
        ...before.allowlist,
        commands: ["ls", "git", "rg"],
        allow_redirects: true,
      },
      mode_rules: [
        { path: "/srv/repo", mode: "unrestricted" },
        { path: "/srv/docs", mode: "allowlist" },
      ],
      tools: { read_only_overrides: { exec_command: true } },
    });

    const diff = computeConfigDiff(before, after);
    assert.ok(diff.some((d) => d.section === "General" && d.key === "mode" && d.after === "sandbox"));
    assert.ok(diff.some((d) => d.section === "Mode Rules" && d.key === "/srv/docs" && d.kind === "added"));
    assert.ok(diff.some((d) => d.section === "Mode Rules" && d.key === "/srv/repo" && d.kind === "changed"));
    assert.ok(diff.some((d) => d.section === "Allowlist" && d.key === "commands" && d.after.includes("+rg") && d.after.includes("-cat")));
    assert.ok(diff.some((d) => d.section === "Emails" && d.after.includes("+dev@example.com")));
    assert.ok(diff.some((d) => d.section === "Tool Hints" && d.key === "exec_command" && d.after === "read-only"));
  });
});

describe("renderConfigTomlPreview", () => {
  it("renders valid-looking TOML sections including overrides and mode rules", () => {
    const cfg = makeConfig({
      tools: { read_only_overrides: { read_file: false } },
      mode_rules: [
        {
          path: "/srv/repo",
          mode: "sandbox",
          overrides: { sandbox: { share_net: true } },
        },
      ],
    });
    const toml = renderConfigTomlPreview(cfg);
    assert.match(toml, /^mode = "allowlist"/m);
    assert.match(toml, /\[allowlist\]/);
    assert.match(toml, /\[tools\.read_only_overrides\]\nread_file = false/);
    assert.match(toml, /\[\[mode_rules\]\]\npath = "\/srv\/repo"\nmode = "sandbox"/);
    assert.match(toml, /\[mode_rules\.overrides\.sandbox\]\nshare_net = true/);
  });

  it("wraps long string arrays across indented lines", () => {
    const cfg = makeConfig({
      allowlist: {
        ...makeConfig().allowlist,
        commands: ["ls", "cat", "rg", "grep", "git", "head", "tail", "wc", "sed", "pwd", "echo", "python3"],
      },
    });
    const toml = renderConfigTomlPreview(cfg);
    assert.match(toml, /commands = \[\n  "ls"/);
    assert.match(toml, /\n\]/);
  });
});
