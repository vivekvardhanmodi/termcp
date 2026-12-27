import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { McpTermConfig } from "../src/types.ts";
import {
  applyPolicyOverrideToConfig,
  compactPolicyOverride,
  countPolicyOverrides,
  hasPolicyOverride,
  mergePolicyOverrides,
} from "../src/utils/overrides.ts";

function baseConfig(): McpTermConfig {
  return {
    mode: "allowlist",
    allowed_emails: ["ops@example.com"],
    allowlist: {
      commands: ["ls", "cat"],
      allow_cd: true,
      allow_redirects: false,
      allowed_roots: ["/srv/repo"],
      block_sudo: true,
      prompt_on_deny: true,
      desktop_notifications: false,
      approval_timeout_seconds: 60,
    },
    sandbox: { workspace_dir: "/tmp/sb", share_net: false, block_sudo: true },
    unrestricted: { block_sudo: true },
    shell: { default_timeout_seconds: 30, max_timeout_seconds: 300, max_output_bytes: 32768 },
    workspace: { max_workspaces: 8, idle_ttl_seconds: 1800 },
    mode_rules: [],
    tools: { read_only_overrides: {} },
  };
}

describe("workspace policy override helpers", () => {
  it("compacts null/undefined entries and detects empty overrides", () => {
    assert.equal(compactPolicyOverride(null), null);
    assert.equal(compactPolicyOverride({ allowlist: { allow_cd: null }, sandbox: {} }), null);
    assert.equal(hasPolicyOverride({ allowlist: { allow_cd: undefined } }), false);

    const compacted = compactPolicyOverride({
      allowlist: { allow_cd: false, block_sudo: null },
      sandbox: { share_net: true },
    });
    assert.deepEqual(compacted, {
      allowlist: { allow_cd: false },
      sandbox: { share_net: true },
    });
    assert.equal(countPolicyOverrides(compacted), 2);
  });

  it("merges overlays without clobbering untouched rule fields", () => {
    const merged = mergePolicyOverrides(
      { allowlist: { allow_cd: false, allow_redirects: true }, sandbox: { share_net: true } },
      { allowlist: { allow_redirects: false, block_sudo: null } },
    );
    assert.deepEqual(merged, {
      allowlist: { allow_cd: false, allow_redirects: false },
      sandbox: { share_net: true },
      unrestricted: undefined,
      shell: undefined,
    });
  });

  it("applies compacted overrides immutably onto base config", () => {
    const cfg = baseConfig();
    const out = applyPolicyOverrideToConfig(cfg, {
      allowlist: { allow_redirects: true },
      shell: { default_timeout_seconds: 120 },
    });
    assert.equal(out.allowlist.allow_redirects, true);
    assert.equal(out.shell.default_timeout_seconds, 120);
    assert.equal(cfg.allowlist.allow_redirects, false);
    assert.equal(cfg.shell.default_timeout_seconds, 30);
    assert.equal(applyPolicyOverrideToConfig(cfg, null), cfg);
  });
});
