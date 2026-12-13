import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { formatBytes, resolveDraftModeRule } from "../src/utils/policy.ts";

describe("policy utilities", () => {
  it("formats byte sizes using binary KiB/MiB units", () => {
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(32768), "32 KiB");
    assert.equal(formatBytes(1536), "1.5 KiB");
    assert.equal(formatBytes(1048576), "1 MiB");
  });

  it("evaluates longest-prefix mode_rules on draft config", () => {
    const config = {
      mode: "allowlist" as const,
      mode_rules: [
        { path: "/home/user/Projects", mode: "sandbox" as const },
        { path: "/home/user/Projects/trusted", mode: "unrestricted" as const },
        { path: "~/scratch", mode: "unrestricted" as const },
      ],
      sandbox: {
        workspace_dir: "/tmp/sb",
        share_net: false,
        block_sudo: true,
      },
    };

    assert.deepEqual(resolveDraftModeRule("/home/user/Projects/trusted/sub", config), {
      effective_mode: "unrestricted",
      matched_rule_root: "/home/user/Projects/trusted",
      source: "mode_rule",
    });

    assert.deepEqual(resolveDraftModeRule("/home/user/Projects/other", config), {
      effective_mode: "sandbox",
      matched_rule_root: "/home/user/Projects",
      source: "mode_rule",
    });

    assert.deepEqual(resolveDraftModeRule("/home/user/Projects-other", config), {
      effective_mode: "allowlist",
      matched_rule_root: null,
      source: "default_mode",
    });

    assert.deepEqual(resolveDraftModeRule("~/scratch/foo", config), {
      effective_mode: "unrestricted",
      matched_rule_root: "~/scratch",
      source: "mode_rule",
    });
  });

  it("handles /workspace virtual sandbox paths when default mode is sandbox", () => {
    const config = {
      mode: "sandbox" as const,
      mode_rules: [],
      sandbox: {
        workspace_dir: "/srv/sandbox",
        share_net: false,
        block_sudo: true,
      },
    };
    assert.deepEqual(resolveDraftModeRule("/workspace/app", config), {
      effective_mode: "sandbox",
      matched_rule_root: "/srv/sandbox",
      source: "default_mode",
    });
  });
});
