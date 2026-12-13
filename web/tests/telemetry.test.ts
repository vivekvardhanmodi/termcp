import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AuditRecord, AuditSummary, WorkspaceInfo } from "../src/types.ts";
import {
  computeCommandTelemetryFromRecords,
  inferAuditToolName,
  mergeWorkspaceCommandRows,
  resolveCommandTelemetry,
} from "../src/utils/telemetry.ts";

function makeRecord(overrides: Partial<AuditRecord>): AuditRecord {
  return {
    timestamp: "2026-12-13T09:00:00Z",
    workspace_id: "ws_1111aaaa",
    session_id: "sess_1",
    tool: "exec_command",
    command: "ls -la",
    mode: "unrestricted",
    allowed: true,
    exit_code: 0,
    cwd: "/tmp/proj",
    duration_ms: 12,
    output: "",
    error: null,
    user: null,
    ...overrides,
  };
}

describe("command telemetry utilities", () => {
  it("counts only exec_command invocations across 1m, 5m, 1h windows and per workspace", () => {
    const nowMs = Date.parse("2026-12-13T10:00:00Z");
    const records: AuditRecord[] = [
      // 20s ago in ws_a
      makeRecord({ timestamp: "2026-12-13T09:59:40Z", workspace_id: "ws_a", cwd: "/srv/a" }),
      // 45s ago in ws_a (blocked)
      makeRecord({
        timestamp: "2026-12-13T09:59:15Z",
        workspace_id: "ws_a",
        allowed: false,
        cwd: "/srv/a",
      }),
      // 3m ago in ws_b
      makeRecord({ timestamp: "2026-12-13T09:57:00Z", workspace_id: "ws_b", cwd: "/srv/b" }),
      // 30m ago in ws_a
      makeRecord({ timestamp: "2026-12-13T09:30:00Z", workspace_id: "ws_a", cwd: "/srv/a/sub" }),
      // 90m ago in ws_a (outside 1h window)
      makeRecord({ timestamp: "2026-12-13T08:30:00Z", workspace_id: "ws_a", cwd: "/srv/a" }),
      // non-command tool calls should be excluded from command counts
      makeRecord({
        timestamp: "2026-12-13T09:59:50Z",
        workspace_id: "ws_a",
        tool: "read_file",
        command: "<read_file:README.md>",
      }),
      makeRecord({
        timestamp: "2026-12-13T09:59:55Z",
        workspace_id: "ws_b",
        tool: null,
        command: "<write_file:foo.txt>",
      }),
    ];

    const res = computeCommandTelemetryFromRecords(records, nowMs);
    assert.equal(res.total_commands, 5);
    assert.equal(res.commands_last_hour, 4);
    assert.equal(res.commands_last_5m, 3);
    assert.equal(res.commands_last_minute, 2);
    assert.equal(res.commands_per_minute_5m, 0.6);
    assert.equal(res.commands_per_minute_1h, 0.07);
    assert.equal(res.commands_per_minute_buckets.length, 60);
    assert.equal(res.commands_per_minute_buckets[59], 2);
    assert.equal(res.commands_per_minute_buckets[56], 1);
    assert.equal(res.commands_per_minute_buckets[29], 1);
    assert.equal(
      res.commands_per_minute_buckets.reduce((a, b) => a + b, 0),
      4,
    );

    assert.equal(res.workspace_command_stats.length, 2);
    assert.deepEqual(res.workspace_command_stats[0], {
      workspace_id: "ws_a",
      total_commands: 4,
      allowed_commands: 3,
      blocked_commands: 1,
      commands_last_hour: 3,
      commands_last_minute: 2,
      commands_per_minute: 0.05,
      last_cwd: "/srv/a",
      last_command_at: "2026-12-13T09:59:40.000Z",
    });
    assert.equal(res.workspace_command_stats[1].workspace_id, "ws_b");
    assert.equal(res.workspace_command_stats[1].total_commands, 1);
    assert.equal(res.workspace_command_stats[1].commands_last_hour, 1);
  });

  it("infers legacy tool names consistently with backend", () => {
    assert.equal(inferAuditToolName({ tool: null, command: "git status" }), "exec_command");
    assert.equal(inferAuditToolName({ tool: null, command: "<reset>" }), "exec_command");
    assert.equal(inferAuditToolName({ tool: null, command: "<read_file:a.py>" }), "read_file");
    assert.equal(inferAuditToolName({ tool: "apply_patch", command: "<apply_patch>" }), "apply_patch");
  });

  it("merges active workspaces (including zero-command ones) with historical workspace stats", () => {
    const active: WorkspaceInfo[] = [
      {
        workspace_id: "ws_active_idle",
        key: "conv-1",
        root_path: "/srv/idle",
        host_root_path: "/srv/idle",
        cwd: "/srv/idle",
        is_sandbox: false,
        sandbox_root: null,
        pinned_sandbox_rule: false,
        config_mode: "allowlist",
        mode_override: null,
        effective_mode: "allowlist",
        in_flight: 0,
        idle_seconds: 5,
        ttl_remaining_seconds: 3595,
        loaded_skills: [],
        sessions: [],
      },
      {
        workspace_id: "ws_active_busy",
        key: null,
        root_path: "/srv/busy",
        host_root_path: "/srv/busy",
        cwd: "/srv/busy",
        is_sandbox: false,
        sandbox_root: null,
        pinned_sandbox_rule: false,
        config_mode: "unrestricted",
        mode_override: null,
        effective_mode: "unrestricted",
        in_flight: 1,
        idle_seconds: 1,
        ttl_remaining_seconds: 3599,
        loaded_skills: [],
        sessions: [],
      },
    ];

    const stats = [
      {
        workspace_id: "ws_closed",
        total_commands: 12,
        allowed_commands: 12,
        blocked_commands: 0,
        commands_last_hour: 10,
        commands_last_minute: 0,
        commands_per_minute: 0.17,
        last_cwd: "/srv/closed",
        last_command_at: "2026-12-13T09:40:00Z",
      },
      {
        workspace_id: "ws_active_busy",
        total_commands: 5,
        allowed_commands: 5,
        blocked_commands: 0,
        commands_last_hour: 5,
        commands_last_minute: 2,
        commands_per_minute: 0.08,
        last_cwd: "/srv/busy",
        last_command_at: "2026-12-13T09:59:50Z",
      },
    ];

    const merged = mergeWorkspaceCommandRows(active, stats);
    assert.equal(merged.length, 3);
    assert.equal(merged[0].workspace_id, "ws_active_busy");
    assert.equal(merged[0].is_active, true);
    assert.equal(merged[0].total_commands, 5);
    assert.equal(merged[1].workspace_id, "ws_active_idle");
    assert.equal(merged[1].is_active, true);
    assert.equal(merged[1].total_commands, 0);
    assert.equal(merged[2].workspace_id, "ws_closed");
    assert.equal(merged[2].is_active, false);
    assert.equal(merged[2].total_commands, 12);
  });

  it("prefers backend summary telemetry over fallback when available", () => {
    const summary: AuditSummary = {
      total_records: 50,
      total_commands: 42,
      commands_last_hour: 30,
      commands_last_5m: 10,
      commands_last_minute: 3,
      commands_per_minute: 0.5,
      commands_per_minute_5m: 2,
      commands_per_minute_1h: 0.5,
      commands_per_minute_buckets: new Array(60).fill(0),
      workspace_command_counts: { ws_1: 42 },
      workspace_command_stats: [],
      allowed: 49,
      blocked: 1,
      errors: 0,
      nonzero_exits: 0,
      timed_out: 0,
      drops_resets: 0,
      truncations: 0,
      yields: 0,
      p50_duration_ms: 10,
      p95_duration_ms: 20,
      tool_counts: { exec_command: 42 },
      command_counts: {},
    };

    const resolved = resolveCommandTelemetry(summary, []);
    assert.equal(resolved.fromFallback, false);
    assert.equal(resolved.total_commands, 42);
    assert.equal(resolved.commands_last_hour, 30);
    assert.equal(resolved.commands_last_minute, 3);
    assert.equal(resolved.commands_per_minute_5m, 2);
    assert.equal(resolved.commands_per_minute_1h, 0.5);
  });
});
