import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { auditRecordsToCsv, auditRecordsToJsonl } from "../src/utils/export.ts";

describe("audit export helpers", () => {
  it("escapes commas, quotes, newlines, and neutralizes spreadsheet formulas", () => {
    const csv = auditRecordsToCsv([
      {
        timestamp: "2026-12-27T04:00:00Z",
        workspace_id: "ws_alpha",
        session_id: "sess_1",
        tool: "exec_command",
        mode: "allowlist",
        allowed: true,
        exit_code: 0,
        cwd: "/home/dev/app",
        duration_ms: 42,
        output: "ok",
        command: '=SUM(A1:A2), "quoted"\nnext',
        error: null,
        user: "dev@example.com",
      },
    ]);
    const lines = csv.split("\r\n");
    assert.equal(lines.length, 2);
    assert.match(lines[1], /"'=SUM\(A1:A2\), ""quoted""\nnext"/);
  });

  it("serializes JSONL with one JSON object per line", () => {
    const jsonl = auditRecordsToJsonl([
      {
        timestamp: "2026-12-27T04:00:00Z",
        workspace_id: "ws_alpha",
        session_id: "sess_1",
        tool: "exec_command",
        mode: "allowlist",
        allowed: false,
        exit_code: null,
        cwd: "/home/dev/app",
        duration_ms: 3,
        output: "",
        command: "rm -rf /",
        error: "Blocked",
        user: null,
      },
    ]);
    const parsed = JSON.parse(jsonl);
    assert.equal(parsed.allowed, false);
    assert.equal(parsed.command, "rm -rf /");
  });
});
