import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { extractCompactTime, getAuditStatus } from "../src/utils/audit.ts";

describe("audit status & time helpers", () => {
  it("distinguishes blocked, timed out, running, non-zero exit, ok, and allowed", () => {
    assert.deepEqual(
      getAuditStatus({ allowed: false, timed_out: false, running: false, exit_code: null }),
      { label: "BLOCKED", tone: "danger" },
    );
    assert.deepEqual(
      getAuditStatus({ allowed: true, timed_out: true, running: false, exit_code: 124 }),
      { label: "TIMEOUT", tone: "warning" },
    );
    assert.deepEqual(
      getAuditStatus({ allowed: true, timed_out: false, running: true, exit_code: null }),
      { label: "RUNNING", tone: "info" },
    );
    assert.deepEqual(
      getAuditStatus({ allowed: true, timed_out: false, running: false, exit_code: 2 }),
      { label: "EXIT 2", tone: "warning" },
    );
    assert.deepEqual(
      getAuditStatus({ allowed: true, timed_out: false, running: false, exit_code: 0 }),
      { label: "OK (0)", tone: "success" },
    );
    assert.deepEqual(
      getAuditStatus({ allowed: true, timed_out: false, running: false, exit_code: null }),
      { label: "ALLOWED", tone: "success" },
    );
  });

  it("extracts HH:MM:SS from formatted date-time strings", () => {
    assert.equal(extractCompactTime("2026-12-13 21:20:52"), "21:20:52");
    assert.equal(extractCompactTime("—"), "—");
  });
});
