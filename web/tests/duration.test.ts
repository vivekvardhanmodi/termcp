import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { formatDuration } from "../src/utils/duration.ts";

describe("duration formatting", () => {
  it("formats sub-minute, minute, hour, and day durations compactly", () => {
    assert.equal(formatDuration(0), "0s");
    assert.equal(formatDuration(0.8), "0s");
    assert.equal(formatDuration(42.9), "42s");
    assert.equal(formatDuration(60), "1m 0s");
    assert.equal(formatDuration(95), "1m 35s");
    assert.equal(formatDuration(3600), "1h");
    assert.equal(formatDuration(3665), "1h 1m");
    assert.equal(formatDuration(86400), "1d");
    assert.equal(formatDuration(90061), "1d 1h");
  });

  it("handles missing or invalid durations gracefully", () => {
    assert.equal(formatDuration(null), "—");
    assert.equal(formatDuration(undefined), "—");
    assert.equal(formatDuration(Number.NaN), "—");
    assert.equal(formatDuration(-5), "—");
  });

  it("supports long style for hover tooltips", () => {
    assert.equal(formatDuration(0, "long"), "0 seconds");
    assert.equal(formatDuration(3665, "long"), "1 hour, 1 minute, 5 seconds");
  });
});
