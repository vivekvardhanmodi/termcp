import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  formatAuditTimestamp,
  getLocalTimeZone,
  getTimeZoneGroups,
  isValidTimeZone,
} from "../src/utils/timezone.ts";

describe("timezone utilities", () => {
  it("converts UTC and offset ISO timestamps to region-specific timezones", () => {
    const utcIso = "2026-12-07T19:45:28.123456+00:00";
    const kolkata = formatAuditTimestamp(utcIso, "Asia/Kolkata");
    assert.equal(kolkata.dateTime, "2026-12-08 01:15:28");
    assert.ok(kolkata.zoneName.length > 0);
    assert.equal(kolkata.full, `${kolkata.dateTime} ${kolkata.zoneName} (Asia/Kolkata)`);

    // Midnight rollover must render 00:xx:xx (h23), never 24:xx:xx
    const midnightKolkata = formatAuditTimestamp("2026-12-07T18:30:05Z", "Asia/Kolkata");
    assert.equal(midnightKolkata.dateTime, "2026-12-08 00:00:05");

    // Non-UTC source offset (+05:30 -> UTC-5 EST)
    assert.equal(
      formatAuditTimestamp("2026-12-08T01:15:28+05:30", "America/New_York").dateTime,
      "2026-12-07 14:45:28",
    );
    assert.equal(formatAuditTimestamp(utcIso, "UTC").zoneName, "UTC");
  });

  it("handles DST spring-forward and fall-back transitions", () => {
    assert.equal(formatAuditTimestamp("2026-07-15T16:00:00Z", "America/New_York").dateTime, "2026-07-15 12:00:00");
    assert.equal(formatAuditTimestamp("2026-01-15T16:00:00Z", "America/New_York").dateTime, "2026-01-15 11:00:00");
    // 2026-11-01 fall-back at 06:00Z (01:00 EST / 01:00 EDT)
    assert.equal(formatAuditTimestamp("2026-11-01T05:30:00Z", "America/New_York").dateTime, "2026-11-01 01:30:00");
    assert.equal(formatAuditTimestamp("2026-11-01T06:30:00Z", "America/New_York").dateTime, "2026-11-01 01:30:00");
  });

  it("handles null, bare, space-separated, and invalid inputs without throwing", () => {
    assert.equal(formatAuditTimestamp(null, "UTC").dateTime, "—");
    assert.equal(formatAuditTimestamp(undefined, "Asia/Kolkata").dateTime, "—");
    assert.equal(formatAuditTimestamp("", "UTC").dateTime, "—");
    assert.equal(formatAuditTimestamp("2026-12-07 19:45:28", "Asia/Kolkata").dateTime, "2026-12-08 01:15:28");
    assert.equal(formatAuditTimestamp("2026-12-07T19:45:28", "Asia/Kolkata").dateTime, "2026-12-08 01:15:28");
    assert.equal(formatAuditTimestamp("2026-12-07 19:45:28+00:00", "Asia/Kolkata").dateTime, "2026-12-08 01:15:28");
    assert.equal(formatAuditTimestamp("bad-ts", "UTC").dateTime, "bad-ts");
    assert.equal(
      formatAuditTimestamp("2026-12-07T19:45:28Z", "local").full.includes(getLocalTimeZone()),
      true,
    );
    assert.equal(formatAuditTimestamp("2026-12-07T19:45:28Z", "Invalid/Zone").zoneName, "UTC");
  });

  it("canonicalizes legacy aliases without duplicates", () => {
    const byRegion = new Map(getTimeZoneGroups().map((g) => [g.region, g.zones]));
    assert.equal(byRegion.has("Etc"), false);
    const asia = byRegion.get("Asia") ?? [];
    assert.ok(asia.includes("Asia/Kolkata"));
    assert.equal(asia.includes("Asia/Calcutta"), false);
    assert.ok(byRegion.get("Europe")?.includes("Europe/Kyiv"));
    assert.equal(byRegion.get("Europe")?.includes("Europe/Kiev"), false);
    assert.equal(isValidTimeZone("Mars/Phobos"), false);
  });
});
