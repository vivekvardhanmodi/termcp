export const AUDIT_TIMEZONE_STORAGE_KEY = "mcp_term_audit_timezone";

export interface FormattedTimestamp {
  dateTime: string;
  zoneName: string;
  full: string;
}

const LEGACY_ZONE_ALIASES: Record<string, string> = {
  "America/Godthab": "America/Nuuk",
  "Asia/Calcutta": "Asia/Kolkata",
  "Asia/Katmandu": "Asia/Kathmandu",
  "Asia/Rangoon": "Asia/Yangon",
  "Asia/Saigon": "Asia/Ho_Chi_Minh",
  "Europe/Kiev": "Europe/Kyiv",
};

export function isValidTimeZone(tz: string): boolean {
  if (!tz.trim()) return false;
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

function canonicalizeZone(tz: string): string {
  const modern = LEGACY_ZONE_ALIASES[tz];
  return modern && isValidTimeZone(modern) ? modern : tz;
}

export function getLocalTimeZone(): string {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return tz && isValidTimeZone(tz) ? canonicalizeZone(tz) : "UTC";
}

export function loadSavedTimeZonePref(): string {
  try {
    const saved = localStorage.getItem(AUDIT_TIMEZONE_STORAGE_KEY);
    if (saved === "UTC" || (saved && isValidTimeZone(saved))) {
      return canonicalizeZone(saved);
    }
  } catch {
    // ignore storage access errors
  }
  return "local";
}

export function getTimeZoneGroups(): { region: string; zones: string[] }[] {
  const rawZones =
    typeof Intl.supportedValuesOf === "function"
      ? Intl.supportedValuesOf("timeZone")
      : [getLocalTimeZone()];

  const grouped = new Map<string, Set<string>>();
  for (const raw of rawZones) {
    const tz = canonicalizeZone(raw);
    const slash = tz.indexOf("/");
    if (slash <= 0) continue;
    const region = tz.slice(0, slash);
    if (region === "Etc" || region === "SystemV") continue;
    const set = grouped.get(region) ?? new Set<string>();
    set.add(tz);
    grouped.set(region, set);
  }

  return Array.from(grouped.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([region, set]) => ({
      region,
      zones: Array.from(set).sort((a, b) => a.localeCompare(b)),
    }));
}

export function formatAuditTimestamp(
  rawTimestamp: string | null | undefined,
  timeZone: string,
): FormattedTimestamp {
  if (typeof rawTimestamp !== "string") {
    return { dateTime: "—", zoneName: "", full: "—" };
  }
  const raw = rawTimestamp.trim();
  if (!raw) return { dateTime: "—", zoneName: "", full: "—" };

  // Normalize space-separated date/time and assume UTC when no offset/Z is present.
  const iso = raw.replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})/, "$1T$2");
  const normalized = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(iso)
    ? `${iso}Z`
    : iso;

  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) {
    return { dateTime: raw.slice(0, 19).replace("T", " "), zoneName: "", full: raw };
  }

  const targetZone =
    timeZone === "local"
      ? getLocalTimeZone()
      : isValidTimeZone(timeZone)
        ? canonicalizeZone(timeZone)
        : "UTC";

  const parts: Record<string, string> = {};
  for (const p of new Intl.DateTimeFormat("en-CA", {
    timeZone: targetZone,
    calendar: "gregory",
    numberingSystem: "latn",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(parsed)) {
    if (p.type !== "literal") parts[p.type] = p.value;
  }

  const dateTime = `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
  const zoneName =
    new Intl.DateTimeFormat(undefined, {
      timeZone: targetZone,
      timeZoneName: "short",
    })
      .formatToParts(parsed)
      .find((p) => p.type === "timeZoneName")?.value ?? targetZone;

  return { dateTime, zoneName, full: `${dateTime} ${zoneName} (${targetZone})` };
}
