interface DurationParts {
  days?: number;
  hours?: number;
  minutes?: number;
  seconds?: number;
}

interface DurationFormatOptions {
  style?: "long" | "short" | "narrow" | "digital";
  secondsDisplay?: "auto" | "always";
}

interface DurationFormatter {
  format(duration: DurationParts): string;
}

type DurationFormatConstructor = new (
  locales?: string | string[],
  options?: DurationFormatOptions,
) => DurationFormatter;

function getDurationFormatCtor(): DurationFormatConstructor | null {
  const ctor = (Intl as { DurationFormat?: DurationFormatConstructor }).DurationFormat;
  return typeof ctor === "function" ? ctor : null;
}

function formatFallback(
  parts: DurationParts,
  style: "narrow" | "long",
  alwaysShowSeconds = false,
): string {
  const ordered: [keyof DurationParts, string, string][] = [
    ["days", "d", "day"],
    ["hours", "h", "hour"],
    ["minutes", "m", "minute"],
    ["seconds", "s", "second"],
  ];
  const tokens: string[] = [];
  for (const [key, shortUnit, longUnit] of ordered) {
    const val = parts[key];
    if (val === undefined) continue;
    const keepZeroSeconds = key === "seconds" && (tokens.length === 0 || alwaysShowSeconds);
    if (val === 0 && !keepZeroSeconds) continue;
    tokens.push(
      style === "long"
        ? `${val} ${longUnit}${val === 1 ? "" : "s"}`
        : `${val}${shortUnit}`,
    );
  }
  return tokens.join(style === "long" ? ", " : " ") || (style === "long" ? "0 seconds" : "0s");
}

function decomposeDuration(totalSeconds: number, includeSecondsOverHour: boolean): {
  parts: DurationParts;
  alwaysShowSeconds: boolean;
} {
  const days = Math.floor(totalSeconds / 86400);
  const hours = Math.floor((totalSeconds % 86400) / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;

  if (days > 0) {
    return {
      parts: includeSecondsOverHour
        ? { days, hours, minutes, seconds }
        : { days, hours },
      alwaysShowSeconds: false,
    };
  }
  if (hours > 0) {
    return {
      parts: includeSecondsOverHour ? { hours, minutes, seconds } : { hours, minutes },
      alwaysShowSeconds: false,
    };
  }
  if (minutes > 0) {
    return {
      parts: { minutes, seconds },
      alwaysShowSeconds: true,
    };
  }
  return {
    parts: { seconds },
    alwaysShowSeconds: true,
  };
}

/**
 * Formats an elapsed or remaining duration in seconds into a compact human-readable string
 * using Intl.DurationFormat when available.
 */
export function formatDuration(
  seconds: number | null | undefined,
  style: "narrow" | "long" = "narrow",
): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) {
    return "—";
  }

  const totalSeconds = Math.floor(seconds);
  const { parts, alwaysShowSeconds } = decomposeDuration(totalSeconds, style === "long");
  const Ctor = getDurationFormatCtor();
  if (!Ctor) {
    return formatFallback(parts, style, alwaysShowSeconds);
  }

  try {
    const formatter = new Ctor("en-US", {
      style,
      ...(alwaysShowSeconds ? { secondsDisplay: "always" } : {}),
    });
    const formatted = formatter.format(parts);
    return formatted || formatFallback(parts, style, alwaysShowSeconds);
  } catch {
    return formatFallback(parts, style, alwaysShowSeconds);
  }
}
