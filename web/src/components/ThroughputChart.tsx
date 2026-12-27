import { useMemo, useState } from "react";

interface ThroughputChartProps {
  buckets: number[];
  totalCommands: number;
  commandsLastHour: number;
  commandsLastMinute: number;
  commandsPerMinute1h: number;
  commandsPerMinute5m: number;
  toolCounts: Record<string, number>;
  fromFallback?: boolean;
  totalRecords: number;
}

const TOOL_TONES = [
  "var(--accent)",
  "var(--success)",
  "var(--warning)",
  "var(--text)",
  "var(--danger)",
  "var(--subtle)",
];

function formatBucketClock(minsAgo: number): string {
  if (minsAgo === 0) return "Current minute";
  const d = new Date(Date.now() - minsAgo * 60_000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${minsAgo}m ago (${hh}:${mm})`;
}

export function ThroughputChart({
  buckets,
  totalCommands,
  commandsLastHour,
  commandsLastMinute,
  commandsPerMinute1h,
  commandsPerMinute5m,
  toolCounts,
  fromFallback,
  totalRecords,
}: ThroughputChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const normalized = useMemo(
    () => (buckets.length === 60 ? buckets : new Array<number>(60).fill(0)),
    [buckets],
  );
  const peak = useMemo(() => Math.max(0, ...normalized), [normalized]);

  const sortedTools = useMemo(() => {
    const entries = Object.entries(toolCounts)
      .filter(([, count]) => count > 0)
      .sort((a, b) => b[1] - a[1]);
    const total = entries.reduce((sum, [, c]) => sum + c, 0);
    return { entries: entries.slice(0, 6), total, extra: Math.max(0, entries.length - 6) };
  }, [toolCounts]);

  const activeHoverCount = hoverIdx !== null ? normalized[hoverIdx] : null;
  const activeHoverLabel = hoverIdx !== null ? formatBucketClock(59 - hoverIdx) : null;

  return (
    <div className="space-y-4">
      {/* KPI trio */}
      <div
        className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x rounded-lg border"
        style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}
      >
        <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
          <div className="text-[11px] font-medium" style={{ color: "var(--muted)" }}>
            Commands (Past 1h)
          </div>
          <div className="flex items-baseline gap-2 mt-0.5">
            <span className="text-2xl font-semibold tracking-tight tabular-nums">
              {commandsLastHour}
            </span>
            <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
              of {totalCommands} all-time
            </span>
          </div>
        </div>

        <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
          <div className="text-[11px] font-medium" style={{ color: "var(--muted)" }}>
            Throughput (1h avg)
          </div>
          <div className="flex items-baseline gap-1 mt-0.5">
            <span className="text-2xl font-semibold tracking-tight tabular-nums">
              {commandsPerMinute1h.toFixed(2)}
            </span>
            <span className="text-xs" style={{ color: "var(--muted)" }}>
              /min
            </span>
          </div>
          <div className="text-[11px] mt-0.5 tabular-nums" style={{ color: "var(--muted)" }}>
            1m: {commandsLastMinute}/min · 5m: {commandsPerMinute5m.toFixed(1)}/min
          </div>
        </div>

        <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
          <div className="text-[11px] font-medium" style={{ color: "var(--muted)" }}>
            Peak Minute (1h)
          </div>
          <div className="flex items-baseline gap-1 mt-0.5">
            <span className="text-2xl font-semibold tracking-tight tabular-nums">
              {peak}
            </span>
            <span className="text-xs" style={{ color: "var(--muted)" }}>
              cmds/min
            </span>
          </div>
          <div className="text-[11px] mt-0.5 truncate" style={{ color: "var(--muted)" }}>
            {fromFallback && totalRecords > 1000
              ? "Sampled from latest 1,000 audit records"
              : "Live rolling 60-minute window"}
          </div>
        </div>
      </div>

      {/* Interactive 60-minute chart */}
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs min-h-5">
          <span className="font-medium" style={{ color: "var(--muted)" }}>
            60-Minute Command Activity
          </span>
          <span className="mono text-[11px] tabular-nums" style={{ color: hoverIdx !== null ? "var(--text)" : "var(--muted)" }}>
            {hoverIdx !== null && activeHoverLabel !== null && activeHoverCount !== null
              ? `${activeHoverLabel}: ${activeHoverCount} cmd${activeHoverCount === 1 ? "" : "s"}`
              : "Hover a bar for per-minute detail"}
          </span>
        </div>

        <div
          className="relative rounded-lg border px-3 pt-3 pb-2"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}
          onMouseLeave={() => setHoverIdx(null)}
        >
          {/* subtle horizontal guides */}
          <div className="relative h-24 flex items-end gap-[2px]" role="img" aria-label={`Commands per minute over the past 60 minutes, peak ${peak} commands per minute`}>
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 top-0 border-t border-dashed"
              style={{ borderColor: "var(--border)" }}
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed"
              style={{ borderColor: "var(--border)" }}
            />
            {normalized.map((count, idx) => {
              const isHovered = hoverIdx === idx;
              const heightPct = peak > 0 && count > 0 ? Math.max(10, Math.round((count / peak) * 100)) : 0;
              const minsAgo = 59 - idx;
              const label = minsAgo === 0 ? "Current minute" : `${minsAgo}m ago`;
              return (
                <div
                  key={idx}
                  onMouseEnter={() => setHoverIdx(idx)}
                  onFocus={() => setHoverIdx(idx)}
                  onBlur={() => setHoverIdx(null)}
                  tabIndex={0}
                  aria-label={`${label}: ${count} command${count === 1 ? "" : "s"}`}
                  className="group relative flex-1 h-full flex items-end cursor-crosshair focus:outline-none"
                >
                  <div
                    className="w-full rounded-t-[2px] transition-[height,opacity,background-color] duration-150"
                    style={{
                      height: heightPct > 0 ? `${heightPct}%` : "2px",
                      backgroundColor:
                        count > 0
                          ? isHovered
                            ? "var(--text)"
                            : "var(--accent)"
                          : isHovered
                            ? "var(--border-strong)"
                            : "var(--border)",
                      opacity: count > 0 ? (hoverIdx !== null && !isHovered ? 0.45 : 0.92) : 0.7,
                    }}
                  />
                </div>
              );
            })}
          </div>
          <div
            className="mt-1.5 flex items-center justify-between text-[10px] mono tabular-nums"
            style={{ color: "var(--subtle)" }}
          >
            <span>-60m</span>
            <span>-45m</span>
            <span>-30m</span>
            <span>-15m</span>
            <span>now</span>
          </div>
        </div>
      </div>

      {/* Tool distribution stacked bar */}
      {sortedTools.total > 0 && (
        <div className="space-y-2 pt-1">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium" style={{ color: "var(--muted)" }}>
              Tool Distribution
            </span>
            <span className="mono text-[11px] tabular-nums" style={{ color: "var(--muted)" }}>
              {sortedTools.total} recorded calls
            </span>
          </div>
          <div
            className="h-2 w-full rounded-full overflow-hidden flex gap-px"
            style={{ backgroundColor: "var(--surface-2)" }}
            role="img"
            aria-label={`Tool call breakdown across ${sortedTools.entries.length} tools`}
          >
            {sortedTools.entries.map(([tool, count], i) => {
              const pct = (count / sortedTools.total) * 100;
              return (
                <div
                  key={tool}
                  title={`${tool}: ${count} (${pct.toFixed(1)}%)`}
                  style={{
                    width: `${pct}%`,
                    backgroundColor: TOOL_TONES[i % TOOL_TONES.length],
                    minWidth: "2px",
                  }}
                />
              );
            })}
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px]">
            {sortedTools.entries.map(([tool, count], i) => {
              const pct = Math.round((count / sortedTools.total) * 100);
              return (
                <span key={tool} className="inline-flex items-center gap-1.5 tabular-nums">
                  <span
                    className="w-2 h-2 rounded-[2px] shrink-0"
                    style={{ backgroundColor: TOOL_TONES[i % TOOL_TONES.length] }}
                    aria-hidden="true"
                  />
                  <span className="mono font-medium">{tool}</span>
                  <span style={{ color: "var(--muted)" }}>
                    {count} ({pct}%)
                  </span>
                </span>
              );
            })}
            {sortedTools.extra > 0 && (
              <span style={{ color: "var(--muted)" }}>+{sortedTools.extra} more</span>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
