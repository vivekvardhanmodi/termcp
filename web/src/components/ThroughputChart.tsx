import { useMemo, useState } from "react";

interface ThroughputChartProps {
  buckets: number[];
  totalCommands: number;
  commandsLastHour: number;
  commandsLastMinute: number;
  commandsPerMinute1h: number;
  commandsPerMinute5m: number;
  toolCounts: Record<string, number>;
  commandCounts?: Record<string, number>;
  fromFallback?: boolean;
  totalRecords: number;
  onSelectTool?: (tool: string) => void;
  onSelectCommand?: (cmd: string) => void;
}

const TOOL_TONES = [
  "var(--accent)",
  "var(--text)",
  "var(--success)",
  "var(--muted)",
  "var(--subtle)",
  "var(--border-strong)",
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
  commandCounts = {},
  fromFallback,
  totalRecords,
  onSelectTool,
  onSelectCommand,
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

  const topCommands = useMemo(() => {
    const entries = Object.entries(commandCounts)
      .filter(([, count]) => count > 0)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6);
    const max = entries.length > 0 ? entries[0][1] : 0;
    return { entries, max };
  }, [commandCounts]);

  const activeHoverCount = hoverIdx !== null ? normalized[hoverIdx] : null;
  const activeHoverLabel = hoverIdx !== null ? formatBucketClock(59 - hoverIdx) : null;

  return (
    <div className="space-y-5">
      {/* Flat KPI row separated by hairlines (no box-in-box nesting) */}
      <div
        className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x border-y"
        style={{ borderColor: "var(--border)" }}
      >
        <div className="py-3 sm:pr-5" style={{ borderColor: "var(--border)" }}>
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Commands (past 1h)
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

        <div className="py-3 sm:px-5" style={{ borderColor: "var(--border)" }}>
          <div className="text-xs" style={{ color: "var(--muted)" }}>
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
          <div className="text-xs mt-0.5 tabular-nums" style={{ color: "var(--muted)" }}>
            1m: {commandsLastMinute}/min · 5m: {commandsPerMinute5m.toFixed(1)}/min
          </div>
        </div>

        <div className="py-3 sm:pl-5" style={{ borderColor: "var(--border)" }}>
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Peak minute (1h)
          </div>
          <div className="flex items-baseline gap-1 mt-0.5">
            <span className="text-2xl font-semibold tracking-tight tabular-nums">
              {peak}
            </span>
            <span className="text-xs" style={{ color: "var(--muted)" }}>
              cmds/min
            </span>
          </div>
          <div className="text-xs mt-0.5 truncate" style={{ color: "var(--muted)" }}>
            {fromFallback && totalRecords > 1000
              ? "Sampled from latest 1,000 audit records"
              : "Rolling 60-minute window"}
          </div>
        </div>
      </div>

      {/* Interactive 60-minute chart with pixel-aligned Y-axis labels */}
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs min-h-5">
          <span className="font-medium" style={{ color: "var(--muted)" }}>
            60-minute command activity
          </span>
          <span
            className="mono text-xs tabular-nums"
            style={{ color: hoverIdx !== null ? "var(--text)" : "var(--muted)" }}
          >
            {hoverIdx !== null && activeHoverLabel !== null && activeHoverCount !== null
              ? `${activeHoverLabel}: ${activeHoverCount} cmd${activeHoverCount === 1 ? "" : "s"}`
              : "Hover a bar for detail"}
          </span>
        </div>

        <div className="space-y-1.5" onMouseLeave={() => setHoverIdx(null)}>
          <div className="flex gap-2.5 items-stretch">
            {/* Y-axis scale matched directly to the h-28 plot area */}
            <div
              className="hidden sm:flex flex-col justify-between text-right mono text-[11px] leading-none tabular-nums h-28 w-7 shrink-0 select-none"
              style={{ color: "var(--subtle)" }}
              aria-hidden="true"
            >
              <span className="-translate-y-1/2">{peak}</span>
              <span>{peak > 1 ? Math.round(peak / 2) : ""}</span>
              <span className="translate-y-1/2">0</span>
            </div>

            <div
              className="relative flex-1 min-w-0 h-28 flex items-end gap-[2px] border-b"
              style={{ borderColor: "var(--border)" }}
              role="img"
              aria-label={`Commands per minute over the past 60 minutes, peak ${peak} commands per minute`}
            >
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
                const heightPct = peak > 0 && count > 0 ? Math.max(8, Math.round((count / peak) * 100)) : 0;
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
                    className="relative flex-1 h-full flex items-end cursor-crosshair focus:outline-none"
                  >
                    <div
                      className="w-full rounded-t-[2px] transition-[height,opacity,background-color] duration-150"
                      style={{
                        height: heightPct > 0 ? `${heightPct}%` : "1px",
                        backgroundColor:
                          count > 0
                            ? isHovered
                              ? "var(--text)"
                              : "var(--accent)"
                            : isHovered
                              ? "var(--border-strong)"
                              : "var(--border)",
                        opacity: count > 0 ? (hoverIdx !== null && !isHovered ? 0.35 : 0.9) : 0.65,
                      }}
                    />
                  </div>
                );
              })}
            </div>
          </div>

          <div
            className="sm:pl-[2.375rem] flex items-center justify-between text-[11px] mono tabular-nums"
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

      {/* Tool distribution + Top commands side by side */}
      {(sortedTools.total > 0 || topCommands.entries.length > 0) && (
        <div
          className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-4 border-t"
          style={{ borderColor: "var(--border)" }}
        >
          {sortedTools.total > 0 && (
            <div className="space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium" style={{ color: "var(--muted)" }}>
                  Tool distribution
                </span>
                <span className="mono tabular-nums" style={{ color: "var(--muted)" }}>
                  {sortedTools.total} calls
                </span>
              </div>
              <div
                className="h-2 w-full rounded-full overflow-hidden flex gap-[2px]"
                style={{ backgroundColor: "var(--surface-2)" }}
                role="img"
                aria-label={`Tool call breakdown across ${sortedTools.entries.length} tools`}
              >
                {sortedTools.entries.map(([tool, count], i) => (
                  <div
                    key={tool}
                    title={`${tool}: ${count} (${((count / sortedTools.total) * 100).toFixed(1)}%)`}
                    style={{
                      width: `${(count / sortedTools.total) * 100}%`,
                      backgroundColor: TOOL_TONES[i % TOOL_TONES.length],
                      minWidth: "3px",
                    }}
                  />
                ))}
              </div>
              <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-xs">
                {sortedTools.entries.map(([tool, count], i) =>
                  onSelectTool ? (
                    <button
                      key={tool}
                      type="button"
                      onClick={() => onSelectTool(tool)}
                      title={`Filter Audit log to ${tool}`}
                      className="flex items-center justify-between gap-2 tabular-nums min-w-0 px-1.5 py-0.5 -mx-1.5 rounded-md hover:bg-[var(--surface-2)] cursor-pointer transition-colors text-left"
                    >
                      <span className="inline-flex items-center gap-1.5 min-w-0">
                        <span
                          className="w-2 h-2 rounded-[2px] shrink-0"
                          style={{ backgroundColor: TOOL_TONES[i % TOOL_TONES.length] }}
                          aria-hidden="true"
                        />
                        <span className="mono truncate">{tool}</span>
                      </span>
                      <span className="mono shrink-0" style={{ color: "var(--muted)" }}>
                        {count} ({Math.round((count / sortedTools.total) * 100)}%)
                      </span>
                    </button>
                  ) : (
                    <div key={tool} className="flex items-center justify-between gap-2 tabular-nums min-w-0 px-1.5 py-0.5 -mx-1.5">
                      <span className="inline-flex items-center gap-1.5 min-w-0">
                        <span
                          className="w-2 h-2 rounded-[2px] shrink-0"
                          style={{ backgroundColor: TOOL_TONES[i % TOOL_TONES.length] }}
                          aria-hidden="true"
                        />
                        <span className="mono truncate">{tool}</span>
                      </span>
                      <span className="mono shrink-0" style={{ color: "var(--muted)" }}>
                        {count} ({Math.round((count / sortedTools.total) * 100)}%)
                      </span>
                    </div>
                  ),
                )}
              </div>
            </div>
          )}

          {topCommands.entries.length > 0 && (
            <div className="space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium" style={{ color: "var(--muted)" }}>
                  Top binaries
                </span>
                <span className="mono tabular-nums" style={{ color: "var(--muted)" }}>
                  exec_command
                </span>
              </div>
              <div className="space-y-1">
                {topCommands.entries.map(([cmd, count]) => {
                  const pct = topCommands.max > 0 ? Math.max(4, Math.round((count / topCommands.max) * 100)) : 0;
                  return onSelectCommand ? (
                    <button
                      key={cmd}
                      type="button"
                      onClick={() => onSelectCommand(cmd)}
                      title={`Search Audit log for ${cmd}`}
                      className="w-full grid grid-cols-[5.5rem_1fr_2.5rem] items-center gap-2.5 text-xs px-1.5 py-1 -mx-1.5 rounded-md hover:bg-[var(--surface-2)] cursor-pointer transition-colors text-left"
                    >
                      <span className="mono font-medium truncate">{cmd}</span>
                      <div
                        className="h-1.5 w-full rounded-full overflow-hidden"
                        style={{ backgroundColor: "var(--surface-2)" }}
                        aria-hidden="true"
                      >
                        <div
                          className="h-full rounded-full"
                          style={{ width: `${pct}%`, backgroundColor: "var(--accent)" }}
                        />
                      </div>
                      <span className="mono text-right tabular-nums" style={{ color: "var(--muted)" }}>
                        {count}
                      </span>
                    </button>
                  ) : (
                    <div key={cmd} className="grid grid-cols-[5.5rem_1fr_2.5rem] items-center gap-2.5 text-xs px-1.5 py-1 -mx-1.5">
                      <span className="mono font-medium truncate">{cmd}</span>
                      <div
                        className="h-1.5 w-full rounded-full overflow-hidden"
                        style={{ backgroundColor: "var(--surface-2)" }}
                        aria-hidden="true"
                      >
                        <div
                          className="h-full rounded-full"
                          style={{ width: `${pct}%`, backgroundColor: "var(--accent)" }}
                        />
                      </div>
                      <span className="mono text-right tabular-nums" style={{ color: "var(--muted)" }}>
                        {count}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
