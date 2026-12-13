import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { ChevronDown, ChevronRight, Copy, Search } from "lucide-react";
import { api } from "../api";
import type { AuditRecord, AuditSummary, OverviewSnapshot } from "../types";
import { extractCompactTime, getAuditStatus } from "../utils/audit";
import {
  AUDIT_TIMEZONE_STORAGE_KEY,
  formatAuditTimestamp,
  getLocalTimeZone,
  getTimeZoneGroups,
  isValidTimeZone,
  loadSavedTimeZonePref,
} from "../utils/timezone";

const STATUS_TONE_CLASS = {
  danger: "text-danger",
  warning: "text-warning",
  info: "text-info",
  success: "text-success",
} as const;

interface AuditViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  filterPreset?: { allowed: "all" | "true" | "false"; seq: number } | null;
}

export function AuditView({ snapshot, onNotify, filterPreset }: AuditViewProps) {
  const captionId = useId();
  const [modeFilter, setModeFilter] = useState("all");
  const [allowedFilter, setAllowedFilter] = useState<string>(
    () => filterPreset?.allowed ?? "all",
  );
  const [toolFilter, setToolFilter] = useState("all");
  const [workspaceFilter, setWorkspaceFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [tail, setTail] = useState(100);
  const [timezonePref, setTimezonePref] = useState<string>(() =>
    loadSavedTimeZonePref(),
  );
  const [loading, setLoading] = useState(false);
  const [scrollIndicators, setScrollIndicators] = useState({
    overflows: false,
    canLeft: false,
    canRight: false,
  });

  const localTimeZone = useMemo(() => getLocalTimeZone(), []);
  const timezoneGroups = useMemo(() => getTimeZoneGroups(), []);
  const activeTimeZone = useMemo(
    () =>
      timezonePref === "local" || !isValidTimeZone(timezonePref)
        ? localTimeZone
        : timezonePref,
    [timezonePref, localTimeZone],
  );
  const hasSelectedOption = useMemo(
    () =>
      timezonePref === "local" ||
      timezonePref === "UTC" ||
      timezoneGroups.some((g) => g.zones.includes(timezonePref)),
    [timezonePref, timezoneGroups],
  );

  function handleTimezoneChange(nextPref: string) {
    setTimezonePref(nextPref);
    try {
      localStorage.setItem(AUDIT_TIMEZONE_STORAGE_KEY, nextPref);
    } catch {
      // ignore storage access errors
    }
  }

  const [records, setRecords] = useState<AuditRecord[]>(snapshot.recent_audit);
  const [summary, setSummary] = useState<AuditSummary>(snapshot.audit_summary);
  const [totalMatching, setTotalMatching] = useState(
    snapshot.audit_summary.total_records,
  );
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const requestSeqRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const tableWrapperRef = useRef<HTMLDivElement | null>(null);

  const updateScrollIndicators = useCallback(() => {
    const el = tableWrapperRef.current;
    if (!el) return;
    const horiz = el.scrollWidth > el.clientWidth + 1;
    const vert = el.scrollHeight > el.clientHeight + 1;
    const canLeft = horiz && el.scrollLeft > 2;
    const canRight = horiz && el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
    setScrollIndicators((prev) =>
      prev.overflows === (horiz || vert) &&
      prev.canLeft === canLeft &&
      prev.canRight === canRight
        ? prev
        : { overflows: horiz || vert, canLeft, canRight },
    );
  }, []);

  useEffect(() => {
    if (filterPreset) {
      setAllowedFilter(filterPreset.allowed);
      setModeFilter("all");
      setToolFilter("all");
      setWorkspaceFilter("all");
      setQuery("");
      setDebouncedQuery("");
    }
  }, [filterPreset]);

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedQuery(query.trim()), 250);
    return () => window.clearTimeout(id);
  }, [query]);

  const fetchAudit = useCallback(async () => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const seq = ++requestSeqRef.current;

    setLoading(true);
    try {
      const res = await api.getAudit(
        {
          tail,
          mode: modeFilter,
          allowed: allowedFilter,
          workspace_id: workspaceFilter !== "all" ? workspaceFilter : undefined,
          tool: toolFilter,
          q: debouncedQuery || undefined,
        },
        controller.signal,
      );
      if (seq === requestSeqRef.current) {
        setRecords(res.records);
        setSummary(res.summary);
        setTotalMatching(res.total_matching);
      }
    } catch (err) {
      if (
        (err as Error).name !== "AbortError" &&
        seq === requestSeqRef.current
      ) {
        onNotify(err instanceof Error ? err.message : String(err), true);
      }
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  }, [tail, modeFilter, allowedFilter, workspaceFilter, toolFilter, debouncedQuery, onNotify]);

  useEffect(() => {
    fetchAudit();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [fetchAudit, snapshot.audit_summary.total_records]);

  useEffect(() => {
    const el = tableWrapperRef.current;
    if (!el) return;
    updateScrollIndicators();
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(updateScrollIndicators);
      ro.observe(el);
      return () => ro.disconnect();
    }
  }, [records, expandedKey, updateScrollIndicators]);

  const tools = Object.keys(snapshot.audit_summary.tool_counts);
  const workspaceIds = useMemo(() => {
    const ids = new Set<string>();
    for (const ws of snapshot.workspaces) {
      if (ws.workspace_id) ids.add(ws.workspace_id);
    }
    for (const key of Object.keys(snapshot.audit_summary.workspace_command_counts ?? {})) {
      if (key) ids.add(key);
    }
    for (const stat of snapshot.audit_summary.workspace_command_stats ?? []) {
      if (stat.workspace_id) ids.add(stat.workspace_id);
    }
    return Array.from(ids).sort((a, b) => a.localeCompare(b));
  }, [
    snapshot.workspaces,
    snapshot.audit_summary.workspace_command_counts,
    snapshot.audit_summary.workspace_command_stats,
  ]);

  const hasActiveFilters =
    query.trim() !== "" ||
    modeFilter !== "all" ||
    allowedFilter !== "all" ||
    toolFilter !== "all" ||
    workspaceFilter !== "all";

  function resetFilters() {
    setQuery("");
    setDebouncedQuery("");
    setModeFilter("all");
    setAllowedFilter("all");
    setToolFilter("all");
    setWorkspaceFilter("all");
  }

  function copyText(label: string, text: string) {
    navigator.clipboard
      .writeText(text)
      .then(() => onNotify(`Copied ${label} to clipboard.`))
      .catch(() => onNotify(`Could not copy ${label}.`, true));
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Audit Log</h1>
        <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
          Inspect allowed, blocked, and timed-out MCP tool invocations.
        </p>
      </div>

      {/* Telemetry Strip */}
      <section
        className="card grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[var(--border)]"
        style={{ borderColor: "var(--border)" }}
        aria-label="Audit Telemetry"
      >
        <div className="p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Matching Calls
          </div>
          <div className="text-lg font-semibold mt-0.5 tabular-nums">
            {totalMatching}
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-xs flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
            Allowed
          </div>
          <div className="text-lg font-semibold mt-0.5 tabular-nums">
            {summary.allowed}
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-xs flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
            <span
              className={`w-1.5 h-1.5 rounded-full ${summary.blocked > 0 ? "bg-red-500" : "bg-zinc-500"}`}
              aria-hidden="true"
            />
            Blocked
          </div>
          <div
            className={`text-lg font-semibold mt-0.5 tabular-nums ${
              summary.blocked > 0 ? "text-danger" : ""
            }`}
          >
            {summary.blocked}
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-xs flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                summary.nonzero_exits + summary.timed_out > 0 ? "bg-amber-500" : "bg-zinc-500"
              }`}
              aria-hidden="true"
            />
            Non-0 / Timeout
          </div>
          <div className="text-lg font-semibold mt-0.5 tabular-nums">
            {summary.nonzero_exits} / {summary.timed_out}
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Latency p50
          </div>
          <div className="text-lg font-semibold mt-0.5 mono tabular-nums">
            {summary.p50_duration_ms !== null
              ? `${summary.p50_duration_ms}ms`
              : "—"}
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Latency p95
          </div>
          <div className="text-lg font-semibold mt-0.5 mono tabular-nums">
            {summary.p95_duration_ms !== null
              ? `${summary.p95_duration_ms}ms`
              : "—"}
          </div>
        </div>
      </section>

      {/* Primary Filter Bar */}
      <search>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            fetchAudit();
          }}
          className="card p-4 flex flex-wrap items-end gap-3"
        >
          <div className="flex-1 min-w-52">
            <label
              htmlFor="audit-search"
              className="text-xs font-medium block mb-1"
            >
              Search command, output, or path
            </label>
            <div className="relative">
              <Search
                className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                style={{ color: "var(--muted)" }}
                aria-hidden="true"
              />
              <input
                id="audit-search"
                type="search"
                placeholder="git status, Blocked, /workspace..."
                className="input-ctrl pl-9 text-sm"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="audit-mode"
              className="text-xs font-medium block mb-1"
            >
              Mode
            </label>
            <select
              id="audit-mode"
              className="input-ctrl w-auto min-w-36 text-sm"
              value={modeFilter}
              onChange={(e) => setModeFilter(e.target.value)}
            >
              <option value="all">All modes</option>
              <option value="allowlist">allowlist</option>
              <option value="sandbox">sandbox</option>
              <option value="unrestricted">unrestricted</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="audit-allowed"
              className="text-xs font-medium block mb-1"
            >
              Decision
            </label>
            <select
              id="audit-allowed"
              className="input-ctrl w-auto min-w-28 text-sm"
              value={allowedFilter}
              onChange={(e) => setAllowedFilter(e.target.value)}
            >
              <option value="all">All</option>
              <option value="true">Allowed</option>
              <option value="false">Blocked</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="audit-tool"
              className="text-xs font-medium block mb-1"
            >
              Tool
            </label>
            <select
              id="audit-tool"
              className="input-ctrl w-auto min-w-32 text-sm"
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
            >
              <option value="all">All tools</option>
              {tools.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>

          {workspaceIds.length > 0 && (
            <div>
              <label
                htmlFor="audit-workspace"
                className="text-xs font-medium block mb-1"
              >
                Workspace
              </label>
              <select
                id="audit-workspace"
                className="input-ctrl w-auto min-w-36 max-w-52 mono text-sm"
                value={workspaceFilter}
                onChange={(e) => setWorkspaceFilter(e.target.value)}
              >
                <option value="all">All workspaces</option>
                {workspaceIds.map((wsId) => (
                  <option key={wsId} value={wsId}>
                    {wsId}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="flex items-center gap-2">
            <button type="submit" className="btn-secondary text-sm">
              Filter
            </button>
            {hasActiveFilters && (
              <button
                type="button"
                className="btn-secondary text-sm"
                onClick={resetFilters}
              >
                Reset
              </button>
            )}
          </div>
        </form>
      </search>

      {/* Table Utility Row */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <span className="tabular-nums" style={{ color: "var(--muted)" }}>
          Showing {records.length} of {totalMatching} matching records
          {loading ? " · Updating..." : ""}
        </span>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5">
            <label htmlFor="audit-tail" style={{ color: "var(--muted)" }}>
              Limit
            </label>
            <select
              id="audit-tail"
              className="input-ctrl w-auto min-h-8 h-8 py-0 px-2 text-xs tabular-nums"
              value={tail}
              onChange={(e) => setTail(Number(e.target.value))}
            >
              <option value={50}>50</option>
              <option value={100}>100</option>
              <option value={250}>250</option>
              <option value={500}>500</option>
            </select>
          </div>
          <div className="flex items-center gap-1.5">
            <label htmlFor="audit-timezone" style={{ color: "var(--muted)" }}>
              Timezone
            </label>
            <select
              id="audit-timezone"
              className="input-ctrl w-auto max-w-48 min-h-8 h-8 py-0 px-2 text-xs"
              value={timezonePref}
              onChange={(e) => handleTimezoneChange(e.target.value)}
            >
              <option value="local">Local ({localTimeZone})</option>
              <option value="UTC">UTC</option>
              {!hasSelectedOption && (
                <option value={timezonePref}>{timezonePref}</option>
              )}
              {timezoneGroups.map((group) => (
                <optgroup key={group.region} label={group.region}>
                  {group.zones.map((tz) => (
                    <option key={tz} value={tz}>
                      {tz}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Audit Table */}
      <div className="relative">
        {scrollIndicators.canLeft && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-y-px left-px w-6 rounded-l-xl z-10"
            style={{
              background: "linear-gradient(to right, var(--surface), transparent)",
            }}
          />
        )}
        {scrollIndicators.canRight && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-y-px right-px w-6 rounded-r-xl z-10"
            style={{
              background: "linear-gradient(to left, var(--surface), transparent)",
            }}
          />
        )}
        <div
          ref={tableWrapperRef}
          tabIndex={scrollIndicators.overflows ? 0 : undefined}
          onScroll={updateScrollIndicators}
          role="region"
          aria-labelledby={captionId}
          className="table-wrapper scroller"
        >
          <table className="audit-table audit-log-table">
            <caption id={captionId} className="sr-only">
              Audit Records
            </caption>
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Tool / Workspace</th>
                <th scope="col" className="col-mode">
                  Mode
                </th>
                <th scope="col">Command</th>
                <th scope="col">Status</th>
                <th scope="col">Duration</th>
              </tr>
            </thead>
            <tbody>
              {records.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="text-center py-8"
                    style={{ color: "var(--muted)" }}
                  >
                    No matching audit records found.
                  </td>
                </tr>
              ) : (
                records.map((rec, idx) => {
                  const rowKey = `${rec.timestamp}|${rec.workspace_id ?? ""}|${rec.session_id}|${rec.command}`;
                  const isExpanded = expandedKey === rowKey;
                  const formattedTime = formatAuditTimestamp(
                    rec.timestamp,
                    activeTimeZone,
                  );
                  const compactTime = extractCompactTime(formattedTime.dateTime);
                  const status = getAuditStatus(rec);
                  return (
                    <Fragment key={`${rowKey}-${idx}`}>
                      <tr
                        className="audit-row cursor-pointer"
                        onClick={() => setExpandedKey(isExpanded ? null : rowKey)}
                      >
                        <td
                          data-label="Time"
                          className="mono text-xs whitespace-nowrap"
                        >
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-label={`${isExpanded ? "Collapse" : "Expand"} ${formattedTime.full} for ${rec.command}`}
                            title={`${formattedTime.full}\nRecorded: ${rec.timestamp || "—"}`}
                            className="inline-flex items-center gap-1 text-left cursor-pointer whitespace-nowrap"
                            onClick={(e) => {
                              e.stopPropagation();
                              setExpandedKey(isExpanded ? null : rowKey);
                            }}
                          >
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            )}
                            <span className="tabular-nums">{compactTime}</span>
                          </button>
                        </td>
                        <td
                          data-label="Tool / Workspace"
                          className="mono text-xs whitespace-nowrap"
                        >
                          <div>{rec.tool || "exec_command"}</div>
                          <div style={{ color: "var(--muted)" }}>
                            <span>{rec.workspace_id || "—"}</span>
                            <span className="audit-inline-mode"> · {rec.mode}</span>
                          </div>
                        </td>
                        <td
                          data-label="Mode"
                          className="col-mode mono text-xs whitespace-nowrap"
                        >
                          {rec.mode}
                        </td>
                        <td data-label="Command" className="mono text-xs">
                          <div
                            className="audit-cmd-text max-w-md truncate"
                            title={rec.command}
                          >
                            {rec.command}
                          </div>
                        </td>
                        <td
                          data-label="Status"
                          className="text-xs whitespace-nowrap"
                        >
                          <span className={`${STATUS_TONE_CLASS[status.tone]} font-semibold`}>
                            {status.label}
                          </span>
                        </td>
                        <td
                          data-label="Duration"
                          className="mono text-xs tabular-nums whitespace-nowrap"
                        >
                          {rec.duration_ms !== null
                            ? `${rec.duration_ms}ms`
                            : "—"}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr>
                          <td
                            colSpan={6}
                            className="p-4"
                            style={{ backgroundColor: "var(--surface-2)" }}
                          >
                            <div className="space-y-3 text-xs">
                              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-1.5">
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                                    Time
                                  </dt>
                                  <dd className="mono truncate" title={rec.timestamp || undefined}>
                                    {formattedTime.full}
                                  </dd>
                                </div>
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                                    CWD
                                  </dt>
                                  <dd className="mono break-all min-w-0">{rec.cwd || "—"}</dd>
                                </div>
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                                    Workspace
                                  </dt>
                                  <dd className="mono truncate">
                                    {rec.workspace_id || "—"} ({rec.mode})
                                  </dd>
                                </div>
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                                    Session
                                  </dt>
                                  <dd className="mono truncate">{rec.session_id || "—"}</dd>
                                </div>
                                {rec.user && (
                                  <div className="flex items-baseline gap-2 min-w-0">
                                    <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                                      User
                                    </dt>
                                    <dd className="mono truncate">{rec.user}</dd>
                                  </div>
                                )}
                                {rec.spillover_id && (
                                  <div className="flex items-baseline gap-2 min-w-0">
                                    <dt className="shrink-0" style={{ color: "var(--muted)" }}>
                                      Spillover
                                    </dt>
                                    <dd className="mono truncate">{rec.spillover_id}</dd>
                                  </div>
                                )}
                              </dl>

                              <div className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-medium" style={{ color: "var(--muted)" }}>
                                    Command
                                  </span>
                                  <button
                                    type="button"
                                    className="btn-secondary min-h-7 h-7 px-2 py-0 text-xs"
                                    onClick={() => copyText("command", rec.command)}
                                  >
                                    <Copy className="w-3 h-3" aria-hidden="true" />
                                    Copy Command
                                  </button>
                                </div>
                                <pre
                                  className="p-2.5 rounded border mono whitespace-pre-wrap break-all"
                                  style={{
                                    backgroundColor: "var(--bg)",
                                    borderColor: "var(--border)",
                                  }}
                                >
                                  {rec.command}
                                </pre>
                              </div>

                              {rec.error && (
                                <div className="p-2.5 rounded border bg-danger-surface text-danger mono">
                                  Error: {rec.error}
                                </div>
                              )}

                              <div className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-medium" style={{ color: "var(--muted)" }}>
                                    Output
                                  </span>
                                  {rec.output && (
                                    <button
                                      type="button"
                                      className="btn-secondary min-h-7 h-7 px-2 py-0 text-xs"
                                      onClick={() => copyText("output", rec.output)}
                                    >
                                      <Copy className="w-3 h-3" aria-hidden="true" />
                                      Copy Output
                                    </button>
                                  )}
                                </div>
                                <pre
                                  className="p-3 rounded border mono overflow-auto max-h-64 whitespace-pre-wrap break-words"
                                  style={{
                                    backgroundColor: "var(--bg)",
                                    borderColor: "var(--border)",
                                  }}
                                >
                                  {rec.output || "[No stdout/stderr recorded]"}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
