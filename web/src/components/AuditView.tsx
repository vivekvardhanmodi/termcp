import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { ChevronDown, ChevronRight, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { AuditRecord, AuditSummary, OverviewSnapshot } from "../types";
import {
  AUDIT_TIMEZONE_STORAGE_KEY,
  formatAuditTimestamp,
  getLocalTimeZone,
  getTimeZoneGroups,
  isValidTimeZone,
  loadSavedTimeZonePref,
} from "../utils/timezone";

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
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [tail, setTail] = useState(100);
  const [timezonePref, setTimezonePref] = useState<string>(() =>
    loadSavedTimeZonePref(),
  );
  const [loading, setLoading] = useState(false);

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

  useEffect(() => {
    if (filterPreset) {
      setAllowedFilter(filterPreset.allowed);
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
  }, [tail, modeFilter, allowedFilter, toolFilter, debouncedQuery, onNotify]);

  useEffect(() => {
    fetchAudit();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [fetchAudit, snapshot.audit_summary.total_records]);

  const tools = Object.keys(snapshot.audit_summary.tool_counts);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Audit Log</h1>
        <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
          Inspect allowed, blocked, and timed-out MCP tool invocations.
        </p>
      </div>

      {/* Telemetry Cards */}
      <section
        className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3"
        aria-label="Audit Telemetry"
      >
        <div className="card p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Matching Calls
          </div>
          <div className="text-xl font-bold mt-0.5">{totalMatching}</div>
        </div>
        <div className="card p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Allowed
          </div>
          <div className="text-xl font-bold mt-0.5 tabular-nums text-success">
            {summary.allowed}
          </div>
        </div>
        <div className="card p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Blocked
          </div>
          <div className="text-xl font-bold mt-0.5 tabular-nums text-danger">
            {summary.blocked}
          </div>
        </div>
        <div className="card p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Errors / Non-0
          </div>
          <div className="text-xl font-bold mt-0.5 tabular-nums text-warning">
            {summary.errors} / {summary.nonzero_exits}
          </div>
        </div>
        <div className="card p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Latency p50
          </div>
          <div className="text-xl font-bold mt-0.5 mono">
            {summary.p50_duration_ms !== null
              ? `${summary.p50_duration_ms}ms`
              : "—"}
          </div>
        </div>
        <div className="card p-3.5">
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Latency p95
          </div>
          <div className="text-xl font-bold mt-0.5 mono">
            {summary.p95_duration_ms !== null
              ? `${summary.p95_duration_ms}ms`
              : "—"}
          </div>
        </div>
      </section>

      {/* Filter Bar */}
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
                className="w-4 h-4 absolute left-3 top-3"
                style={{ color: "var(--muted)" }}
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
              className="input-ctrl text-sm"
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
              className="input-ctrl text-sm"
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
              className="input-ctrl text-sm"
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

          <div>
            <label
              htmlFor="audit-tail"
              className="text-xs font-medium block mb-1"
            >
              Limit
            </label>
            <select
              id="audit-tail"
              className="input-ctrl text-sm"
              value={tail}
              onChange={(e) => setTail(Number(e.target.value))}
            >
              <option value={50}>50</option>
              <option value={100}>100</option>
              <option value={250}>250</option>
              <option value={500}>500</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="audit-timezone"
              className="text-xs font-medium block mb-1"
            >
              Timezone
            </label>
            <select
              id="audit-timezone"
              className="input-ctrl text-sm max-w-56"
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

          <button
            type="submit"
            className="btn-secondary inline-flex items-center gap-1.5 text-sm"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            Filter
          </button>
        </form>
      </search>

      {/* Audit Table */}
      <div
        tabIndex={0}
        role="region"
        aria-labelledby={captionId}
        className="table-wrapper scroller"
      >
        <table className="audit-table">
          <caption id={captionId} className="sr-only">
            Audit Records
          </caption>
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Tool / Workspace</th>
              <th scope="col">Mode</th>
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
                return (
                  <Fragment key={`${rowKey}-${idx}`}>
                    <tr
                      className="cursor-pointer"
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
                          className="inline-flex flex-wrap items-center gap-1 text-left cursor-pointer"
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedKey(isExpanded ? null : rowKey);
                          }}
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>{formattedTime.dateTime}</span>
                          {formattedTime.zoneName && (
                            <span style={{ color: "var(--muted)" }}>
                              {formattedTime.zoneName}
                            </span>
                          )}
                        </button>
                      </td>
                      <td
                        data-label="Tool / Workspace"
                        className="mono text-xs whitespace-nowrap"
                      >
                        <div>{rec.tool || "exec_command"}</div>
                        <div style={{ color: "var(--muted)" }}>
                          {rec.workspace_id || "—"}
                        </div>
                      </td>
                      <td
                        data-label="Mode"
                        className="mono text-xs whitespace-nowrap"
                      >
                        {rec.mode}
                      </td>
                      <td data-label="Command" className="mono text-xs">
                        <div className="max-w-md truncate" title={rec.command}>
                          {rec.command}
                        </div>
                      </td>
                      <td
                        data-label="Status"
                        className="text-xs whitespace-nowrap"
                      >
                        {rec.allowed ? (
                          <span className="text-success font-semibold">
                            OK
                            {rec.exit_code !== null
                              ? ` (${rec.exit_code})`
                              : ""}
                          </span>
                        ) : (
                          <span className="text-danger font-semibold">
                            BLOCKED
                          </span>
                        )}
                        {rec.timed_out && (
                          <span className="text-warning"> · timeout</span>
                        )}
                        {rec.running && (
                          <span className="text-info"> · yielded</span>
                        )}
                      </td>
                      <td
                        data-label="Duration"
                        className="mono text-xs whitespace-nowrap"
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
                          <div className="space-y-2 text-xs">
                            <div
                              className="flex flex-wrap gap-4 mono"
                              style={{ color: "var(--muted)" }}
                            >
                              <span>time: {formattedTime.full}</span>
                              <span>recorded: {rec.timestamp || "—"}</span>
                              <span>cwd: {rec.cwd || "—"}</span>
                              <span>session: {rec.session_id || "—"}</span>
                              {rec.user && <span>user: {rec.user}</span>}
                              {rec.spillover_id && (
                                <span>spillover: {rec.spillover_id}</span>
                              )}
                            </div>
                            {rec.error && (
                              <div className="p-2 rounded border bg-danger-surface text-danger mono">
                                Error: {rec.error}
                              </div>
                            )}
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
  );
}
