import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  ChevronDown,
  ChevronRight,
  Download,
  Filter,
  Pause,
  Play,
  Search,
  WrapText,
  X,
} from "lucide-react";
import { api } from "../api";
import type { AuditRecord, AuditSummary, OverviewSnapshot } from "../types";
import { extractCompactTime, getAuditStatus } from "../utils/audit";
import {
  auditRecordsToCsv,
  auditRecordsToJsonl,
  triggerFileDownload,
} from "../utils/export";
import { formatBytes } from "../utils/policy";
import {
  AUDIT_TIMEZONE_STORAGE_KEY,
  formatAuditTimestamp,
  getLocalTimeZone,
  getTimeZoneGroups,
  isValidTimeZone,
  loadSavedTimeZonePref,
} from "../utils/timezone";
import { CopyButton, ModeBadge, SegmentedControl, StatusDot } from "./ui";

const STATUS_BADGE_CLASS = {
  danger: "badge-danger",
  warning: "badge-warning",
  info: "badge-info",
  success: "badge-success",
} as const;

interface AuditViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  filterPreset?: {
    allowed?: "all" | "true" | "false";
    workspaceId?: string;
    seq: number;
  } | null;
}

export function AuditView({ snapshot, onNotify, filterPreset }: AuditViewProps) {
  const captionId = useId();
  const [modeFilter, setModeFilter] = useState("all");
  const [allowedFilter, setAllowedFilter] = useState<"all" | "true" | "false">(
    () => filterPreset?.allowed ?? "all",
  );
  const [toolFilter, setToolFilter] = useState("all");
  const [workspaceFilter, setWorkspaceFilter] = useState(
    () => filterPreset?.workspaceId ?? "all",
  );
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [tail, setTail] = useState(100);
  const [paused, setPaused] = useState(false);
  const [wrapOutput, setWrapOutput] = useState(true);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);
  const [timezonePref, setTimezonePref] = useState<string>(() => loadSavedTimeZonePref());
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
  const [totalMatching, setTotalMatching] = useState(snapshot.audit_summary.total_records);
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
    if (!filterPreset) return;
    if (filterPreset.allowed !== undefined) setAllowedFilter(filterPreset.allowed);
    else setAllowedFilter("all");
    if (filterPreset.workspaceId !== undefined) setWorkspaceFilter(filterPreset.workspaceId);
    else setWorkspaceFilter("all");
    setModeFilter("all");
    setToolFilter("all");
    setQuery("");
    setDebouncedQuery("");
    setExpandedKey(null);
    setSelectedIdx(null);
  }, [filterPreset]);

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedQuery(query.trim()), 220);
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
      if ((err as Error).name !== "AbortError" && seq === requestSeqRef.current) {
        onNotify(err instanceof Error ? err.message : String(err), true);
      }
    } finally {
      if (seq === requestSeqRef.current) setLoading(false);
    }
  }, [tail, modeFilter, allowedFilter, workspaceFilter, toolFilter, debouncedQuery, onNotify]);

  useEffect(() => {
    if (paused) return;
    fetchAudit();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [fetchAudit, snapshot.audit_summary.total_records, paused]);

  // Refetch immediately when filter controls change even while paused.
  useEffect(() => {
    if (!paused) return;
    fetchAudit();
  }, [fetchAudit]); // eslint-disable-line react-hooks/exhaustive-deps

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

  const rowKeyAt = useCallback((rec: AuditRecord, idx: number) => {
    return `${idx}|${rec.timestamp}|${rec.workspace_id ?? ""}|${rec.session_id}|${rec.command}`;
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target;
      if (
        t instanceof HTMLElement &&
        (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)
      ) {
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey || records.length === 0) return;
      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIdx((prev) => (prev === null ? 0 : Math.min(records.length - 1, prev + 1)));
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIdx((prev) => (prev === null ? 0 : Math.max(0, prev - 1)));
      } else if (e.key === "Enter" && selectedIdx !== null && records[selectedIdx]) {
        const key = rowKeyAt(records[selectedIdx], selectedIdx);
        setExpandedKey((cur) => (cur === key ? null : key));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [records, selectedIdx, rowKeyAt]);

  const tools = Object.keys(snapshot.audit_summary.tool_counts);
  const workspaceIds = useMemo(() => {
    const ids = new Set<string>();
    for (const ws of snapshot.workspaces) if (ws.workspace_id) ids.add(ws.workspace_id);
    for (const key of Object.keys(snapshot.audit_summary.workspace_command_counts ?? {})) {
      if (key) ids.add(key);
    }
    for (const stat of snapshot.audit_summary.workspace_command_stats ?? []) {
      if (stat.workspace_id) ids.add(stat.workspace_id);
    }
    if (workspaceFilter !== "all") ids.add(workspaceFilter);
    return Array.from(ids).sort((a, b) => a.localeCompare(b));
  }, [
    snapshot.workspaces,
    snapshot.audit_summary.workspace_command_counts,
    snapshot.audit_summary.workspace_command_stats,
    workspaceFilter,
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
    setExpandedKey(null);
    setSelectedIdx(null);
  }

  function exportCsv() {
    if (records.length === 0) return;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    triggerFileDownload(
      `mcp-term-audit-${stamp}.csv`,
      auditRecordsToCsv(records),
      "text/csv;charset=utf-8",
    );
    onNotify(`Exported ${records.length} record${records.length === 1 ? "" : "s"} to CSV.`);
  }

  function exportJsonl() {
    if (records.length === 0) return;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    triggerFileDownload(
      `mcp-term-audit-${stamp}.jsonl`,
      auditRecordsToJsonl(records),
      "application/x-ndjson;charset=utf-8",
    );
    onNotify(`Exported ${records.length} record${records.length === 1 ? "" : "s"} to JSONL.`);
  }

  const totalBar = Math.max(1, summary.allowed + summary.blocked);
  const okClean = Math.max(0, summary.allowed - summary.nonzero_exits - summary.timed_out);
  const warnCount = summary.nonzero_exits + summary.timed_out;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Audit Log</h1>
          <p className="text-xs sm:text-sm mt-0.5" style={{ color: "var(--muted)" }}>
            Inspect allowed, blocked, non-zero, and timed-out MCP tool invocations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={`btn-secondary min-h-8 h-8 px-2.5 text-xs ${paused ? "text-warning font-semibold" : ""}`}
            aria-pressed={paused}
            onClick={() => setPaused((p) => !p)}
          >
            {paused ? <Play className="w-3.5 h-3.5" aria-hidden="true" /> : <Pause className="w-3.5 h-3.5" aria-hidden="true" />}
            {paused ? "Resume Live" : "Pause Live"}
          </button>
          <button
            type="button"
            disabled={records.length === 0}
            className="btn-secondary min-h-8 h-8 px-2.5 text-xs"
            onClick={exportCsv}
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            CSV
          </button>
          <button
            type="button"
            disabled={records.length === 0}
            className="btn-secondary min-h-8 h-8 px-2.5 text-xs"
            onClick={exportJsonl}
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            JSONL
          </button>
        </div>
      </div>

      {/* Telemetry Strip + labeled outcome bar */}
      <section className="card overflow-hidden" aria-label="Audit Telemetry">
        <div
          className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>Matching Calls</div>
            <div className="text-lg font-semibold mt-0.5 tabular-nums">{totalMatching}</div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-[11px] flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
              <StatusDot tone="success" size="xs" />
              Allowed
            </div>
            <div className="text-lg font-semibold mt-0.5 tabular-nums">{summary.allowed}</div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-[11px] flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
              <StatusDot tone={summary.blocked > 0 ? "danger" : "muted"} size="xs" />
              Blocked
            </div>
            <div className={`text-lg font-semibold mt-0.5 tabular-nums ${summary.blocked > 0 ? "text-danger" : ""}`}>
              {summary.blocked}
            </div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-[11px] flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
              <StatusDot tone={warnCount > 0 ? "warning" : "muted"} size="xs" />
              Non-0 / Timeout
            </div>
            <div className="text-lg font-semibold mt-0.5 tabular-nums">
              {summary.nonzero_exits} / {summary.timed_out}
            </div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>Latency p50</div>
            <div className="text-lg font-semibold mt-0.5 mono tabular-nums">
              {summary.p50_duration_ms !== null ? `${summary.p50_duration_ms}ms` : "—"}
            </div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>Latency p95</div>
            <div className="text-lg font-semibold mt-0.5 mono tabular-nums">
              {summary.p95_duration_ms !== null ? `${summary.p95_duration_ms}ms` : "—"}
            </div>
          </div>
        </div>
        {summary.total_records > 0 && (
          <div
            className="px-4 py-2 border-t flex flex-wrap items-center gap-3 text-[11px]"
            style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}
          >
            <span className="shrink-0 font-medium" style={{ color: "var(--muted)" }}>
              Outcome Mix
            </span>
            <div
              className="flex-1 min-w-28 h-1.5 rounded-full overflow-hidden flex gap-px"
              style={{ backgroundColor: "var(--surface-2)" }}
              role="img"
              aria-label={`Outcome distribution: ${okClean} clean, ${warnCount} non-zero or timed out, ${summary.blocked} blocked`}
            >
              {okClean > 0 && (
                <div style={{ width: `${(okClean / totalBar) * 100}%`, backgroundColor: "var(--success)" }} />
              )}
              {warnCount > 0 && (
                <div style={{ width: `${(warnCount / totalBar) * 100}%`, backgroundColor: "var(--warning)" }} />
              )}
              {summary.blocked > 0 && (
                <div style={{ width: `${(summary.blocked / totalBar) * 100}%`, backgroundColor: "var(--danger)" }} />
              )}
            </div>
            <span className="shrink-0 inline-flex items-center gap-3 mono tabular-nums" style={{ color: "var(--muted)" }}>
              <span>{Math.round((okClean / totalBar) * 100)}% ok</span>
              {warnCount > 0 && <span className="text-warning">{Math.round((warnCount / totalBar) * 100)}% warn</span>}
              {summary.blocked > 0 && <span className="text-danger">{Math.round((summary.blocked / totalBar) * 100)}% blk</span>}
            </span>
          </div>
        )}
      </section>

      {/* Primary Filter Bar */}
      <search>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            fetchAudit();
          }}
          className="card p-4 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <SegmentedControl<"all" | "true" | "false">
              ariaLabel="Filter by decision"
              value={allowedFilter}
              onChange={setAllowedFilter}
              options={[
                { value: "all", label: "All decisions" },
                { value: "true", label: "Allowed" },
                { value: "false", label: "Blocked" },
              ]}
            />
            {hasActiveFilters && (
              <button
                type="button"
                className="btn-ghost text-xs min-h-7 h-7 px-2.5"
                onClick={resetFilters}
              >
                Reset filters
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-end gap-2.5">
            <div className="flex-1 min-w-52">
              <label htmlFor="audit-search" className="text-[11px] font-medium block mb-1" style={{ color: "var(--muted)" }}>
                Search command, output, or path
              </label>
              <div className="relative">
                <Search
                  className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--muted)" }}
                  aria-hidden="true"
                />
                <input
                  id="audit-search"
                  type="search"
                  placeholder="git status, Blocked, /workspace..."
                  className="input-ctrl pl-8 pr-7 text-xs mono"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
                {query && (
                  <button
                    type="button"
                    aria-label="Clear search"
                    onClick={() => {
                      setQuery("");
                      setDebouncedQuery("");
                    }}
                    className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
                    style={{ color: "var(--muted)" }}
                  >
                    <X className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>

            <div>
              <label htmlFor="audit-mode" className="text-[11px] font-medium block mb-1" style={{ color: "var(--muted)" }}>
                Mode
              </label>
              <select
                id="audit-mode"
                className="input-ctrl w-auto min-w-32 text-xs mono"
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
              <label htmlFor="audit-tool" className="text-[11px] font-medium block mb-1" style={{ color: "var(--muted)" }}>
                Tool
              </label>
              <select
                id="audit-tool"
                className="input-ctrl w-auto min-w-32 text-xs mono"
                value={toolFilter}
                onChange={(e) => setToolFilter(e.target.value)}
              >
                <option value="all">All tools</option>
                {tools.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>

            {workspaceIds.length > 0 && (
              <div>
                <label htmlFor="audit-workspace" className="text-[11px] font-medium block mb-1" style={{ color: "var(--muted)" }}>
                  Workspace
                </label>
                <select
                  id="audit-workspace"
                  className="input-ctrl w-auto min-w-36 max-w-52 mono text-xs"
                  value={workspaceFilter}
                  onChange={(e) => setWorkspaceFilter(e.target.value)}
                >
                  <option value="all">All workspaces</option>
                  {workspaceIds.map((wsId) => (
                    <option key={wsId} value={wsId}>{wsId}</option>
                  ))}
                </select>
              </div>
            )}
          </div>
        </form>
      </search>

      {/* Utility Row */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <span className="tabular-nums" style={{ color: "var(--muted)" }}>
          Showing {records.length} of {totalMatching} matching records
          {paused ? " · Live updates paused" : loading ? " · Updating..." : ""}
        </span>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5">
            <label htmlFor="audit-tail" style={{ color: "var(--muted)" }}>Limit</label>
            <select
              id="audit-tail"
              className="input-ctrl w-auto min-h-7 h-7 py-0 px-2 text-xs tabular-nums"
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
            <label htmlFor="audit-timezone" style={{ color: "var(--muted)" }}>Timezone</label>
            <select
              id="audit-timezone"
              className="input-ctrl w-auto max-w-44 min-h-7 h-7 py-0 px-2 text-xs"
              value={timezonePref}
              onChange={(e) => handleTimezoneChange(e.target.value)}
            >
              <option value="local">Local ({localTimeZone})</option>
              <option value="UTC">UTC</option>
              {!hasSelectedOption && <option value={timezonePref}>{timezonePref}</option>}
              {timezoneGroups.map((group) => (
                <optgroup key={group.region} label={group.region}>
                  {group.zones.map((tz) => (
                    <option key={tz} value={tz}>{tz}</option>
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
            style={{ background: "linear-gradient(to right, var(--surface), transparent)" }}
          />
        )}
        {scrollIndicators.canRight && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-y-px right-px w-6 rounded-r-xl z-10"
            style={{ background: "linear-gradient(to left, var(--surface), transparent)" }}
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
            <caption id={captionId} className="sr-only">Audit Records</caption>
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Tool / Workspace</th>
                <th scope="col" className="col-mode">Mode</th>
                <th scope="col">Command</th>
                <th scope="col">Status</th>
                <th scope="col">Duration</th>
              </tr>
            </thead>
            <tbody>
              {records.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-10 text-xs" style={{ color: "var(--muted)" }}>
                    No matching audit records found.
                  </td>
                </tr>
              ) : (
                records.map((rec, idx) => {
                  const rowKey = rowKeyAt(rec, idx);
                  const isExpanded = expandedKey === rowKey;
                  const isSelected = selectedIdx === idx;
                  const formattedTime = formatAuditTimestamp(rec.timestamp, activeTimeZone);
                  const compactTime = extractCompactTime(formattedTime.dateTime);
                  const status = getAuditStatus(rec);
                  return (
                    <Fragment key={rowKey}>
                      <tr
                        className="audit-row cursor-pointer"
                        data-expanded={isExpanded || undefined}
                        data-selected={isSelected || undefined}
                        onClick={() => {
                          setSelectedIdx(idx);
                          setExpandedKey(isExpanded ? null : rowKey);
                        }}
                      >
                        <td data-label="Time" className="mono text-xs whitespace-nowrap">
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-label={`${isExpanded ? "Collapse" : "Expand"} ${formattedTime.full} for ${rec.command}`}
                            title={`${formattedTime.full}\nRecorded: ${rec.timestamp || "—"}`}
                            className="inline-flex items-center gap-1.5 text-left cursor-pointer whitespace-nowrap"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedIdx(idx);
                              setExpandedKey(isExpanded ? null : rowKey);
                            }}
                          >
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
                            )}
                            <span className="tabular-nums">{compactTime}</span>
                          </button>
                        </td>
                        <td data-label="Tool / Workspace" className="mono text-xs whitespace-nowrap">
                          <div className="font-medium">{rec.tool || "exec_command"}</div>
                          <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                            <span>{rec.workspace_id || "—"}</span>
                            <span className="audit-inline-mode"> · {rec.mode}</span>
                          </div>
                        </td>
                        <td data-label="Mode" className="col-mode whitespace-nowrap">
                          <ModeBadge mode={rec.mode} compact />
                        </td>
                        <td data-label="Command" className="mono text-xs">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="audit-cmd-text max-w-md truncate" title={rec.command}>
                              {rec.command}
                            </span>
                            {rec.truncated && (
                              <span className="badge-neutral text-[10px] py-0 px-1.5 shrink-0">trunc</span>
                            )}
                          </div>
                        </td>
                        <td data-label="Status" className="whitespace-nowrap">
                          <span className={`${STATUS_BADGE_CLASS[status.tone]} mono`}>
                            {status.label}
                          </span>
                        </td>
                        <td
                          data-label="Duration"
                          className="mono text-xs tabular-nums whitespace-nowrap"
                          style={{ color: "var(--muted)" }}
                        >
                          {rec.duration_ms !== null ? `${rec.duration_ms}ms` : "—"}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr>
                          <td
                            colSpan={6}
                            className="p-4 border-b"
                            style={{ backgroundColor: "var(--bg)", borderColor: "var(--border)" }}
                          >
                            <div className="space-y-3 text-xs">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {rec.timed_out && <span className="badge-warning">Timed out</span>}
                                  {rec.session_reset && <span className="badge-info">Session reset</span>}
                                  {rec.truncated && (
                                    <span className="badge-neutral">
                                      Truncated{rec.total_bytes ? ` (${formatBytes(rec.total_bytes)} total)` : ""}
                                    </span>
                                  )}
                                  {rec.spillover_id && (
                                    <span className="chip mono text-[11px]">spillover={rec.spillover_id}</span>
                                  )}
                                </div>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {rec.workspace_id && (
                                    <button
                                      type="button"
                                      className="btn-secondary min-h-6 h-6 px-2 py-0 text-[11px]"
                                      onClick={() => setWorkspaceFilter(rec.workspace_id!)}
                                    >
                                      <Filter className="w-3 h-3" aria-hidden="true" />
                                      This workspace
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className="btn-secondary min-h-6 h-6 px-2 py-0 text-[11px]"
                                    onClick={() => setToolFilter(rec.tool || "exec_command")}
                                  >
                                    <Filter className="w-3 h-3" aria-hidden="true" />
                                    This tool
                                  </button>
                                </div>
                              </div>

                              <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-1.5 p-3 rounded-lg border" style={{ borderColor: "var(--border)", backgroundColor: "var(--surface)" }}>
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>Time</dt>
                                  <dd className="mono truncate" title={rec.timestamp || undefined}>{formattedTime.full}</dd>
                                </div>
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>Workspace</dt>
                                  <dd className="mono truncate">{rec.workspace_id || "—"}</dd>
                                </div>
                                <div className="flex items-baseline gap-2 min-w-0">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>Session</dt>
                                  <dd className="mono truncate">{rec.session_id || "—"}</dd>
                                </div>
                                <div className="flex items-baseline gap-2 min-w-0 sm:col-span-2">
                                  <dt className="shrink-0" style={{ color: "var(--muted)" }}>CWD</dt>
                                  <dd className="mono break-all min-w-0">{rec.cwd || "—"}</dd>
                                </div>
                                {rec.user && (
                                  <div className="flex items-baseline gap-2 min-w-0">
                                    <dt className="shrink-0" style={{ color: "var(--muted)" }}>User</dt>
                                    <dd className="mono truncate">{rec.user}</dd>
                                  </div>
                                )}
                              </dl>

                              <div className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="section-eyebrow">Command</span>
                                  <CopyButton value={rec.command} label="command" text="Copy" onNotify={onNotify} />
                                </div>
                                <pre
                                  className="p-3 rounded-lg border mono whitespace-pre-wrap break-all"
                                  style={{ backgroundColor: "var(--code-bg)", borderColor: "var(--border)" }}
                                >
                                  <span className="select-none mr-1.5" style={{ color: "var(--subtle)" }}>$</span>
                                  {rec.command}
                                </pre>
                              </div>

                              {rec.error && (
                                <div className="p-3 rounded-lg border bg-danger-surface text-danger mono">
                                  Error: {rec.error}
                                </div>
                              )}

                              <div className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="section-eyebrow">
                                    Output
                                    {rec.total_bytes ? ` · ${formatBytes(rec.total_bytes)}` : ""}
                                  </span>
                                  <div className="flex items-center gap-1.5">
                                    <button
                                      type="button"
                                      aria-pressed={wrapOutput}
                                      className={`min-h-6 h-6 px-2 py-0 text-[11px] ${
                                        wrapOutput ? "btn-secondary" : "btn-ghost"
                                      }`}
                                      onClick={() => setWrapOutput((w) => !w)}
                                    >
                                      <WrapText className="w-3 h-3" aria-hidden="true" />
                                      Wrap lines
                                    </button>
                                    {rec.output && (
                                      <CopyButton value={rec.output} label="output" text="Copy" onNotify={onNotify} />
                                    )}
                                  </div>
                                </div>
                                <pre
                                  className={`p-3 rounded-lg border mono overflow-auto scroller max-h-72 ${
                                    wrapOutput ? "whitespace-pre-wrap break-words" : "whitespace-pre"
                                  }`}
                                  style={{ backgroundColor: "var(--code-bg)", borderColor: "var(--border)" }}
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
