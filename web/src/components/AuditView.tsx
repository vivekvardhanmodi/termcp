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
import {
  computeAuditSummary,
  extractCompactTime,
  filterAuditRecords,
  getAuditStatus,
} from "../utils/audit";
import { formatAuditAsMarkdown, isUnifiedDiff } from "../utils/diff";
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
import { DiffViewer } from "./DiffViewer";
import { CopyButton, ModeBadge, SegmentedControl, StatusDot } from "./ui";

const STATUS_BADGE_CLASS = {
  danger: "badge-danger",
  warning: "badge-warning",
  info: "badge-info",
  success: "badge-success",
} as const;

type AnomalyFilter = "all" | "nonzero" | "timeout" | "truncated" | "diff";

interface AuditViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  filterPreset?: {
    allowed?: "all" | "true" | "false";
    workspaceId?: string;
    tool?: string;
    query?: string;
    seq: number;
  } | null;
}

export function AuditView({ snapshot, onNotify, filterPreset }: AuditViewProps) {
  const captionId = useId();
  const [modeFilter, setModeFilter] = useState("all");
  const [allowedFilter, setAllowedFilter] = useState<"all" | "true" | "false">(
    () => filterPreset?.allowed ?? "all",
  );
  const [toolFilter, setToolFilter] = useState(() => filterPreset?.tool ?? "all");
  const [workspaceFilter, setWorkspaceFilter] = useState(
    () => filterPreset?.workspaceId ?? "all",
  );
  const [anomalyFilter, setAnomalyFilter] = useState<AnomalyFilter>("all");
  const [query, setQuery] = useState(() => filterPreset?.query ?? "");
  const [debouncedQuery, setDebouncedQuery] = useState(() => (filterPreset?.query ?? "").trim());
  const [tail, setTail] = useState(100);
  const [paused, setPaused] = useState(false);
  const [wrapOutput, setWrapOutput] = useState(true);
  const [rawDiffKeys, setRawDiffKeys] = useState<Record<string, boolean>>({});
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);
  const [timezonePref, setTimezonePref] = useState<string>(() => loadSavedTimeZonePref());
  const [loading, setLoading] = useState(false);
  const [fallbackError, setFallbackError] = useState<string | null>(null);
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
    setAllowedFilter(filterPreset.allowed ?? "all");
    setWorkspaceFilter(filterPreset.workspaceId ?? "all");
    setModeFilter("all");
    setToolFilter(filterPreset.tool ?? "all");
    setAnomalyFilter("all");
    const nextQ = filterPreset.query ?? "";
    setQuery(nextQ);
    setDebouncedQuery(nextQ.trim());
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
        setFallbackError(null);
      }
    } catch (err) {
      if ((err as Error).name !== "AbortError" && seq === requestSeqRef.current) {
        const filtered = filterAuditRecords(snapshot.recent_audit, {
          mode: modeFilter,
          allowed: allowedFilter,
          workspace_id: workspaceFilter,
          tool: toolFilter,
          q: debouncedQuery,
        });
        setRecords(filtered);
        setSummary(computeAuditSummary(filtered));
        setTotalMatching(filtered.length);
        setFallbackError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (seq === requestSeqRef.current) setLoading(false);
    }
  }, [
    tail,
    modeFilter,
    allowedFilter,
    workspaceFilter,
    toolFilter,
    debouncedQuery,
    snapshot.recent_audit,
  ]);

  useEffect(() => {
    if (paused) return;
    fetchAudit();
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [fetchAudit, snapshot.audit_summary.total_records, paused]);

  useEffect(() => {
    if (!paused) return;
    fetchAudit();
  }, [fetchAudit]); // eslint-disable-line react-hooks/exhaustive-deps

  const anomalyCounts = useMemo(() => {
    let nonzero = 0;
    let timeout = 0;
    let truncated = 0;
    let diff = 0;
    for (const rec of records) {
      if (rec.allowed && rec.exit_code !== null && rec.exit_code !== 0 && !rec.timed_out) nonzero += 1;
      if (rec.timed_out) timeout += 1;
      if (rec.truncated) truncated += 1;
      if (isUnifiedDiff(rec.output)) diff += 1;
    }
    return { nonzero, timeout, truncated, diff };
  }, [records]);

  const visibleRecords = useMemo(() => {
    if (anomalyFilter === "all") return records;
    return records.filter((rec) => {
      if (anomalyFilter === "nonzero") {
        return rec.allowed && rec.exit_code !== null && rec.exit_code !== 0 && !rec.timed_out;
      }
      if (anomalyFilter === "timeout") return Boolean(rec.timed_out);
      if (anomalyFilter === "truncated") return Boolean(rec.truncated);
      if (anomalyFilter === "diff") return isUnifiedDiff(rec.output);
      return true;
    });
  }, [records, anomalyFilter]);

  useEffect(() => {
    const el = tableWrapperRef.current;
    if (!el) return;
    updateScrollIndicators();
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(updateScrollIndicators);
      ro.observe(el);
      return () => ro.disconnect();
    }
  }, [visibleRecords, expandedKey, updateScrollIndicators]);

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
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "/") {
        e.preventDefault();
        e.stopPropagation();
        window.requestAnimationFrame(() => {
          document.getElementById("audit-search")?.focus();
        });
        return;
      }
      if (e.key === "Escape" && expandedKey !== null) {
        e.preventDefault();
        setExpandedKey(null);
        return;
      }
      if (visibleRecords.length === 0) return;
      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIdx((prev) => (prev === null ? 0 : Math.min(visibleRecords.length - 1, prev + 1)));
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIdx((prev) => (prev === null ? 0 : Math.max(0, prev - 1)));
      } else if (e.key === "Enter" && selectedIdx !== null && visibleRecords[selectedIdx]) {
        const key = rowKeyAt(visibleRecords[selectedIdx], selectedIdx);
        setExpandedKey((cur) => (cur === key ? null : key));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [visibleRecords, selectedIdx, expandedKey, rowKeyAt]);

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

  const activeFilterChips = useMemo(() => {
    const chips: { label: string; clear: () => void }[] = [];
    if (allowedFilter !== "all") {
      chips.push({
        label: `decision: ${allowedFilter === "true" ? "allowed" : "blocked"}`,
        clear: () => setAllowedFilter("all"),
      });
    }
    if (modeFilter !== "all") {
      chips.push({ label: `mode: ${modeFilter}`, clear: () => setModeFilter("all") });
    }
    if (toolFilter !== "all") {
      chips.push({ label: `tool: ${toolFilter}`, clear: () => setToolFilter("all") });
    }
    if (workspaceFilter !== "all") {
      chips.push({ label: `workspace: ${workspaceFilter}`, clear: () => setWorkspaceFilter("all") });
    }
    if (anomalyFilter !== "all") {
      chips.push({ label: `slice: ${anomalyFilter}`, clear: () => setAnomalyFilter("all") });
    }
    if (query.trim()) {
      chips.push({
        label: `q: "${query.trim()}"`,
        clear: () => {
          setQuery("");
          setDebouncedQuery("");
        },
      });
    }
    return chips;
  }, [allowedFilter, modeFilter, toolFilter, workspaceFilter, anomalyFilter, query]);

  function resetFilters() {
    setQuery("");
    setDebouncedQuery("");
    setModeFilter("all");
    setAllowedFilter("all");
    setToolFilter("all");
    setWorkspaceFilter("all");
    setAnomalyFilter("all");
    setExpandedKey(null);
    setSelectedIdx(null);
  }

  function exportCsv() {
    if (visibleRecords.length === 0) return;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    triggerFileDownload(
      `mcp-term-audit-${stamp}.csv`,
      auditRecordsToCsv(visibleRecords),
      "text/csv;charset=utf-8",
    );
    onNotify(`Exported ${visibleRecords.length} record${visibleRecords.length === 1 ? "" : "s"} to CSV.`);
  }

  function exportJsonl() {
    if (visibleRecords.length === 0) return;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    triggerFileDownload(
      `mcp-term-audit-${stamp}.jsonl`,
      auditRecordsToJsonl(visibleRecords),
      "application/x-ndjson;charset=utf-8",
    );
    onNotify(`Exported ${visibleRecords.length} record${visibleRecords.length === 1 ? "" : "s"} to JSONL.`);
  }

  const totalBar = Math.max(1, summary.allowed + summary.blocked);
  const okClean = Math.max(0, summary.allowed - summary.nonzero_exits - summary.timed_out);
  const warnCount = summary.nonzero_exits + summary.timed_out;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">Audit log</h1>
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
            disabled={visibleRecords.length === 0}
            className="btn-secondary min-h-8 h-8 px-2.5 text-xs"
            onClick={exportCsv}
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            CSV
          </button>
          <button
            type="button"
            disabled={visibleRecords.length === 0}
            className="btn-secondary min-h-8 h-8 px-2.5 text-xs"
            onClick={exportJsonl}
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            JSONL
          </button>
        </div>
      </div>

      {/* Telemetry Strip + labeled outcome bar */}
      <section className="card overflow-hidden" aria-label="Audit telemetry">
        <div
          className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-xs" style={{ color: "var(--muted)" }}>Matching calls</div>
            <div className="text-xl font-semibold mt-0.5 tabular-nums">{totalMatching}</div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-xs flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
              <StatusDot tone="success" size="xs" />
              Allowed
            </div>
            <div className="text-xl font-semibold mt-0.5 tabular-nums">{summary.allowed}</div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-xs flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
              <StatusDot tone={summary.blocked > 0 ? "danger" : "muted"} size="xs" />
              Blocked
            </div>
            <div className={`text-xl font-semibold mt-0.5 tabular-nums ${summary.blocked > 0 ? "text-danger" : ""}`}>
              {summary.blocked}
            </div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-xs flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
              <StatusDot tone={warnCount > 0 ? "warning" : "muted"} size="xs" />
              Non-0 / timeout
            </div>
            <div className="text-xl font-semibold mt-0.5 tabular-nums">
              {summary.nonzero_exits} / {summary.timed_out}
            </div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-xs" style={{ color: "var(--muted)" }}>Latency p50</div>
            <div className="text-xl font-semibold mt-0.5 mono tabular-nums">
              {summary.p50_duration_ms !== null ? `${summary.p50_duration_ms}ms` : "—"}
            </div>
          </div>
          <div className="px-4 py-3" style={{ borderColor: "var(--border)" }}>
            <div className="text-xs" style={{ color: "var(--muted)" }}>Latency p95</div>
            <div className="text-xl font-semibold mt-0.5 mono tabular-nums">
              {summary.p95_duration_ms !== null ? `${summary.p95_duration_ms}ms` : "—"}
            </div>
          </div>
        </div>
        {summary.total_records > 0 && (
          <div
            className="px-4 py-2 border-t flex flex-wrap items-center gap-3 text-xs"
            style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}
          >
            <span className="shrink-0 font-medium" style={{ color: "var(--muted)" }}>
              Outcome mix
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
            {(() => {
              const rawSlices = [
                { key: "ok", count: okClean },
                { key: "warn", count: warnCount },
                { key: "blk", count: summary.blocked },
              ].filter((s) => s.count > 0);
              const exact = rawSlices.map((s) => ({
                ...s,
                pct: Math.floor((s.count / totalBar) * 100),
                rem: ((s.count / totalBar) * 100) % 1,
              }));
              let rem = 100 - exact.reduce((acc, s) => acc + s.pct, 0);
              const order = [...exact].sort((a, b) => b.rem - a.rem);
              for (let i = 0; i < rem && i < order.length; i += 1) {
                order[i].pct += 1;
              }
              const pctByKey = Object.fromEntries(exact.map((s) => [s.key, s.pct]));
              return (
                <span className="shrink-0 inline-flex items-center gap-3 mono tabular-nums" style={{ color: "var(--muted)" }}>
                  <span>{pctByKey.ok ?? 0}% ok</span>
                  {warnCount > 0 && <span className="text-warning">{pctByKey.warn}% warn</span>}
                  {summary.blocked > 0 && <span className="text-danger">{pctByKey.blk}% blk</span>}
                </span>
              );
            })()}
          </div>
        )}
      </section>

      {/* Filter Bar */}
      <search>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            fetchAudit();
          }}
          className="space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <SegmentedControl<"all" | "true" | "false">
                ariaLabel="Filter by decision"
                value={allowedFilter}
                onChange={setAllowedFilter}
                options={[
                  { value: "all", label: "All" },
                  { value: "true", label: "Allowed" },
                  { value: "false", label: "Blocked" },
                ]}
              />

              <div className="flex flex-wrap items-center gap-1.5">
                {([
                  { key: "nonzero" as const, label: `Non-0 (${anomalyCounts.nonzero})` },
                  { key: "timeout" as const, label: `Timeout (${anomalyCounts.timeout})` },
                  { key: "truncated" as const, label: `Truncated (${anomalyCounts.truncated})` },
                  { key: "diff" as const, label: `Patches (${anomalyCounts.diff})` },
                ] as const).map((item) => {
                  const active = anomalyFilter === item.key;
                  const count = anomalyCounts[item.key];
                  if (count === 0 && !active) return null;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setAnomalyFilter(active ? "all" : item.key)}
                      className={`chip cursor-pointer py-1 px-2.5 font-medium tabular-nums transition-colors ${
                        active ? "border-[var(--text)]" : ""
                      }`}
                      style={{
                        backgroundColor: active ? "var(--primary-bg)" : "var(--surface)",
                        color: active ? "var(--primary-fg)" : "var(--muted)",
                        borderColor: active ? "var(--primary-bg)" : "var(--border)",
                      }}
                    >
                      {item.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {activeFilterChips.length > 0 && (
              <button
                type="button"
                className="btn-ghost text-xs min-h-7 h-7 px-2.5"
                onClick={resetFilters}
              >
                Clear all
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-end gap-2.5">
            <div className="flex-1 min-w-56">
              <label htmlFor="audit-search" className="sr-only">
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
                  placeholder="Search command, output, or path..."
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

            <select
              id="audit-mode"
              aria-label="Filter by mode"
              className="input-ctrl w-auto min-w-32 text-xs mono"
              value={modeFilter}
              onChange={(e) => setModeFilter(e.target.value)}
            >
              <option value="all">All modes</option>
              <option value="allowlist">allowlist</option>
              <option value="sandbox">sandbox</option>
              <option value="unrestricted">unrestricted</option>
            </select>

            <select
              id="audit-tool"
              aria-label="Filter by tool"
              className="input-ctrl w-auto min-w-32 text-xs mono"
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
            >
              <option value="all">All tools</option>
              {tools.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>

            {workspaceIds.length > 0 && (
              <select
                id="audit-workspace"
                aria-label="Filter by workspace"
                className="input-ctrl w-auto min-w-36 max-w-52 mono text-xs"
                value={workspaceFilter}
                onChange={(e) => setWorkspaceFilter(e.target.value)}
              >
                <option value="all">All workspaces</option>
                {workspaceIds.map((wsId) => (
                  <option key={wsId} value={wsId}>{wsId}</option>
                ))}
              </select>
            )}
          </div>

          {activeFilterChips.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {activeFilterChips.map((chip) => (
                <span key={chip.label} className="chip mono">
                  <span>{chip.label}</span>
                  <button
                    type="button"
                    aria-label={`Remove filter ${chip.label}`}
                    onClick={chip.clear}
                    className="hover:text-[var(--danger)] cursor-pointer"
                  >
                    <X className="w-3 h-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          )}
        </form>
      </search>

      {/* Utility Row */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="tabular-nums" style={{ color: "var(--muted)" }}>
            Showing {visibleRecords.length} of {totalMatching} record{totalMatching === 1 ? "" : "s"}
            {paused ? " · Live paused" : loading ? " · Updating..." : ""}
          </span>
          {fallbackError && (
            <span
              className="inline-flex items-center gap-2 text-warning"
              title={`Live /api/audit query failed: ${fallbackError}`}
            >
              <span>· Filtered cached recent audit</span>
              <button
                type="button"
                onClick={fetchAudit}
                className="underline hover:opacity-80 cursor-pointer"
              >
                Retry
              </button>
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5">
            <label htmlFor="audit-tail" style={{ color: "var(--muted)" }}>Limit</label>
            <select
              id="audit-tail"
              className="input-ctrl w-auto min-h-7 h-7 py-0 pl-2 pr-7 text-xs tabular-nums"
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
              className="input-ctrl w-auto max-w-44 min-h-7 h-7 py-0 pl-2 pr-7 text-xs"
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
                <th scope="col">Tool / workspace</th>
                <th scope="col" className="col-mode">Mode</th>
                <th scope="col">Command</th>
                <th scope="col">Status</th>
                <th scope="col">Duration</th>
              </tr>
            </thead>
            <tbody>
              {visibleRecords.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-10 text-xs" style={{ color: "var(--muted)" }}>
                    No matching audit records found.
                  </td>
                </tr>
              ) : (
                visibleRecords.map((rec, idx) => {
                  const rowKey = rowKeyAt(rec, idx);
                  const isExpanded = expandedKey === rowKey;
                  const isSelected = selectedIdx === idx;
                  const formattedTime = formatAuditTimestamp(rec.timestamp, activeTimeZone);
                  const compactTime = extractCompactTime(formattedTime.dateTime);
                  const status = getAuditStatus(rec);
                  const hasDiff = isUnifiedDiff(rec.output);
                  const showRawDiff = Boolean(rawDiffKeys[rowKey]);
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
                        <td data-label="Tool / workspace" className="mono text-xs whitespace-nowrap">
                          <div className="font-medium">{rec.tool || "exec_command"}</div>
                          <div className="text-xs" style={{ color: "var(--muted)" }}>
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
                            {hasDiff && (
                              <span className="badge-info py-0 px-1.5 shrink-0">diff</span>
                            )}
                            {rec.truncated && (
                              <span className="badge-neutral py-0 px-1.5 shrink-0">trunc</span>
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
                                    <span className="chip mono">spillover={rec.spillover_id}</span>
                                  )}
                                </div>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {rec.workspace_id && (
                                    <button
                                      type="button"
                                      className="btn-secondary min-h-7 h-7 px-2 py-0 text-xs"
                                      onClick={() => setWorkspaceFilter(rec.workspace_id!)}
                                    >
                                      <Filter className="w-3 h-3" aria-hidden="true" />
                                      This workspace
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className="btn-secondary min-h-7 h-7 px-2 py-0 text-xs"
                                    onClick={() => setToolFilter(rec.tool || "exec_command")}
                                  >
                                    <Filter className="w-3 h-3" aria-hidden="true" />
                                    This tool
                                  </button>
                                  <CopyButton
                                    value={formatAuditAsMarkdown(rec)}
                                    label="record as Markdown"
                                    text="Markdown"
                                    onNotify={onNotify}
                                  />
                                  <CopyButton
                                    value={JSON.stringify(rec, null, 2)}
                                    label="record JSON"
                                    text="JSON"
                                    onNotify={onNotify}
                                  />
                                </div>
                              </div>

                              <dl
                                className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-1.5 py-2.5 border-y"
                                style={{ borderColor: "var(--border)" }}
                              >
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
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="section-eyebrow">
                                    {hasDiff && !showRawDiff ? "Patch diff" : "Output"}
                                    {rec.total_bytes ? ` · ${formatBytes(rec.total_bytes)}` : ""}
                                  </span>
                                  <div className="flex items-center gap-1.5">
                                    {hasDiff && (
                                      <SegmentedControl<"diff" | "raw">
                                        ariaLabel="Output display mode"
                                        value={showRawDiff ? "raw" : "diff"}
                                        onChange={(next) =>
                                          setRawDiffKeys((prev) => ({
                                            ...prev,
                                            [rowKey]: next === "raw",
                                          }))
                                        }
                                        options={[
                                          { value: "diff", label: "Diff" },
                                          { value: "raw", label: "Raw" },
                                        ]}
                                      />
                                    )}
                                    <button
                                      type="button"
                                      aria-pressed={wrapOutput}
                                      className={`min-h-7 h-7 px-2 py-0 text-xs ${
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

                                {hasDiff && !showRawDiff ? (
                                  <DiffViewer text={rec.output} wrap={wrapOutput} />
                                ) : (
                                  <pre
                                    className={`p-3 rounded-lg border mono overflow-auto scroller max-h-72 ${
                                      wrapOutput ? "whitespace-pre-wrap break-words" : "whitespace-pre"
                                    }`}
                                    style={{ backgroundColor: "var(--code-bg)", borderColor: "var(--border)" }}
                                  >
                                    {rec.output || "[No stdout/stderr recorded]"}
                                  </pre>
                                )}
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
