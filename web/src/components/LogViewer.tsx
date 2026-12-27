import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDownToLine,
  ChevronDown,
  ChevronRight,
  Download,
  Maximize2,
  Minimize2,
  Search,
  WrapText,
  X,
} from "lucide-react";
import { triggerFileDownload } from "../utils/export";
import { CopyButton, SegmentedControl } from "./ui";

interface LogViewerProps {
  lines: string[];
  logPath: string;
  serverRunning: boolean;
  onLoadMore: () => Promise<string[]>;
  onNotify: (msg: string, isError?: boolean) => void;
}

type LevelFilter = "all" | "warn" | "error";

function classifyLine(line: string): "error" | "warn" | "info" {
  if (/\b(ERROR|CRITICAL|FATAL|Traceback|Exception|5\d\d\b)/i.test(line)) return "error";
  if (/\b(WARN|WARNING|DENIED|BLOCKED|4\d\d\b)/i.test(line)) return "warn";
  return "info";
}

function renderHighlightedLine(line: string, level: "error" | "warn" | "info"): ReactNode {
  const tsMatch = line.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\s*|\[\d{2}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}\]\s*)/);
  if (tsMatch) {
    const prefix = tsMatch[1];
    const rest = line.slice(prefix.length);
    return (
      <>
        <span style={{ color: level === "info" ? "var(--subtle)" : "var(--muted)" }}>{prefix}</span>
        <span>{rest}</span>
      </>
    );
  }
  return line;
}

export function LogViewer({
  lines,
  logPath,
  serverRunning,
  onLoadMore,
  onNotify,
}: LogViewerProps) {
  const [toggle, setToggle] = useState<boolean | null>(null);
  const [search, setSearch] = useState("");
  const [level, setLevel] = useState<LevelFilter>("all");
  const [follow, setFollow] = useState(true);
  const [wrap, setWrap] = useState(true);
  const [expanded, setExpanded] = useState(false);
  const [extendedLines, setExtendedLines] = useState<string[] | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const open = toggle ?? (serverRunning && lines.length > 0);
  const sourceLines = extendedLines && extendedLines.length > lines.length ? extendedLines : lines;

  const counts = useMemo(() => {
    let warn = 0;
    let error = 0;
    for (const line of sourceLines) {
      const c = classifyLine(line);
      if (c === "error") error += 1;
      else if (c === "warn") warn += 1;
    }
    return { warn, error };
  }, [sourceLines]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return sourceLines
      .map((text, idx) => ({ text, lineNo: idx + 1, level: classifyLine(text) }))
      .filter((entry) => {
        if (level === "error" && entry.level !== "error") return false;
        if (level === "warn" && entry.level === "info") return false;
        if (q && !entry.text.toLowerCase().includes(q)) return false;
        return true;
      });
  }, [sourceLines, search, level]);

  useEffect(() => {
    if (!open || !follow) return;
    const el = scrollRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [open, follow, filtered.length]);

  async function handleLoadFullTail() {
    setLoadingMore(true);
    try {
      const full = await onLoadMore();
      setExtendedLines(full);
      onNotify(`Loaded ${full.length} log lines.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <section className="card overflow-hidden">
      <div className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-expanded={open}
              onClick={() => setToggle(!open)}
              className="inline-flex items-center gap-1.5 text-sm font-semibold tracking-tight cursor-pointer"
            >
              {open ? (
                <ChevronDown className="w-4 h-4 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
              ) : (
                <ChevronRight className="w-4 h-4 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
              )}
              <span>MCP server log tail</span>
            </button>
            <span className="text-[11px] tabular-nums" style={{ color: "var(--muted)" }}>
              {sourceLines.length} lines
            </span>
            {counts.error > 0 && (
              <span className="badge-danger tabular-nums">{counts.error} err</span>
            )}
            {counts.warn > 0 && (
              <span className="badge-warning tabular-nums">{counts.warn} warn</span>
            )}
          </div>
          {open && (
            <p className="text-[11px] mono truncate mt-0.5 pl-5" style={{ color: "var(--muted)" }} title={logPath}>
              {logPath}
            </p>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {open && (
            <>
              <button
                type="button"
                className={`btn-ghost min-h-7 h-7 px-2 py-0 text-xs ${follow ? "text-info font-semibold" : ""}`}
                aria-pressed={follow}
                onClick={() => setFollow((f) => !f)}
                title="Auto-scroll to newest log lines"
              >
                <ArrowDownToLine className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Follow</span>
              </button>
              <button
                type="button"
                className={`btn-ghost min-h-7 h-7 px-2 py-0 text-xs ${wrap ? "text-info font-semibold" : ""}`}
                aria-pressed={wrap}
                onClick={() => setWrap((w) => !w)}
                title="Wrap long log lines"
              >
                <WrapText className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Wrap</span>
              </button>
              <button
                type="button"
                className="btn-ghost min-h-7 h-7 w-7 p-0"
                aria-label={expanded ? "Shrink log viewer" : "Expand log viewer"}
                title={expanded ? "Shrink height" : "Expand height"}
                onClick={() => setExpanded((e) => !e)}
              >
                {expanded ? (
                  <Minimize2 className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 w-7 p-0"
                aria-label="Download filtered logs"
                title="Download filtered logs (.log)"
                disabled={filtered.length === 0}
                onClick={() => {
                  triggerFileDownload(
                    "mcp-term-serve.log",
                    filtered.map((f) => f.text).join("\n"),
                    "text/plain;charset=utf-8",
                  );
                  onNotify(`Downloaded ${filtered.length} log line(s).`);
                }}
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
              <CopyButton
                value={filtered.map((f) => f.text).join("\n")}
                label="filtered logs"
                text="Copy"
                onNotify={onNotify}
              />
            </>
          )}
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setToggle(!open)}
            className="btn-secondary min-h-7 h-7 px-2.5 py-0 text-xs"
          >
            {open ? "Hide" : "Show logs"}
          </button>
        </div>
      </div>

      {open && (
        <>
          <div
            className="px-5 py-2.5 border-y flex flex-wrap items-center justify-between gap-2.5"
            style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
          >
            <div className="relative flex-1 min-w-44 max-w-sm">
              <Search
                className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                style={{ color: "var(--muted)" }}
                aria-hidden="true"
              />
              <input
                type="text"
                aria-label="Filter server logs"
                placeholder="Filter log lines..."
                className="input-ctrl min-h-7 h-7 py-0 pl-8 pr-7 text-xs mono"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  aria-label="Clear log filter"
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 p-0.5 rounded cursor-pointer hover:bg-[var(--surface-2)]"
                  style={{ color: "var(--muted)" }}
                >
                  <X className="w-3 h-3" aria-hidden="true" />
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <SegmentedControl<LevelFilter>
                ariaLabel="Filter log level"
                value={level}
                onChange={setLevel}
                options={[
                  { value: "all", label: "All" },
                  { value: "warn", label: `Warn+ (${counts.warn + counts.error})` },
                  { value: "error", label: `Error (${counts.error})` },
                ]}
              />
              {lines.length >= 120 && !extendedLines && (
                <button
                  type="button"
                  className="btn-secondary min-h-7 h-7 px-2.5 py-0 text-xs"
                  disabled={loadingMore}
                  onClick={handleLoadFullTail}
                >
                  {loadingMore ? "Loading..." : "Load 500"}
                </button>
              )}
            </div>
          </div>

          <div
            ref={scrollRef}
            className={`scroller overflow-auto mono text-[11.5px] leading-relaxed ${
              expanded ? "max-h-[34rem]" : "max-h-72"
            }`}
            style={{ backgroundColor: "var(--code-bg)" }}
            aria-live="off"
          >
            {filtered.length === 0 ? (
              <div className="px-5 py-8 text-center text-xs" style={{ color: "var(--muted)" }}>
                {sourceLines.length === 0
                  ? "No server log output recorded yet."
                  : "No log lines match the current filter."}
              </div>
            ) : (
              <table className="w-full border-collapse">
                <tbody>
                  {filtered.map((entry) => {
                    const rowBg =
                      entry.level === "error"
                        ? "var(--danger-surface)"
                        : entry.level === "warn"
                          ? "var(--warning-surface)"
                          : "transparent";
                    const textColor =
                      entry.level === "error"
                        ? "var(--danger)"
                        : entry.level === "warn"
                          ? "var(--warning)"
                          : "var(--text)";
                    return (
                      <tr key={entry.lineNo} style={{ backgroundColor: rowBg }}>
                        <td
                          className="select-none text-right align-top pl-4 pr-3 py-0.5 tabular-nums w-12"
                          style={{ color: entry.level === "info" ? "var(--subtle)" : "var(--muted)" }}
                        >
                          {entry.lineNo}
                        </td>
                        <td
                          className={`pr-4 py-0.5 ${wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre"}`}
                          style={{ color: textColor }}
                        >
                          {renderHighlightedLine(entry.text, entry.level)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </section>
  );
}
