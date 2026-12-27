import { type ReactNode, useEffect, useId, useMemo, useRef, useState } from "react";
import { ArrowRight, Download, Save, X } from "lucide-react";
import type { McpTermConfig } from "../types";
import { computeConfigDiff, renderConfigTomlPreview } from "../utils/diff";
import { triggerFileDownload } from "../utils/export";
import { CopyButton, SegmentedControl } from "./ui";

function renderTomlLine(line: string, idx: number): ReactNode {
  const trimmed = line.trim();
  if (!trimmed) return <span key={idx}>{"\n"}</span>;
  if (trimmed.startsWith("[")) {
    return (
      <span key={idx} className="font-semibold" style={{ color: "var(--text)" }}>
        {line}
        {"\n"}
      </span>
    );
  }
  const eq = line.indexOf("=");
  if (eq > 0 && !line.startsWith(" ")) {
    const k = line.slice(0, eq);
    const v = line.slice(eq + 1);
    const valColor =
      v.trim() === "true"
        ? "var(--success)"
        : v.trim() === "false"
          ? "var(--warning)"
          : "var(--muted)";
    return (
      <span key={idx}>
        <span style={{ color: "var(--accent)" }}>{k}</span>
        <span style={{ color: "var(--subtle)" }}>=</span>
        <span style={{ color: valColor }}>{v}</span>
        {"\n"}
      </span>
    );
  }
  return (
    <span key={idx} style={{ color: "var(--muted)" }}>
      {line}
      {"\n"}
    </span>
  );
}

interface PolicyDiffDialogProps {
  open: boolean;
  before: McpTermConfig;
  after: McpTermConfig;
  configPath: string;
  saving: boolean;
  onClose: () => void;
  onConfirmSave: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function PolicyDiffDialog({
  open,
  before,
  after,
  configPath,
  saving,
  onClose,
  onConfirmSave,
  onNotify,
}: PolicyDiffDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [view, setView] = useState<"summary" | "toml">("summary");

  const changes = useMemo(() => computeConfigDiff(before, after), [before, after]);

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open && !el.open) {
      setView(changes.length === 0 ? "toml" : "summary");
      el.showModal();
    } else if (!open && el.open) {
      el.close();
    }
  }, [open, changes.length]);
  const counts = useMemo(() => {
    let added = 0;
    let changed = 0;
    let removed = 0;
    for (const c of changes) {
      if (c.kind === "added") added += 1;
      else if (c.kind === "removed") removed += 1;
      else changed += 1;
    }
    return { added, changed, removed };
  }, [changes]);
  const tomlPreview = useMemo(() => renderConfigTomlPreview(after), [after]);
  const tomlLines = useMemo(() => tomlPreview.split("\n"), [tomlPreview]);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className="dialog-wide"
      onCancel={(e) => {
        e.preventDefault();
        if (!saving) onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current && !saving) onClose();
      }}
    >
      <div className="flex flex-col max-h-[85vh]">
        <div
          className="px-5 py-4 border-b flex items-start justify-between gap-3 shrink-0"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="min-w-0">
            <h1 id={titleId} className="text-base font-semibold tracking-tight">
              {changes.length === 0
                ? "Current config.toml"
                : `Review policy changes (${changes.length})`}
            </h1>
            <p className="text-xs mono truncate mt-0.5" style={{ color: "var(--muted)" }} title={configPath}>
              {configPath}
            </p>
          </div>
          <button
            type="button"
            disabled={saving}
            onClick={onClose}
            aria-label="Close review dialog"
            className="btn-ghost min-h-7 h-7 w-7 p-0 shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div
          className="px-5 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 shrink-0"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
        >
          <SegmentedControl<"summary" | "toml">
            ariaLabel="Preview format"
            value={view}
            onChange={setView}
            options={[
              { value: "summary", label: `Changes (${changes.length})` },
              { value: "toml", label: "config.toml preview" },
            ]}
          />
          {view === "toml" ? (
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 px-2 py-0 text-xs"
                onClick={() => {
                  triggerFileDownload("config.toml", tomlPreview, "text/plain;charset=utf-8");
                  onNotify("Downloaded config.toml preview.");
                }}
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Download
              </button>
              <CopyButton value={tomlPreview} label="config.toml preview" text="Copy TOML" onNotify={onNotify} />
            </div>
          ) : (
            <span className="inline-flex items-center gap-2.5 text-[11px] mono tabular-nums" style={{ color: "var(--muted)" }}>
              {counts.added > 0 && <span className="text-success">+{counts.added} added</span>}
              {counts.changed > 0 && <span>{counts.changed} changed</span>}
              {counts.removed > 0 && <span className="text-danger">−{counts.removed} removed</span>}
            </span>
          )}
        </div>

        <div className="p-5 overflow-y-auto scroller">
          {view === "summary" ? (
            changes.length === 0 ? (
              <p className="text-xs py-6 text-center" style={{ color: "var(--muted)" }}>
                No effective differences from the saved configuration.
              </p>
            ) : (
              <div className="divide-y border-y" style={{ borderColor: "var(--border)" }}>
                {changes.map((entry, idx) => (
                  <div
                    key={`${entry.section}-${entry.key}-${idx}`}
                    className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <div className="min-w-0 flex items-center gap-2">
                      <span className="badge-neutral shrink-0">{entry.section}</span>
                      <code className="mono font-medium break-all">{entry.key}</code>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 mono">
                      <span
                        className="px-2 py-0.5 rounded line-through break-all max-w-xs"
                        style={{
                          backgroundColor: "var(--danger-surface)",
                          color: "var(--danger)",
                        }}
                      >
                        {entry.before}
                      </span>
                      <ArrowRight className="w-3 h-3 shrink-0" style={{ color: "var(--muted)" }} aria-hidden="true" />
                      <span
                        className="px-2 py-0.5 rounded font-medium break-all max-w-sm"
                        style={{
                          backgroundColor: "color-mix(in oklab, var(--success) 11%, transparent)",
                          color: "var(--success)",
                        }}
                      >
                        {entry.after}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )
          ) : (
            <pre
              className="p-4 rounded-lg border mono text-xs leading-relaxed overflow-auto scroller max-h-[55vh] whitespace-pre"
              style={{ backgroundColor: "var(--code-bg)", borderColor: "var(--border)" }}
            >
              {tomlLines.map((line, idx) => renderTomlLine(line, idx))}
            </pre>
          )}
        </div>

        <div
          className="px-5 py-3.5 border-t flex items-center justify-end gap-2 shrink-0"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
        >
          {changes.length === 0 ? (
            <button type="button" className="btn-secondary text-xs" onClick={onClose}>
              Close
            </button>
          ) : (
            <>
              <button type="button" className="btn-secondary text-xs" disabled={saving} onClick={onClose}>
                Keep editing
              </button>
              <button type="button" className="btn-primary text-xs" disabled={saving} onClick={onConfirmSave}>
                <Save className="w-3.5 h-3.5" aria-hidden="true" />
                {saving ? "Saving..." : "Confirm & save"}
              </button>
            </>
          )}
        </div>
      </div>
    </dialog>
  );
}
