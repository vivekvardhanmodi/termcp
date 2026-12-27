import { useEffect, useId, useMemo, useRef, useState } from "react";
import { ArrowRight, Save, X } from "lucide-react";
import type { McpTermConfig } from "../types";
import { computeConfigDiff, renderConfigTomlPreview } from "../utils/diff";
import { CopyButton, SegmentedControl } from "./ui";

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

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open && !el.open) {
      setView("summary");
      el.showModal();
    } else if (!open && el.open) {
      el.close();
    }
  }, [open]);

  const changes = useMemo(() => computeConfigDiff(before, after), [before, after]);
  const tomlPreview = useMemo(() => renderConfigTomlPreview(after), [after]);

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
              Review policy changes ({changes.length})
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
          {view === "toml" && (
            <CopyButton value={tomlPreview} label="config.toml preview" text="Copy TOML" onNotify={onNotify} />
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
              {tomlPreview}
            </pre>
          )}
        </div>

        <div
          className="px-5 py-3.5 border-t flex items-center justify-end gap-2 shrink-0"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
        >
          <button type="button" className="btn-secondary text-xs" disabled={saving} onClick={onClose}>
            Keep editing
          </button>
          <button type="button" className="btn-primary text-xs" disabled={saving} onClick={onConfirmSave}>
            <Save className="w-3.5 h-3.5" aria-hidden="true" />
            {saving ? "Saving..." : "Confirm & Save"}
          </button>
        </div>
      </div>
    </dialog>
  );
}
