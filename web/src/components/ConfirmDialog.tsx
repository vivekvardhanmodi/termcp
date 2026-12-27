import { useEffect, useId, useRef } from "react";
import { AlertCircle, AlertTriangle } from "lucide-react";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  danger = true,
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open && !el.open) {
      el.returnValue = "";
      el.showModal();
    } else if (!open && el.open) {
      el.close();
      el.returnValue = "";
    }
  }, [open]);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) onCancel();
      }}
      onClose={() => {
        if (dialogRef.current) dialogRef.current.returnValue = "";
        if (open && !busy) onCancel();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current && !busy) onCancel();
      }}
    >
      <div className="p-5 space-y-4">
        <div className="flex items-start gap-3">
          {danger ? (
            <AlertTriangle className="w-5 h-5 text-danger shrink-0 mt-0.5" aria-hidden="true" />
          ) : (
            <AlertCircle className="w-5 h-5 text-warning shrink-0 mt-0.5" aria-hidden="true" />
          )}
          <div className="space-y-1.5">
            <h1 id={titleId} className="text-base font-semibold tracking-tight leading-snug">
              {title}
            </h1>
            <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
              {description}
            </p>
          </div>
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            className="btn-secondary text-xs"
            autoFocus
            disabled={busy}
            onClick={onCancel}
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className={`${danger ? "btn-danger" : "btn-primary"} text-xs`}
          >
            {busy ? "Working..." : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
