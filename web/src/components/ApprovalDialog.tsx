import { useEffect, useId, useRef, useState } from "react";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { PendingApproval } from "../types";

interface ApprovalDialogProps {
  pendingApprovals: PendingApproval[];
  escapeBinaries: string[];
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
}

export function ApprovalDialog({
  pendingApprovals,
  escapeBinaries,
  onNotify,
  onRefresh,
}: ApprovalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const denyBtnRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const [busyDecision, setBusyDecision] = useState<
    "deny" | "allow_once" | "always_allow" | null
  >(null);
  const [nowSec, setNowSec] = useState(() => Date.now() / 1000);

  const current = pendingApprovals[0] ?? null;
  const open = current !== null;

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

  useEffect(() => {
    if (open && current) {
      denyBtnRef.current?.focus();
    }
  }, [open, current?.approval_id]);

  useEffect(() => {
    if (!open) return;
    setNowSec(Date.now() / 1000);
    const id = window.setInterval(() => setNowSec(Date.now() / 1000), 500);
    return () => window.clearInterval(id);
  }, [open, current?.approval_id]);

  const escapeSet = new Set(escapeBinaries);
  const riskyMissing = current
    ? current.missing_commands.filter((cmd) => escapeSet.has(cmd))
    : [];
  const remainingSec = current
    ? Math.max(0, Math.ceil(current.expires_at - nowSec))
    : 0;

  async function decide(decision: "deny" | "allow_once" | "always_allow") {
    if (!current || busyDecision !== null) return;
    setBusyDecision(decision);
    try {
      const res = await api.resolveApproval(current.approval_id, decision);
      if (decision === "deny") {
        onNotify("Denied command.");
      } else if (decision === "allow_once") {
        onNotify("Allowed command once.");
      } else {
        const added = res.added_commands.join(", ");
        onNotify(
          added
            ? `Allowed and added to allowlist: ${added}`
            : "Allowed command.",
        );
      }
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
      await onRefresh();
    } finally {
      setBusyDecision(null);
    }
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className="max-w-xl w-[calc(100vw-2rem)]"
      onCancel={(e) => {
        // Require an explicit choice so pressing Escape doesn't accidentally approve or dismiss.
        e.preventDefault();
      }}
    >
      {current && (
        <div className="p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-warning shrink-0" aria-hidden="true" />
              <h1 id={titleId} className="text-base font-semibold tracking-tight">
                Allowlist Approval Required
              </h1>
            </div>
            <div className="text-xs tabular-nums shrink-0" style={{ color: "var(--muted)" }}>
              {pendingApprovals.length > 1 && (
                <span>1 of {pendingApprovals.length} · </span>
              )}
              <span>{remainingSec}s left</span>
            </div>
          </div>

          <p className="text-sm" style={{ color: "var(--muted)" }}>
            {current.reason}
          </p>

          <div
            className="rounded-lg border p-3 space-y-2"
            style={{
              backgroundColor: "var(--surface-2)",
              borderColor: "var(--border)",
            }}
          >
            <div className="text-xs flex flex-wrap gap-x-4 gap-y-1" style={{ color: "var(--muted)" }}>
              <span>
                Workspace: <code className="mono">{current.workspace_id}</code>
              </span>
              <span className="break-all">
                CWD: <code className="mono">{current.cwd}</code>
              </span>
            </div>
            <pre
              className="mono text-xs whitespace-pre-wrap break-all p-2.5 rounded border overflow-x-auto max-h-48"
              style={{
                backgroundColor: "var(--bg)",
                borderColor: "var(--border)",
                color: "var(--text)",
              }}
            >
              {current.command}
            </pre>
          </div>

          {riskyMissing.length > 0 && (
            <div className="p-3 rounded-lg border bg-warning-surface flex items-start gap-2.5 text-xs">
              <AlertTriangle className="w-4 h-4 text-warning shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <strong>Shell-escape binary:</strong>{" "}
                <span className="mono">{riskyMissing.join(", ")}</span> can invoke arbitrary
                commands if added to the permanent allowlist.
              </div>
            </div>
          )}

          {!current.can_always_allow && (
            <p className="text-xs" style={{ color: "var(--muted)" }}>
              Always Allow is unavailable because this command uses syntax or path rules outside
              the simple command allowlist. You can still allow this invocation once.
            </p>
          )}

          <div className="flex flex-wrap justify-end gap-2 pt-2">
            <button
              ref={denyBtnRef}
              type="button"
              className="btn-danger text-sm"
              autoFocus
              disabled={busyDecision !== null}
              onClick={() => decide("deny")}
            >
              {busyDecision === "deny" ? "Denying..." : "Deny"}
            </button>
            <button
              type="button"
              className="btn-secondary text-sm"
              disabled={busyDecision !== null}
              onClick={() => decide("allow_once")}
            >
              {busyDecision === "allow_once" ? "Allowing..." : "Allow Once"}
            </button>
            {current.can_always_allow && (
              <button
                type="button"
                className="btn-primary text-sm"
                disabled={busyDecision !== null}
                onClick={() => decide("always_allow")}
              >
                {busyDecision === "always_allow"
                  ? "Saving..."
                  : `Always Allow (${current.missing_commands.join(", ")})`}
              </button>
            )}
          </div>
        </div>
      )}
    </dialog>
  );
}
