import { useEffect, useId, useRef, useState } from "react";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { PendingApproval } from "../types";
import { CopyButton } from "./ui";

interface ApprovalDialogProps {
  pendingApprovals: PendingApproval[];
  escapeBinaries: string[];
  desktopNotificationsEnabled?: boolean;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
}

type ApprovalDecision = "deny" | "allow_once" | "allow_workspace" | "always_allow";

const DEFAULT_DOC_TITLE = "mcp-term — Control Plane";

export function ApprovalDialog({
  pendingApprovals,
  escapeBinaries,
  desktopNotificationsEnabled = true,
  onNotify,
  onRefresh,
}: ApprovalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const denyBtnRef = useRef<HTMLButtonElement>(null);
  const notifiedIdsRef = useRef<Set<string>>(new Set());
  const titleId = useId();
  const [busyDecision, setBusyDecision] = useState<ApprovalDecision | null>(null);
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
    const id = window.setInterval(() => setNowSec(Date.now() / 1000), 250);
    return () => window.clearInterval(id);
  }, [open, current?.approval_id]);

  useEffect(() => {
    if (pendingApprovals.length > 0) {
      document.title = `(${pendingApprovals.length}) Approval Required — mcp-term`;
    } else {
      document.title = DEFAULT_DOC_TITLE;
    }
    return () => {
      document.title = DEFAULT_DOC_TITLE;
    };
  }, [pendingApprovals.length]);

  useEffect(() => {
    const activeIds = new Set(pendingApprovals.map((item) => item.approval_id));
    for (const id of notifiedIdsRef.current) {
      if (!activeIds.has(id)) {
        notifiedIdsRef.current.delete(id);
      }
    }
    if (
      !desktopNotificationsEnabled ||
      typeof Notification === "undefined" ||
      Notification.permission !== "granted"
    ) {
      return;
    }
    for (const item of pendingApprovals) {
      if (notifiedIdsRef.current.has(item.approval_id)) continue;
      notifiedIdsRef.current.add(item.approval_id);
      if (!document.hidden) continue;
      const summary = item.command.length > 120 ? `${item.command.slice(0, 117)}...` : item.command;
      const notice = new Notification("mcp-term: Approval Required", {
        body: `${item.workspace_id}: ${summary}`,
        tag: item.approval_id,
        requireInteraction: true,
      });
      notice.onclick = () => {
        window.focus();
        notice.close();
      };
    }
  }, [pendingApprovals, desktopNotificationsEnabled]);

  const escapeSet = new Set(escapeBinaries);
  const riskyMissing = current
    ? current.missing_commands.filter((cmd) => escapeSet.has(cmd))
    : [];
  const totalWindowSec = current ? Math.max(1, current.expires_at - current.created_at) : 1;
  const remainingSec = current ? Math.max(0, current.expires_at - nowSec) : 0;
  const remainingDisplay = Math.ceil(remainingSec);
  const pctLeft = Math.max(0, Math.min(100, (remainingSec / totalWindowSec) * 100));
  const urgent = remainingSec <= 10;

  async function decide(decision: ApprovalDecision) {
    if (!current || busyDecision !== null) return;
    setBusyDecision(decision);
    try {
      const res = await api.resolveApproval(current.approval_id, decision);
      if (decision === "deny") {
        onNotify("Denied command.");
      } else if (decision === "allow_once") {
        onNotify("Allowed command once.");
      } else if (decision === "allow_workspace") {
        const added = res.added_commands.join(", ");
        onNotify(
          added
            ? `Allowed for this workspace session: ${added}`
            : "Allowed for this workspace session.",
        );
      } else {
        const added = res.added_commands.join(", ");
        onNotify(
          added ? `Allowed and saved to allowlist: ${added}` : "Allowed command.",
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
      className="dialog-wide overflow-hidden"
      onCancel={(e) => {
        // Require an explicit choice so pressing Escape doesn't accidentally approve or dismiss.
        e.preventDefault();
      }}
    >
      {current && (
        <div>
          {/* Live depleting urgency bar */}
          <div className="h-1 w-full" style={{ backgroundColor: "var(--surface-2)" }} aria-hidden="true">
            <div
              className="h-full transition-[width,background-color] duration-200"
              style={{
                width: `${pctLeft}%`,
                backgroundColor: urgent ? "var(--danger)" : "var(--warning)",
              }}
            />
          </div>

          <div className="p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <ShieldAlert
                  className={`w-5 h-5 shrink-0 ${urgent ? "text-danger" : "text-warning"}`}
                  aria-hidden="true"
                />
                <div>
                  <h1 id={titleId} className="text-base font-semibold tracking-tight leading-tight">
                    Allowlist Approval Required
                  </h1>
                  <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
                    {current.reason}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {pendingApprovals.length > 1 && (
                  <span className="badge-neutral tabular-nums">
                    1 of {pendingApprovals.length}
                  </span>
                )}
                <span className={`${urgent ? "badge-danger" : "badge-warning"} mono tabular-nums`}>
                  {remainingDisplay}s
                </span>
              </div>
            </div>

            <div
              className="rounded-lg border p-3.5 space-y-2.5"
              style={{ backgroundColor: "var(--surface-2)", borderColor: "var(--border)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap gap-x-4 gap-y-1 min-w-0" style={{ color: "var(--muted)" }}>
                  <span>
                    Workspace: <code className="mono font-medium" style={{ color: "var(--text)" }}>{current.workspace_id}</code>
                  </span>
                  <span className="break-all">
                    CWD: <code className="mono font-medium" style={{ color: "var(--text)" }}>{current.cwd}</code>
                  </span>
                </div>
                <CopyButton value={current.command} label="command" text="Copy" onNotify={onNotify} />
              </div>

              <pre
                className="mono text-xs whitespace-pre-wrap break-all p-3 rounded-md border overflow-x-auto scroller max-h-48"
                style={{
                  backgroundColor: "var(--code-bg)",
                  borderColor: "var(--border)",
                  color: "var(--text)",
                }}
              >
                <span className="select-none mr-1.5" style={{ color: "var(--subtle)" }}>$</span>
                {current.command}
              </pre>

              {current.missing_commands.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                  <span style={{ color: "var(--muted)" }}>Unlisted:</span>
                  {current.missing_commands.map((cmd) => (
                    <span
                      key={cmd}
                      className={escapeSet.has(cmd) ? "badge-warning mono" : "chip mono"}
                    >
                      {cmd}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {riskyMissing.length > 0 && (
              <div className="p-3 rounded-lg border bg-warning-surface flex items-start gap-2.5 text-xs">
                <AlertTriangle className="w-4 h-4 text-warning shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <strong>Shell-escape binary:</strong>{" "}
                  <span className="mono">{riskyMissing.join(", ")}</span> can invoke arbitrary
                  commands if added to the allowlist.
                </div>
              </div>
            )}

            {!current.can_always_allow && (
              <p className="text-xs" style={{ color: "var(--muted)" }}>
                Workspace and permanent allow options are unavailable because this command uses
                syntax or path rules outside the simple command allowlist. You can still allow this
                invocation once.
              </p>
            )}

            <div
              className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t"
              style={{ borderColor: "var(--border)" }}
            >
              <button
                ref={denyBtnRef}
                type="button"
                className="btn-danger text-xs"
                autoFocus
                disabled={busyDecision !== null}
                onClick={() => decide("deny")}
              >
                {busyDecision === "deny" ? "Denying..." : "Deny"}
              </button>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className={
                    riskyMissing.length > 0 || !current.can_always_allow
                      ? "btn-primary text-xs"
                      : "btn-secondary text-xs"
                  }
                  disabled={busyDecision !== null}
                  onClick={() => decide("allow_once")}
                >
                  {busyDecision === "allow_once" ? "Allowing..." : "Allow Once"}
                </button>
                {current.can_always_allow && (
                  <>
                    <button
                      type="button"
                      className="btn-secondary text-xs"
                      disabled={busyDecision !== null}
                      onClick={() => decide("allow_workspace")}
                    >
                      {busyDecision === "allow_workspace"
                        ? "Allowing..."
                        : `Workspace (${current.missing_commands.join(", ")})`}
                    </button>
                    <button
                      type="button"
                      className={
                        riskyMissing.length > 0
                          ? "btn-secondary text-xs text-warning"
                          : "btn-primary text-xs"
                      }
                      disabled={busyDecision !== null}
                      onClick={() => decide("always_allow")}
                    >
                      {busyDecision === "always_allow"
                        ? "Saving..."
                        : `Always Allow (${current.missing_commands.join(", ")})`}
                    </button>
                  </>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </dialog>
  );
}
