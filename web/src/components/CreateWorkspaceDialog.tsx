import { useEffect, useId, useMemo, useRef, useState } from "react";
import { FolderOpen, SlidersHorizontal, X } from "lucide-react";
import { api } from "../api";
import type {
  McpTermConfig,
  SecurityMode,
  WorkspacePolicyOverride,
} from "../types";
import { resolveDraftModeRule } from "../utils/policy";
import { FolderPickerDialog, type QuickPathOption } from "./FolderPickerDialog";
import {
  WorkspacePolicyEditor,
  compactPolicyOverride,
  countPolicyOverrides,
} from "./WorkspacePolicyEditor";
import { ModeBadge, SegmentedControl, Switch } from "./ui";

interface CreateWorkspaceDialogProps {
  open: boolean;
  config: McpTermConfig;
  escapeBinaries: string[];
  onClose: () => void;
  onCreated: (msg: string) => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function CreateWorkspaceDialog({
  open,
  config,
  escapeBinaries,
  onClose,
  onCreated,
  onNotify,
}: CreateWorkspaceDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const pathInputRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const [createPath, setCreatePath] = useState("");
  const [createKey, setCreateKey] = useState("");
  const [createMode, setCreateMode] = useState<SecurityMode | "auto">("auto");
  const [createSaveRule, setCreateSaveRule] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [overrideDraft, setOverrideDraft] = useState<WorkspacePolicyOverride>({});
  const [folderPickerOpen, setFolderPickerOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open && !el.open) {
      el.showModal();
      window.setTimeout(() => pathInputRef.current?.focus(), 0);
    } else if (!open) {
      setFolderPickerOpen(false);
      if (el.open) {
        el.close();
      }
    }
  }, [open]);

  const resolvedRule =
    createMode === "auto" && createPath.trim()
      ? resolveDraftModeRule(createPath, config)
      : null;
  const effectiveMode: SecurityMode =
    createMode === "auto" ? (resolvedRule?.effective_mode ?? config.mode) : createMode;
  const sandboxRequiresRule = createMode === "sandbox" && config.mode !== "sandbox";
  const overrideCount = countPolicyOverrides(overrideDraft);

  const folderPickerQuickPaths = useMemo<QuickPathOption[]>(() => {
    const items: QuickPathOption[] = [];
    if (config.sandbox.workspace_dir.trim()) {
      items.push({ label: "Sandbox", path: config.sandbox.workspace_dir.trim() });
    }
    for (const root of config.allowlist.allowed_roots.slice(0, 4)) {
      const cleaned = root.trim();
      if (!cleaned) continue;
      const parts = cleaned.replace(/\/+$/, "").split("/").filter(Boolean);
      items.push({ label: parts[parts.length - 1] || "/", path: cleaned });
    }
    return items;
  }, [config.allowlist.allowed_roots, config.sandbox.workspace_dir]);

  const folderPickerInitialPath =
    createPath.trim() ||
    (effectiveMode === "sandbox" ? config.sandbox.workspace_dir.trim() : "");

  function resetForm() {
    setCreatePath("");
    setCreateKey("");
    setCreateMode("auto");
    setCreateSaveRule(false);
    setShowSettings(false);
    setOverrideDraft({});
    setFolderPickerOpen(false);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const cleanedPath = createPath.trim();
    if (!cleanedPath) {
      onNotify("Enter an absolute directory path (e.g. /home/user/project).", true);
      return;
    }
    const modeVal = createMode === "auto" ? null : createMode;
    const saveAsRule = createSaveRule || sandboxRequiresRule;
    const compacted = compactPolicyOverride(overrideDraft);

    setSubmitting(true);
    try {
      const res = await api.createWorkspace({
        path: cleanedPath,
        key: createKey.trim() || null,
        reuse_existing: false,
        mode: modeVal,
        policy_override: compacted,
        save_as_rule: saveAsRule,
      });
      const wid = res.workspace?.workspace_id ?? "workspace";
      resetForm();
      onClose();
      await onCreated(
        saveAsRule
          ? `Created workspace ${wid} and saved path rule.`
          : `Created workspace ${wid}.`,
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className="dialog-wide"
      onCancel={(e) => {
        e.preventDefault();
        if (!submitting) onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current && !submitting) onClose();
      }}
    >
      <form onSubmit={handleSubmit} className="flex flex-col max-h-[86vh]">
        <div
          className="px-5 py-4 border-b flex items-start justify-between gap-3 shrink-0"
          style={{ borderColor: "var(--border)" }}
        >
          <div>
            <h1 id={titleId} className="text-base font-semibold tracking-tight">
              Create task workspace
            </h1>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Anchor a workspace at a host directory with optional mode and policy overrides.
            </p>
          </div>
          <button
            type="button"
            disabled={submitting}
            onClick={onClose}
            aria-label="Close create workspace dialog"
            className="btn-ghost min-h-7 h-7 w-7 p-0 shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="p-5 space-y-4 overflow-y-auto scroller">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2 space-y-1">
              <label htmlFor="create-ws-path" className="block text-xs font-medium">
                Directory path
              </label>
              <div className="flex items-center gap-2">
                <input
                  ref={pathInputRef}
                  id="create-ws-path"
                  type="text"
                  placeholder="/home/user/Projects/my-app"
                  className="input-ctrl mono text-xs min-w-0 flex-1"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  disabled={submitting}
                  value={createPath}
                  onChange={(e) => setCreatePath(e.target.value)}
                />
                <button
                  type="button"
                  className="btn-secondary text-xs min-h-9 h-9 px-3 shrink-0"
                  disabled={submitting}
                  onClick={() => setFolderPickerOpen(true)}
                >
                  <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                  Browse
                </button>
              </div>
            </div>
            <div className="space-y-1">
              <label htmlFor="create-ws-key" className="block text-xs font-medium">
                Optional key
              </label>
              <input
                id="create-ws-key"
                type="text"
                placeholder="e.g. my-app"
                className="input-ctrl mono text-xs"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                disabled={submitting}
                value={createKey}
                onChange={(e) => setCreateKey(e.target.value)}
              />
            </div>
          </div>

          <div className="space-y-2">
            <span className="block text-xs font-medium">Security mode</span>
            <div className="flex flex-wrap items-center gap-3">
              <SegmentedControl<SecurityMode | "auto">
                ariaLabel="Workspace security mode"
                value={createMode}
                disabled={submitting}
                onChange={(next) => {
                  setCreateMode(next);
                  if (next === "sandbox" && config.mode !== "sandbox") {
                    setCreateSaveRule(true);
                  }
                }}
                options={[
                  { value: "auto", label: "Auto" },
                  { value: "allowlist", label: "allowlist" },
                  { value: "sandbox", label: "sandbox" },
                  { value: "unrestricted", label: "unrestricted" },
                ]}
              />
              <span className="inline-flex items-center gap-1.5 text-xs" style={{ color: "var(--muted)" }}>
                <span>Effective:</span>
                <ModeBadge mode={effectiveMode} compact />
                {createMode === "auto" && resolvedRule?.matched_rule_root && (
                  <span className="mono text-[11px] truncate max-w-[14rem]" title={resolvedRule.matched_rule_root}>
                    via {resolvedRule.matched_rule_root}
                  </span>
                )}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <Switch
              id="create-ws-save-rule"
              checked={createSaveRule || sandboxRequiresRule}
              disabled={submitting || sandboxRequiresRule}
              onChange={setCreateSaveRule}
              label="Save as persistent mode rule"
              description={
                sandboxRequiresRule
                  ? "Required when pinning a directory to sandbox outside the default mode."
                  : "Future workspaces opened under this path inherit this mode and policy."
              }
            />

            <button
              type="button"
              className="btn-secondary text-xs min-h-8 h-8 px-2.5 shrink-0"
              onClick={() => setShowSettings((prev) => !prev)}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
              {showSettings ? "Hide overrides" : "Policy overrides"}
              {overrideCount > 0 && (
                <span className="badge-info tabular-nums">{overrideCount}</span>
              )}
            </button>
          </div>

          {showSettings && (
            <div
              className="p-4 rounded-lg border"
              style={{ backgroundColor: "var(--surface-2)", borderColor: "var(--border)" }}
            >
              <WorkspacePolicyEditor
                effectiveMode={effectiveMode}
                baseConfig={config}
                escapeBinaries={escapeBinaries}
                value={overrideDraft}
                onChange={setOverrideDraft}
                disabled={submitting}
                idPrefix="create-ws"
              />
            </div>
          )}
        </div>

        <div
          className="px-5 py-3.5 border-t flex items-center justify-end gap-2 shrink-0"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
        >
          <button
            type="button"
            className="btn-secondary text-xs"
            disabled={submitting}
            onClick={onClose}
          >
            Cancel
          </button>
          <button
            type="submit"
            className="btn-primary text-xs"
            disabled={submitting || !createPath.trim()}
          >
            {submitting ? "Creating..." : "Create Workspace"}
          </button>
        </div>
      </form>
    </dialog>

    <FolderPickerDialog
      open={folderPickerOpen}
      initialPath={folderPickerInitialPath}
      quickPaths={folderPickerQuickPaths}
      onSelect={(selected) => {
        setCreatePath(selected);
        window.setTimeout(() => pathInputRef.current?.focus(), 0);
      }}
      onClose={() => setFolderPickerOpen(false)}
    />
    </>
  );
}
