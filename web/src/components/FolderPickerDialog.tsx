import { Fragment, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ArrowUp,
  ChevronRight,
  Folder,
  Home,
  Search,
  X,
} from "lucide-react";
import { api } from "../api";
import type { DirectoryEntry } from "../types";

export interface QuickPathOption {
  label: string;
  path: string;
}

interface FolderPickerDialogProps {
  open: boolean;
  initialPath?: string;
  quickPaths?: QuickPathOption[];
  onSelect: (path: string) => void;
  onClose: () => void;
}

function buildBreadcrumbs(absPath: string): { label: string; path: string }[] {
  const parts = absPath.split("/").filter(Boolean);
  const crumbs: { label: string; path: string }[] = [{ label: "/", path: "/" }];
  let acc = "";
  for (const part of parts) {
    acc += `/${part}`;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}

function normalizeQuickKey(p: string): string {
  const trimmed = p.trim();
  return trimmed.length > 1 ? trimmed.replace(/\/+$/, "") : trimmed;
}

export function FolderPickerDialog({
  open,
  initialPath = "",
  quickPaths = [],
  onSelect,
  onClose,
}: FolderPickerDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const showHiddenRef = useRef(false);
  const titleId = useId();
  const pathInputId = useId();
  const filterInputId = useId();

  const [currentPath, setCurrentPath] = useState("");
  const [pathInput, setPathInput] = useState("");
  const [parentPath, setParentPath] = useState<string | null>(null);
  const [homePath, setHomePath] = useState("");
  const [entries, setEntries] = useState<DirectoryEntry[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [showHidden, setShowHidden] = useState(false);
  const [filterText, setFilterText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadDir(targetPath: string | undefined, includeHidden: boolean) {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const data = await api.listDirectories(targetPath, includeHidden, controller.signal);
      if (controller.signal.aborted) return;
      setCurrentPath(data.path);
      setPathInput(data.path);
      setParentPath(data.parent);
      setHomePath(data.home);
      setEntries(data.entries);
      setTruncated(data.truncated);
      setFilterText("");
    } catch (err) {
      if (controller.signal.aborted) return;
      if (targetPath && targetPath.trim()) {
        setPathInput(targetPath.trim());
      }
      setEntries([]);
      setTruncated(false);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open) {
      if (!el.open) {
        el.returnValue = "";
        el.showModal();
      }
      setFilterText("");
      void loadDir(initialPath.trim() || undefined, showHiddenRef.current);
    } else {
      abortRef.current?.abort();
      if (el.open) {
        el.close();
        el.returnValue = "";
      }
    }
  }, [open, initialPath]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  // Fallback light-dismiss for browsers without <dialog closedby="any">
  useEffect(() => {
    const el = dialogRef.current;
    if (!el || "closedBy" in HTMLDialogElement.prototype) return;
    const isOutside = (e: PointerEvent) => {
      const r = el.getBoundingClientRect();
      return (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      );
    };
    let pressedOutside = false;
    const onDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) {
        el.close();
      }
      pressedOutside = false;
    };
    el.addEventListener("pointerdown", onDown);
    el.addEventListener("pointerup", onUp);
    return () => {
      el.removeEventListener("pointerdown", onDown);
      el.removeEventListener("pointerup", onUp);
    };
  }, []);

  const breadcrumbs = useMemo(
    () => (currentPath ? buildBreadcrumbs(currentPath) : []),
    [currentPath],
  );

  const dedupedQuickPaths = useMemo(() => {
    const out: QuickPathOption[] = [];
    const seen = new Set<string>();
    const add = (opt: QuickPathOption) => {
      const key = normalizeQuickKey(opt.path);
      if (!key || seen.has(key)) return;
      seen.add(key);
      out.push(opt);
    };
    if (homePath) add({ label: "Home", path: homePath });
    for (const opt of quickPaths) {
      add(opt);
    }
    add({ label: "Root", path: "/" });
    return out;
  }, [homePath, quickPaths]);

  const filteredEntries = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((entry) => entry.name.toLowerCase().includes(q));
  }, [entries, filterText]);

  function handlePathSubmit(e: React.FormEvent) {
    e.preventDefault();
    void loadDir(pathInput.trim() || undefined, showHidden);
  }

  function handleToggleHidden(checked: boolean) {
    showHiddenRef.current = checked;
    setShowHidden(checked);
    void loadDir(currentPath || pathInput.trim() || undefined, checked);
  }

  function handleSelectCurrent() {
    if (!currentPath || loading || error) return;
    onSelect(currentPath);
    onClose();
  }

  return (
    <dialog
      ref={dialogRef}
      className="dialog-wide"
      aria-labelledby={titleId}
      {...({ closedby: "any" } as Record<string, string>)}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClose={() => {
        if (dialogRef.current) dialogRef.current.returnValue = "";
        if (open) onClose();
      }}
    >
      <div className="p-5 flex flex-col gap-3.5 max-h-[min(85vh,42rem)]">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h1 id={titleId} className="text-base font-semibold tracking-tight">
              Select Workspace Folder
            </h1>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Click a folder to open it, then choose &ldquo;Select This Folder&rdquo;.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close folder picker"
            className="btn-secondary min-h-8 h-8 w-8 p-0 shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Navigation bar */}
        <form onSubmit={handlePathSubmit} className="flex items-center gap-2">
          <button
            type="button"
            className="btn-secondary min-h-9 h-9 w-9 p-0 shrink-0"
            title="Parent directory"
            aria-label="Go to parent directory"
            disabled={loading || !parentPath}
            onClick={() => parentPath && void loadDir(parentPath, showHidden)}
          >
            <ArrowUp className="w-4 h-4" aria-hidden="true" />
          </button>
          <button
            type="button"
            className="btn-secondary min-h-9 h-9 w-9 p-0 shrink-0"
            title="Home directory"
            aria-label="Go to home directory"
            disabled={loading}
            onClick={() => void loadDir(homePath || undefined, showHidden)}
          >
            <Home className="w-4 h-4" aria-hidden="true" />
          </button>
          <label htmlFor={pathInputId} className="sr-only">
            Directory path
          </label>
          <input
            id={pathInputId}
            type="text"
            autoFocus
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            placeholder="/path/to/folder"
            className="input-ctrl mono text-xs min-w-0 flex-1"
            spellCheck={false}
          />
          <button
            type="submit"
            className="btn-secondary text-xs min-h-9 h-9 px-3 shrink-0"
            disabled={loading}
          >
            Go
          </button>
        </form>

        {/* Quick jumps + Breadcrumbs */}
        <div className="space-y-2">
          {dedupedQuickPaths.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-medium" style={{ color: "var(--muted)" }}>
                Quick jump:
              </span>
              {dedupedQuickPaths.map((opt) => {
                const active =
                  !error &&
                  currentPath &&
                  normalizeQuickKey(currentPath) === normalizeQuickKey(opt.path);
                return (
                  <button
                    key={opt.path}
                    type="button"
                    title={opt.path}
                    onClick={() => void loadDir(opt.path, showHidden)}
                    className={`chip px-2 py-0.5 text-[11px] cursor-pointer hover:brightness-110 ${
                      active ? "font-semibold" : ""
                    }`}
                    style={
                      active
                        ? {
                            borderColor: "var(--focus-ring)",
                            color: "var(--text)",
                          }
                        : { color: "var(--muted)" }
                    }
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          )}

          {breadcrumbs.length > 0 && !error && (
            <nav
              aria-label="Current path"
              className="flex flex-wrap items-center gap-0.5 text-xs mono"
            >
              {breadcrumbs.map((crumb, idx) => {
                const isLast = idx === breadcrumbs.length - 1;
                return (
                  <Fragment key={crumb.path}>
                    {idx > 1 && (
                      <ChevronRight
                        className="w-3 h-3 shrink-0"
                        style={{ color: "var(--muted)" }}
                        aria-hidden="true"
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => void loadDir(crumb.path, showHidden)}
                      className={`px-1 py-0.5 rounded hover:bg-[var(--surface-2)] cursor-pointer ${
                        isLast ? "font-semibold" : ""
                      }`}
                      style={isLast ? { color: "var(--text)" } : { color: "var(--muted)" }}
                      aria-current={isLast ? "location" : undefined}
                    >
                      {crumb.label}
                    </button>
                  </Fragment>
                );
              })}
            </nav>
          )}
        </div>

        {/* Filter & hidden toggle */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="relative flex-1 min-w-44">
            <Search
              className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <label htmlFor={filterInputId} className="sr-only">
              Filter folders
            </label>
            <input
              id={filterInputId}
              type="search"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Filter subfolders..."
              className="input-ctrl text-xs min-h-8 h-8 pl-8 pr-2.5"
              disabled={loading || Boolean(error)}
            />
          </div>
          <label className="inline-flex items-center gap-2 text-xs cursor-pointer shrink-0 select-none">
            <input
              type="checkbox"
              checked={showHidden}
              onChange={(e) => handleToggleHidden(e.target.checked)}
            />
            <span style={{ color: "var(--muted)" }}>Show hidden</span>
          </label>
        </div>

        {/* Folder list */}
        <div
          className="h-72 overflow-y-auto scroller rounded-lg border"
          style={{
            backgroundColor: "var(--input-bg)",
            borderColor: "var(--border)",
          }}
        >
          {loading ? (
            <div className="h-full flex items-center justify-center text-xs" style={{ color: "var(--muted)" }}>
              Loading folders...
            </div>
          ) : error ? (
            <div className="h-full flex flex-col items-center justify-center gap-3 p-4 text-center">
              <p className="text-xs text-danger mono break-all">{error}</p>
              <button
                type="button"
                className="btn-secondary text-xs min-h-8 h-8 px-3"
                onClick={() => void loadDir(homePath || undefined, showHidden)}
              >
                <Home className="w-3.5 h-3.5" aria-hidden="true" />
                Go to Home
              </button>
            </div>
          ) : filteredEntries.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center gap-1 p-4 text-center text-xs" style={{ color: "var(--muted)" }}>
              {entries.length === 0 ? (
                <>
                  <span>No subfolders in this directory.</span>
                  <span>You can still select the current folder below.</span>
                </>
              ) : (
                <span>No folders match &ldquo;{filterText.trim()}&rdquo;.</span>
              )}
            </div>
          ) : (
            <ul className="divide-y divide-[var(--border)]">
              {filteredEntries.map((entry) => (
                <li key={entry.path}>
                  <button
                    type="button"
                    onClick={() => void loadDir(entry.path, showHidden)}
                    className="w-full px-3 py-2 flex items-center justify-between gap-2 text-left text-sm hover:bg-[var(--surface-2)] cursor-pointer transition-colors"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Folder
                        className="w-4 h-4 shrink-0"
                        style={{ color: "var(--muted)" }}
                        aria-hidden="true"
                      />
                      <span className="mono text-xs truncate">{entry.name}</span>
                    </span>
                    <ChevronRight
                      className="w-3.5 h-3.5 shrink-0"
                      style={{ color: "var(--muted)" }}
                      aria-hidden="true"
                    />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        {truncated && !error && (
          <p className="text-[11px]" style={{ color: "var(--warning)" }}>
            Showing the first 500 folders alphabetically. Use the path bar above to jump directly.
          </p>
        )}

        {/* Footer */}
        <div
          className="pt-3 border-t flex flex-wrap items-center justify-between gap-3"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="min-w-0 flex-1 text-xs mono truncate" style={{ color: "var(--muted)" }} title={currentPath}>
            {currentPath || "—"}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button type="button" className="btn-secondary text-sm" onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              className="btn-primary text-sm"
              disabled={loading || Boolean(error) || !currentPath}
              onClick={handleSelectCurrent}
            >
              Select This Folder
            </button>
          </div>
        </div>
      </div>
    </dialog>
  );
}
