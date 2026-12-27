import { Component, type ErrorInfo, type ReactNode, useEffect, useState } from "react";
import { Box, Check, Copy, ShieldCheck, ShieldOff } from "lucide-react";
import type { SecurityMode } from "../types";

export class ErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error is displayed in fallback UI.
  }

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen flex items-center justify-center p-6">
          <div className="card max-w-md w-full p-6 space-y-4">
            <h1 className="text-base font-semibold tracking-tight text-danger">
              Control Plane UI Error
            </h1>
            <p className="text-xs mono break-words" style={{ color: "var(--muted)" }}>
              {this.state.error.message}
            </p>
            <button
              type="button"
              className="btn-primary"
              onClick={() => window.location.reload()}
            >
              Reload Control Plane
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function BrandMark({ className = "w-6 h-6" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 28 28"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <rect width="28" height="28" rx="7" fill="var(--primary-bg)" />
      <path
        d="M8 10.25L12.25 14L8 17.75"
        stroke="var(--primary-fg)"
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M14.75 17.75H20"
        stroke="var(--accent)"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
    </svg>
  );
}

export type DotTone = "success" | "warning" | "danger" | "info" | "muted";

export function StatusDot({
  tone,
  size = "sm",
  title,
}: {
  tone: DotTone;
  size?: "xs" | "sm" | "md";
  title?: string;
}) {
  const colorMap: Record<DotTone, string> = {
    success: "var(--success)",
    warning: "var(--warning)",
    danger: "var(--danger)",
    info: "var(--info)",
    muted: "var(--subtle)",
  };
  const dim = size === "xs" ? "w-1.5 h-1.5" : size === "md" ? "w-2.5 h-2.5" : "w-2 h-2";
  return (
    <span
      title={title}
      aria-hidden="true"
      className={`inline-block rounded-full shrink-0 ${dim}`}
      style={{ backgroundColor: colorMap[tone] }}
    />
  );
}

export function ModeBadge({
  mode,
  compact = false,
}: {
  mode: SecurityMode | string;
  compact?: boolean;
}) {
  const meta =
    mode === "sandbox"
      ? { cls: "badge-success", Icon: Box }
      : mode === "unrestricted"
        ? { cls: "badge-danger", Icon: ShieldOff }
        : { cls: "badge-info", Icon: ShieldCheck };
  const Icon = meta.Icon;
  return (
    <span className={`${meta.cls} mono`}>
      {!compact && <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />}
      {mode}
    </span>
  );
}

export function CopyButton({
  value,
  label,
  text,
  className = "",
  onNotify,
}: {
  value: string;
  label: string;
  text?: string;
  className?: string;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const id = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(id);
  }, [copied]);

  function handleCopy() {
    navigator.clipboard
      .writeText(value)
      .then(() => {
        setCopied(true);
        if (onNotify) onNotify(`Copied ${label}.`);
      })
      .catch(() => {
        if (onNotify) onNotify(`Could not copy ${label}.`, true);
      });
  }

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        handleCopy();
      }}
      aria-label={copied ? `Copied ${label}` : `Copy ${label}`}
      title={copied ? "Copied" : `Copy ${label}`}
      className={`btn-secondary min-h-7 h-7 px-2 py-0 text-xs shrink-0 ${className}`}
    >
      {copied ? (
        <Check className="w-3.5 h-3.5 text-success" aria-hidden="true" />
      ) : (
        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
      )}
      {text && <span>{copied ? "Copied" : text}</span>}
    </button>
  );
}

export function Switch({
  id,
  checked,
  disabled = false,
  onChange,
  label,
  description,
}: {
  id?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
  label?: ReactNode;
  description?: ReactNode;
}) {
  const toggle = (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="switch-btn"
    >
      <span className="switch-thumb" aria-hidden="true" />
    </button>
  );

  if (!label) return toggle;

  return (
    <div className="flex items-start gap-2.5">
      <div className="pt-0.5">{toggle}</div>
      <div className="min-w-0 flex-1">
        <label
          htmlFor={id}
          className={`text-xs font-medium leading-snug block ${disabled ? "opacity-50" : "cursor-pointer"}`}
        >
          {label}
        </label>
        {description && (
          <p className="text-[11px] leading-snug mt-0.5" style={{ color: "var(--muted)" }}>
            {description}
          </p>
        )}
      </div>
    </div>
  );
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  disabled = false,
  className = "",
}: {
  value: T;
  options: { value: T; label: ReactNode; title?: string; disabled?: boolean }[];
  onChange: (next: T) => void;
  ariaLabel: string;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <div role="radiogroup" aria-label={ariaLabel} className={`seg-group ${className}`}>
      {options.map((opt) => {
        const selected = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={selected}
            title={opt.title}
            disabled={disabled || opt.disabled}
            onClick={() => onChange(opt.value)}
            className="seg-btn"
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

export function SkeletonOverview() {
  return (
    <div className="space-y-5" aria-busy="true" aria-label="Loading Control Plane">
      <div className="flex items-center justify-between gap-3">
        <div className="space-y-2">
          <div className="skeleton-line h-6 w-36" />
          <div className="skeleton-line h-3.5 w-64" />
        </div>
        <div className="skeleton-line h-8 w-40" />
      </div>
      <div className="skeleton-line h-14 w-full rounded-xl" />
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card p-5 space-y-4">
          <div className="skeleton-line h-4 w-24" />
          <div className="skeleton-line h-6 w-32" />
          <div className="space-y-2.5 pt-2">
            <div className="skeleton-line h-4 w-full" />
            <div className="skeleton-line h-4 w-full" />
            <div className="skeleton-line h-4 w-3/4" />
          </div>
          <div className="skeleton-line h-8 w-28" />
        </div>
        <div className="card p-5 space-y-4">
          <div className="skeleton-line h-4 w-24" />
          <div className="skeleton-line h-6 w-32" />
          <div className="space-y-2.5 pt-2">
            <div className="skeleton-line h-4 w-full" />
            <div className="skeleton-line h-4 w-5/6" />
          </div>
          <div className="skeleton-line h-8 w-28" />
        </div>
        <div className="card p-5 space-y-4">
          <div className="skeleton-line h-4 w-24" />
          <div className="skeleton-line h-6 w-40" />
          <div className="space-y-2.5 pt-2">
            <div className="skeleton-line h-4 w-full" />
            <div className="skeleton-line h-4 w-full" />
            <div className="skeleton-line h-4 w-2/3" />
          </div>
          <div className="skeleton-line h-8 w-full" />
        </div>
      </div>
      <div className="card p-5 space-y-3">
        <div className="skeleton-line h-5 w-44" />
        <div className="skeleton-line h-36 w-full" />
      </div>
    </div>
  );
}
