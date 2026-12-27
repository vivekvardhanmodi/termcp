import { type FormEvent, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowUpRight,
  CheckCircle2,
  ChevronRight,
  Eye,
  EyeOff,
  KeyRound,
  Save,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { api } from "../api";
import type { OverviewSnapshot } from "../types";
import type { NavOptions, NavTabId } from "./CommandPalette";
import { ConfirmDialog } from "./ConfirmDialog";
import { CopyButton, SegmentedControl } from "./ui";

interface SetupViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
  onNavigate?: (tab: NavTabId, options?: NavOptions) => void;
}

export function SetupView({ snapshot, onNotify, onRefresh, onNavigate }: SetupViewProps) {
  const { secrets, tunnel, serve } = snapshot;
  const clientIdRef = useRef<HTMLInputElement>(null);

  const [googleClientId, setGoogleClientId] = useState("");
  const [googleClientSecret, setGoogleClientSecret] = useState("");
  const [showClientSecret, setShowClientSecret] = useState(false);
  const [allowedEmail, setAllowedEmail] = useState(secrets.allowed_email);
  const [baseUrl, setBaseUrl] = useState(secrets.base_url);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [initBusy, setInitBusy] = useState(false);
  const [restartBusy, setRestartBusy] = useState(false);
  const [regenOpen, setRegenOpen] = useState(false);
  const [clientTab, setClientTab] = useState<"json" | "claude" | "curl">("json");

  useEffect(() => {
    if (!dirty) {
      setAllowedEmail(secrets.allowed_email);
      setBaseUrl(secrets.base_url);
    }
  }, [secrets.allowed_email, secrets.base_url, dirty]);

  const trimmedBase = baseUrl.trim().replace(/\/+$/, "");
  const hasPlaceholderBase =
    trimmedBase.includes("<machine>") || trimmedBase.includes("<tailnet>");
  const effectiveBase =
    (!hasPlaceholderBase && trimmedBase) ||
    (tunnel.dns_name ? `https://${tunnel.dns_name}` : "");
  const redirectUri = effectiveBase ? `${effectiveBase}/auth/callback` : "";
  const mcpUrl = effectiveBase ? `${effectiveBase}/mcp` : "";
  const anyBusy = saving || initBusy || restartBusy;
  const hasChanges =
    googleClientId.trim().length > 0 ||
    googleClientSecret.trim().length > 0 ||
    allowedEmail !== secrets.allowed_email ||
    baseUrl !== secrets.base_url;

  const missingOAuthParts: string[] = [];
  if (!secrets.google_client_id_set) missingOAuthParts.push("Client ID");
  if (!secrets.google_client_secret_set) missingOAuthParts.push("Client Secret");
  if (!secrets.allowed_email) missingOAuthParts.push("Allowed email");
  if (!secrets.base_url || secrets.base_url.includes("<machine>")) {
    missingOAuthParts.push("Base URL");
  }
  const oauthStatusLabel = secrets.oauth_configured
    ? "Configured"
    : missingOAuthParts.length > 0
      ? `Needs ${missingOAuthParts.join(", ")}`
      : "Incomplete";

  const keysConfigured = secrets.jwt_signing_key_set && secrets.storage_encryption_key_set;
  const stepsReady =
    Number(secrets.exists) + Number(Boolean(tunnel.dns_name)) + Number(secrets.oauth_configured);

  async function handleInit() {
    setInitBusy(true);
    try {
      const res = await api.initRuntime();
      const refreshed = await onRefresh();
      if (!refreshed) {
        onNotify("Initialized runtime, but failed to refresh Control Plane state.", true);
        return;
      }
      onNotify(
        res.config_created
          ? "Initialized config.toml, secrets.env, and directories."
          : "Verified directories and initialized missing secrets.",
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setInitBusy(false);
    }
  }

  async function handleSaveSecrets(e: FormEvent) {
    e.preventDefault();
    if (!hasChanges) return;
    setSaving(true);
    try {
      await api.updateSecrets({
        ...(googleClientId.trim() ? { google_client_id: googleClientId.trim() } : {}),
        ...(googleClientSecret.trim()
          ? { google_client_secret: googleClientSecret.trim() }
          : {}),
        allowed_email: allowedEmail.trim(),
        base_url: baseUrl.trim(),
      });
      setGoogleClientId("");
      setGoogleClientSecret("");
      setShowClientSecret(false);
      setDirty(false);
      const refreshed = await onRefresh();
      if (!refreshed) {
        onNotify("Updated secrets.env, but failed to refresh Control Plane state.", true);
        return;
      }
      onNotify("Updated secrets.env (mode 0600).");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSaving(false);
    }
  }

  async function handleRegenerateKeys() {
    setSaving(true);
    try {
      await api.updateSecrets({ regenerate_keys: true });
      const refreshed = await onRefresh();
      if (!refreshed) {
        onNotify("Regenerated keys, but failed to refresh Control Plane state.", true);
        return;
      }
      onNotify("Regenerated JWT & storage encryption keys. Restart serve to apply.");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSaving(false);
      setRegenOpen(false);
    }
  }

  async function handleRestartServer() {
    setRestartBusy(true);
    try {
      const res = await api.restartServe(serve.host || "127.0.0.1", serve.port || 8000);
      const refreshed = await onRefresh();
      if (!res.serve.running) {
        onNotify("MCP Server failed to stay running after restart. Check Server Log Tail.", true);
        return;
      }
      if (!refreshed) {
        onNotify("MCP Server restarted, but failed to refresh Control Plane state.", true);
        return;
      }
      onNotify("MCP Server restarted.");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setRestartBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight">Setup &amp; secrets</h1>

      {serve.restart_required_for_secrets && (
        <div
          role="alert"
          className="card p-3.5 bg-warning-surface flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 text-xs">
            <ShieldAlert className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
            <span>
              <code className="mono">mcp-term serve</code> reads <code className="mono">secrets.env</code> on startup.
              Restart the server for your changes to take effect.
            </span>
          </div>
          <button
            type="button"
            className="btn-primary text-xs min-h-8 h-8 px-3 shrink-0"
            disabled={anyBusy}
            onClick={handleRestartServer}
          >
            {restartBusy ? "Restarting..." : "Restart server"}
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left column: Readiness Checklist & OAuth Endpoints */}
        <section className="card p-5 space-y-4 lg:col-span-5">
          <div className="space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h2 className="text-base font-semibold tracking-tight">Readiness</h2>
                  <span className={stepsReady === 3 ? "badge-success tabular-nums" : "badge-warning tabular-nums"}>
                    {stepsReady} / 3
                  </span>
                </div>
                <p className="text-[11px] mono truncate mt-0.5" style={{ color: "var(--muted)" }} title={secrets.path}>
                  {secrets.path}
                </p>
              </div>
              <button
                type="button"
                className="btn-secondary min-h-7 h-7 px-2.5 py-0 text-xs shrink-0"
                disabled={anyBusy}
                onClick={handleInit}
              >
                <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
                {initBusy ? "Running..." : "Init / Repair"}
              </button>
            </div>

            <div className="h-1.5 w-full rounded-full overflow-hidden" style={{ backgroundColor: "var(--surface-2)" }} aria-hidden="true">
              <div
                className="h-full rounded-full transition-[width] duration-300"
                style={{
                  width: `${(stepsReady / 3) * 100}%`,
                  backgroundColor: stepsReady === 3 ? "var(--success)" : "var(--warning)",
                }}
              />
            </div>
          </div>

          <ol className="border rounded-lg divide-y text-xs" style={{ borderColor: "var(--border)" }}>
            <li className="px-3.5 py-2.5 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
              <div className="flex items-center gap-3 min-w-0">
                {secrets.exists ? (
                  <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
                ) : (
                  <span
                    className="w-4 h-4 rounded-full border flex items-center justify-center text-[11px] font-semibold tabular-nums shrink-0"
                    style={{ borderColor: "var(--border-strong)", color: "var(--muted)" }}
                    aria-hidden="true"
                  >
                    1
                  </span>
                )}
                <div className="min-w-0">
                  <div className="font-semibold">1. Runtime files</div>
                  <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                    {secrets.exists ? "secrets.env ready (0600)" : "Initialize config & secrets"}
                  </div>
                </div>
              </div>
              {!secrets.exists && (
                <button
                  type="button"
                  disabled={anyBusy}
                  className="btn-secondary min-h-6 h-6 px-2 py-0 text-[11px] shrink-0"
                  onClick={handleInit}
                >
                  Run
                </button>
              )}
            </li>

            <li className="px-3.5 py-2.5 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
              <div className="flex items-center gap-3 min-w-0">
                {tunnel.dns_name ? (
                  <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
                ) : (
                  <AlertCircle className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
                )}
                <div className="min-w-0">
                  <div className="font-semibold">2. Tailscale node</div>
                  <div className="mono text-[11px] truncate" style={{ color: "var(--muted)" }}>
                    {tunnel.dns_name ?? "Not connected"}
                  </div>
                </div>
              </div>
              {onNavigate && (
                <button
                  type="button"
                  className="btn-secondary min-h-6 h-6 px-2 py-0 text-[11px] shrink-0"
                  onClick={() => onNavigate("overview")}
                >
                  Overview
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              )}
            </li>

            <li className="px-3.5 py-2.5 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
              <div className="flex items-center gap-3 min-w-0">
                {secrets.oauth_configured ? (
                  <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
                ) : (
                  <AlertCircle className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
                )}
                <div className="min-w-0">
                  <div className="font-semibold">3. Google OAuth</div>
                  <div className="text-[11px]" style={{ color: "var(--muted)" }}>{oauthStatusLabel}</div>
                </div>
              </div>
              {!secrets.oauth_configured && (
                <button
                  type="button"
                  className="btn-secondary min-h-6 h-6 px-2 py-0 text-[11px] shrink-0"
                  onClick={() => clientIdRef.current?.focus()}
                >
                  Configure
                </button>
              )}
            </li>
          </ol>

          {effectiveBase && (
            <div className="space-y-4">
              <div className="space-y-2">
                <h3 className="section-eyebrow">OAuth &amp; client endpoints</h3>
                <dl className="border rounded-lg divide-y text-xs" style={{ borderColor: "var(--border)" }}>
                  <div className="px-3.5 py-2.5 flex items-center justify-between gap-2" style={{ borderColor: "var(--border)" }}>
                    <div className="min-w-0">
                      <dt className="text-[11px]" style={{ color: "var(--muted)" }}>Google authorized redirect URI</dt>
                      <dd className="mono truncate font-medium mt-0.5" title={redirectUri}>{redirectUri}</dd>
                    </div>
                    <CopyButton value={redirectUri} label="Redirect URI" onNotify={onNotify} />
                  </div>
                  <div className="px-3.5 py-2.5 flex items-center justify-between gap-2" style={{ borderColor: "var(--border)" }}>
                    <div className="min-w-0">
                      <dt className="text-[11px]" style={{ color: "var(--muted)" }}>MCP server URL</dt>
                      <dd className="mono truncate font-medium mt-0.5" title={mcpUrl}>{mcpUrl}</dd>
                    </div>
                    <CopyButton value={mcpUrl} label="MCP URL" onNotify={onNotify} />
                  </div>
                </dl>
              </div>

              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="section-eyebrow">Connect an MCP client</h3>
                  <SegmentedControl<"json" | "claude" | "curl">
                    ariaLabel="Client snippet format"
                    value={clientTab}
                    onChange={setClientTab}
                    options={[
                      { value: "json", label: "JSON" },
                      { value: "claude", label: "Claude CLI" },
                      { value: "curl", label: "curl" },
                    ]}
                  />
                </div>
                {(() => {
                  const snippetLabel =
                    clientTab === "json"
                      ? "mcp-servers.json"
                      : clientTab === "claude"
                        ? "bash"
                        : "shell";
                  const snippet =
                    clientTab === "json"
                      ? JSON.stringify(
                          { mcpServers: { "mcp-term": { url: mcpUrl } } },
                          null,
                          2,
                        )
                      : clientTab === "claude"
                        ? `claude mcp add --transport http mcp-term ${mcpUrl}`
                        : `curl -i ${effectiveBase}/.well-known/oauth-authorization-server`;
                  return (
                    <div
                      className="rounded-lg border overflow-hidden"
                      style={{ borderColor: "var(--border)", backgroundColor: "var(--code-bg)" }}
                    >
                      <div
                        className="px-3 py-1.5 border-b flex items-center justify-between gap-2"
                        style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
                      >
                        <span className="mono text-[11px]" style={{ color: "var(--muted)" }}>
                          {snippetLabel}
                        </span>
                        <CopyButton
                          value={snippet}
                          label="client snippet"
                          text="Copy"
                          className="min-h-6 h-6 px-2 text-[11px]"
                          onNotify={onNotify}
                        />
                      </div>
                      <pre
                        className={`p-3 mono text-[11px] leading-relaxed ${
                          clientTab === "json"
                            ? "overflow-x-auto scroller whitespace-pre"
                            : "whitespace-pre-wrap break-all"
                        }`}
                      >
                        {snippet}
                      </pre>
                    </div>
                  );
                })()}
              </div>
            </div>
          )}
        </section>

        {/* Right Column: OAuth Form + Advanced Keys */}
        <div className="space-y-5 lg:col-span-7">
          <form
            onSubmit={handleSaveSecrets}
            className="card p-5 space-y-4"
            aria-label="OAuth and Secrets Configuration"
          >
            <div>
              <h2 className="text-base font-semibold tracking-tight">
                OAuth credentials &amp; secrets
              </h2>
              <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
                Write-only: existing secrets stay hidden. Leave blank to keep saved values.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="sec-client-id" className="text-xs font-medium">
                    Google client ID
                  </label>
                  <span className={secrets.google_client_id_set ? "badge-success" : "badge-neutral"}>
                    {secrets.google_client_id_set ? "Set" : "Missing"}
                  </span>
                </div>
                <input
                  ref={clientIdRef}
                  id="sec-client-id"
                  type="text"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder={
                    secrets.google_client_id_set
                      ? "Configured (paste to replace)"
                      : "xxxx.apps.googleusercontent.com"
                  }
                  className="input-ctrl mono text-xs"
                  value={googleClientId}
                  onChange={(e) => {
                    setDirty(true);
                    setGoogleClientId(e.target.value);
                  }}
                />
                <p className="text-[11px] mono" style={{ color: "var(--subtle)" }}>GOOGLE_CLIENT_ID</p>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="sec-client-secret" className="text-xs font-medium">
                    Google client secret
                  </label>
                  <span className={secrets.google_client_secret_set ? "badge-success" : "badge-neutral"}>
                    {secrets.google_client_secret_set ? "Set" : "Missing"}
                  </span>
                </div>
                <div className="relative">
                  <input
                    id="sec-client-secret"
                    type={showClientSecret ? "text" : "password"}
                    autoComplete="off"
                    placeholder={
                      secrets.google_client_secret_set
                        ? "Configured (paste to replace)"
                        : "GOCSPX-..."
                    }
                    className="input-ctrl mono text-xs pr-9"
                    value={googleClientSecret}
                    onChange={(e) => {
                      setDirty(true);
                      setGoogleClientSecret(e.target.value);
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => setShowClientSecret((v) => !v)}
                    aria-label={showClientSecret ? "Hide client secret" : "Show client secret"}
                    aria-pressed={showClientSecret}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded hover:bg-[var(--surface-2)] cursor-pointer"
                    style={{ color: "var(--muted)" }}
                  >
                    {showClientSecret ? (
                      <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                  </button>
                </div>
                <p className="text-[11px] mono" style={{ color: "var(--subtle)" }}>GOOGLE_CLIENT_SECRET</p>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="sec-allowed-email" className="text-xs font-medium block">
                  Allowed email
                </label>
                <input
                  id="sec-allowed-email"
                  type="email"
                  placeholder="you@gmail.com"
                  className="input-ctrl text-xs"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={allowedEmail}
                  onChange={(e) => {
                    setDirty(true);
                    setAllowedEmail(e.target.value);
                  }}
                />
                <p className="text-[11px]" style={{ color: "var(--subtle)" }}>
                  <span className="mono">ALLOWED_EMAIL</span>
                  {onNavigate && (
                    <>
                      {" "}·{" "}
                      <button
                        type="button"
                        onClick={() => onNavigate("policy")}
                        className="underline hover:opacity-80 cursor-pointer text-info"
                      >
                        Add extra emails in Policy
                      </button>
                    </>
                  )}
                </p>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="sec-base-url" className="text-xs font-medium">
                    Public base URL
                  </label>
                  {tunnel.dns_name && (!trimmedBase || hasPlaceholderBase) && (
                    <button
                      type="button"
                      className="text-[11px] text-info hover:underline cursor-pointer"
                      onClick={() => {
                        setDirty(true);
                        setBaseUrl(`https://${tunnel.dns_name}`);
                      }}
                    >
                      Use Tailscale DNS
                    </button>
                  )}
                </div>
                <input
                  id="sec-base-url"
                  type="url"
                  placeholder={
                    tunnel.dns_name
                      ? `https://${tunnel.dns_name}`
                      : "https://<node>.<tailnet>.ts.net"
                  }
                  className="input-ctrl mono text-xs"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={baseUrl}
                  onChange={(e) => {
                    setDirty(true);
                    setBaseUrl(e.target.value);
                  }}
                />
                <p className="text-[11px] mono" style={{ color: "var(--subtle)" }}>BASE_URL</p>
                {hasPlaceholderBase && (
                  <p className="text-[11px] text-warning">
                    Replace the placeholder with your Tailscale HTTPS URL and save.
                  </p>
                )}
              </div>
            </div>

            <div
              className="flex flex-wrap items-center justify-end gap-2 pt-3 border-t"
              style={{ borderColor: "var(--border)" }}
            >
              {hasChanges && (
                <button
                  type="button"
                  className="btn-secondary text-xs min-h-8 h-8 px-3"
                  disabled={anyBusy}
                  onClick={() => {
                    setGoogleClientId("");
                    setGoogleClientSecret("");
                    setShowClientSecret(false);
                    setAllowedEmail(secrets.allowed_email);
                    setBaseUrl(secrets.base_url);
                    setDirty(false);
                  }}
                >
                  Discard
                </button>
              )}
              <button
                type="submit"
                className={hasChanges ? "btn-primary text-xs min-h-8 h-8 px-3" : "btn-secondary text-xs min-h-8 h-8 px-3"}
                disabled={anyBusy || !hasChanges}
              >
                <Save className="w-3.5 h-3.5" aria-hidden="true" />
                {saving ? "Saving..." : hasChanges ? "Save secrets" : "Saved"}
              </button>
            </div>
          </form>

          {/* Advanced Cryptographic Keys */}
          <details className="card p-5 group">
            <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
              <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
                <ChevronRight
                  className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
                  style={{ color: "var(--muted)" }}
                  aria-hidden="true"
                />
                <span>Advanced: cryptographic keys</span>
              </span>
              <span className={keysConfigured ? "badge-success" : "badge-neutral"}>
                {keysConfigured ? "Configured" : "Unconfigured"}
              </span>
            </summary>

            <div className="space-y-4 pt-4">
              <dl className="border rounded-lg divide-y text-xs" style={{ borderColor: "var(--border)" }}>
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                  <div>
                    <dt className="font-medium">JWT signing key</dt>
                    <dd className="mono text-[11px]" style={{ color: "var(--muted)" }}>JWT_SIGNING_KEY</dd>
                  </div>
                  <span className={secrets.jwt_signing_key_set ? "badge-success" : "badge-neutral"}>
                    {secrets.jwt_signing_key_set ? "Set" : "Missing"}
                  </span>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-3" style={{ borderColor: "var(--border)" }}>
                  <div>
                    <dt className="font-medium">Storage encryption key</dt>
                    <dd className="mono text-[11px]" style={{ color: "var(--muted)" }}>STORAGE_ENCRYPTION_KEY</dd>
                  </div>
                  <span className={secrets.storage_encryption_key_set ? "badge-success" : "badge-neutral"}>
                    {secrets.storage_encryption_key_set ? "Set" : "Missing"}
                  </span>
                </div>
              </dl>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs max-w-md" style={{ color: "var(--muted)" }}>
                  Regenerating keys invalidates existing OAuth tokens on disk and requires re-authenticating
                  after restarting the server.
                </p>
                <button
                  type="button"
                  className="btn-secondary text-xs min-h-8 h-8 px-3 text-danger shrink-0"
                  disabled={anyBusy}
                  onClick={() => setRegenOpen(true)}
                >
                  <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                  Regenerate keys
                </button>
              </div>
            </div>
          </details>
        </div>
      </div>

      <ConfirmDialog
        open={regenOpen}
        title="Regenerate Cryptographic Keys?"
        description="This replaces JWT_SIGNING_KEY and STORAGE_ENCRYPTION_KEY in secrets.env. Existing OAuth tokens stored on disk will become invalid and you will need to reconnect after restarting the server."
        confirmLabel="Regenerate keys"
        busy={saving}
        onCancel={() => {
          if (!saving) setRegenOpen(false);
        }}
        onConfirm={handleRegenerateKeys}
      />
    </div>
  );
}
