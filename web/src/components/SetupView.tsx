import { type FormEvent, useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronRight,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Save,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { api } from "../api";
import type { OverviewSnapshot } from "../types";
import { ConfirmDialog } from "./ConfirmDialog";

interface SetupViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
  onNavigate?: (tab: "overview" | "workspaces" | "policy" | "audit" | "setup") => void;
}

export function SetupView({ snapshot, onNotify, onRefresh, onNavigate }: SetupViewProps) {
  const { secrets, tunnel, serve } = snapshot;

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
  if (!secrets.allowed_email) missingOAuthParts.push("Allowed Email");
  if (!secrets.base_url || secrets.base_url.includes("<machine>")) {
    missingOAuthParts.push("Base URL");
  }
  const oauthStatusLabel = secrets.oauth_configured
    ? "Configured"
    : missingOAuthParts.length > 0
      ? `Needs ${missingOAuthParts.join(", ")}`
      : "Incomplete";

  const keysConfigured = secrets.jwt_signing_key_set && secrets.storage_encryption_key_set;

  function copyValue(label: string, val: string) {
    navigator.clipboard
      .writeText(val)
      .then(() => onNotify(`Copied ${label}.`))
      .catch(() => onNotify(`Failed to copy ${label}.`, true));
  }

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
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Setup &amp; Secrets</h1>
        <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
          Initialize runtime directories, OAuth credentials, and cryptographic keys.
        </p>
      </div>

      {serve.restart_required_for_secrets && (
        <div
          role="alert"
          className="card p-4 flex flex-wrap items-center justify-between gap-3"
          style={{
            borderColor: "color-mix(in oklab, var(--warning) 45%, transparent)",
            backgroundColor: "color-mix(in oklab, var(--warning) 10%, var(--surface))",
          }}
        >
          <div className="flex items-center gap-2.5 text-sm">
            <ShieldAlert className="w-5 h-5 text-warning shrink-0" aria-hidden="true" />
            <span>
              <code>mcp-term serve</code> reads <code>secrets.env</code> on startup. Restart the
              server for your changes to take effect.
            </span>
          </div>
          <button
            type="button"
            className="btn-primary text-xs min-h-8 h-8 px-3 py-1 shrink-0"
            disabled={anyBusy}
            onClick={handleRestartServer}
          >
            {restartBusy ? "Restarting..." : "Restart Server"}
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left Column: Onboarding Checklist & OAuth URLs */}
        <section className="card p-5 space-y-4 lg:col-span-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-base font-semibold tracking-tight">
                Runtime Initialization &amp; Onboarding
              </h2>
              <p className="text-xs mono truncate" style={{ color: "var(--muted)" }} title={secrets.path}>
                {secrets.path}
              </p>
            </div>
            <button
              type="button"
              className="btn-secondary min-h-8 h-8 px-2.5 py-1 text-xs shrink-0"
              disabled={anyBusy}
              onClick={handleInit}
            >
              <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
              {initBusy ? "Initializing..." : "Run Init / Repair"}
            </button>
          </div>

          <ol
            className="border rounded-lg divide-y divide-[var(--border)] text-xs"
            style={{ borderColor: "var(--border)" }}
          >
            <li className="px-3.5 py-2.5 flex items-center gap-3">
              {secrets.exists ? (
                <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
              ) : (
                <span
                  className="w-4 h-4 rounded-full border flex items-center justify-center text-[10px] font-semibold tabular-nums shrink-0"
                  style={{ borderColor: "var(--border-strong)", color: "var(--muted)" }}
                  aria-hidden="true"
                >
                  1
                </span>
              )}
              <div className="min-w-0 flex-1">
                <div className="font-semibold">1. Runtime Files</div>
                <div style={{ color: "var(--muted)" }}>
                  {secrets.exists ? "secrets.env ready (0600)" : "Run Init first"}
                </div>
              </div>
            </li>

            <li className="px-3.5 py-2.5 flex items-center gap-3">
              {tunnel.dns_name ? (
                <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
              ) : (
                <AlertCircle className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
              )}
              <div className="min-w-0 flex-1">
                <div className="font-semibold">2. Tailscale Node</div>
                <div className="mono truncate" style={{ color: "var(--muted)" }}>
                  {tunnel.dns_name ?? "Not connected"}
                </div>
              </div>
            </li>

            <li className="px-3.5 py-2.5 flex items-center gap-3">
              {secrets.oauth_configured ? (
                <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
              ) : (
                <AlertCircle className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
              )}
              <div className="min-w-0 flex-1">
                <div className="font-semibold">3. Google OAuth</div>
                <div style={{ color: "var(--muted)" }}>{oauthStatusLabel}</div>
              </div>
            </li>
          </ol>

          {effectiveBase && (
            <div className="space-y-2">
              <h3
                className="text-xs uppercase tracking-wider font-semibold"
                style={{ color: "var(--muted)" }}
              >
                OAuth &amp; Client Endpoints
              </h3>
              <dl
                className="border rounded-lg divide-y divide-[var(--border)] text-xs"
                style={{ borderColor: "var(--border)" }}
              >
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <dt style={{ color: "var(--muted)" }}>Google Authorized Redirect URI</dt>
                    <dd className="mono truncate font-medium mt-0.5" title={redirectUri}>
                      {redirectUri}
                    </dd>
                  </div>
                  <button
                    type="button"
                    className="btn-secondary px-2 py-1 min-h-7 h-7 text-xs shrink-0"
                    aria-label="Copy Google Redirect URI"
                    onClick={() => copyValue("Redirect URI", redirectUri)}
                  >
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <dt style={{ color: "var(--muted)" }}>Gemini MCP Server URL</dt>
                    <dd className="mono truncate font-medium mt-0.5" title={mcpUrl}>
                      {mcpUrl}
                    </dd>
                  </div>
                  <button
                    type="button"
                    className="btn-secondary px-2 py-1 min-h-7 h-7 text-xs shrink-0"
                    aria-label="Copy Gemini MCP URL"
                    onClick={() => copyValue("MCP URL", mcpUrl)}
                  >
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              </dl>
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
                OAuth Credentials &amp; Secrets
              </h2>
              <p className="text-xs" style={{ color: "var(--muted)" }}>
                Existing credentials remain write-only and are never sent back to the browser.
                Leave a credential input blank to keep its current value.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <label htmlFor="sec-client-id" className="text-xs font-medium">
                    Google Client ID
                  </label>
                  <span
                    className={`text-[11px] font-medium ${
                      secrets.google_client_id_set ? "text-success" : ""
                    }`}
                    style={!secrets.google_client_id_set ? { color: "var(--muted)" } : undefined}
                  >
                    {secrets.google_client_id_set ? "Configured" : "Unconfigured"}
                  </span>
                </div>
                <input
                  id="sec-client-id"
                  type="text"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder={
                    secrets.google_client_id_set
                      ? "Configured (paste new value to replace)"
                      : "xxxx.apps.googleusercontent.com"
                  }
                  className="input-ctrl mono text-sm"
                  value={googleClientId}
                  onChange={(e) => {
                    setDirty(true);
                    setGoogleClientId(e.target.value);
                  }}
                />
                <p className="text-[11px] mono" style={{ color: "var(--muted)" }}>
                  GOOGLE_CLIENT_ID
                </p>
              </div>

              <div className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <label htmlFor="sec-client-secret" className="text-xs font-medium">
                    Google Client Secret
                  </label>
                  <span
                    className={`text-[11px] font-medium ${
                      secrets.google_client_secret_set ? "text-success" : ""
                    }`}
                    style={!secrets.google_client_secret_set ? { color: "var(--muted)" } : undefined}
                  >
                    {secrets.google_client_secret_set ? "Configured" : "Unconfigured"}
                  </span>
                </div>
                <div className="relative">
                  <input
                    id="sec-client-secret"
                    type={showClientSecret ? "text" : "password"}
                    autoComplete="off"
                    placeholder={
                      secrets.google_client_secret_set
                        ? "Configured (paste new value to replace)"
                        : "GOCSPX-..."
                    }
                    className="input-ctrl mono text-sm pr-10"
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
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded hover:bg-white/10 cursor-pointer"
                    style={{ color: "var(--muted)" }}
                  >
                    {showClientSecret ? (
                      <EyeOff className="w-4 h-4" aria-hidden="true" />
                    ) : (
                      <Eye className="w-4 h-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
                <p className="text-[11px] mono" style={{ color: "var(--muted)" }}>
                  GOOGLE_CLIENT_SECRET
                </p>
              </div>

              <div className="space-y-1">
                <label htmlFor="sec-allowed-email" className="text-xs font-medium block">
                  Allowed Email
                </label>
                <input
                  id="sec-allowed-email"
                  type="email"
                  placeholder="you@gmail.com"
                  className="input-ctrl text-sm"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={allowedEmail}
                  onChange={(e) => {
                    setDirty(true);
                    setAllowedEmail(e.target.value);
                  }}
                />
                <p className="text-[11px]" style={{ color: "var(--muted)" }}>
                  <span className="mono">ALLOWED_EMAIL</span>
                  {onNavigate && (
                    <>
                      {" "}
                      · Add more in{" "}
                      <button
                        type="button"
                        onClick={() => onNavigate("policy")}
                        className="underline hover:opacity-80 cursor-pointer text-info"
                      >
                        Policy &amp; Rules → Additional Allowed Emails
                      </button>
                    </>
                  )}
                </p>
              </div>

              <div className="space-y-1">
                <label htmlFor="sec-base-url" className="text-xs font-medium block">
                  Public Base URL
                </label>
                <input
                  id="sec-base-url"
                  type="url"
                  placeholder={
                    tunnel.dns_name
                      ? `https://${tunnel.dns_name}`
                      : "https://<node>.<tailnet>.ts.net"
                  }
                  className="input-ctrl mono text-sm"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={baseUrl}
                  onChange={(e) => {
                    setDirty(true);
                    setBaseUrl(e.target.value);
                  }}
                />
                <p className="text-[11px] mono" style={{ color: "var(--muted)" }}>
                  BASE_URL
                </p>
                {hasPlaceholderBase && (
                  <p className="text-xs text-warning">
                    Replace the placeholder with your Tailscale HTTPS URL (e.g.{" "}
                    {tunnel.dns_name
                      ? `https://${tunnel.dns_name}`
                      : "https://<node>.<tailnet>.ts.net"}
                    ) and save.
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
                  className="btn-secondary text-sm"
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
                className={hasChanges ? "btn-primary text-sm" : "btn-secondary text-sm"}
                disabled={anyBusy || !hasChanges}
              >
                <Save className="w-4 h-4" aria-hidden="true" />
                {saving ? "Saving..." : hasChanges ? "Save Secrets" : "Saved"}
              </button>
            </div>
          </form>

          {/* Collapsed-by-default Advanced Cryptographic Keys */}
          <details className="card p-5 group">
            <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none [&::-webkit-details-marker]:hidden">
              <span className="inline-flex items-center gap-2 font-semibold text-base tracking-tight">
                <ChevronRight
                  className="w-4 h-4 shrink-0 transition-transform group-open:rotate-90"
                  style={{ color: "var(--muted)" }}
                  aria-hidden="true"
                />
                <span>Advanced: Cryptographic Keys</span>
              </span>
              <span
                className={`text-xs font-medium ${keysConfigured ? "text-success" : ""}`}
                style={!keysConfigured ? { color: "var(--muted)" } : undefined}
              >
                {keysConfigured ? "Configured" : "Unconfigured"}
              </span>
            </summary>

            <div className="space-y-4 pt-4">
              <dl
                className="border rounded-lg divide-y divide-[var(--border)] text-xs"
                style={{ borderColor: "var(--border)" }}
              >
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <div>
                    <dt className="font-medium">JWT Signing Key</dt>
                    <dd className="mono text-[11px]" style={{ color: "var(--muted)" }}>
                      JWT_SIGNING_KEY
                    </dd>
                  </div>
                  <span
                    className={secrets.jwt_signing_key_set ? "text-success font-medium" : ""}
                    style={!secrets.jwt_signing_key_set ? { color: "var(--muted)" } : undefined}
                  >
                    {secrets.jwt_signing_key_set ? "Configured" : "Unconfigured"}
                  </span>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <div>
                    <dt className="font-medium">Storage Encryption Key</dt>
                    <dd className="mono text-[11px]" style={{ color: "var(--muted)" }}>
                      STORAGE_ENCRYPTION_KEY
                    </dd>
                  </div>
                  <span
                    className={
                      secrets.storage_encryption_key_set ? "text-success font-medium" : ""
                    }
                    style={
                      !secrets.storage_encryption_key_set ? { color: "var(--muted)" } : undefined
                    }
                  >
                    {secrets.storage_encryption_key_set ? "Configured" : "Unconfigured"}
                  </span>
                </div>
              </dl>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <p className="text-xs max-w-md" style={{ color: "var(--muted)" }}>
                  Regenerating keys invalidates existing Gemini OAuth tokens stored on disk and
                  requires re-authenticating after restarting the server.
                </p>
                <button
                  type="button"
                  className="btn-secondary text-sm text-danger shrink-0"
                  disabled={anyBusy}
                  onClick={() => setRegenOpen(true)}
                >
                  <KeyRound className="w-4 h-4" aria-hidden="true" />
                  Regenerate Keys
                </button>
              </div>
            </div>
          </details>
        </div>
      </div>

      <ConfirmDialog
        open={regenOpen}
        title="Regenerate Cryptographic Keys?"
        description="This replaces JWT_SIGNING_KEY and STORAGE_ENCRYPTION_KEY in secrets.env. Existing Gemini OAuth tokens stored on disk will become invalid and you will need to reconnect in Gemini after restarting the server."
        confirmLabel="Regenerate Keys"
        busy={saving}
        onCancel={() => {
          if (!saving) setRegenOpen(false);
        }}
        onConfirm={handleRegenerateKeys}
      />
    </div>
  );
}
