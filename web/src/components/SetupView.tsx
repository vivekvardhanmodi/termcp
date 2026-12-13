import { type FormEvent, useEffect, useState } from "react";
import { CheckCircle2, Copy, KeyRound, RefreshCw, ShieldAlert, Wrench } from "lucide-react";
import { api } from "../api";
import type { OverviewSnapshot } from "../types";
import { ConfirmDialog } from "./ConfirmDialog";

interface SetupViewProps {
  snapshot: OverviewSnapshot;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefresh: () => Promise<boolean>;
}

export function SetupView({ snapshot, onNotify, onRefresh }: SetupViewProps) {
  const { secrets, tunnel, serve } = snapshot;

  const [googleClientId, setGoogleClientId] = useState("");
  const [googleClientSecret, setGoogleClientSecret] = useState("");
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
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Setup &amp; Secrets</h1>
        <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
          Initialize runtime directories, OAuth credentials, and cryptographic keys.
        </p>
      </div>

      {/* Checklist & URLs */}
      <section className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold tracking-tight">Runtime Initialization &amp; Onboarding</h2>
            <p className="text-xs mono" style={{ color: "var(--muted)" }}>
              {secrets.path}
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary text-sm inline-flex items-center gap-1.5"
            disabled={anyBusy}
            onClick={handleInit}
          >
            <Wrench className="w-4 h-4" />
            {initBusy ? "Initializing..." : "Run Init / Repair Dirs"}
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="surface-sub p-3 flex items-center gap-2">
            <CheckCircle2
              className={`w-4 h-4 shrink-0 ${
                secrets.exists ? "text-emerald-500" : "text-slate-400"
              }`}
            />
            <div>
              <div className="font-semibold">1. Runtime Files</div>
              <div style={{ color: "var(--muted)" }}>
                {secrets.exists ? "secrets.env ready (0600)" : "Run Init first"}
              </div>
            </div>
          </div>
          <div className="surface-sub p-3 flex items-center gap-2">
            <CheckCircle2
              className={`w-4 h-4 shrink-0 ${
                tunnel.dns_name ? "text-emerald-500" : "text-amber-500"
              }`}
            />
            <div>
              <div className="font-semibold">2. Tailscale Node</div>
              <div className="mono truncate" style={{ color: "var(--muted)" }}>
                {tunnel.dns_name ?? "Not connected"}
              </div>
            </div>
          </div>
          <div className="surface-sub p-3 flex items-center gap-2">
            <CheckCircle2
              className={`w-4 h-4 shrink-0 ${
                secrets.oauth_configured ? "text-emerald-500" : "text-amber-500"
              }`}
            />
            <div>
              <div className="font-semibold">3. Google OAuth</div>
              <div style={{ color: "var(--muted)" }}>{oauthStatusLabel}</div>
            </div>
          </div>
        </div>

        {effectiveBase && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="surface-sub p-3 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div style={{ color: "var(--muted)" }}>Google Authorized Redirect URI</div>
                <div className="mono truncate font-medium mt-0.5">{redirectUri}</div>
              </div>
              <button
                type="button"
                className="btn-secondary px-2 py-1 min-h-8 shrink-0"
                aria-label="Copy Google Redirect URI"
                onClick={() => copyValue("Redirect URI", redirectUri)}
              >
                <Copy className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="surface-sub p-3 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div style={{ color: "var(--muted)" }}>Gemini MCP Server URL</div>
                <div className="mono truncate font-medium mt-0.5">{mcpUrl}</div>
              </div>
              <button
                type="button"
                className="btn-secondary px-2 py-1 min-h-8 shrink-0"
                aria-label="Copy Gemini MCP URL"
                onClick={() => copyValue("MCP URL", mcpUrl)}
              >
                <Copy className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </section>

      {serve.restart_required_for_secrets && (
        <div role="alert" className="card p-4 border-amber-500/60 bg-amber-500/10 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-sm">
            <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0" />
            <span>
              <code>mcp-term serve</code> reads <code>secrets.env</code> on startup. Restart the
              server for your changes to take effect.
            </span>
          </div>
          <button
            type="button"
            className="btn-primary text-xs shrink-0"
            disabled={anyBusy}
            onClick={handleRestartServer}
          >
            {restartBusy ? "Restarting..." : "Restart Server"}
          </button>
        </div>
      )}

      {/* Masked Secrets Form */}
      <form onSubmit={handleSaveSecrets} className="card p-5 space-y-4" aria-label="OAuth and Secrets Configuration">
        <div>
          <h3 className="text-base font-semibold">OAuth Credentials &amp; Secrets</h3>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Existing secrets are never sent back to the browser. Leave a secret input blank to keep
            its current value.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <label htmlFor="sec-client-id" className="text-xs font-medium">
                GOOGLE_CLIENT_ID
              </label>
              <span
                className={`text-xs mono font-semibold ${
                  secrets.google_client_id_set ? "text-emerald-500" : "text-amber-500"
                }`}
              >
                {secrets.google_client_id_set ? "SET" : "NOT SET"}
              </span>
            </div>
            <input
              id="sec-client-id"
              type="password"
              autoComplete="off"
              placeholder={
                secrets.google_client_id_set
                  ? "Configured (paste new value to replace)"
                  : "xxxx.apps.googleusercontent.com"
              }
              className="input-ctrl mono text-sm"
              value={googleClientId}
              onChange={(e) => setGoogleClientId(e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <label htmlFor="sec-client-secret" className="text-xs font-medium">
                GOOGLE_CLIENT_SECRET
              </label>
              <span
                className={`text-xs mono font-semibold ${
                  secrets.google_client_secret_set ? "text-emerald-500" : "text-amber-500"
                }`}
              >
                {secrets.google_client_secret_set ? "SET" : "NOT SET"}
              </span>
            </div>
            <input
              id="sec-client-secret"
              type="password"
              autoComplete="off"
              placeholder={
                secrets.google_client_secret_set
                  ? "Configured (paste new value to replace)"
                  : "GOCSPX-..."
              }
              className="input-ctrl mono text-sm"
              value={googleClientSecret}
              onChange={(e) => setGoogleClientSecret(e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="sec-allowed-email" className="text-xs font-medium block">
              ALLOWED_EMAIL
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
          </div>

          <div className="space-y-1">
            <label htmlFor="sec-base-url" className="text-xs font-medium block">
              BASE_URL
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
            {hasPlaceholderBase && (
              <p className="text-xs text-amber-500">
                Replace the placeholder with your Tailscale HTTPS URL (e.g.{" "}
                {tunnel.dns_name ? `https://${tunnel.dns_name}` : "https://<node>.<tailnet>.ts.net"}
                ) and save.
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t" style={{ borderColor: "var(--border)" }}>
          <div className="text-xs space-y-0.5" style={{ color: "var(--muted)" }}>
            <div className="mono">
              JWT_SIGNING_KEY:{" "}
              <strong className={secrets.jwt_signing_key_set ? "text-emerald-500" : "text-amber-500"}>
                {secrets.jwt_signing_key_set ? "SET" : "NOT SET"}
              </strong>{" "}
              · STORAGE_ENCRYPTION_KEY:{" "}
              <strong className={secrets.storage_encryption_key_set ? "text-emerald-500" : "text-amber-500"}>
                {secrets.storage_encryption_key_set ? "SET" : "NOT SET"}
              </strong>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn-secondary text-sm inline-flex items-center gap-1.5 text-amber-500"
              disabled={anyBusy}
              onClick={() => setRegenOpen(true)}
            >
              <KeyRound className="w-4 h-4" />
              Regenerate Keys
            </button>
            <button
              type="submit"
              className="btn-primary text-sm inline-flex items-center gap-1.5"
              disabled={anyBusy}
            >
              <RefreshCw className={`w-4 h-4 ${saving ? "animate-spin" : ""}`} />
              {saving ? "Saving..." : "Save Secrets"}
            </button>
          </div>
        </div>
      </form>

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
