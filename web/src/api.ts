import type {
  AuditRecord,
  AuditSummary,
  DirectoryListing,
  McpTermConfig,
  OverviewSnapshot,
  SecretsStatus,
  SecurityMode,
  ServeStatus,
  TunnelStatus,
  WorkspaceInfo,
  WorkspacePolicyOverride,
} from "./types";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {};
  if (init?.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(url, {
    ...init,
    headers: {
      ...headers,
      ...(init?.headers ?? {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg =
      (typeof data?.error === "string" && data.error) ||
      (typeof data?.detail === "string" && data.detail) ||
      `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return data as T;
}

export const api = {
  getOverview(refreshTunnel = false) {
    return requestJson<OverviewSnapshot>(
      `/api/overview${refreshTunnel ? "?refresh_tunnel=1" : ""}`,
    );
  },

  saveConfig(config: McpTermConfig) {
    return requestJson<{ config: McpTermConfig; warnings: string[] }>("/api/config", {
      method: "PUT",
      body: JSON.stringify({ config }),
    });
  },

  resolvePath(path: string) {
    return requestJson<{
      path: string;
      effective_mode: SecurityMode;
      matched_rule_root: string | null;
      source: "mode_rule" | "default_mode";
    }>("/api/config/resolve-path", {
      method: "POST",
      body: JSON.stringify({ path }),
    });
  },

  initRuntime() {
    return requestJson<{
      config_path: string;
      config_created: boolean;
      secrets_path: string;
      base_url: string;
      oauth_ready: boolean;
      secrets: SecretsStatus;
    }>("/api/init", { method: "POST" });
  },

  updateSecrets(payload: {
    google_client_id?: string;
    google_client_secret?: string;
    allowed_email?: string;
    base_url?: string;
    regenerate_keys?: boolean;
  }) {
    return requestJson<{ secrets: SecretsStatus; serve: ServeStatus }>("/api/secrets", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  startServe(host = "127.0.0.1", port = 8000) {
    return requestJson<{ serve: ServeStatus }>("/api/serve/start", {
      method: "POST",
      body: JSON.stringify({ host, port }),
    });
  },

  stopServe() {
    return requestJson<{ stopped: number; serve: ServeStatus }>("/api/serve/stop", {
      method: "POST",
    });
  },

  restartServe(host = "127.0.0.1", port = 8000) {
    return requestJson<{ serve: ServeStatus }>("/api/serve/restart", {
      method: "POST",
      body: JSON.stringify({ host, port }),
    });
  },

  getServeLogs(tail = 500) {
    return requestJson<{ log_path: string; lines: string[] }>(
      `/api/serve/logs?tail=${encodeURIComponent(String(tail))}`,
    );
  },

  tunnelUp(port = 8000) {
    return requestJson<{
      dns_name: string;
      base_url: string;
      mcp_url: string;
      callback_url: string;
      status: TunnelStatus;
    }>("/api/tunnel/up", {
      method: "POST",
      body: JSON.stringify({ port }),
    });
  },

  tunnelDown() {
    return requestJson<{ stopped: boolean; status: TunnelStatus }>("/api/tunnel/down", {
      method: "POST",
    });
  },

  panicKill() {
    return requestJson<{ killed_count: number; tunnel: TunnelStatus; serve: ServeStatus }>(
      "/api/kill",
      { method: "POST" },
    );
  },

  listDirectories(path?: string, showHidden = false, signal?: AbortSignal) {
    const qs = new URLSearchParams();
    if (path && path.trim()) qs.set("path", path.trim());
    if (showHidden) qs.set("show_hidden", "1");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<DirectoryListing>(`/api/fs/dirs${suffix}`, { signal });
  },

  createWorkspace(payload: {
    path: string;
    key?: string | null;
    reuse_existing?: boolean;
    mode?: SecurityMode | null;
    policy_override?: WorkspacePolicyOverride | null;
    save_as_rule?: boolean;
  }) {
    return requestJson<{ workspace: WorkspaceInfo; reattached: boolean }>("/api/workspaces", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  setWorkspacePolicy(
    workspaceId: string,
    payload: {
      mode?: "allowlist" | "unrestricted" | null;
      policy_override?: WorkspacePolicyOverride | null;
      save_as_rule?: boolean;
    },
  ) {
    return requestJson<{ workspace: WorkspaceInfo }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/policy`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  },

  setWorkspaceMode(workspaceId: string, mode: "allowlist" | "unrestricted" | null) {
    return requestJson<{ workspace: WorkspaceInfo }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/mode`,
      {
        method: "POST",
        body: JSON.stringify({ mode }),
      },
    );
  },

  closeWorkspace(workspaceId: string) {
    return requestJson<{ workspace_id: string; closed: boolean }>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/close`,
      { method: "POST" },
    );
  },

  killSession(workspaceId: string, sessionId: string, signal = "SIGKILL") {
    return requestJson<Record<string, unknown>>(
      `/api/workspaces/${encodeURIComponent(workspaceId)}/sessions/${encodeURIComponent(sessionId)}/kill`,
      {
        method: "POST",
        body: JSON.stringify({ signal }),
      },
    );
  },

  resetAllWorkspaces() {
    return requestJson<{ closed_count: number }>("/api/workspaces/reset-all", {
      method: "POST",
    });
  },

  resolveApproval(
    approvalId: string,
    decision: "deny" | "allow_once" | "allow_workspace" | "always_allow",
  ) {
    return requestJson<{
      approval_id: string;
      decision: "deny" | "allow_once" | "allow_workspace" | "always_allow";
      added_commands: string[];
    }>(
      `/api/approvals/${encodeURIComponent(approvalId)}/resolve`,
      {
        method: "POST",
        body: JSON.stringify({ decision }),
      },
    );
  },

  getAudit(
    params: {
      tail?: number;
      mode?: string;
      allowed?: string;
      workspace_id?: string;
      tool?: string;
      q?: string;
    },
    signal?: AbortSignal,
  ) {
    const qs = new URLSearchParams();
    if (params.tail) qs.set("tail", String(params.tail));
    if (params.mode && params.mode !== "all") qs.set("mode", params.mode);
    if (params.allowed && params.allowed !== "all") qs.set("allowed", params.allowed);
    if (params.workspace_id) qs.set("workspace_id", params.workspace_id);
    if (params.tool && params.tool !== "all") qs.set("tool", params.tool);
    if (params.q) qs.set("q", params.q);
    return requestJson<{
      audit_path: string;
      total_matching: number;
      summary: AuditSummary;
      records: AuditRecord[];
    }>(`/api/audit?${qs.toString()}`, { signal });
  },
};
