export type SecurityMode = "allowlist" | "sandbox" | "unrestricted";

export interface AllowlistOverride {
  commands?: string[] | null;
  allow_cd?: boolean | null;
  allow_redirects?: boolean | null;
  allowed_roots?: string[] | null;
  block_sudo?: boolean | null;
  prompt_on_deny?: boolean | null;
  approval_timeout_seconds?: number | null;
}

export interface SandboxOverride {
  share_net?: boolean | null;
  block_sudo?: boolean | null;
}

export interface UnrestrictedOverride {
  block_sudo?: boolean | null;
}

export interface ShellOverride {
  default_timeout_seconds?: number | null;
  max_timeout_seconds?: number | null;
  max_output_bytes?: number | null;
}

export interface WorkspacePolicyOverride {
  allowlist?: AllowlistOverride | null;
  sandbox?: SandboxOverride | null;
  unrestricted?: UnrestrictedOverride | null;
  shell?: ShellOverride | null;
}

export interface ModeRule {
  path: string;
  mode: SecurityMode;
  overrides?: WorkspacePolicyOverride | null;
}

export interface AllowlistConfig {
  commands: string[];
  allow_cd: boolean;
  allow_redirects: boolean;
  allowed_roots: string[];
  block_sudo: boolean;
  prompt_on_deny: boolean;
  desktop_notifications: boolean;
  approval_timeout_seconds: number;
}

export interface SandboxConfig {
  workspace_dir: string;
  share_net: boolean;
  block_sudo: boolean;
}

export interface UnrestrictedConfig {
  block_sudo: boolean;
}

export interface ShellConfig {
  default_timeout_seconds: number;
  max_timeout_seconds: number;
  max_output_bytes: number;
}

export interface WorkspaceConfig {
  max_workspaces: number;
  idle_ttl_seconds: number;
}

export interface ToolsConfig {
  read_only_overrides: Record<string, boolean>;
}

export interface ToolMetadata {
  name: string;
  default_read_only: boolean;
  category: string;
}

export interface PendingApproval {
  approval_id: string;
  workspace_id: string;
  cwd: string;
  command: string;
  reason: string;
  missing_commands: string[];
  can_always_allow: boolean;
  created_at: number;
  expires_at: number;
  remaining_seconds: number;
  user: string | null;
}

export interface McpTermConfig {
  mode: SecurityMode;
  mode_rules: ModeRule[];
  allowed_emails: string[];
  allowlist: AllowlistConfig;
  sandbox: SandboxConfig;
  unrestricted: UnrestrictedConfig;
  shell: ShellConfig;
  workspace: WorkspaceConfig;
  tools: ToolsConfig;
}

export interface ServeStatus {
  running: boolean;
  pids: number[];
  pid: number | null;
  host: string;
  port: number;
  auth_enabled: boolean | null;
  started_at: number | null;
  uptime_seconds: number | null;
  workspace_count: number;
  control_socket_connected: boolean;
  restart_required_for_secrets: boolean;
  log_path: string;
}

export interface TunnelStatus {
  available: boolean;
  active: boolean;
  dns_name: string | null;
  raw: string;
  mcp_url: string | null;
  callback_url: string | null;
}

export interface SecretsStatus {
  exists: boolean;
  path: string;
  mtime: number | null;
  google_client_id_set: boolean;
  google_client_secret_set: boolean;
  jwt_signing_key_set: boolean;
  storage_encryption_key_set: boolean;
  allowed_email: string;
  base_url: string;
  oauth_configured: boolean;
}

export interface PtySessionInfo {
  session_id: string;
  is_primary: boolean;
  running: boolean;
  alive: boolean;
  pid: number | null;
  cwd: string;
  spawned_mode: SecurityMode;
  sandbox_root: string | null;
  share_net: boolean | null;
  age_seconds?: number;
}

export interface EffectiveWorkspacePolicy {
  allowlist: AllowlistConfig;
  sandbox: SandboxConfig;
  unrestricted: UnrestrictedConfig;
  shell: ShellConfig;
}

export interface WorkspaceInfo {
  workspace_id: string;
  key: string | null;
  root_path: string;
  host_root_path: string | null;
  cwd: string;
  is_sandbox: boolean;
  sandbox_root: string | null;
  pinned_sandbox_rule: boolean;
  config_mode: SecurityMode;
  matched_rule_root?: string | null;
  mode_override: "allowlist" | "unrestricted" | null;
  effective_mode: SecurityMode;
  rule_overrides?: WorkspacePolicyOverride | null;
  policy_override?: WorkspacePolicyOverride | null;
  effective_policy?: EffectiveWorkspacePolicy;
  in_flight: number;
  age_seconds?: number;
  idle_seconds: number;
  ttl_remaining_seconds: number;
  loaded_skills: string[];
  sessions: PtySessionInfo[];
}

export interface AuditRecord {
  timestamp: string;
  workspace_id: string | null;
  session_id: string;
  tool: string | null;
  command: string;
  mode: SecurityMode | string;
  allowed: boolean;
  exit_code: number | null;
  cwd: string;
  duration_ms: number | null;
  output: string;
  total_bytes?: number | null;
  truncated?: boolean;
  spillover_id?: string | null;
  running?: boolean;
  timed_out?: boolean;
  session_reset?: boolean;
  error: string | null;
  user: string | null;
}

export interface WorkspaceCommandStat {
  workspace_id: string;
  total_commands: number;
  allowed_commands: number;
  blocked_commands: number;
  commands_last_hour: number;
  commands_last_minute: number;
  commands_per_minute: number;
  last_cwd: string;
  last_command_at: string | null;
}

export interface AuditSummary {
  total_records: number;
  total_commands?: number;
  commands_last_hour?: number;
  commands_last_5m?: number;
  commands_last_minute?: number;
  commands_per_minute?: number;
  commands_per_minute_5m?: number;
  commands_per_minute_1h?: number;
  commands_per_minute_buckets?: number[];
  workspace_command_counts?: Record<string, number>;
  workspace_command_stats?: WorkspaceCommandStat[];
  allowed: number;
  blocked: number;
  errors: number;
  nonzero_exits: number;
  timed_out: number;
  drops_resets: number;
  truncations: number;
  yields: number;
  p50_duration_ms: number | null;
  p95_duration_ms: number | null;
  tool_counts: Record<string, number>;
  command_counts: Record<string, number>;
}

export interface DirectoryEntry {
  name: string;
  path: string;
}

export interface DirectoryListing {
  path: string;
  parent: string | null;
  home: string;
  entries: DirectoryEntry[];
  truncated: boolean;
  show_hidden: boolean;
}

export interface OverviewSnapshot {
  serve: ServeStatus;
  tunnel: TunnelStatus;
  secrets: SecretsStatus;
  config: McpTermConfig;
  config_path: string;
  config_warnings: string[];
  escape_binaries: string[];
  tool_metadata: ToolMetadata[];
  ui_build_id?: string;
  ipc_connected: boolean;
  workspaces: WorkspaceInfo[];
  pending_approvals: PendingApproval[];
  audit_summary: AuditSummary;
  recent_audit: AuditRecord[];
  serve_logs: string[];
}
