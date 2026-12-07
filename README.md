# `mcp-term` — Remote Stateful Terminal MCP Server for Gemini

A secure, remote-accessible **Model Context Protocol (MCP)** server running on **Arch Linux** that exposes isolated **stateful** terminal workspaces, atomic patching, file read/write tools, and delta-only project context/skill loading over **Streamable HTTP**.

---

## 1. Features & Architecture

- **Isolated Workspaces (`create_workspace`, `close_workspace`):** Each conversation/tab gets an isolated `workspace_id` (`ws_<8hex>`) with its own `cwd`, environment variables, PTYs, spillover directory, and skill-load cache, plus configurable `max_workspaces` eviction and `idle_ttl_seconds` reaping.
- **Stateful Persistent Shell (`exec_command`, `write_stdin`, `kill_session`):** Runs commands in an event-loop-driven persistent PTY (`bash`), maintaining working directory (`cd`) and environment variables across calls, yielding live `session_id` (`sess_...`) handles for long-running commands, supporting stateless `pty=False` execution, and streaming large output to workspace-scoped spillover files.
- **Atomic File & Patch Tools (`apply_patch`, `read_file`, `write_file`):** Unified patch application, line-numbered file/spillover reading, and atomic writes respecting active security mode boundaries (including `O_NOFOLLOW` sandbox confinement).
- **Delta Project Context & Lazy Skills (`load_skill`):** Automatically injects `project_rules` and `available_skills` on change, omitting unchanged payloads on reattach, with on-demand SHA-256 deduplicated skill loading.
- **Three Runtime Security Modes (Hot-Switched without restart):**
  - **Mode 1 (`allowlist`):** Strict CST/AST-validated command chaining (`|`, `&&`, `||`, `;`) via `tree-sitter-bash` (default allowlist includes `ls`, `pwd`, `cat`, `head`, `tail`, `grep`, `rg`, `fd`, `git`, `cd`). Disallows command substitutions, expansions, subshells, explicit paths, and file redirections.
  - **Mode 2 (`sandbox`):** Full Bubblewrap (`bwrap`) container isolation with optional outbound network access (`--share-net`), isolated `/workspace`, disposable `/tmp`, and host directories (`$HOME`, `~/.ssh`, `~/.config/mcp-term`) unmounted.
  - **Mode 3 (`unrestricted`):** Direct host execution with configurable `block_sudo` protection.
- **Strict Single-User Authentication (OAuth 2.1 + Google OIDC):**
  - FastMCP `OAuthProxy` with PKCE `S256` and upstream token revocation forwarding (`https://oauth2.googleapis.com/revoke`).
  - Strict `AllowlistedGoogleTokenVerifier` that rejects unverified Google emails and any email not matching `ALLOWED_EMAIL` / `allowed_emails`.
  - Second-layer belt-and-suspenders verification inside every MCP tool invocation using `get_access_token()`.
  - Persistent Fernet-encrypted token and client store at rest (`~/.local/share/mcp-term/oauth/`).
- **Log & Secret Hygiene:** Automatic redaction of bearer tokens and access tokens from logs; sensitive environment variables (`GOOGLE_*`, `JWT_*`, `*_SECRET*`, `*_TOKEN*`, `*_KEY*`) are completely stripped from child shells.
- **Audit Logging:** Append-only structured JSONL audit trail at `~/.local/share/mcp-term/audit.jsonl` with `0600` permissions.

---

## 2. Prerequisites

### System Requirements (Arch Linux)
- Python 3.12+ managed by `uv`
- Bubblewrap (`bwrap`): `sudo pacman -S bubblewrap`
- Tailscale (with HTTPS certificates and Funnel enabled)

---

## 3. Setup Guide

### Step 1: Initialize mcp-term
Run the initialization command to create configuration directories, default `config.toml`, generate cryptographic keys (`JWT_SIGNING_KEY`, `STORAGE_ENCRYPTION_KEY`), and setup permissions (`0700` directories, `0600` files):

```bash
uv run mcp-term init
```

### Step 2: Tailscale Funnel Configuration
1. In your [Tailscale Admin Console](https://login.tailscale.com/admin/):
   - Under **DNS**, verify **MagicDNS** and **HTTPS Certificates** are enabled.
   - Under **Access Controls (ACLs)**, ensure your node has the `"funnel"` attribute, for example:
     ```json
     "nodeAttrs": [
       {
         "target": ["autogroup:member"],
         "attr": ["funnel"]
       }
     ]
     ```
2. Note your node's Tailscale domain name (e.g., `https://<node>.<tailnet>.ts.net`).

### Step 3: Google Cloud OAuth 2.0 Web Client
1. Go to the [Google Cloud Console](https://console.cloud.google.com/apis/credentials).
2. Configure **OAuth consent screen**:
   - User Type: **External**
   - Publishing Status: **Testing**
   - **Test Users:** Add your Google account Gmail address (e.g., `you@gmail.com`). This ensures Google's edge rejects all other logins.
3. Create Credentials > **OAuth Client ID**:
   - Application type: **Web application**
   - Name: `mcp-term`
   - **Authorized redirect URIs:**
     ```text
     https://<node>.<tailnet>.ts.net/auth/callback
     ```
4. Copy the **Client ID** and **Client Secret**.

### Step 4: Configure Secrets
Edit `~/.config/mcp-term/secrets.env` (permissions are `0600`):

```bash
GOOGLE_CLIENT_ID="<your-client-id>.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET="<your-client-secret>"
ALLOWED_EMAIL="you@gmail.com"
BASE_URL="https://<node>.<tailnet>.ts.net"
```
*(The `JWT_SIGNING_KEY` and `STORAGE_ENCRYPTION_KEY` were automatically generated by `mcp-term init`.)*

---

## 4. Running the Server & Exposing via Funnel

### 1. Enable Tailscale Funnel
```bash
uv run mcp-term tunnel up --port 8000
```
This command prints the exact `/mcp` server URL and `/auth/callback` URI.

### 2. Start the Server
In a separate terminal or service:
```bash
uv run mcp-term serve --host 127.0.0.1 --port 8000
```
> **Security Guardrail:** `mcp-term serve` strictly forbids binding to `0.0.0.0` or non-loopback interfaces. All ingress must pass through Tailscale Funnel TLS termination.

*(Optional Ephemeral Fallback via Cloudflare Tunnel)*:
If Tailscale Funnel is unavailable, expose loopback port 8000 with Cloudflared:
```bash
cloudflared tunnel --url http://127.0.0.1:8000
```
Then update `BASE_URL` in `~/.config/mcp-term/secrets.env` and the Google OAuth Redirect URI to the assigned `trycloudflare.com` URL.

---

## 5. Connecting to Gemini

1. Open the Gemini web or mobile app.
2. Navigate to **Settings > Connected Apps > Custom apps > Add a custom app**.
3. In **MCP Server URL**, enter:
   ```text
   https://<node>.<tailnet>.ts.net/mcp
   ```
4. Click Connect. You will be redirected to Google OAuth to authorize the connection with your allowlisted Gmail account.
5. Once authorized, Gemini can create a workspace via `create_workspace` and run commands/edits across your terminal!

---

## 6. CLI Management Cheatsheet

| Command | Description |
|---|---|
| `uv run mcp-term ui [--port 8765] [--no-open]` | Launch the local-only Control Plane web GUI (`127.0.0.1` only) |
| `uv run mcp-term status` | View active mode, allowlist, sandbox settings, Funnel status, and last 5 audit entries |
| `uv run mcp-term mode <allowlist\|sandbox\|unrestricted>` | Hot-switch runtime security mode (instant, no server restart) |
| `uv run mcp-term allow list` | List allowed commands and settings for Mode 1 |
| `uv run mcp-term allow add <cmd...>` | Add commands to Mode 1 allowlist (warns on escape binaries) |
| `uv run mcp-term allow remove <cmd...>` | Remove commands from Mode 1 allowlist |
| `uv run mcp-term sandbox workspace <path>` | Change Mode 2 workspace path |
| `uv run mcp-term sandbox net <on\|off>` | Toggle Mode 2 internet connectivity |
| `uv run mcp-term audit [--tail 20]` | Pretty-print recent command execution audit logs |
| `uv run mcp-term tunnel up [--port 8000]` | Start Tailscale Funnel |
| `uv run mcp-term tunnel down` | Stop Tailscale Funnel |
| `uv run mcp-term tunnel status` | Check Tailscale Funnel status |
| `uv run mcp-term kill` | Stop Tailscale Funnel and terminate running `mcp-term serve` process |

---

## 7. Testing

Run the full automated test suite:

```bash
uv run pytest -v
```

The test suite covers:
- **`test_policy.py`:** CST/AST tree-sitter allowlist validation, blocked operators, substitutions, subshells, path guards, directory escape attempts.
- **`test_shell.py`:** Stateful persistence (`cd`, env vars), event-loop PTY I/O, timeout recovery (`SIGINT`), surgical `kill_session`, spillover truncation, and automatic respawn on mode change.
- **`test_sandbox.py`:** Bubblewrap filesystem isolation, `/workspace` confinement, outbound internet access, env var token stripping, and output truncation.
- **`test_fs.py` & `test_patch.py`:** Shared boundary validation, `read_file`/`write_file` safety, umask handling, and atomic unified patching.
- **`test_workspace_telemetry.py`:** Multi-workspace capacity/eviction, reattach key validation, draining close, orphaned spillover cleanup, and audit summary telemetry.
- **`test_auth.py`:** Strict allowlisted Google email verification, unverified email rejection, unauthorized email rejection, and token log redaction.
- **`test_e2e_mcp.py`:** OAuth 2.1 discovery metadata (`/.well-known/...`), unauthenticated 401 challenge, full MCP tool invocation, and JSONL audit logging.
