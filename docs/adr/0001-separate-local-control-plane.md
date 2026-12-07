---
status: accepted
---

# Separate Local Control Plane Over a Unix Domain Socket

`mcp-term serve` exposes port `8000` to the public internet through Tailscale Funnel, while live `WorkspaceManager` state (Task Workspaces and PTY Sessions) exists only inside the running `serve` process. We run the GUI backend (`mcp-term ui`) as a separate local-only Control Plane on `127.0.0.1:8765` (never exposed via Funnel) that launches `mcp-term serve` as a detached background process (PID and log files) and inspects or terminates live sessions over a `0600` Unix domain socket.

## Considered Options

- **Mount `/admin` routes inside `mcp-term serve` on `:8000`:** Shares the internet-exposed Funnel port and cannot initialize, start, or inspect logs when `serve` is stopped.
- **Run `serve` in-process inside `mcp-term ui`:** Eliminates IPC, but closing `ui` would terminate active MCP sessions and running commands.

## Consequences

- `mcp-term serve` outlives `mcp-term ui` and can be started, stopped, or tail-logged from the Control Plane.
- Live Task Workspace and PTY Session inspection/termination require the control socket exposed by `serve`, while configuration, secrets, tunnel, and audit views work even when `serve` is stopped.
