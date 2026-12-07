---
status: accepted
---

# Per-Workspace Security Modes via Mode Rules and Operator Overrides

`mcp-term` previously enforced a single global `mode` (`allowlist`, `sandbox`, or `unrestricted`) across all Task Workspaces, forcing high-trust and untrusted folders to share the same boundary. We extend configuration with directory-prefix Mode Rules (longest-prefix match wins; a folder pinned to `sandbox` mounts that folder as `/workspace`) and support live Mode Overrides per active Task Workspace in the Control Plane, while keeping Security Mode selection strictly server-enforced and unreachable from remote MCP clients.

## Considered Options

- **Keep a single global mode:** Simpler, but cannot isolate scratch folders in `sandbox` while keeping trusted projects in `allowlist` or `unrestricted`.
- **Let `create_workspace` accept a `mode` parameter:** Allows remote AI clients to request `unrestricted` mode and bypass security boundaries.

## Consequences

- Active host-based workspaces can switch live between `allowlist` and `unrestricted` via a Mode Override without losing shell state.
- Entering or leaving `sandbox` mode still requires closing and reopening the Task Workspace, because `sandbox` isolates `/workspace` inside a Bubblewrap mount.
