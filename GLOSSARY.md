# mcp-term

A local-first terminal bridge and security boundary that exposes stateful Linux workspaces to remote AI clients while keeping host policy, lifecycle, and runtime control under the operator.

## Language

**Control Plane**:
The local-only web interface and controller (`mcp-term ui`) used by the operator to configure policy, manage server and tunnel lifecycle, and monitor or intervene in live runtime state.
_Avoid_: Admin panel, dashboard backend

**MCP Server**:
The authenticated Streamable HTTP server (`mcp-term serve`) that accepts remote tool calls and executes them inside Task Workspaces.
_Avoid_: Data plane, backend, API server

**Task Workspace**:
An isolated runtime container (`ws_...`) anchored at a directory, owning a working directory, environment, PTY Sessions, output spillover, and loaded-skill state for one task.
_Avoid_: Workspace (when ambiguous with Sandbox Root), session

**Sandbox Root**:
The host directory mounted as `/workspace` inside an isolated container when a Task Workspace runs in `sandbox` Security Mode.
_Avoid_: Sandbox workspace, host workspace

**PTY Session**:
A bash subprocess (`sess_...`) attached to a Task Workspace for executing commands and receiving standard input.
_Avoid_: Session (when ambiguous with OAuth login), terminal

**Security Mode**:
The execution boundary (`allowlist`, `sandbox`, or `unrestricted`) governing which commands, paths, network access, and host resources a Task Workspace may use.
_Avoid_: Policy mode, profile

**Mode Rule**:
A configured mapping from a directory path to a Security Mode, automatically assigned to any new Task Workspace opened under that path (most specific path wins).
_Avoid_: Folder override, path policy

**Mode Override**:
An operator-initiated change to the Security Mode of a single active Task Workspace from the Control Plane.
_Avoid_: Live switch, workspace mode

**Tunnel**:
The Tailscale Funnel ingress routing public HTTPS requests from the tailnet domain to the local MCP Server.
_Avoid_: Proxy, gateway

**Audit Record**:
An immutable structured entry recording a tool invocation, its active Security Mode, allow or block decision, exit status, and duration.
_Avoid_: Log line, telemetry event
