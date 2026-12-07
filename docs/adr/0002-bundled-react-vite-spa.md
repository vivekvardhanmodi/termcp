---
status: accepted
---

# Bundled React + Vite SPA Served by the Python Control Plane

Although `mcp-term` is a `uv`-managed Python project, the Control Plane manages dense stateful views (policy & Mode Rule editors, live workspace/PTY controls, tailing logs, audit telemetry, and setup forms). We build the frontend as a React + Vite + Tailwind SPA under `web/` and bundle its compiled static build into the Python package so `uv run mcp-term ui` serves both the API and the web app on one loopback port without needing Node at runtime.

## Considered Options

- **Zero-build vanilla HTML/CSS/JS:** No frontend toolchain, but tedious state management and component reuse across five distinct control surfaces.
- **Separate runtime servers (Python API + Vite dev server):** Requires starting two processes for daily use.

## Consequences

- Daily usage is a single command (`uv run mcp-term ui`), with Vite's dev server needed only when actively developing the frontend.
- Frontend edits require rebuilding the static bundle before packaging or running solely via `mcp-term ui`.
