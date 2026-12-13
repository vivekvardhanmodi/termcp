# termcp (`mcp-term`) Agent Rules

- **Never disrupt the live `mcp-term` server:** Do not kill, restart, or rebind the running `mcp-term` daemon while handling a request — active agents depend on it. Always test server/UI changes in an isolated process and port.
- **Test before committing:** Run the test suite (`pytest`) after code changes. For web UI/dashboard changes, launch an isolated instance and visually verify the rendered pages (layout, contrast, live state, zero console/network errors) before reporting done.
- **Commit verified work cleanly:** Commit only your changes using Conventional Commits (`type(scope): summary`) once verified. Do not stage unrelated untracked or scratch directories (e.g., `.audit/`, `test_image_tool/`, local review captures) unless explicitly asked.
- **Keep diffs tight:** Avoid bloated rewrites for small fixes (like timezone formatting or config tweaks). Preserve security mode and sandbox invariants (`O_NOFOLLOW`, allowlists, protected directories).
