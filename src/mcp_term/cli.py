"""Local control CLI for mcp-term."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
import typer

from mcp_term.audit import get_audit_path, read_audit_records, summarize_audit_records
from mcp_term.config import (
    load_config,
    save_config,
)
from mcp_term.lifecycle import (
    LOOPBACK_HOSTS,
    SHELL_ESCAPE_BINARIES,
    get_tailscale_dns_name,
    get_tailscale_funnel_status,
    initialize_runtime,
    panic_kill,
    tunnel_down as _lifecycle_tunnel_down,
    tunnel_up as _lifecycle_tunnel_up,
)

app = typer.Typer(
    name="mcp-term",
    help="Remote Stateful Terminal MCP Server Controller",
    no_args_is_help=True,
)
allow_app = typer.Typer(help="Manage Mode 1 command allowlist", no_args_is_help=True)
sandbox_app = typer.Typer(help="Manage Mode 2 sandbox settings", no_args_is_help=True)
tunnel_app = typer.Typer(help="Manage Tailscale Funnel HTTPS tunnel", no_args_is_help=True)

app.add_typer(allow_app, name="allow")
app.add_typer(sandbox_app, name="sandbox")
app.add_typer(tunnel_app, name="tunnel")

console = Console()


@app.command()
def init() -> None:
    """Initializes mcp-term configuration, secret keys, oauth storage, and workspace."""
    res = initialize_runtime()
    if res["config_created"]:
        console.print(f"[green]✓[/green] Created default config at [bold]{res['config_path']}[/bold] (mode 0600)")
    else:
        console.print(f"[blue]i[/blue] Config exists at [bold]{res['config_path']}[/bold]")

    console.print(f"[green]✓[/green] Initialized secrets at [bold]{res['secrets_path']}[/bold] (mode 0600)")
    console.print("\n[bold green]mcp-term initialized successfully![/bold green]")
    if not res["oauth_ready"]:
        console.print(
            Panel(
                f"[yellow]ACTION REQUIRED:[/yellow]\nEdit [bold]{res['secrets_path']}[/bold] and populate:\n"
                "- [bold]GOOGLE_CLIENT_ID[/bold]\n"
                "- [bold]GOOGLE_CLIENT_SECRET[/bold]\n"
                "- [bold]ALLOWED_EMAIL[/bold]\n"
                f"- [bold]BASE_URL[/bold] (currently set to {res['base_url']})",
                title="Next Steps",
                border_style="yellow",
            )
        )


@app.command()
def mode(
    target_mode: str = typer.Argument(
        ..., help="Target security mode: allowlist | sandbox | unrestricted"
    )
) -> None:
    """Atomically updates the active security mode in config.toml."""
    mode_clean = target_mode.lower().strip()
    if mode_clean not in ("allowlist", "sandbox", "unrestricted"):
        console.print(
            f"[red]Error:[/red] Invalid mode '{target_mode}'. Allowed: allowlist, sandbox, unrestricted."
        )
        raise typer.Exit(code=1)

    cfg = load_config()
    old_mode = cfg.mode
    cfg.mode = mode_clean  # type: ignore[assignment]
    save_config(cfg)
    console.print(f"[green]✓[/green] Security mode switched: [bold]{old_mode}[/bold] -> [bold cyan]{mode_clean}[/bold cyan]")


@allow_app.command(name="list")
def allow_list() -> None:
    """Lists allowed commands for Mode 1 (allowlist)."""
    cfg = load_config()
    table = Table(title="Mode 1 (Allowlist) Configuration")
    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Allowed Commands", ", ".join(sorted(cfg.allowlist.commands)))
    table.add_row("Allow 'cd'", str(cfg.allowlist.allow_cd))
    table.add_row("Allow Redirects", str(cfg.allowlist.allow_redirects))
    table.add_row("Block Sudo", str(cfg.allowlist.block_sudo))
    table.add_row(
        "Allowed Roots",
        ", ".join(cfg.allowlist.allowed_roots) if cfg.allowlist.allowed_roots else "[All directories allowed]",
    )
    console.print(table)


@allow_app.command(name="add")
def allow_add(
    commands: list[str] = typer.Argument(..., help="Command names to add to allowlist")
) -> None:
    """Adds commands to the Mode 1 allowlist."""
    cfg = load_config()
    existing = set(cfg.allowlist.commands)
    added = []

    for cmd in commands:
        cmd_clean = cmd.strip()
        if not cmd_clean:
            continue
        if "/" in cmd_clean:
            console.print(f"[yellow]Warning:[/yellow] '{cmd_clean}' contains slashes. Mode 1 only permits command names, not explicit paths.")
        if cmd_clean in SHELL_ESCAPE_BINARIES:
            console.print(
                f"[bold red]WARNING:[/bold red] '{cmd_clean}' is a known shell-escape binary! "
                "Adding it to the allowlist may allow users to execute arbitrary commands or subshells."
            )
        if cmd_clean not in existing:
            cfg.allowlist.commands.append(cmd_clean)
            existing.add(cmd_clean)
            added.append(cmd_clean)

    if added:
        save_config(cfg)
        console.print(f"[green]✓[/green] Added commands: {', '.join(added)}")
    else:
        console.print("[blue]i[/blue] No new commands added (already present).")


@allow_app.command(name="remove")
def allow_remove(
    commands: list[str] = typer.Argument(..., help="Command names to remove from allowlist")
) -> None:
    """Removes commands from the Mode 1 allowlist."""
    cfg = load_config()
    to_remove = set(c.strip() for c in commands)
    new_commands = [c for c in cfg.allowlist.commands if c not in to_remove]
    removed = set(cfg.allowlist.commands) - set(new_commands)

    if removed:
        cfg.allowlist.commands = new_commands
        save_config(cfg)
        console.print(f"[green]✓[/green] Removed commands: {', '.join(removed)}")
    else:
        console.print("[blue]i[/blue] None of the specified commands were found in allowlist.")


@sandbox_app.command(name="workspace")
def sandbox_workspace(
    path: str = typer.Argument(..., help="Path to sandbox workspace directory")
) -> None:
    """Updates sandbox.workspace_dir in config.toml."""
    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(resolved, 0o700)
    except OSError:
        pass

    cfg = load_config()
    cfg.sandbox.workspace_dir = str(resolved)
    save_config(cfg)
    console.print(f"[green]✓[/green] Sandbox workspace updated to [bold]{resolved}[/bold]")


@sandbox_app.command(name="net")
def sandbox_net(
    state: str = typer.Argument(..., help="'on' to enable network, 'off' to isolate")
) -> None:
    """Toggles sandbox network sharing."""
    state_clean = state.lower().strip()
    if state_clean not in ("on", "off"):
        console.print("[red]Error:[/red] State must be 'on' or 'off'")
        raise typer.Exit(code=1)

    cfg = load_config()
    cfg.sandbox.share_net = (state_clean == "on")
    save_config(cfg)
    console.print(f"[green]✓[/green] Sandbox network sharing: [bold]{'enabled' if cfg.sandbox.share_net else 'disabled'}[/bold]")


@app.command()
def status() -> None:
    """Displays current server mode, allowlist, sandbox settings, funnel status, and recent audit logs."""
    cfg = load_config()
    dns = get_tailscale_dns_name()
    funnel_info = get_tailscale_funnel_status()
    funnel_status = funnel_info.get("raw", "Unknown")

    table = Table(title="mcp-term Status")
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Current Mode", f"[bold cyan]{cfg.mode}[/bold cyan]")
    table.add_row("Allowlist Commands", ", ".join(cfg.allowlist.commands))
    table.add_row("Sandbox Root", cfg.sandbox.workspace_dir)
    table.add_row("Sandbox Network", "Enabled" if cfg.sandbox.share_net else "Disabled")
    table.add_row("Tailscale Node DNS", dns or "[Not connected]")
    table.add_row("Tailscale Funnel", funnel_status.splitlines()[0] if funnel_status else "Unknown")
    console.print(table)

    # Last 5 audit records
    records = read_audit_records(tail=5)
    if records:
        audit_table = Table(title="Recent Audit Records (Last 5)")
        audit_table.add_column("Time", style="dim")
        audit_table.add_column("Session", style="magenta")
        audit_table.add_column("Mode", style="cyan")
        audit_table.add_column("Command", style="white")
        audit_table.add_column("Allowed", style="green")
        audit_table.add_column("Exit", style="yellow")
        audit_table.add_column("Duration", style="blue")
        for r in records:
            allowed_str = "[green]Yes[/green]" if r.get("allowed") else "[red]Blocked[/red]"
            dur = f"{r.get('duration_ms')}ms" if r.get("duration_ms") is not None else "-"
            audit_table.add_row(
                r.get("timestamp", "")[:19],
                r.get("session_id", "-")[:12],
                r.get("mode", ""),
                r.get("command", "")[:35],
                allowed_str,
                str(r.get("exit_code", "-")),
                dur,
            )
        console.print(audit_table)
    else:
        console.print("[dim]No audit records found.[/dim]")


def _render_audit_summary(records: list[dict[str, Any]]) -> None:
    """Renders aggregated telemetry metrics and per-tool counts from audit records."""
    stats = summarize_audit_records(records)
    p50 = f"{stats['p50_duration_ms']} ms" if stats["p50_duration_ms"] is not None else "-"
    p95 = f"{stats['p95_duration_ms']} ms" if stats["p95_duration_ms"] is not None else "-"

    summary_table = Table(title="mcp-term Audit Telemetry Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="green")

    summary_table.add_row("Total Records", str(stats["total_records"]))
    summary_table.add_row("Allowed", str(stats["allowed"]))
    summary_table.add_row("Blocked", str(stats["blocked"]))
    summary_table.add_row("Errors", str(stats["errors"]))
    summary_table.add_row("Non-zero Exits", str(stats["nonzero_exits"]))
    summary_table.add_row("Timeouts", str(stats["timed_out"]))
    summary_table.add_row("Drops / Resets", str(stats["drops_resets"]))
    summary_table.add_row("Truncations", str(stats["truncations"]))
    summary_table.add_row("Yields (Running)", str(stats["yields"]))
    summary_table.add_row("Duration p50", p50)
    summary_table.add_row("Duration p95", p95)
    console.print(summary_table)

    tool_counts: dict[str, int] = stats["tool_counts"]
    if tool_counts:
        tool_table = Table(title="Tool / Call Counts")
        tool_table.add_column("Tool", style="magenta")
        tool_table.add_column("Count", style="yellow")
        for tool_name, count in tool_counts.items():
            tool_table.add_row(tool_name, str(count))
        console.print(tool_table)

    command_counts: dict[str, int] = stats["command_counts"]
    if command_counts:
        cmd_table = Table(title="Top Commands (Top 10)")
        cmd_table.add_column("Command", style="white")
        cmd_table.add_column("Count", style="yellow")
        for cmd, count in list(command_counts.items())[:10]:
            cmd_table.add_row(cmd[:60], str(count))
        console.print(cmd_table)


@app.command()
def audit(
    tail: int | None = typer.Option(
        None,
        help="Number of recent records to display (defaults to 20, or all records when --summary is set)",
    ),
    show_output: bool = typer.Option(False, "--output", "-o", help="Show full stdout/stderr output for each command"),
    session: str | None = typer.Option(None, "--session", "-s", help="Filter by specific session ID"),
    summary: bool = typer.Option(False, "--summary", help="Aggregate tool/command counts, errors, resets, truncations, yields, and p50/p95 durations"),
) -> None:
    """Pretty-prints recent JSONL audit records or aggregated execution telemetry."""
    if summary:
        records = read_audit_records(tail=None if (session or tail is None) else tail)
        if session:
            records = [r for r in records if str(r.get("session_id", "")).startswith(session)]
            if tail is not None:
                records = records[-tail:] if tail > 0 else []
        if not records:
            console.print(f"[dim]No matching records found in {get_audit_path()}[/dim]")
            return
        _render_audit_summary(records)
        return

    effective_tail = 20 if tail is None else tail
    if session:
        records = read_audit_records(tail=None)
        records = [r for r in records if str(r.get("session_id", "")).startswith(session)]
        records = records[-effective_tail:] if effective_tail > 0 else []
    else:
        records = read_audit_records(tail=effective_tail)

    if not records:
        console.print(f"[dim]No matching records found in {get_audit_path()}[/dim]")
        return

    table = Table(title=f"mcp-term Audit Log (Last {len(records)} entries)")
    table.add_column("Time", style="dim")
    table.add_column("Session", style="magenta")
    table.add_column("Mode", style="cyan")
    table.add_column("Command", style="white")
    table.add_column("Allowed", style="bold")
    table.add_column("Exit", style="yellow")
    table.add_column("Duration", style="blue")
    table.add_column("CWD", style="dim")
    table.add_column("Note", style="red")

    for r in records:
        allowed_str = "[green]YES[/green]" if r.get("allowed") else "[red]BLOCKED[/red]"
        note = r.get("error") or ""
        if r.get("timed_out"):
            note += " (timed out)"
        if r.get("session_reset"):
            note += " (reset)"
        if r.get("truncated"):
            note += " (truncated)"
        if r.get("running"):
            note += " (yielded)"
        dur = f"{r.get('duration_ms')}ms" if r.get("duration_ms") is not None else "-"
        table.add_row(
            r.get("timestamp", "")[:19],
            r.get("session_id", "-")[:12],
            r.get("mode", ""),
            r.get("command", "")[:40],
            allowed_str,
            str(r.get("exit_code", "-")),
            dur,
            str(r.get("cwd", "")),
            note.strip()[:30],
        )
    console.print(table)

    if show_output:
        console.print("\n[bold]Command Outputs:[/bold]")
        for i, r in enumerate(records, 1):
            cmd = r.get("command", "")
            out = r.get("output", "") or "[No output or blocked]"
            sess = r.get("session_id", "unknown")
            ts = r.get("timestamp", "")[:19]
            panel_title = f"[{i}] {sess} | {ts} | $ {cmd}"
            console.print(Panel(out.strip() or "[Empty output]", title=Text(panel_title), border_style="cyan"))


@tunnel_app.command(name="up")
def tunnel_up(
    port: int = typer.Option(8000, help="Local port to expose over Tailscale Funnel")
) -> None:
    """Enables Tailscale Funnel and displays public URLs for Gemini and Google Cloud Console."""
    console.print(f"[blue]i[/blue] Starting Tailscale Funnel on port {port}...")
    try:
        res = _lifecycle_tunnel_up(port=port)
    except RuntimeError as exc:
        console.print(f"[red]Tailscale funnel error:[/red]\n{exc}")
        raise typer.Exit(code=1)

    console.print(
        Panel(
            f"[bold green]Tailscale Funnel is Active![/bold green]\n\n"
            f"[bold]Base URL:[/bold]             {res['base_url']}\n"
            f"[bold]Gemini MCP Server URL:[/bold] [cyan]{res['mcp_url']}[/cyan]\n"
            f"[bold]Google Redirect URI:[/bold]   [yellow]{res['callback_url']}[/yellow]\n\n"
            "1. In Google Cloud Console (Credentials > Web App Client ID):\n"
            f"   Add Authorized Redirect URI: [yellow]{res['callback_url']}[/yellow]\n"
            "2. In Gemini (Settings > Connected Apps > Custom apps > Add):\n"
            f"   Enter MCP Server URL: [cyan]{res['mcp_url']}[/cyan]",
            title="Tailscale Funnel Connected",
            border_style="green",
        )
    )


@tunnel_app.command(name="down")
def tunnel_down() -> None:
    """Disables Tailscale Funnel."""
    console.print("[blue]i[/blue] Stopping Tailscale Funnel...")
    _lifecycle_tunnel_down()
    console.print("[green]✓[/green] Tailscale Funnel disabled.")


@tunnel_app.command(name="status")
def tunnel_status() -> None:
    """Checks Tailscale Funnel status."""
    status_text = get_tailscale_funnel_status().get("raw", "Unknown")
    console.print(Panel(status_text, title="Tailscale Funnel Status"))


@app.command()
def kill() -> None:
    """Stops Tailscale Funnel and terminates any running mcp-term serve processes."""
    console.print("[blue]i[/blue] Stopping Tailscale Funnel and terminating serve processes...")
    res = panic_kill()
    killed = int(res["killed_count"])
    if killed:
        console.print(f"[green]✓[/green] Terminated {killed} running serve process(es).")
    else:
        console.print("[blue]i[/blue] No running serve processes found.")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Host interface to bind (must be loopback)"),
    port: int = typer.Option(8000, help="Port to listen on"),
) -> None:
    """Runs the FastMCP Streamable HTTP server."""
    if host not in LOOPBACK_HOSTS:
        console.print(
            f"[bold red]SECURITY ERROR:[/bold red] mcp-term serve must bind strictly to loopback "
            f"(127.0.0.1). Binding to '{host}' is forbidden to prevent unauthenticated direct host access."
        )
        raise typer.Exit(code=1)

    from mcp_term.server import run_server

    run_server(host=host, port=port)


@app.command()
def ui(
    host: str = typer.Option("127.0.0.1", help="Host interface to bind (must be loopback)"),
    port: int = typer.Option(8765, help="Port to listen on"),
    no_open: bool = typer.Option(False, "--no-open", help="Do not automatically open the browser"),
) -> None:
    """Runs the local-only Control Plane web GUI."""
    if host not in LOOPBACK_HOSTS:
        console.print(
            f"[bold red]SECURITY ERROR:[/bold red] mcp-term ui must bind strictly to loopback "
            f"(127.0.0.1). Binding to '{host}' is forbidden."
        )
        raise typer.Exit(code=1)

    from mcp_term.ui_server import format_http_url, run_ui_server

    console.print(
        f"[bold green]mcp-term Control Plane[/bold green] running at [cyan]{format_http_url(host, port)}[/cyan]"
    )
    run_ui_server(host=host, port=port, open_browser=not no_open)


if __name__ == "__main__":
    app()
