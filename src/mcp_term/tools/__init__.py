"""MCP tool registration package for mcp-term."""

from __future__ import annotations

from fastmcp import FastMCP

from mcp_term.tools.common import ToolContext
from mcp_term.tools.fs import register_fs_tools
from mcp_term.tools.patch_context import register_patch_context_tools
from mcp_term.tools.shell import register_shell_tools
from mcp_term.tools.workspace import register_workspace_tools

__all__ = ["ToolContext", "register_all_tools"]


def register_all_tools(mcp: FastMCP, ctx: ToolContext) -> None:
    """Registers all workspace, shell, patch/context, and file tools on the FastMCP server."""
    register_workspace_tools(mcp, ctx)
    register_shell_tools(mcp, ctx)
    register_patch_context_tools(mcp, ctx)
    register_fs_tools(mcp, ctx)
