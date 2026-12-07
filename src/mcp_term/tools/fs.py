"""Filesystem MCP tools (read_file, read_image, write_file)."""

from __future__ import annotations

import base64
import json
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.tools import ToolResult
from mcp.types import ImageContent, TextContent
from pydantic import Field

from mcp_term.fs import (
    read_file as _fs_read_file,
    read_image as _fs_read_image,
    write_file as _fs_write_file,
)
from mcp_term.tools.common import ToolContext, run_workspace_fs_tool


def register_fs_tools(mcp: FastMCP, ctx: ToolContext) -> None:
    """Registers read_file, read_image, and write_file on the FastMCP server."""

    @mcp.tool(
        name="read_file",
        description=(
            "Reads a UTF-8 text file (with optional 1-based start_line/end_line) or a truncated command's "
            "workspace spillover_id cleanly without shell quoting. Respects sandbox, allowlist, and protected dirs."
        ),
        annotations={
            "title": "Read File / Spillover",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def read_file(
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) returned by create_workspace."
            ),
        ],
        path: Annotated[
            str | None,
            Field(
                default=None,
                description="File path (absolute or relative to workspace cwd). Omit when passing spillover_id.",
            ),
        ] = None,
        start_line: Annotated[
            int,
            Field(default=1, description="1-based starting line number (default 1)."),
        ] = 1,
        end_line: Annotated[
            int | None,
            Field(
                default=None, description="Optional 1-based inclusive end line number."
            ),
        ] = None,
        line_numbers: Annotated[
            bool,
            Field(
                default=True,
                description="Prefix each returned line with 'N: ' (default True).",
            ),
        ] = True,
        max_bytes: Annotated[
            int,
            Field(
                default=32768,
                description="Maximum output bytes to return (default 32768).",
            ),
        ] = 32768,
        spillover_id: Annotated[
            str | None,
            Field(
                default=None,
                description="Opaque spillover_id (e.g. 'out_...') returned when exec_command/write_stdin truncated output.",
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Reads a text file or workspace-scoped spillover output safely."""
        return await run_workspace_fs_tool(
            ctx,
            tool_name="read_file",
            audit_command=f"<read_file:{spillover_id or path or ''}>",
            workspace_id=workspace_id,
            error_defaults={
                "path": path,
                "content": "",
                "start_line": start_line,
                "end_line": end_line,
                "total_lines": 0,
                "truncated": False,
                "sha256": None,
            },
            op=lambda ws, snap_cwd, config: _fs_read_file(
                path,
                cwd=snap_cwd,
                config=config,
                start_line=start_line,
                end_line=end_line,
                line_numbers=line_numbers,
                max_bytes=max_bytes,
                spillover_dir=getattr(ws, "spillover_dir", None),
                spillover_id=spillover_id,
            ),
            audit_fields=lambda r: {
                "output": f"lines={r['start_line']}-{r['end_line']}/{r['total_lines']}",
                "total_bytes": len(r.get("content", "").encode("utf-8")),
                "truncated": r.get("truncated", False),
            },
            spillover_id=spillover_id,
        )

    @mcp.tool(
        name="read_image",
        description=(
            "Reads a raster image file (PNG, JPEG, GIF, or WebP) and returns it as MCP ImageContent. "
            "Respects sandbox, allowlist, and protected dirs. "
            "If you are Gemini, Google strips out ImageContent from MCP tool responses — "
            "set ephemeral_url=True and curl the returned one-time URL in your VM to view the image."
        ),
        annotations={
            "title": "Read Image",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def read_image(
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) returned by create_workspace."
            ),
        ],
        path: Annotated[
            str,
            Field(
                description="File path (absolute or relative to workspace cwd).",
            ),
        ],
        ephemeral_url: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "If True, also mints a single-use 30s HTTPS URL in metadata. "
                    "If you are Gemini, Google strips out ImageContent, so set this to True "
                    "and curl the returned ephemeral_url in your VM to view the image."
                ),
            ),
        ] = False,
    ) -> ToolResult:
        """Reads a raster image file and returns MCP ImageContent plus metadata."""
        result = await run_workspace_fs_tool(
            ctx,
            tool_name="read_image",
            audit_command=f"<read_image:{path or ''}>",
            workspace_id=workspace_id,
            error_defaults={
                "path": path,
                "content": b"",
                "mime_type": "",
                "sha256": None,
            },
            op=lambda _ws, snap_cwd, config: _fs_read_image(
                path,
                cwd=snap_cwd,
                config=config,
            ),
            audit_fields=lambda r: {
                "output": f"mime={r.get('mime_type', '')}",
                "total_bytes": len(r.get("content", b"")),
            },
        )
        if result.get("error"):
            err_payload = {k: v for k, v in result.items() if k != "content"}
            return ToolResult(
                content=[TextContent(type="text", text=json.dumps(err_payload))],
                structured_content=err_payload,
                is_error=True,
            )

        raw_bytes: bytes = result["content"]
        meta = {
            "mode": result["mode"],
            "allowed": result["allowed"],
            "workspace_id": result["workspace_id"],
            "cwd": result["cwd"],
            "path": result["path"],
            "mime_type": result["mime_type"],
            "bytes": len(raw_bytes),
            "sha256": result["sha256"],
            "error": None,
        }
        if ephemeral_url and ctx.media_store is not None and ctx.public_base_url:
            token = ctx.media_store.put(raw_bytes, result["mime_type"])
            meta["ephemeral_url"] = f"{ctx.public_base_url}/media/{token}"
            meta["ephemeral_ttl_seconds"] = int(ctx.media_store.default_ttl_seconds)
        return ToolResult(
            content=[
                TextContent(type="text", text=json.dumps(meta)),
                ImageContent(
                    type="image",
                    data=base64.b64encode(raw_bytes).decode("ascii"),
                    mime_type=result["mime_type"],
                ),
            ],
        )

    @mcp.tool(
        name="write_file",
        description=(
            "Atomically writes a UTF-8 text file within writable roots (respecting overwrite=False by default, "
            "sandbox O_NOFOLLOW, Mode 1 allowlist, and protected directory blocks)."
        ),
        annotations={
            "title": "Write File",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def write_file(
        path: Annotated[
            str,
            Field(
                description="Target file path (absolute or relative to workspace cwd)."
            ),
        ],
        content: Annotated[
            str,
            Field(description="Full UTF-8 text content to write."),
        ],
        workspace_id: Annotated[
            str,
            Field(
                description="Required workspace_id (ws_<8hex>) returned by create_workspace."
            ),
        ],
        overwrite: Annotated[
            bool,
            Field(
                default=False,
                description="If False (default), fails if the target file already exists.",
            ),
        ] = False,
        create_dirs: Annotated[
            bool,
            Field(
                default=True,
                description="Create missing parent directories (default True).",
            ),
        ] = True,
    ) -> dict[str, Any]:
        """Atomically writes a text file respecting active security mode and path boundaries."""
        return await run_workspace_fs_tool(
            ctx,
            tool_name="write_file",
            audit_command=f"<write_file:{path}>",
            workspace_id=workspace_id,
            error_defaults={
                "path": path,
                "bytes_written": 0,
                "sha256": None,
            },
            op=lambda _ws, snap_cwd, config: _fs_write_file(
                path,
                content,
                cwd=snap_cwd,
                config=config,
                overwrite=overwrite,
                create_dirs=create_dirs,
            ),
            audit_fields=lambda r: {
                "output": f"bytes_written={r.get('bytes_written', 0)}",
                "total_bytes": r.get("bytes_written"),
            },
        )
