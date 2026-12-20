"""Filesystem MCP tools (read_file, read_image, write_file)."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Sequence
from dataclasses import dataclass
import json
import math
import time
from typing import Annotated, Any, Literal, NotRequired, TypedDict

from fastmcp import FastMCP
from fastmcp.tools import ToolResult
from mcp.types import ImageContent, TextContent
from pydantic import Field

from mcp_term.audit import AuditRecordInput, log_audit, log_audit_batch
from mcp_term.fs import (
    FsError,
    read_file as _fs_read_file,
    write_file as _fs_write_file,
)
from mcp_term.images import (
    ImageReadDuplicate,
    ImageReadError,
    ImageReadOk,
    ImageReadOutcome,
    read_images as _fs_read_images,
)
from mcp_term.media import (
    MediaItem,
    MediaStoreError,
    sanitize_archive_filename,
)
from mcp_term.tools.common import (
    ToolContext,
    WorkspaceFsFailure,
    open_validated_workspace_fs,
    run_workspace_fs_tool,
)

_AUDIT_TEXT_MAX_CHARS = 256


class BatchSummary(TypedDict):
    requested: int
    ok: int
    duplicate: int
    failed: int
    blocked: int
    total_bytes: int


class ImageOkPayload(TypedDict):
    index: int
    status: Literal["ok"]
    requested_path: str
    path: str
    archive_name: str
    mime_type: str
    bytes: int
    sha256: str
    content_index: int | None
    allowed: Literal[True]
    blocked: Literal[False]
    error: None


class ImageDuplicatePayload(TypedDict):
    index: int
    status: Literal["duplicate"]
    requested_path: str
    path: str
    archive_name: str
    duplicate_of: int
    content_index: int | None
    allowed: Literal[True]
    blocked: Literal[False]
    error: None


class ImageErrorPayload(TypedDict):
    index: int
    status: Literal["error"]
    requested_path: str
    allowed: bool
    blocked: bool
    error: str


ImageResultPayload = ImageOkPayload | ImageDuplicatePayload | ImageErrorPayload


class ReadImageBatchEnvelope(TypedDict):
    mode: str
    allowed: bool
    workspace_id: str | None
    cwd: str | None
    summary: BatchSummary
    results: list[ImageResultPayload]
    error: str | None
    ephemeral_url: NotRequired[str]
    ephemeral_kind: NotRequired[Literal["image", "tar"]]
    ephemeral_ttl_seconds: NotRequired[int]
    ephemeral_bytes: NotRequired[int]
    ephemeral_error: NotRequired[str]


def _truncate_audit_text(text: str, limit: int = _AUDIT_TEXT_MAX_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _batch_error_result(
    *,
    mode: str,
    allowed: bool,
    workspace_id: str | None,
    cwd: str | None,
    requested: int,
    error: str,
) -> ToolResult:
    envelope: ReadImageBatchEnvelope = {
        "mode": mode,
        "allowed": allowed,
        "workspace_id": workspace_id,
        "cwd": cwd,
        "summary": {
            "requested": requested,
            "ok": 0,
            "duplicate": 0,
            "failed": 0,
            "blocked": 0,
            "total_bytes": 0,
        },
        "results": [],
        "error": error,
    }
    return ToolResult(
        content=[TextContent(type="text", text=json.dumps(envelope))],
        structured_content=envelope,
        is_error=True,
    )


@dataclass(frozen=True)
class _BatchAssembly:
    results: list[ImageResultPayload]
    image_contents: list[ImageContent]
    ok_count: int
    media_items: list[MediaItem]
    duplicate_count: int
    failed_count: int
    blocked_count: int
    total_bytes: int


def _encode_images(outcomes: Sequence[ImageReadOutcome]) -> dict[int, str]:
    return {
        outcome.index: base64.b64encode(outcome.data).decode("ascii")
        for outcome in outcomes
        if isinstance(outcome, ImageReadOk)
    }


def _read_and_encode_images(
    paths: Sequence[str],
    *,
    cwd: str,
    config: Any,
    encode: bool = True,
) -> tuple[list[ImageReadOutcome], dict[int, str]]:
    outcomes = _fs_read_images(paths, cwd=cwd, config=config)
    encoded_by_index = _encode_images(outcomes) if encode else {}
    return outcomes, encoded_by_index


def _assemble_batch_results(
    outcomes: list[ImageReadOutcome],
    encoded_by_index: dict[int, str] | None,
) -> _BatchAssembly:
    include_inline = encoded_by_index is not None
    results: list[ImageResultPayload] = []
    image_contents: list[ImageContent] = []
    ok_count = 0
    media_items: list[MediaItem] = []
    archive_names: dict[int, str] = {}
    content_indices: dict[int, int | None] = {}
    duplicate_count = 0
    failed_count = 0
    blocked_count = 0
    total_bytes = 0

    for outcome in outcomes:
        if isinstance(outcome, ImageReadOk):
            archive_name = sanitize_archive_filename(
                outcome.path,
                outcome.index,
                outcome.mime_type,
            )
            content_index: int | None = (len(image_contents) + 1) if include_inline else None
            archive_names[outcome.index] = archive_name
            content_indices[outcome.index] = content_index
            ok_count += 1
            media_items.append(
                MediaItem(
                    filename=archive_name,
                    data=outcome.data,
                    mime_type=outcome.mime_type,
                )
            )
            total_bytes += len(outcome.data)
            if encoded_by_index is not None:
                image_contents.append(
                    ImageContent(
                        type="image",
                        data=encoded_by_index[outcome.index],
                        mime_type=outcome.mime_type,
                    )
                )
            results.append(
                {
                    "index": outcome.index,
                    "status": "ok",
                    "requested_path": outcome.requested_path,
                    "path": outcome.path,
                    "archive_name": archive_name,
                    "mime_type": outcome.mime_type,
                    "bytes": len(outcome.data),
                    "sha256": outcome.sha256,
                    "content_index": content_index,
                    "allowed": True,
                    "blocked": False,
                    "error": None,
                }
            )
        elif isinstance(outcome, ImageReadDuplicate):
            duplicate_count += 1
            results.append(
                {
                    "index": outcome.index,
                    "status": "duplicate",
                    "requested_path": outcome.requested_path,
                    "path": outcome.path,
                    "archive_name": archive_names[outcome.duplicate_of],
                    "duplicate_of": outcome.duplicate_of,
                    "content_index": content_indices[outcome.duplicate_of],
                    "allowed": True,
                    "blocked": False,
                    "error": None,
                }
            )
        else:
            failed_count += 1
            if outcome.blocked:
                blocked_count += 1
            results.append(
                {
                    "index": outcome.index,
                    "status": "error",
                    "requested_path": outcome.requested_path,
                    "allowed": not outcome.blocked,
                    "blocked": outcome.blocked,
                    "error": outcome.error,
                }
            )

    return _BatchAssembly(
        results=results,
        image_contents=image_contents,
        ok_count=ok_count,
        media_items=media_items,
        duplicate_count=duplicate_count,
        failed_count=failed_count,
        blocked_count=blocked_count,
        total_bytes=total_bytes,
    )


def _format_batch_error(
    outcomes: list[ImageReadOutcome],
    requested_count: int,
    *,
    ok_count: int,
    failed_count: int,
    blocked_count: int,
) -> str | None:
    if ok_count > 0:
        return None
    if requested_count == 1 and len(outcomes) == 1 and isinstance(outcomes[0], ImageReadError):
        return outcomes[0].error
    if blocked_count > 0:
        non_blocked = failed_count - blocked_count
        if non_blocked > 0:
            return f"{blocked_count} blocked, {non_blocked} failed of {requested_count} paths"
        return f"{blocked_count} blocked of {requested_count} paths"
    return f"{failed_count} failed of {requested_count} paths"


def _mint_ephemeral_bundle(
    ctx: ToolContext,
    media_items: list[MediaItem],
    envelope: ReadImageBatchEnvelope,
) -> str:
    if not ctx.public_base_url:
        envelope["ephemeral_error"] = (
            "Ephemeral media URLs are unavailable (public_base_url not configured)."
        )
        return "error"
    if ctx.media_store is None:
        envelope["ephemeral_error"] = (
            "Ephemeral media URLs are unavailable (media_store not configured)."
        )
        return "error"
    try:
        token, stored = ctx.media_store.put(media_items)
    except MediaStoreError as exc:
        envelope["ephemeral_error"] = str(exc)
        return "error"
    base_url = ctx.public_base_url.rstrip("/")
    envelope["ephemeral_url"] = f"{base_url}/media/{token}"
    envelope["ephemeral_kind"] = stored.kind
    envelope["ephemeral_ttl_seconds"] = max(1, math.ceil(ctx.media_store.default_ttl_seconds))
    envelope["ephemeral_bytes"] = stored.content_length
    return stored.kind


def _build_image_audit_entries(
    outcomes: list[ImageReadOutcome],
    *,
    mode: str,
    session_id: str,
    workspace_id: str,
    cwd: str,
    user: str | None,
    ephemeral_tag: str,
) -> list[AuditRecordInput]:
    def _entry(
        *,
        command: str,
        allowed: bool,
        duration_ms: float,
        output: str,
        exit_code: int | None,
        error: str | None,
        total_bytes: int,
    ) -> AuditRecordInput:
        return {
            "mode": mode,
            "session_id": session_id,
            "workspace_id": workspace_id,
            "cwd": cwd,
            "user": user,
            "tool": "read_image",
            "command": command,
            "allowed": allowed,
            "duration_ms": duration_ms,
            "output": output,
            "exit_code": exit_code,
            "error": error,
            "total_bytes": total_bytes,
        }

    entries: list[AuditRecordInput] = []
    for outcome in outcomes:
        if isinstance(outcome, ImageReadOk):
            entries.append(
                _entry(
                    command=f"<read_image:{_truncate_audit_text(outcome.path)}>",
                    allowed=True,
                    duration_ms=outcome.duration_ms,
                    output=f"mime={outcome.mime_type} ephemeral={ephemeral_tag}",
                    exit_code=0,
                    error=None,
                    total_bytes=len(outcome.data),
                )
            )
        elif isinstance(outcome, ImageReadDuplicate):
            entries.append(
                _entry(
                    command=f"<read_image:{_truncate_audit_text(outcome.path)}>",
                    allowed=True,
                    duration_ms=outcome.duration_ms,
                    output=f"duplicate_of={outcome.duplicate_of}",
                    exit_code=0,
                    error=None,
                    total_bytes=0,
                )
            )
        else:
            entries.append(
                _entry(
                    command=f"<read_image:{_truncate_audit_text(outcome.requested_path)}>",
                    allowed=not outcome.blocked,
                    duration_ms=outcome.duration_ms,
                    output="",
                    exit_code=None if outcome.blocked else 1,
                    error=_truncate_audit_text(outcome.error),
                    total_bytes=0,
                )
            )
    return entries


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
            "Reads 1 to 16 raster image files (PNG, JPEG, GIF, or WebP) in one call and returns them as MCP "
            "ImageContent blocks. Respects sandbox, allowlist, protected dirs, canonical deduplication, and a "
            "64 MiB cumulative byte cap. If some paths fail or are blocked while at least 1 succeeds, returns "
            "is_error=False with per-item errors (and top-level allowed=False if any entry was blocked). "
            "If you are Gemini, Google strips out ImageContent from MCP tool responses — set ephemeral_url=True "
            "(which omits inline ImageContent when minting succeeds to avoid bloated JSON-RPC payloads): "
            "1 unique image serves raw bytes (ephemeral_kind == 'image'); 2+ unique images stream an uncompressed "
            "POSIX ustar tar (ephemeral_kind == 'tar' -> "
            "`mkdir -p /tmp/imgs && curl -fsSL \"<url>\" | tar -xf - -C /tmp/imgs`)."
        ),
        annotations={
            "title": "Read Image(s)",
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
        paths: Annotated[
            list[str],
            Field(
                description="1 to 16 image file paths (absolute or relative to workspace cwd).",
            ),
        ],
        ephemeral_url: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "If True, mints ONE single-use 30s HTTPS URL for all unique loaded images "
                    "(raw image when 1 succeeds, uncompressed tar when 2+ succeed; check ephemeral_kind) "
                    "and omits inline ImageContent blocks when minting succeeds. "
                    "If you are Gemini, set this to True and curl the returned ephemeral_url "
                    "(or `mkdir -p /tmp/imgs && curl -fsSL \"<url>\" | tar -xf - -C /tmp/imgs` "
                    "when ephemeral_kind == 'tar')."
                ),
            ),
        ] = False,
    ) -> ToolResult:
        is_path_seq = isinstance(paths, Sequence) and not isinstance(paths, (str, bytes, bytearray))
        requested_count = len(paths) if is_path_seq else 0
        if requested_count == 1 and isinstance(paths[0], str):
            batch_audit_cmd = f"<read_image:{_truncate_audit_text(paths[0])}>"
        else:
            batch_audit_cmd = f"<read_image:batch:{requested_count}>"

        async with open_validated_workspace_fs(
            ctx,
            tool_name="read_image",
            audit_command=batch_audit_cmd,
            workspace_id=workspace_id,
        ) as session:
            if isinstance(session, WorkspaceFsFailure):
                return _batch_error_result(
                    mode=session.mode,
                    allowed=False,
                    workspace_id=session.workspace_id,
                    cwd=session.cwd,
                    requested=requested_count,
                    error=session.error,
                )

            loop = asyncio.get_running_loop()
            try:
                outcomes, encoded_by_index = await loop.run_in_executor(
                    None,
                    lambda: _read_and_encode_images(
                        paths,
                        cwd=session.snap_cwd,
                        config=session.ws_config,
                        encode=not ephemeral_url,
                    ),
                )
            except FsError as exc:
                err_msg = str(exc)
                duration_ms = round((time.perf_counter() - session.start_time) * 1000, 2)
                log_audit(
                    command=batch_audit_cmd,
                    mode=session.effective_mode,
                    allowed=True,
                    session_id=session.snap_session_id,
                    workspace_id=session.ws.workspace_id,
                    duration_ms=duration_ms,
                    output="",
                    exit_code=1,
                    cwd=session.snap_cwd,
                    error=err_msg,
                    user=session.user_email,
                    tool="read_image",
                )
                return _batch_error_result(
                    mode=session.effective_mode,
                    allowed=True,
                    workspace_id=session.ws.workspace_id,
                    cwd=session.snap_cwd,
                    requested=requested_count,
                    error=err_msg,
                )

            assembled = _assemble_batch_results(
                outcomes,
                None if ephemeral_url else encoded_by_index,
            )
            ok_count = assembled.ok_count
            envelope_error = _format_batch_error(
                outcomes,
                requested_count,
                ok_count=ok_count,
                failed_count=assembled.failed_count,
                blocked_count=assembled.blocked_count,
            )

            envelope: ReadImageBatchEnvelope = {
                "mode": session.effective_mode,
                "allowed": assembled.blocked_count == 0,
                "workspace_id": session.ws.workspace_id,
                "cwd": session.snap_cwd,
                "summary": {
                    "requested": requested_count,
                    "ok": ok_count,
                    "duplicate": assembled.duplicate_count,
                    "failed": assembled.failed_count,
                    "blocked": assembled.blocked_count,
                    "total_bytes": assembled.total_bytes,
                },
                "results": assembled.results,
                "error": envelope_error,
            }

            ephemeral_tag = "none"
            if ephemeral_url and ok_count > 0:
                ephemeral_tag = _mint_ephemeral_bundle(ctx, assembled.media_items, envelope)
                if ephemeral_tag == "error":
                    fallback_encoded = await loop.run_in_executor(None, _encode_images, outcomes)
                    assembled = _assemble_batch_results(outcomes, fallback_encoded)
                    envelope["results"] = assembled.results

            log_audit_batch(
                _build_image_audit_entries(
                    outcomes,
                    mode=session.effective_mode,
                    session_id=session.snap_session_id,
                    workspace_id=session.ws.workspace_id,
                    cwd=session.snap_cwd,
                    user=session.user_email,
                    ephemeral_tag=ephemeral_tag,
                )
            )

            return ToolResult(
                content=[
                    TextContent(type="text", text=json.dumps(envelope)),
                    *assembled.image_contents,
                ],
                structured_content=envelope,
                is_error=(ok_count == 0),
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
