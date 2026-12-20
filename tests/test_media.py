from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import time
from unittest.mock import patch

from fastmcp import Client
import pytest
from starlette.testclient import TestClient

from mcp_term.audit import log_audit_batch, read_audit_records, summarize_audit_records
from mcp_term.config import ConfigManager
from mcp_term.fs import MAX_READ_FILE_BYTES
from mcp_term.images import (
    MAX_READ_IMAGE_BATCH_ITEMS,
    ImageReadDuplicate,
    ImageReadError,
    ImageReadOk,
    _batch_budget_error,
    _limit_exceeded_error,
    read_images,
)
from mcp_term.media import (
    EphemeralMediaStore,
    MediaItem,
    MediaStoreError,
    compute_tar_content_length,
    iter_tar_bytes,
    sanitize_archive_filename,
)
from mcp_term.server import create_http_app, create_mcp_server

PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)
JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
GIF_BYTES = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
WEBP_BYTES = b"RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x000\x01\x00\x9d\x01*\x01\x00\x01\x00\x00\x00"


def _make_config(tmp_path: Path, text: str) -> ConfigManager:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(text, encoding="utf-8")
    return ConfigManager(cfg_path)


def test_ephemeral_store_defaults_single_use_and_ttl() -> None:
    store = EphemeralMediaStore()
    assert store.default_ttl_seconds == 30.0
    assert store.max_items == 32
    assert store.max_total_bytes == 128 * 1024 * 1024

    item = MediaItem("01-sample.png", PNG_BYTES, "image/png")
    token, stored = store.put([item])
    assert stored.kind == "image"
    assert not stored.is_archive
    assert stored.content_type == "image/png"
    assert stored.disposition == "inline"
    assert stored.filename == "01-sample.png"
    assert stored.content_length == len(PNG_BYTES)
    assert store.pop(token) == stored
    assert store.pop(token) is None

    expired_token, _ = store.put([item], ttl_seconds=0.01)
    time.sleep(0.02)
    assert store.pop(expired_token) is None


def test_ephemeral_store_fifo_eviction_and_hard_reject_without_evicting() -> None:
    store = EphemeralMediaStore(default_ttl_seconds=30.0, max_items=2, max_total_bytes=10)
    t1, s1 = store.put([MediaItem("01-a.png", b"aaa", "image/png")])
    t2, s2 = store.put([MediaItem("02-b.png", b"bbb", "image/png")])

    with pytest.raises(MediaStoreError):
        store.put([MediaItem("03-huge.png", b"x" * 11, "image/png")])

    assert store.pop(t1) == s1
    t3, s3 = store.put([MediaItem("03-c.png", b"ccc", "image/png")])
    t4, s4 = store.put([MediaItem("04-d.png", b"ddd", "image/png")])
    assert store.pop(t2) is None
    assert store.pop(t3) == s3
    assert store.pop(t4) == s4


def test_ephemeral_store_validates_capacity_and_items() -> None:
    bad_store = EphemeralMediaStore(max_items=0)
    with pytest.raises(MediaStoreError):
        bad_store.put([MediaItem("01-a.png", b"a", "image/png")])

    store = EphemeralMediaStore()
    with pytest.raises(MediaStoreError):
        store.put([])
    with pytest.raises(MediaStoreError):
        store.put([MediaItem("01-a.png", b"", "image/png")])

    for unsafe in (
        "",
        "../evil.png",
        "dir/evil.png",
        "dir\\evil.png",
        "a..b.png",
        ".hidden.png",
        "-flag.png",
        'bad"name.png',
        "bad\r\n.png",
        "caf\u00e9.png",
    ):
        with pytest.raises(MediaStoreError):
            store.put([MediaItem(unsafe, b"abc", "image/png")])


def test_sanitize_archive_filename_rules() -> None:
    assert sanitize_archive_filename("../../etc/passwd", 0, "image/png") == "01-passwd.png"
    assert sanitize_archive_filename(r"C:\tmp\--rm.exe", 1, "image/jpeg") == "02-rm.jpg"
    assert sanitize_archive_filename("a/shot.png", 0, "image/png") == "01-shot.png"
    assert sanitize_archive_filename("b/shot.png", 1, "image/png") == "02-shot.png"
    assert sanitize_archive_filename(".hidden", 2, "image/gif") == "03-hidden.gif"
    assert sanitize_archive_filename("...", 3, "image/webp") == "04-image.webp"
    assert sanitize_archive_filename('q"u\r\n\u00e9.fake', 4, "image/png") == "05-q_u.png"

    long_stem = "a" * 80
    long_name = sanitize_archive_filename(f"{long_stem}.jpg", 9, "image/png")
    assert long_name == f"10-{'a' * 64}.png"

    with pytest.raises(MediaStoreError):
        sanitize_archive_filename("a.png", 0, "application/octet-stream")


def test_media_route_single_image_and_tar_bundle_round_trip() -> None:
    mcp = create_mcp_server(public_base_url="https://example.ts.net/")
    app = create_http_app(mcp)
    store: EphemeralMediaStore = getattr(mcp, "_mcp_term_media_store")
    client = TestClient(app)

    single_token, single_stored = store.put([MediaItem("01-sample.png", PNG_BYTES, "image/png")])
    assert client.head(f"/media/{single_token}").status_code == 405

    get_single = client.get(f"/media/{single_token}")
    assert get_single.status_code == 200
    assert get_single.headers["content-type"] == "image/png"
    assert get_single.headers["content-disposition"] == 'inline; filename="01-sample.png"'
    assert get_single.headers["content-length"] == str(len(PNG_BYTES))
    assert get_single.headers["cache-control"] == "no-store"
    assert get_single.headers["x-content-type-options"] == "nosniff"
    assert get_single.headers["referrer-policy"] == "no-referrer"
    assert get_single.content == PNG_BYTES
    assert single_stored.content_length == len(PNG_BYTES)
    assert client.get(f"/media/{single_token}").status_code == 404

    items = [
        MediaItem("01-first.png", PNG_BYTES, "image/png"),
        MediaItem("02-second.jpg", JPEG_BYTES, "image/jpeg"),
    ]
    tar_token, tar_stored = store.put(items)
    expected_len = compute_tar_content_length(items)
    assert tar_stored.kind == "tar"
    assert tar_stored.is_archive
    assert tar_stored.content_length == expected_len
    assert client.head(f"/media/{tar_token}").status_code == 405

    get_tar = client.get(f"/media/{tar_token}")
    assert get_tar.status_code == 200
    assert get_tar.headers["content-type"] == "application/x-tar"
    assert get_tar.headers["content-disposition"] == 'attachment; filename="images.tar"'
    assert get_tar.headers["content-length"] == str(expected_len)
    assert get_tar.headers["cache-control"] == "no-store"
    assert get_tar.headers["x-content-type-options"] == "nosniff"
    assert get_tar.headers["referrer-policy"] == "no-referrer"
    assert len(get_tar.content) == expected_len
    assert b"".join(iter_tar_bytes(items)) == get_tar.content

    with tarfile.open(fileobj=io.BytesIO(get_tar.content), mode="r:") as tf:
        members = tf.getmembers()
        assert [m.name for m in members] == ["01-first.png", "02-second.jpg"]
        for member, expected in zip(members, items):
            assert member.type == tarfile.REGTYPE
            assert member.mode == 0o600
            assert member.uid == 0
            assert member.gid == 0
            assert member.uname == ""
            assert member.gname == ""
            assert member.mtime == 0
            extracted = tf.extractfile(member)
            assert extracted is not None
            assert extracted.read() == expected.data

    assert client.get(f"/media/{tar_token}").status_code == 404
    assert client.get("/media/does-not-exist").status_code == 404


@pytest.mark.asyncio
async def test_read_image_single_batch_dedupe_and_tar_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_file))

    (tmp_path / "a.png").write_bytes(PNG_BYTES)
    (tmp_path / "b.jpg").write_bytes(JPEG_BYTES)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.png").write_bytes(GIF_BYTES)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    mcp = create_mcp_server(config_manager=cm, public_base_url="https://example.ts.net")
    http_client = TestClient(create_http_app(mcp))

    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]

        res_single = await client.call_tool(
            "read_image", {"workspace_id": ws_id, "paths": ["a.png"]}
        )
        meta_single = json.loads(res_single.content[0].text)
        assert not res_single.is_error
        assert res_single.structured_content == meta_single
        assert meta_single["error"] is None
        assert "ephemeral_url" not in meta_single
        assert meta_single["summary"] == {
            "requested": 1,
            "ok": 1,
            "duplicate": 0,
            "failed": 0,
            "blocked": 0,
            "total_bytes": len(PNG_BYTES),
        }
        assert meta_single["results"][0]["content_index"] == 1
        assert meta_single["results"][0]["archive_name"] == "01-a.png"
        assert meta_single["results"][0]["sha256"] == hashlib.sha256(PNG_BYTES).hexdigest()
        assert len(res_single.content) == 2
        assert base64.b64decode(res_single.content[1].data) == PNG_BYTES

        res_inline_batch = await client.call_tool(
            "read_image",
            {
                "workspace_id": ws_id,
                "paths": ["a.png", "./a.png", "b.jpg", "sub/a.png"],
            },
        )
        meta_inline = json.loads(res_inline_batch.content[0].text)
        assert not res_inline_batch.is_error
        assert len(res_inline_batch.content) == 4
        assert meta_inline["results"][0]["content_index"] == 1
        assert meta_inline["results"][1]["status"] == "duplicate"
        assert meta_inline["results"][1]["content_index"] == 1
        assert meta_inline["results"][2]["content_index"] == 2
        assert meta_inline["results"][3]["content_index"] == 3

        res_batch = await client.call_tool(
            "read_image",
            {
                "workspace_id": ws_id,
                "paths": ["a.png", "./a.png", "b.jpg", "sub/a.png"],
                "ephemeral_url": True,
            },
        )
        meta_batch = json.loads(res_batch.content[0].text)
        assert not res_batch.is_error
        assert res_batch.structured_content == meta_batch
        assert meta_batch["summary"] == {
            "requested": 4,
            "ok": 3,
            "duplicate": 1,
            "failed": 0,
            "blocked": 0,
            "total_bytes": len(PNG_BYTES) + len(JPEG_BYTES) + len(GIF_BYTES),
        }
        assert len(res_batch.content) == 1
        assert meta_batch["results"][0]["content_index"] is None
        assert meta_batch["results"][1]["status"] == "duplicate"
        assert meta_batch["results"][1]["duplicate_of"] == 0
        assert meta_batch["results"][1]["content_index"] is None
        assert meta_batch["results"][1]["archive_name"] == "01-a.png"
        assert meta_batch["results"][2]["content_index"] is None
        assert meta_batch["results"][3]["content_index"] is None
        assert meta_batch["results"][3]["archive_name"] == "04-a.gif"

        assert meta_batch["ephemeral_kind"] == "tar"
        assert meta_batch["ephemeral_ttl_seconds"] == 30
        url = meta_batch["ephemeral_url"]
        token = url.rsplit("/", 1)[-1]
        tar_resp = http_client.get(url.removeprefix("https://example.ts.net"))
        assert tar_resp.status_code == 200
        assert tar_resp.headers["content-length"] == str(meta_batch["ephemeral_bytes"])
        with tarfile.open(fileobj=io.BytesIO(tar_resp.content), mode="r:") as tf:
            names = tf.getnames()
            assert names == ["01-a.png", "03-b.jpg", "04-a.gif"]
            assert tf.extractfile("01-a.png").read() == PNG_BYTES
            assert tf.extractfile("03-b.jpg").read() == JPEG_BYTES
            assert tf.extractfile("04-a.gif").read() == GIF_BYTES

        audit_raw = audit_file.read_text(encoding="utf-8")
        assert token not in audit_raw
        assert "ephemeral_url" not in audit_raw


@pytest.mark.asyncio
async def test_read_image_partial_failure_blocked_audit_and_collapse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_file))

    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    outside = tmp_path / "outside.png"
    outside.write_bytes(PNG_BYTES)
    (sandbox_dir / "ok.png").write_bytes(PNG_BYTES)
    (sandbox_dir / "escape.png").symlink_to(outside)

    cm = _make_config(
        tmp_path,
        f'mode = "sandbox"\n\n[sandbox]\nworkspace_dir = "{sandbox_dir}"\n',
    )
    mcp = create_mcp_server(config_manager=cm, public_base_url="https://example.ts.net")
    http_client = TestClient(create_http_app(mcp))

    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": "/workspace"})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]

        res = await client.call_tool(
            "read_image",
            {
                "workspace_id": ws_id,
                "paths": ["ok.png", "escape.png", "missing.png"],
                "ephemeral_url": True,
            },
        )
        meta = json.loads(res.content[0].text)
        assert not res.is_error
        assert meta["allowed"] is False
        assert meta["error"] is None
        assert meta["summary"] == {
            "requested": 3,
            "ok": 1,
            "duplicate": 0,
            "failed": 2,
            "blocked": 1,
            "total_bytes": len(PNG_BYTES),
        }
        assert meta["ephemeral_kind"] == "image"
        url = meta["ephemeral_url"]
        token = url.rsplit("/", 1)[-1]
        img_resp = http_client.get(url.removeprefix("https://example.ts.net"))
        assert img_resp.status_code == 200
        assert img_resp.content == PNG_BYTES

        assert meta["results"][1]["blocked"] is True
        assert meta["results"][1]["allowed"] is False
        assert meta["results"][2]["blocked"] is False
        assert meta["results"][2]["allowed"] is True

        records = [
            r for r in read_audit_records(tail=None, audit_file=audit_file)
            if r["tool"] == "read_image"
        ]
        assert len(records) == 3
        assert records[0]["allowed"] is True and records[0]["exit_code"] == 0
        assert records[1]["allowed"] is False and records[1]["exit_code"] is None
        assert records[2]["allowed"] is True and records[2]["exit_code"] == 1
        assert token not in audit_file.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_read_image_all_fail_and_validation_and_ephemeral_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(audit_file))

    (tmp_path / "good.png").write_bytes(PNG_BYTES)
    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')

    mcp_no_url = create_mcp_server(config_manager=cm)
    async with Client(mcp_no_url) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]

        res_all_fail = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["nope1.png", "nope2.png"], "ephemeral_url": True},
            raise_on_error=False,
        )
        assert res_all_fail.is_error
        assert len(res_all_fail.content) == 1
        meta_fail = json.loads(res_all_fail.content[0].text)
        assert meta_fail["error"] == "2 failed of 2 paths"
        assert "ephemeral_url" not in meta_fail

        res_empty = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": []},
            raise_on_error=False,
        )
        assert res_empty.is_error
        assert json.loads(res_empty.content[0].text)["allowed"] is True

        res_over = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["good.png"] * (MAX_READ_IMAGE_BATCH_ITEMS + 1)},
            raise_on_error=False,
        )
        assert res_over.is_error

        res_unavail = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["good.png"], "ephemeral_url": True},
        )
        meta_unavail = json.loads(res_unavail.content[0].text)
        assert not res_unavail.is_error
        assert len(res_unavail.content) == 2
        assert meta_unavail["results"][0]["content_index"] == 1
        assert "ephemeral_url" not in meta_unavail
        assert "public_base_url" in meta_unavail["ephemeral_error"]

    tiny_store = EphemeralMediaStore(max_total_bytes=4)
    mcp_tiny = create_mcp_server(
        config_manager=cm,
        public_base_url="https://example.ts.net",
        media_store=tiny_store,
    )
    async with Client(mcp_tiny) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]
        res_tiny = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["good.png"], "ephemeral_url": True},
        )
        meta_tiny = json.loads(res_tiny.content[0].text)
        assert not res_tiny.is_error
        assert len(res_tiny.content) == 2
        assert meta_tiny["results"][0]["content_index"] == 1
        assert "ephemeral_url" not in meta_tiny
        assert "exceeds store limit" in meta_tiny["ephemeral_error"]

    records = [
        r for r in read_audit_records(tail=None, audit_file=audit_file)
        if r["tool"] == "read_image" and r["command"].startswith("<read_image:batch:")
    ]
    assert any(r["allowed"] is True and r["exit_code"] == 1 for r in records)


def test_read_images_magic_peek_budget_and_allowlist(tmp_path: Path) -> None:
    (tmp_path / "big_not_image.bin").write_bytes(b"NOT_AN_IMAGE" + b"X" * 200_000)
    (tmp_path / "one.png").write_bytes(PNG_BYTES)
    (tmp_path / "two.webp").write_bytes(WEBP_BYTES)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    config, _ = cm.get_config()

    real_read = os.read
    read_sizes: list[int] = []

    def spy_read(fd: int, n: int) -> bytes:
        read_sizes.append(n)
        return real_read(fd, n)

    with patch("mcp_term.images.os.read", side_effect=spy_read):
        outcomes = read_images(["big_not_image.bin"], cwd=str(tmp_path), config=config)
    assert len(outcomes) == 1
    assert isinstance(outcomes[0], ImageReadError)
    assert "Unsupported or invalid image" in outcomes[0].error
    assert read_sizes == [12]

    budget_cap = len(PNG_BYTES) + len(WEBP_BYTES) - 1
    budget_outcomes = read_images(
        ["one.png", "two.webp"],
        cwd=str(tmp_path),
        config=config,
        max_total_bytes=budget_cap,
    )
    assert isinstance(budget_outcomes[0], ImageReadOk)
    assert isinstance(budget_outcomes[1], ImageReadError)
    assert "Batch byte budget" in budget_outcomes[1].error

    exhausted_outcomes = read_images(
        ["one.png", "two.webp"],
        cwd=str(tmp_path),
        config=config,
        max_total_bytes=len(PNG_BYTES),
    )
    assert isinstance(exhausted_outcomes[0], ImageReadOk)
    assert isinstance(exhausted_outcomes[1], ImageReadError)
    assert "exhausted" in exhausted_outcomes[1].error

    allowed_root = tmp_path / "allowed"
    allowed_root.mkdir()
    (allowed_root / "in.png").write_bytes(PNG_BYTES)
    cm_allow = _make_config(
        tmp_path,
        f'mode = "allowlist"\n\n[allowlist]\nallowed_roots = ["{allowed_root}"]\n',
    )
    allow_cfg, _ = cm_allow.get_config()
    allow_outcomes = read_images(
        ["allowed/in.png", "one.png", "allowed/in.png"],
        cwd=str(tmp_path),
        config=allow_cfg,
    )
    assert isinstance(allow_outcomes[0], ImageReadOk)
    assert isinstance(allow_outcomes[1], ImageReadError)
    assert allow_outcomes[1].blocked is True
    assert isinstance(allow_outcomes[2], ImageReadDuplicate)
    assert allow_outcomes[2].duplicate_of == 0


def test_log_audit_batch_permissions_and_summary(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    written = log_audit_batch(
        [
            {
                "command": "<read_image:a.png>",
                "mode": "unrestricted",
                "allowed": True,
                "exit_code": 0,
                "duration_ms": 10.0,
                "tool": "read_image",
                "total_bytes": 67,
            },
            {
                "command": "<read_image:secret.png>",
                "mode": "sandbox",
                "allowed": False,
                "exit_code": None,
                "duration_ms": 2.0,
                "error": "Blocked: escape",
                "tool": "read_image",
                "total_bytes": 0,
            },
        ],
        audit_file=audit_file,
    )
    assert len(written) == 2
    assert stat.S_IMODE(audit_file.stat().st_mode) == 0o600
    assert log_audit_batch([], audit_file=audit_file) == []

    summary = summarize_audit_records(read_audit_records(tail=None, audit_file=audit_file))
    assert summary["total_records"] == 2
    assert summary["allowed"] == 1
    assert summary["blocked"] == 1
    assert summary["tool_counts"] == {"read_image": 2}


def test_tar_exact_512_and_513_byte_payloads() -> None:
    payload_512 = PNG_BYTES + b"A" * (512 - len(PNG_BYTES))
    payload_513 = PNG_BYTES + b"B" * (513 - len(PNG_BYTES))
    items = [
        MediaItem("01-exact512.png", payload_512, "image/png"),
        MediaItem("02-exact513.png", payload_513, "image/png"),
    ]
    raw = b"".join(iter_tar_bytes(items))
    assert len(raw) == compute_tar_content_length(items)
    assert len(raw) == (512 + 512) + (512 + 1024) + 1024
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        assert tf.getnames() == ["01-exact512.png", "02-exact513.png"]
        assert tf.extractfile("01-exact512.png").read() == payload_512
        assert tf.extractfile("02-exact513.png").read() == payload_513


def test_read_images_symlink_dedupe_in_unrestricted_mode(tmp_path: Path) -> None:
    real_img = tmp_path / "real.png"
    real_img.write_bytes(PNG_BYTES)
    link_img = tmp_path / "link.png"
    link_img.symlink_to(real_img)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    config, _ = cm.get_config()

    outcomes = read_images(["real.png", "link.png"], cwd=str(tmp_path), config=config)
    assert isinstance(outcomes[0], ImageReadOk)
    assert isinstance(outcomes[1], ImageReadDuplicate)
    assert outcomes[1].duplicate_of == 0
    assert outcomes[1].path == outcomes[0].path


def test_media_route_concurrent_single_use_get() -> None:
    mcp = create_mcp_server(public_base_url="https://example.ts.net")
    app = create_http_app(mcp)
    store: EphemeralMediaStore = getattr(mcp, "_mcp_term_media_store")
    client = TestClient(app)

    token, _ = store.put([MediaItem("01-race.png", PNG_BYTES, "image/png")])

    def fetch(_: int) -> int:
        return client.get(f"/media/{token}").status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(fetch, range(8)))

    assert statuses.count(200) == 1
    assert statuses.count(404) == 7


@pytest.mark.asyncio
async def test_read_image_duplicates_collapse_to_single_ephemeral_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    (tmp_path / "a.png").write_bytes(PNG_BYTES)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    mcp = create_mcp_server(config_manager=cm, public_base_url="https://example.ts.net")
    http_client = TestClient(create_http_app(mcp))

    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]
        res = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["a.png", "a.png"], "ephemeral_url": True},
        )
        meta = json.loads(res.content[0].text)
        assert not res.is_error
        assert meta["summary"]["ok"] == 1
        assert meta["summary"]["duplicate"] == 1
        assert meta["ephemeral_kind"] == "image"
        resp = http_client.get(meta["ephemeral_url"].removeprefix("https://example.ts.net"))
        assert resp.status_code == 200
        assert resp.content == PNG_BYTES


@pytest.mark.asyncio
async def test_read_image_max_16_boundary_and_invalid_item_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    names: list[str] = []
    for i in range(MAX_READ_IMAGE_BATCH_ITEMS):
        name = f"img_{i:02d}.png"
        (tmp_path / name).write_bytes(PNG_BYTES)
        names.append(name)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    config, _ = cm.get_config()
    mcp = create_mcp_server(config_manager=cm)

    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]
        res_16 = await client.call_tool(
            "read_image", {"workspace_id": ws_id, "paths": names}
        )
        meta_16 = json.loads(res_16.content[0].text)
        assert not res_16.is_error
        assert meta_16["summary"]["requested"] == 16
        assert meta_16["summary"]["ok"] == 16
        assert len(res_16.content) == 17

    mixed = read_images(
        ["img_00.png", 123, "   ", "img_01.png"],  # type: ignore[list-item]
        cwd=str(tmp_path),
        config=config,
    )
    assert isinstance(mixed[0], ImageReadOk)
    assert isinstance(mixed[1], ImageReadError)
    assert mixed[1].blocked is False
    assert isinstance(mixed[2], ImageReadError)
    assert mixed[2].blocked is False
    assert isinstance(mixed[3], ImageReadOk)


@pytest.mark.asyncio
async def test_read_image_single_blocked_all_blocked_and_missing_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    outside = tmp_path / "outside.png"
    outside.write_bytes(PNG_BYTES)
    (sandbox_dir / "esc1.png").symlink_to(outside)
    (sandbox_dir / "esc2.png").symlink_to(outside)

    cm = _make_config(
        tmp_path,
        f'mode = "sandbox"\n\n[sandbox]\nworkspace_dir = "{sandbox_dir}"\n',
    )
    mcp = create_mcp_server(config_manager=cm)

    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": "/workspace"})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]

        res_single_blocked = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["esc1.png"]},
            raise_on_error=False,
        )
        assert res_single_blocked.is_error
        meta_single = json.loads(res_single_blocked.content[0].text)
        assert meta_single["allowed"] is False
        assert meta_single["error"] == meta_single["results"][0]["error"]

        res_two_blocked = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["esc1.png", "esc2.png"]},
            raise_on_error=False,
        )
        assert res_two_blocked.is_error
        meta_two = json.loads(res_two_blocked.content[0].text)
        assert meta_two["allowed"] is False
        assert meta_two["error"] == "2 blocked of 2 paths"

        res_missing_ws = await client.call_tool(
            "read_image",
            {"workspace_id": "ws_deadbeef", "paths": ["esc1.png"]},
            raise_on_error=False,
        )
        assert res_missing_ws.is_error
        meta_ws = json.loads(res_missing_ws.content[0].text)
        assert meta_ws["allowed"] is False
        assert meta_ws["error"]


def test_read_images_partial_budget_and_accurate_retry_advice(tmp_path: Path) -> None:
    first_png = PNG_BYTES + b"\x00" * 100
    medium_png = PNG_BYTES + b"\x00" * 80
    (tmp_path / "first.png").write_bytes(first_png)
    (tmp_path / "medium.png").write_bytes(medium_png)
    (tmp_path / "small.webp").write_bytes(WEBP_BYTES)
    (tmp_path / "not_img.bin").write_bytes(b"NOT_AN_IMAGE" + b"X" * 1024)
    huge_path = tmp_path / "huge.png"
    with open(huge_path, "wb") as f:
        f.write(PNG_BYTES)
        f.truncate(MAX_READ_FILE_BYTES + 1)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    config, _ = cm.get_config()

    partial_cap = len(first_png) + len(WEBP_BYTES) + 10
    assert len(medium_png) <= partial_cap < len(first_png) + len(medium_png)
    outcomes = read_images(
        ["first.png", "medium.png", "small.webp"],
        cwd=str(tmp_path),
        config=config,
        max_total_bytes=partial_cap,
    )
    assert isinstance(outcomes[0], ImageReadOk)
    assert isinstance(outcomes[1], ImageReadError)
    assert "retry it in a separate call" in outcomes[1].error
    assert isinstance(outcomes[2], ImageReadOk)

    huge_outcomes = read_images(
        ["first.png", "huge.png"],
        cwd=str(tmp_path),
        config=config,
    )
    assert isinstance(huge_outcomes[0], ImageReadOk)
    assert isinstance(huge_outcomes[1], ImageReadError)
    assert f"exceeds maximum readable size ({MAX_READ_FILE_BYTES} bytes)" in huge_outcomes[1].error
    assert "retry" not in huge_outcomes[1].error.lower()

    non_img_outcomes = read_images(
        ["first.png", "not_img.bin"],
        cwd=str(tmp_path),
        config=config,
        max_total_bytes=len(PNG_BYTES) + 100,
    )
    assert isinstance(non_img_outcomes[0], ImageReadOk)
    assert isinstance(non_img_outcomes[1], ImageReadError)
    assert "Unsupported or invalid image" in non_img_outcomes[1].error
    assert "retry" not in non_img_outcomes[1].error.lower()

    single_over_outcomes = read_images(
        ["medium.png"],
        cwd=str(tmp_path),
        config=config,
        max_total_bytes=len(medium_png) - 1,
    )
    assert isinstance(single_over_outcomes[0], ImageReadError)
    assert "Batch byte budget" in single_over_outcomes[0].error
    assert "retry" not in single_over_outcomes[0].error.lower()


def test_ephemeral_store_rejects_duplicate_filenames_and_invalid_ttl() -> None:
    store = EphemeralMediaStore()
    with pytest.raises(MediaStoreError, match="Duplicate media filename"):
        store.put(
            [
                MediaItem("01-dup.png", PNG_BYTES, "image/png"),
                MediaItem("01-dup.png", JPEG_BYTES, "image/jpeg"),
            ]
        )

    item = MediaItem("01-ok.png", PNG_BYTES, "image/png")
    for bad_ttl in (0, -1, float("nan"), float("inf"), True, False):
        with pytest.raises(MediaStoreError):
            store.put([item], ttl_seconds=bad_ttl)
        with pytest.raises(MediaStoreError):
            EphemeralMediaStore(default_ttl_seconds=bad_ttl)


def test_read_images_short_read_magic_peek_loop(tmp_path: Path) -> None:
    (tmp_path / "shot.webp").write_bytes(WEBP_BYTES)
    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    config, _ = cm.get_config()

    real_read = os.read
    read_sizes: list[int] = []

    def short_read(fd: int, n: int) -> bytes:
        read_sizes.append(n)
        return real_read(fd, min(n, 4))

    with patch("mcp_term.images.os.read", side_effect=short_read):
        outcomes = read_images(["shot.webp"], cwd=str(tmp_path), config=config)

    assert len(outcomes) == 1
    assert isinstance(outcomes[0], ImageReadOk)
    assert outcomes[0].mime_type == "image/webp"
    assert outcomes[0].data == WEBP_BYTES
    assert read_sizes[:3] == [12, 8, 4]


def test_limit_and_budget_errors_handle_concurrent_growth_past_file_cap() -> None:
    remaining = MAX_READ_FILE_BYTES - 1024
    max_total = MAX_READ_FILE_BYTES + 4096
    grown = MAX_READ_FILE_BYTES + 1

    err = _limit_exceeded_error(
        "grow.png",
        "grow.png",
        total=remaining + 1,
        actual_size=grown,
        effective_cap=remaining,
        remaining_bytes=remaining,
        max_total_bytes=max_total,
    )
    assert err.limit_bytes == MAX_READ_FILE_BYTES
    assert err.actual_size == grown
    assert f"exceeds maximum readable size ({MAX_READ_FILE_BYTES} bytes)" in str(err)
    assert "retry" not in str(err).lower()

    budget_msg = _batch_budget_error(
        "grow.png",
        max_total_bytes=max_total,
        remaining_bytes=remaining,
        actual_size=grown,
    )
    assert "retry" not in budget_msg.lower()

    retryable_msg = _batch_budget_error(
        "fit.png",
        max_total_bytes=max_total,
        remaining_bytes=remaining,
        actual_size=MAX_READ_FILE_BYTES,
    )
    assert "retry it in a separate call" in retryable_msg


def test_read_images_rejects_directory_and_fifo(tmp_path: Path) -> None:
    sub = tmp_path / "subdir"
    sub.mkdir()
    fifo = tmp_path / "pipe.png"
    os.mkfifo(fifo)

    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    config, _ = cm.get_config()

    outcomes = read_images(["subdir", "pipe.png"], cwd=str(tmp_path), config=config)
    assert len(outcomes) == 2

    dir_err, fifo_err = outcomes
    assert isinstance(dir_err, ImageReadError)
    assert dir_err.blocked is False
    assert "directory" in dir_err.error.lower()

    assert isinstance(fifo_err, ImageReadError)
    assert fifo_err.blocked is True
    assert "FIFO" in fifo_err.error


def test_iter_tar_bytes_chunks_large_payloads() -> None:
    from mcp_term.media import _TAR_STREAM_CHUNK_BYTES

    big_payload = PNG_BYTES + b"\xab" * (600 * 1024)
    items = [
        MediaItem(filename="01-big.png", data=big_payload, mime_type="image/png"),
        MediaItem(filename="02-small.jpg", data=JPEG_BYTES, mime_type="image/jpeg"),
    ]
    chunks = list(iter_tar_bytes(items))
    assert max(len(chunk) for chunk in chunks) <= _TAR_STREAM_CHUNK_BYTES
    raw = b"".join(chunks)
    assert len(raw) == compute_tar_content_length(items)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        assert tf.getnames() == ["01-big.png", "02-small.jpg"]
        assert tf.extractfile("01-big.png").read() == big_payload
        assert tf.extractfile("02-small.jpg").read() == JPEG_BYTES


@pytest.mark.asyncio
async def test_read_image_subsecond_ttl_rounds_up_to_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_TERM_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    (tmp_path / "a.png").write_bytes(PNG_BYTES)
    cm = _make_config(tmp_path, 'mode = "unrestricted"\n')
    fast_store = EphemeralMediaStore(default_ttl_seconds=0.5)
    mcp = create_mcp_server(
        config_manager=cm,
        public_base_url="https://example.ts.net",
        media_store=fast_store,
    )
    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]
        res = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "paths": ["a.png"], "ephemeral_url": True},
        )
        meta = json.loads(res.content[0].text)
        assert not res.is_error
        assert len(res.content) == 1
        assert meta["ephemeral_ttl_seconds"] == 1
