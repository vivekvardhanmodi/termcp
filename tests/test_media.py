"""Tests for EphemeralMediaStore, /media/{token} HTTP route, and read_image opt-in ephemeral URL."""

from __future__ import annotations

import json
from pathlib import Path
import time

from fastmcp import Client
import pytest
from starlette.testclient import TestClient

from mcp_term.config import ConfigManager
from mcp_term.media import EphemeralMediaStore
from mcp_term.server import create_http_app, create_mcp_server


PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)


def test_ephemeral_store_single_use_and_ttl() -> None:
    store = EphemeralMediaStore(default_ttl_seconds=0.05)
    token = store.put(PNG_BYTES, "image/png")
    assert store.pop(token) == (PNG_BYTES, "image/png")
    assert store.pop(token) is None

    expired_token = store.put(PNG_BYTES, "image/png", ttl_seconds=0.01)
    time.sleep(0.02)
    assert store.pop(expired_token) is None


def test_ephemeral_store_evicts_oldest_on_cap() -> None:
    store = EphemeralMediaStore(default_ttl_seconds=30.0, max_items=2, max_total_bytes=1024)
    t1 = store.put(b"aaa", "image/png")
    t2 = store.put(b"bbb", "image/png")
    t3 = store.put(b"ccc", "image/png")
    assert store.pop(t1) is None
    assert store.pop(t2) == (b"bbb", "image/png")
    assert store.pop(t3) == (b"ccc", "image/png")


def test_media_route_single_use_and_rejects_head() -> None:
    mcp = create_mcp_server(public_base_url="https://example.ts.net/")
    app = create_http_app(mcp)
    store: EphemeralMediaStore = getattr(mcp, "_mcp_term_media_store")
    token = store.put(PNG_BYTES, "image/png")

    client = TestClient(app)

    # HEAD must not burn the single-use token
    head_resp = client.head(f"/media/{token}")
    assert head_resp.status_code == 405

    # First GET succeeds with expected headers and bytes
    get_resp = client.get(f"/media/{token}")
    assert get_resp.status_code == 200
    assert get_resp.headers["content-type"] == "image/png"
    assert get_resp.headers["cache-control"] == "no-store"
    assert get_resp.headers["x-content-type-options"] == "nosniff"
    assert get_resp.headers["referrer-policy"] == "no-referrer"
    assert get_resp.content == PNG_BYTES

    # Second GET must 404
    assert client.get(f"/media/{token}").status_code == 404
    assert client.get("/media/does-not-exist").status_code == 404


@pytest.mark.asyncio
async def test_read_image_ephemeral_url_is_opt_in(tmp_path: Path) -> None:
    img_path = tmp_path / "sample.png"
    img_path.write_bytes(PNG_BYTES)

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text('mode = "unrestricted"\n', encoding="utf-8")
    cm = ConfigManager(cfg_path)

    mcp = create_mcp_server(
        config_manager=cm,
        public_base_url="https://example.ts.net",
    )
    app = create_http_app(mcp)
    http_client = TestClient(app)

    async with Client(mcp) as client:
        ws_res = await client.call_tool("create_workspace", {"path": str(tmp_path)})
        ws_id = json.loads(ws_res.content[0].text)["workspace_id"]

        # Default (ephemeral_url=False): no ephemeral_url minted
        res_default = await client.call_tool(
            "read_image", {"workspace_id": ws_id, "path": "sample.png"}
        )
        meta_default = json.loads(res_default.content[0].text)
        assert meta_default["error"] is None
        assert "ephemeral_url" not in meta_default
        assert len(res_default.content) == 2
        assert res_default.content[1].type == "image"

        # Opt-in (ephemeral_url=True): mints single-use URL that serves exact bytes
        res_opt_in = await client.call_tool(
            "read_image",
            {"workspace_id": ws_id, "path": "sample.png", "ephemeral_url": True},
        )
        meta_opt_in = json.loads(res_opt_in.content[0].text)
        assert meta_opt_in["error"] is None
        assert meta_opt_in["ephemeral_ttl_seconds"] == 30
        url = meta_opt_in["ephemeral_url"]
        assert url.startswith("https://example.ts.net/media/")

        route_path = url.removeprefix("https://example.ts.net")
        r1 = http_client.get(route_path)
        assert r1.status_code == 200
        assert r1.content == PNG_BYTES
        assert http_client.get(route_path).status_code == 404
