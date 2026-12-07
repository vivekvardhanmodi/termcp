"""Unit tests for shared path/sandbox security boundary, read_file, and write_file."""

import hashlib
import os
from pathlib import Path
import pytest

from mcp_term.config import Config
from mcp_term.fs import FsError, _default_file_mode, read_file, write_file


def test_read_file_lines_pagination_truncation_and_sha256(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    target = tmp_path / "notes.txt"
    raw = "alpha\nbeta\ngamma\ndelta\nepsilon\n"
    target.write_text(raw, encoding="utf-8")
    expected_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    res = read_file("notes.txt", cwd=str(tmp_path), config=cfg, start_line=2, end_line=4)
    assert res["path"] == str(target.resolve())
    assert res["content"] == "2: beta\n3: gamma\n4: delta"
    assert res["start_line"] == 2
    assert res["end_line"] == 4
    assert res["total_lines"] == 5
    assert res["truncated"] is False
    assert res["sha256"] == expected_sha

    res_no_num = read_file(
        "notes.txt", cwd=str(tmp_path), config=cfg, start_line=1, end_line=2, line_numbers=False
    )
    assert res_no_num["content"] == "alpha\nbeta"
    assert res_no_num["truncated"] is False

    # Byte truncation
    res_trunc = read_file("notes.txt", cwd=str(tmp_path), config=cfg, max_bytes=16)
    assert res_trunc["truncated"] is True
    assert len(res_trunc["content"].encode("utf-8")) <= 16
    assert res_trunc["end_line"] < 5

    # Single line longer than max_bytes with multi-byte UTF-8
    utf8_file = tmp_path / "utf8.txt"
    utf8_file.write_text("héllo world\n", encoding="utf-8")
    res_utf8 = read_file(
        "utf8.txt", cwd=str(tmp_path), config=cfg, line_numbers=False, max_bytes=4
    )
    assert res_utf8["truncated"] is True
    assert len(res_utf8["content"].encode("utf-8")) <= 4
    assert res_utf8["end_line"] == 1


def test_read_file_empty_and_past_eof(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    empty = tmp_path / "empty.txt"
    empty.write_text("", encoding="utf-8")
    res_empty = read_file("empty.txt", cwd=str(tmp_path), config=cfg)
    assert res_empty["content"] == ""
    assert res_empty["total_lines"] == 0
    assert res_empty["end_line"] == 0
    assert res_empty["truncated"] is False

    short = tmp_path / "short.txt"
    short.write_text("only one\n", encoding="utf-8")
    res_past = read_file("short.txt", cwd=str(tmp_path), config=cfg, start_line=5)
    assert res_past["content"] == ""
    assert res_past["total_lines"] == 1
    assert res_past["truncated"] is False


def test_read_file_rejects_binary_and_fifo(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    bin_file = tmp_path / "blob.bin"
    bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    with pytest.raises(FsError, match="Blocked:.*binary file"):
        read_file("blob.bin", cwd=str(tmp_path), config=cfg)

    fifo_path = tmp_path / "pipe.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(FsError, match="Blocked:.*FIFO"):
        read_file("pipe.fifo", cwd=str(tmp_path), config=cfg)


def test_read_file_allowlist_and_sandbox_boundaries(tmp_path: Path, monkeypatch):
    # Mode 1: read_file does NOT require apply_patch in allowlist.commands, but enforces allowed_roots
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "ok.txt").write_text("hello\n", encoding="utf-8")
    (outside / "secret.txt").write_text("nope\n", encoding="utf-8")
    (repo / "escape_link.txt").symlink_to(outside / "secret.txt")

    cfg_m1 = Config(mode="allowlist")
    cfg_m1.allowlist.commands = ["ls"]  # no apply_patch, no read_file
    cfg_m1.allowlist.allowed_roots = [str(repo)]

    res = read_file("ok.txt", cwd=str(repo), config=cfg_m1)
    assert "1: hello" in res["content"]

    with pytest.raises(FsError, match="outside configured allowed_roots"):
        read_file(str(outside / "secret.txt"), cwd=str(repo), config=cfg_m1)

    with pytest.raises(FsError, match="outside configured allowed_roots"):
        read_file("escape_link.txt", cwd=str(repo), config=cfg_m1)

    # Protected directory blocked even in unrestricted mode
    protected = tmp_path / "protected_cfg"
    protected.mkdir()
    (protected / "secrets.env").write_text("TOKEN=abc\n", encoding="utf-8")
    monkeypatch.setenv("MCP_TERM_CONFIG_PATH", str(protected / "config.toml"))
    cfg_m3 = Config(mode="unrestricted")
    with pytest.raises(FsError, match="Blocked: accessing protected mcp-term path"):
        read_file(str(protected / "secrets.env"), cwd=str(repo), config=cfg_m3)

    # Mode 2: sandbox maps /workspace <-> ws_root and blocks symlink escapes
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "in.txt").write_text("inside\n", encoding="utf-8")
    (ws / "sym.txt").symlink_to(outside / "secret.txt")

    cfg_m2 = Config(mode="sandbox")
    cfg_m2.sandbox.workspace_dir = str(ws)

    res_sb = read_file("in.txt", cwd="/workspace/sub", config=cfg_m2)
    assert res_sb["path"] == "/workspace/sub/in.txt"
    assert res_sb["content"] == "1: inside"

    with pytest.raises(FsError, match="Blocked:"):
        read_file("../outside/secret.txt", cwd="/workspace", config=cfg_m2)

    with pytest.raises(FsError, match="Blocked:"):
        read_file("/workspace/sym.txt", cwd="/workspace", config=cfg_m2)


def test_read_file_spillover_id_works_in_sandbox_and_allowlist(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "data"
    spill_dir = data_dir / "spillover" / "ws_12345678"
    spill_dir.mkdir(parents=True)
    monkeypatch.setenv("MCP_TERM_DATA_DIR", str(data_dir))

    (spill_dir / "out_deadbeef1234.txt").write_text(
        "line1\nline2\nline3\nline4\n", encoding="utf-8"
    )
    outside = tmp_path / "secret.txt"
    outside.write_text("host-secret\n", encoding="utf-8")
    (spill_dir / "out_symlink.txt").symlink_to(outside)
    os.mkfifo(spill_dir / "out_fifo.txt")

    # Works in sandbox mode (even though spillover_dir is outside ws_root and inside get_data_dir())
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_sb = Config(mode="sandbox")
    cfg_sb.sandbox.workspace_dir = str(ws)

    res_sb = read_file(
        None,
        cwd="/workspace",
        config=cfg_sb,
        start_line=2,
        end_line=3,
        spillover_dir=spill_dir,
        spillover_id="out_deadbeef1234",
    )
    assert res_sb["path"] == "spillover:out_deadbeef1234"
    assert res_sb["content"] == "2: line2\n3: line3"
    assert res_sb["total_lines"] == 4

    # Works in allowlist mode with tight allowed_roots
    cfg_al = Config(mode="allowlist")
    cfg_al.allowlist.commands = ["ls"]
    cfg_al.allowlist.allowed_roots = [str(ws)]
    res_al = read_file(
        None,
        cwd=str(ws),
        config=cfg_al,
        spillover_dir=spill_dir,
        spillover_id="out_deadbeef1234",
    )
    assert res_al["total_lines"] == 4

    # Traversal, symlink, FIFO, and invalid args rejected
    for bad_id in ("../secret", "sub/out_1", ".hidden", "out_1.txt"):
        with pytest.raises(FsError, match="Blocked: invalid spillover_id"):
            read_file(None, cwd="/workspace", config=cfg_sb, spillover_dir=spill_dir, spillover_id=bad_id)

    with pytest.raises(FsError, match="Blocked: symlink spillover target"):
        read_file(None, cwd="/workspace", config=cfg_sb, spillover_dir=spill_dir, spillover_id="out_symlink")

    with pytest.raises(FsError, match="Blocked:.*FIFO"):
        read_file(None, cwd="/workspace", config=cfg_sb, spillover_dir=spill_dir, spillover_id="out_fifo")

    with pytest.raises(FsError, match="not both"):
        read_file("a.txt", cwd="/workspace", config=cfg_sb, spillover_dir=spill_dir, spillover_id="out_deadbeef1234")


def test_write_file_modes_overwrite_create_dirs_and_security(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # Mode 1: blocked without write_file or apply_patch
    cfg_m1 = Config(mode="allowlist")
    cfg_m1.allowlist.commands = ["ls"]
    cfg_m1.allowlist.allowed_roots = [str(repo)]
    with pytest.raises(FsError, match="Blocked: neither 'write_file' nor 'apply_patch'"):
        write_file("a.txt", "hi\n", cwd=str(repo), config=cfg_m1)

    # Allowed with 'write_file' alone (without 'apply_patch')
    cfg_m1.allowlist.commands = ["write_file"]
    res = write_file("sub/a.txt", "hello\n", cwd=str(repo), config=cfg_m1)
    assert res["bytes_written"] == 6
    assert res["sha256"] == hashlib.sha256(b"hello\n").hexdigest()
    assert (repo / "sub" / "a.txt").read_text(encoding="utf-8") == "hello\n"

    # overwrite=False refuses existing file; overwrite=True replaces atomically
    with pytest.raises(FsError, match="File already exists"):
        write_file("sub/a.txt", "new\n", cwd=str(repo), config=cfg_m1, overwrite=False)
    res2 = write_file("sub/a.txt", "new\n", cwd=str(repo), config=cfg_m1, overwrite=True)
    assert res2["bytes_written"] == 4
    assert (repo / "sub" / "a.txt").read_text(encoding="utf-8") == "new\n"

    # create_dirs=False fails if parent missing
    with pytest.raises(FsError, match="Parent directory does not exist"):
        write_file("missing/b.txt", "x", cwd=str(repo), config=cfg_m1, create_dirs=False)

    # Allowed with 'apply_patch' too
    cfg_m1.allowlist.commands = ["apply_patch"]
    write_file("c.txt", "ok", cwd=str(repo), config=cfg_m1)
    assert (repo / "c.txt").read_text(encoding="utf-8") == "ok"

    # Blocked outside allowed_roots
    with pytest.raises(FsError, match="outside configured allowed_roots"):
        write_file(str(outside / "pwn.txt"), "bad", cwd=str(repo), config=cfg_m1)

    # Mode 2: sandbox blocks symlink target/component and returns virtual path
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "link_dir").symlink_to(outside)
    (ws / "link_file.txt").symlink_to(outside / "t.txt")
    cfg_m2 = Config(mode="sandbox")
    cfg_m2.sandbox.workspace_dir = str(ws)

    res_sb = write_file("dir/hello.txt", "sandbox\n", cwd="/workspace", config=cfg_m2)
    assert res_sb["path"] == "/workspace/dir/hello.txt"
    assert (ws / "dir" / "hello.txt").read_text(encoding="utf-8") == "sandbox\n"

    with pytest.raises(FsError, match="Blocked:"):
        write_file("/workspace/link_dir/x.txt", "x", cwd="/workspace", config=cfg_m2)
    with pytest.raises(FsError, match="Blocked:"):
        write_file("/workspace/link_file.txt", "x", cwd="/workspace", config=cfg_m2, overwrite=True)


def test_default_file_mode_reads_proc_without_mutating_umask(monkeypatch):
    def _fail_umask(_mask: int) -> int:
        raise AssertionError("os.umask must not be mutated")

    monkeypatch.setattr(os, "umask", _fail_umask)
    mode = _default_file_mode()
    assert 0 <= mode <= 0o666
