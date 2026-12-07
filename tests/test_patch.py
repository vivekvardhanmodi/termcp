"""Unit tests for atomic Codex-style apply_patch engine, multi-op virtual state, and TOCTOU/symlink guards."""

from pathlib import Path
import pytest

from mcp_term.config import Config
from mcp_term.fs import FsError
from mcp_term.patch import PatchError, apply_patch, resolve_and_validate_path


def test_add_update_move_delete_patch(tmp_path: Path):
    cfg = Config(mode="unrestricted")

    add_patch = """*** Begin Patch
*** Add File: hello.txt
+line 1
+line 2
+line 3
*** End Patch"""
    res = apply_patch(add_patch, cwd=str(tmp_path), config=cfg)
    assert res["applied"] is True
    assert res["added"] == ["hello.txt"]
    assert (tmp_path / "hello.txt").read_text(encoding="utf-8") == "line 1\nline 2\nline 3\n"

    upd_patch = """*** Begin Patch
*** Update File: hello.txt
*** Move to: sub/greet.txt
@@
 line 1
-line 2
+line TWO
 line 3
*** End Patch"""
    res2 = apply_patch(upd_patch, cwd=str(tmp_path), config=cfg)
    assert res2["moved"] == ["hello.txt -> sub/greet.txt"]
    assert not (tmp_path / "hello.txt").exists()
    assert (tmp_path / "sub" / "greet.txt").read_text(encoding="utf-8") == "line 1\nline TWO\nline 3\n"

    del_patch = """*** Begin Patch
*** Delete File: sub/greet.txt
*** End Patch"""
    res3 = apply_patch(del_patch, cwd=str(tmp_path), config=cfg)
    assert res3["deleted"] == ["sub/greet.txt"]
    assert not (tmp_path / "sub" / "greet.txt").exists()


def test_multi_op_virtual_state_and_blank_separators(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    (tmp_path / "a.txt").write_text("one\ntwo\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("old\n", encoding="utf-8")

    # Update a.txt twice + blank separator line + Delete b.txt then Add b.txt
    patch = """*** Begin Patch
*** Update File: a.txt
@@
-one
+ONE
 two

*** Update File: a.txt
@@
 ONE
-two
+TWO

*** Delete File: b.txt

*** Add File: b.txt
+brand new
*** End Patch"""
    res = apply_patch(patch, cwd=str(tmp_path), config=cfg)
    assert res["applied"] is True
    assert (tmp_path / "a.txt").read_text(encoding="utf-8") == "ONE\nTWO\n"
    assert (tmp_path / "b.txt").read_text(encoding="utf-8") == "brand new\n"


def test_preserves_trailing_blank_lines_and_crlf(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    f_blank = tmp_path / "blank.txt"
    f_blank.write_bytes(b"first\nsecond\n\n")

    p1 = """*** Begin Patch
*** Update File: blank.txt
@@
-first
+FIRST
 second
*** End Patch"""
    apply_patch(p1, cwd=str(tmp_path), config=cfg)
    assert f_blank.read_bytes() == b"FIRST\nsecond\n\n"

    f_crlf = tmp_path / "win.txt"
    f_crlf.write_bytes(b"alpha\r\nbeta\r\n")
    p2 = """*** Begin Patch
*** Update File: win.txt
@@
 alpha
-beta
+BETA
*** End Patch"""
    apply_patch(p2, cwd=str(tmp_path), config=cfg)
    assert f_crlf.read_bytes() == b"alpha\r\nBETA\r\n"


def test_atomic_rollback_on_hunk_mismatch(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    f1.write_text("alpha\nbeta\n", encoding="utf-8")
    f2.write_text("one\ntwo\n", encoding="utf-8")

    bad_patch = """*** Begin Patch
*** Update File: a.txt
@@
 alpha
-beta
+BETA
*** Update File: b.txt
@@
 does-not-exist
-two
+TWO
*** End Patch"""
    with pytest.raises(PatchError, match="Failed to match hunk"):
        apply_patch(bad_patch, cwd=str(tmp_path), config=cfg)

    assert f1.read_text(encoding="utf-8") == "alpha\nbeta\n"
    assert f2.read_text(encoding="utf-8") == "one\ntwo\n"


def test_patch_security_and_symlink_guards(tmp_path: Path):
    # Mode 1: blocked unless apply_patch is in allowlist.commands
    cfg_m1 = Config(mode="allowlist")
    patch = """*** Begin Patch
*** Add File: test.txt
+hi
*** End Patch"""
    with pytest.raises(PatchError, match="Blocked: 'apply_patch' is not in allowlist.commands"):
        apply_patch(patch, cwd=str(tmp_path), config=cfg_m1)

    # Mode 2: sandbox blocks escaping /workspace and blocks symlink components/targets
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    (ws / "link_dir").symlink_to(outside)

    cfg_m2 = Config(mode="sandbox")
    cfg_m2.sandbox.workspace_dir = str(ws)

    ok_ws_patch = """*** Begin Patch
*** Add File: /workspace/inside.txt
+safe
*** End Patch"""
    apply_patch(ok_ws_patch, cwd="/workspace", config=cfg_m2)
    assert (ws / "inside.txt").read_text(encoding="utf-8") == "safe\n"

    escape_patch = """*** Begin Patch
*** Add File: ../outside.txt
+nope
*** End Patch"""
    with pytest.raises(PatchError, match="Blocked:"):
        apply_patch(escape_patch, cwd="/workspace", config=cfg_m2)

    symlink_dir_patch = """*** Begin Patch
*** Add File: /workspace/link_dir/pwn.txt
+nope
*** End Patch"""
    with pytest.raises(PatchError, match="Blocked:"):
        apply_patch(symlink_dir_patch, cwd="/workspace", config=cfg_m2)
    assert not (outside / "pwn.txt").exists()

    # Protected config dir blocked even in unrestricted mode
    cfg_m3 = Config(mode="unrestricted")
    cfg_patch = """*** Begin Patch
*** Add File: ~/.config/mcp-term/evil.txt
+pwn
*** End Patch"""
    with pytest.raises(PatchError, match="Blocked: modifying protected mcp-term path"):
        apply_patch(cfg_patch, cwd=str(tmp_path), config=cfg_m3)


def test_patch_mismatch_diagnostics_closest_region(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    target = tmp_path / "sample.py"
    lines = [f"# header {i}" for i in range(1, 10)]
    lines.extend(
        [
            "def compute_total(items):",
            "    total = 0",
            "    for item in items:",
            "        total += item.actual_price",
            "    return total",
        ]
    )
    lines.extend([f"# footer {i}" for i in range(1, 6)])
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Line 13 has `actual_price`, patch expects `price` -> similarity >= 0.4
    bad_patch = """*** Begin Patch
*** Update File: sample.py
@@
 def compute_total(items):
     total = 0
     for item in items:
-        total += item.price
+        total += item.price * 2
     return total
*** End Patch"""

    with pytest.raises(PatchError) as exc_info:
        apply_patch(bad_patch, cwd=str(tmp_path), config=cfg)

    msg = str(exc_info.value)
    assert isinstance(exc_info.value, FsError)
    assert "Failed to match hunk #1 in 'sample.py'" in msg
    assert "Closest match in 'sample.py' (lines 10-14" in msg
    assert "13:         total += item.actual_price" in msg


def test_patch_mismatch_diagnostics_snippet_capped_at_20_lines(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    target = tmp_path / "long.txt"
    file_lines = [f"line number {i:02d} content" for i in range(1, 31)]
    target.write_text("\n".join(file_lines) + "\n", encoding="utf-8")

    patch_ctx = "\n".join(
        [f" line number {i:02d} content" for i in range(1, 25)]
        + ["-line number 25 WRONG", "+line number 25 FIXED"]
    )
    bad_patch = f"""*** Begin Patch
*** Update File: long.txt
@@
{patch_ctx}
*** End Patch"""

    with pytest.raises(PatchError) as exc_info:
        apply_patch(bad_patch, cwd=str(tmp_path), config=cfg)

    msg = str(exc_info.value)
    assert "Closest match in 'long.txt' (lines 1-20" in msg
    assert "20: line number 20 content" in msg
    assert "21: line number 21 content" not in msg
    assert "5 more lines in matched region" in msg


def test_patch_mismatch_diagnostics_no_match_below_threshold(tmp_path: Path):
    cfg = Config(mode="unrestricted")
    target = tmp_path / "unrelated.txt"
    target.write_text("alpha\nbeta\ngamma\n", encoding="utf-8")

    bad_patch = """*** Begin Patch
*** Update File: unrelated.txt
@@
-1234567890 completely_different_identifier_xyz
+replaced
*** End Patch"""

    with pytest.raises(PatchError) as exc_info:
        apply_patch(bad_patch, cwd=str(tmp_path), config=cfg)

    msg = str(exc_info.value)
    assert "Failed to match hunk #1" in msg
    assert "Closest match" not in msg


def test_patch_resolve_wrapper_requires_apply_patch_in_allowlist(tmp_path: Path):
    cfg = Config(mode="allowlist")
    cfg.allowlist.commands = ["ls"]
    cfg.allowlist.allowed_roots = [str(tmp_path)]
    with pytest.raises(PatchError, match="Blocked: 'apply_patch' is not in allowlist.commands"):
        resolve_and_validate_path("a.txt", cwd=str(tmp_path), config=cfg)
