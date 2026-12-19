#!/usr/bin/env python3
"""Reproducible performance benchmark suite for mcp-term."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
from typing import Any, Callable

from mcp_term.audit import log_audit, read_audit_records, summarize_audit_records
from mcp_term.config import Config, ConfigManager
from mcp_term.context import ContextHarness
from mcp_term.fs import read_file, write_file
from mcp_term.patch import _apply_hunks, _find_closest_mismatch_region, parse_patch
from mcp_term.policy import check_sudo_blocked, validate_mode1_command
from mcp_term.shell import StatefulShellManager, clean_ansi_and_eol
from mcp_term.workspace import WorkspaceManager


def bench_sync(name: str, fn: Callable[[], Any], iters: int = 50, warmup: int = 2) -> dict[str, Any]:
    for _ in range(warmup):
        fn()
    times_ms: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    times_ms.sort()
    p50 = statistics.median(times_ms)
    mean = statistics.mean(times_ms)
    p95 = times_ms[min(len(times_ms) - 1, int(len(times_ms) * 0.95))]
    return {
        "name": name,
        "iters": iters,
        "mean_ms": round(mean, 4),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "ops_sec": round(1000.0 / mean, 1) if mean > 0 else 0.0,
    }


async def bench_async(name: str, fn: Callable[[], Any], iters: int = 30, warmup: int = 2) -> dict[str, Any]:
    for _ in range(warmup):
        await fn()
    times_ms: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        await fn()
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    times_ms.sort()
    p50 = statistics.median(times_ms)
    mean = statistics.mean(times_ms)
    p95 = times_ms[min(len(times_ms) - 1, int(len(times_ms) * 0.95))]
    return {
        "name": name,
        "iters": iters,
        "mean_ms": round(mean, 4),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "ops_sec": round(1000.0 / mean, 1) if mean > 0 else 0.0,
    }


async def run_all() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    repo_cwd = str(Path(__file__).resolve().parent.parent)

    with tempfile.TemporaryDirectory(prefix="termcp_bench_") as tmp_str:
        tmp = Path(tmp_str)
        cfg = Config(mode="unrestricted")
        cfg_allow = Config(mode="allowlist")

        # ------------------------------------------------------------------
        # 1. ContextHarness (real host ~/.agents + ~/.gemini + repo)
        # ------------------------------------------------------------------
        from mcp_term import context as ctx_mod

        def _cold_context() -> dict[str, Any]:
            with ctx_mod._CACHE_LOCK:
                ctx_mod._SKILL_DIR_CACHE.clear()
                ctx_mod._SKILL_META_CACHE.clear()
                ctx_mod._DISABLED_PLUGINS_CACHE.clear()
            return ContextHarness().get_delta_context(cwd=repo_cwd, mode="unrestricted")

        results.append(
            bench_sync(
                "context.get_delta_context (cold)",
                _cold_context,
                iters=15,
                warmup=1,
            )
        )
        warm_ch = ContextHarness()
        warm_ch.get_delta_context(cwd=repo_cwd, mode="unrestricted")
        results.append(
            bench_sync(
                "context.get_delta_context (warm, same cwd)",
                lambda: warm_ch.get_delta_context(cwd=repo_cwd, mode="unrestricted"),
                iters=50,
                warmup=2,
            )
        )

        # ------------------------------------------------------------------
        # 2. Audit logging, tailing, and summarization
        # ------------------------------------------------------------------
        audit_write_path = tmp / "audit_write.jsonl"
        results.append(
            bench_sync(
                "audit.log_audit (single write)",
                lambda: log_audit(
                    command="echo hello",
                    mode="unrestricted",
                    allowed=True,
                    session_id="sess_bench",
                    workspace_id="ws_bench",
                    duration_ms=1.2,
                    output="hello\n",
                    exit_code=0,
                    cwd=repo_cwd,
                    audit_file=audit_write_path,
                    tool="exec_command",
                ),
                iters=100,
                warmup=5,
            )
        )

        # Build a 10,000-record audit log (~5 MB)
        big_audit = tmp / "audit_10k.jsonl"
        now = datetime.now(timezone.utc)
        with open(big_audit, "w", encoding="utf-8") as f:
            for i in range(10000):
                ts = (now - timedelta(seconds=(10000 - i) * 2)).isoformat()
                rec = {
                    "timestamp": ts,
                    "workspace_id": f"ws_{i % 5:08x}",
                    "session_id": f"sess_{i % 8:012x}",
                    "tool": "exec_command" if i % 3 != 0 else "read_file",
                    "command": f"rg --files src/mod_{i % 20}.py",
                    "mode": "unrestricted",
                    "allowed": True,
                    "exit_code": 0,
                    "cwd": repo_cwd,
                    "duration_ms": float((i % 100) + 1.5),
                    "output": "x" * 200,
                    "total_bytes": 200,
                    "truncated": False,
                    "spillover_id": None,
                    "running": False,
                    "timed_out": False,
                    "session_reset": False,
                    "error": None,
                    "user": "bench@example.com",
                }
                f.write(json.dumps(rec) + "\n")

        results.append(
            bench_sync(
                "audit.read_audit_records(tail=20, 10k lines)",
                lambda: read_audit_records(tail=20, audit_file=big_audit),
                iters=30,
                warmup=2,
            )
        )

        all_10k = read_audit_records(tail=None, audit_file=big_audit)
        results.append(
            bench_sync(
                "audit.summarize_audit_records (10k records)",
                lambda: summarize_audit_records(all_10k, now=now),
                iters=20,
                warmup=2,
            )
        )

        # ------------------------------------------------------------------
        # 3. Shell hot paths (ANSI clean, PTY exec, large output, spawn)
        # ------------------------------------------------------------------
        clean_1mb = ("hello world benchmark line 0123456789\n" * 27000)
        ansi_1mb = ("\x1b[32mhello\x1b[0m \x1b[1;34mworld\x1b[0m benchmark line 0123456789\r\n" * 20000)
        results.append(
            bench_sync(
                "shell.clean_ansi_and_eol (1MB clean)",
                lambda: clean_ansi_and_eol(clean_1mb),
                iters=30,
                warmup=2,
            )
        )
        results.append(
            bench_sync(
                "shell.clean_ansi_and_eol (1MB ANSI)",
                lambda: clean_ansi_and_eol(ansi_1mb),
                iters=20,
                warmup=2,
            )
        )

        cfg_path = tmp / "config.toml"
        cfg_path.write_text('mode = "unrestricted"\n', encoding="utf-8")
        cm = ConfigManager(cfg_path)
        sm = StatefulShellManager(cm, initial_cwd=str(tmp))
        try:
            await sm.exec_command("echo warmup")
            results.append(
                await bench_async(
                    "shell.exec_command (warm PTY 'echo hi')",
                    lambda: sm.exec_command("echo hi"),
                    iters=50,
                    warmup=3,
                )
            )
            results.append(
                await bench_async(
                    "shell.exec_command (PTY 4MB stdout)",
                    lambda: sm.exec_command("yes '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' | head -c 4194304"),
                    iters=10,
                    warmup=1,
                )
            )
            results.append(
                await bench_async(
                    "shell.exec_command (pty=False 'echo hi')",
                    lambda: sm.exec_command("echo hi", pty=False),
                    iters=25,
                    warmup=2,
                )
            )
            def _spawn_and_close() -> None:
                sess = sm._spawn_shell(cfg)
                sess.close_fd_now()
                try:
                    sess.proc.kill()
                    sess.proc.wait(timeout=2)
                except Exception:
                    pass

            results.append(
                bench_sync(
                    "shell._create_pty_session (cold bash spawn)",
                    _spawn_and_close,
                    iters=10,
                    warmup=1,
                )
            )
        finally:
            sm.close()

        # ------------------------------------------------------------------
        # 4. Filesystem hot paths (read_file large/small, write_file)
        # ------------------------------------------------------------------
        big_file = tmp / "big_200k.txt"
        big_file.write_bytes(("line_content_padding_0123456789abcdef0123456789\n" * 200_000).encode("utf-8"))
        small_file = tmp / "small_50.txt"
        small_file.write_text("".join(f"line {i}: hello world\n" for i in range(50)), encoding="utf-8")

        results.append(
            bench_sync(
                "fs.read_file (10MB file, lines 1-100)",
                lambda: read_file(str(big_file), cwd=str(tmp), config=cfg, start_line=1, end_line=100),
                iters=25,
                warmup=2,
            )
        )
        results.append(
            bench_sync(
                "fs.read_file (10MB file, lines 199900-200000)",
                lambda: read_file(str(big_file), cwd=str(tmp), config=cfg, start_line=199900, end_line=200000),
                iters=25,
                warmup=2,
            )
        )
        results.append(
            bench_sync(
                "fs.read_file (50-line file)",
                lambda: read_file(str(small_file), cwd=str(tmp), config=cfg, start_line=1, end_line=50),
                iters=200,
                warmup=10,
            )
        )
        write_target = tmp / "write_bench.txt"
        results.append(
            bench_sync(
                "fs.write_file (small file overwrite)",
                lambda: write_file(str(write_target), "hello world\n" * 50, cwd=str(tmp), config=cfg, overwrite=True),
                iters=50,
                warmup=3,
            )
        )

        # ------------------------------------------------------------------
        # 5. Patch hot paths (_apply_hunks exact, rstrip fallback, mismatch)
        # ------------------------------------------------------------------
        patch_lines = [f"def func_{i}(x): return x + {i}" for i in range(20_000)]
        patch_text_20k = "\n".join(patch_lines) + "\n"
        hunk_exact = parse_patch(
            "*** Begin Patch\n*** Update File: a.py\n@@\n"
            " def func_19995(x): return x + 19995\n"
            "-def func_19996(x): return x + 19996\n"
            "+def func_19996(x): return x + 99999\n"
            " def func_19997(x): return x + 19997\n"
            "*** End Patch"
        )[0].hunks
        results.append(
            bench_sync(
                "patch._apply_hunks (20k lines, exact near EOF)",
                lambda: _apply_hunks(patch_text_20k, hunk_exact, "a.py"),
                iters=50,
                warmup=2,
            )
        )
        # rstrip fallback: file has trailing spaces, patch does not
        patch_lines_sp = [f"def func_{i}(x): return x + {i}   " for i in range(20_000)]
        patch_text_20k_sp = "\n".join(patch_lines_sp) + "\n"
        results.append(
            bench_sync(
                "patch._apply_hunks (20k lines, rstrip near EOF)",
                lambda: _apply_hunks(patch_text_20k_sp, hunk_exact, "a.py"),
                iters=20,
                warmup=2,
            )
        )
        mismatch_lines = patch_lines[:5000]
        mismatch_needle = [
            "def func_4200(x): return x + 4200",
            "def func_4201(x): return x + WRONG",
            "def func_4202(x): return x + 4202",
        ]
        results.append(
            bench_sync(
                "patch._find_closest_mismatch_region (5k lines)",
                lambda: _find_closest_mismatch_region(mismatch_lines, mismatch_needle, 0),
                iters=10,
                warmup=1,
            )
        )

        # ------------------------------------------------------------------
        # 6. Policy AST validation
        # ------------------------------------------------------------------
        results.append(
            bench_sync(
                "policy.validate_mode1_command",
                lambda: validate_mode1_command("git status --short && rg -n 'def foo' src/mcp_term/shell.py", cfg_allow, cwd=repo_cwd),
                iters=500,
                warmup=20,
            )
        )
        results.append(
            bench_sync(
                "policy.check_sudo_blocked",
                lambda: check_sudo_blocked("git status --short && rg -n 'def foo' src/mcp_term/shell.py"),
                iters=500,
                warmup=20,
            )
        )

        # ------------------------------------------------------------------
        # 7. End-to-End simulated exec_command pipeline (warm workspace)
        # ------------------------------------------------------------------
        e2e_audit = tmp / "e2e_audit.jsonl"
        sm_e2e = StatefulShellManager(cm, initial_cwd=repo_cwd)
        ch_e2e = ContextHarness()
        try:
            await sm_e2e.exec_command("echo init")
            ch_e2e.get_delta_context(cwd=repo_cwd, mode="unrestricted")

            async def _e2e_step() -> None:
                check_sudo_blocked("echo hello")
                res = await sm_e2e.exec_command("echo hello")
                log_audit(
                    command="echo hello",
                    mode="unrestricted",
                    allowed=True,
                    session_id=res.session_id,
                    workspace_id="ws_e2e",
                    duration_ms=1.0,
                    output=res.output,
                    exit_code=res.exit_code,
                    cwd=res.cwd,
                    audit_file=e2e_audit,
                    tool="exec_command",
                )
                ch_e2e.get_delta_context(cwd=res.cwd, mode="unrestricted")

            results.append(
                await bench_async(
                    "E2E warm exec_command('echo hello') full pipeline",
                    _e2e_step,
                    iters=30,
                    warmup=2,
                )
            )
        finally:
            sm_e2e.close()

    return results


def main() -> None:
    results = asyncio.run(run_all())
    if "--json" in sys.argv:
        print(json.dumps(results, indent=2))
        return
    print(f"{'Benchmark':<52} {'Mean ms':>10} {'P50 ms':>10} {'P95 ms':>10} {'Ops/s':>10}")
    print("-" * 96)
    for r in results:
        print(
            f"{r['name']:<52} {r['mean_ms']:>10.4f} {r['p50_ms']:>10.4f} "
            f"{r['p95_ms']:>10.4f} {r['ops_sec']:>10.1f}"
        )


if __name__ == "__main__":
    main()
