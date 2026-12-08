"""Unit tests for diffsmith.runtime.schema and diffsmith.runtime.worktree."""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from diffsmith.runtime.schema import (
    SCHEMA_VERSION,
    TRACE_TRUNCATED,
    UNSUPPORTED_CONCURRENCY,
    TraceEvent,
    read_trace_jsonl,
    write_trace_jsonl,
)
from diffsmith.runtime.worktree import (
    TESTS_MODIFIED,
    PatchApplyError,
    WorktreeContext,
    evaluate_test_diff_policy,
    run_sandboxed,
)


def _init_temp_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    (repo_dir / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "init"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )


def test_schema_roundtrip_and_status_markers(tmp_path: Path) -> None:
    trace_path = tmp_path / "trace.jsonl.gz"
    events = [
        TraceEvent(
            step=0,
            event_type="call",
            func="add",
            file="app.py",
            line=1,
            call_depth=1,
            invocation_idx=0,
            locals_snapshot={"a": 1, "b": 2},
        ),
        TraceEvent(
            step=1,
            event_type="io_obs",
            func="add",
            file="app.py",
            line=2,
            call_depth=1,
            invocation_idx=0,
            io_detail={"op": "stdout", "bytes": 4},
        ),
        TraceEvent(
            step=2,
            event_type="return",
            func="add",
            file="app.py",
            line=2,
            call_depth=1,
            invocation_idx=0,
            return_val=3,
        ),
    ]

    write_trace_jsonl(
        trace_path,
        events,
        status=TRACE_TRUNCATED,
        status_detail="max_events=3",
    )
    doc = read_trace_jsonl(trace_path)
    assert doc.schema_version == SCHEMA_VERSION
    assert doc.status == TRACE_TRUNCATED
    assert doc.status_detail == "max_events=3"
    assert doc.events == events


def test_schema_invalid_event_type_and_version(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Invalid event_type"):
        TraceEvent(
            step=0,
            event_type="bogus",
            func="f",
            file="a.py",
            line=1,
            call_depth=0,
            invocation_idx=0,
        )

    bad_path = tmp_path / "bad.jsonl.gz"
    with gzip.open(bad_path, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"schema_version": "diffsmith-trace-v99"}) + "\n")

    with pytest.raises(ValueError, match="Unsupported schema_version"):
        read_trace_jsonl(bad_path)

    assert UNSUPPORTED_CONCURRENCY == "UNSUPPORTED_CONCURRENCY"


def test_worktree_apply_diff_and_cleanup(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _init_temp_repo(repo_dir)

    diff_text = (
        "diff --git a/app.py b/app.py\n"
        "index 0000000..1111111 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a, b):\n"
        "-    return a + b\n"
        "+    return a - b\n"
    )

    with WorktreeContext(repo_dir, base_ref="HEAD", diff_text=diff_text) as wt:
        assert wt.base_dir is not None and wt.head_dir is not None
        base_text = (wt.base_dir / "app.py").read_text(encoding="utf-8")
        head_text = (wt.head_dir / "app.py").read_text(encoding="utf-8")
        assert "return a + b" in base_text
        assert "return a - b" in head_text
        base_path, head_path = wt.base_dir, wt.head_dir

    assert not base_path.exists()
    assert not head_path.exists()


def test_worktree_patch_conflict_raises_and_cleans_up(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _init_temp_repo(repo_dir)

    bad_diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def nonexistent():\n"
        "-    return 999\n"
        "+    return 1000\n"
    )

    wt = WorktreeContext(repo_dir, base_ref="HEAD", diff_text=bad_diff)
    with pytest.raises(PatchApplyError):
        wt.create()
    assert wt.base_dir is None
    assert wt.head_dir is None


def test_test_diff_policy() -> None:
    diff_text = (
        "diff --git a/src/foo.py b/src/foo.py\n"
        "--- a/src/foo.py\n"
        "+++ b/src/foo.py\n"
        "diff --git a/tests/test_foo.py b/tests/test_foo.py\n"
        "--- a/tests/test_foo.py\n"
        "+++ b/tests/test_foo.py\n"
    )
    res = evaluate_test_diff_policy(
        diff_text,
        ["tests/test_foo.py", "tests/test_bar.py"],
    )
    assert res.status == TESTS_MODIFIED
    assert res.modified_test_files == ["tests/test_foo.py"]
    assert res.unchanged_tests == ["tests/test_bar.py"]


def test_run_sandboxed_env_and_timeout(tmp_path: Path) -> None:
    env_res = run_sandboxed(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ['PYTHONHASHSEED'], os.environ['TZ'], os.environ['LC_ALL'])",
        ],
        cwd=tmp_path,
        timeout_s=5.0,
    )
    assert env_res.returncode == 0
    assert not env_res.timed_out
    assert env_res.stdout.strip() == "0 UTC C"

    timeout_res = run_sandboxed(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        timeout_s=0.3,
    )
    assert timeout_res.timed_out is True
