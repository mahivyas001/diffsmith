"""Deep edge-case hardening and stress tests for DiffSmith v2.0 runtime."""

from __future__ import annotations

import asyncio
import sys
import threading
from pathlib import Path

import pytest

from diffsmith.runtime.aligner import (
    DYN003_CONTROL_FLOW_SHIFT,
    EQUIVALENT,
    align_traces,
)
from diffsmith.runtime.schema import TraceDocument
from diffsmith.runtime.tracer_py import (
    DiffScopedTracer,
    TracerError,
    UnsupportedConcurrencyError,
    sanitize_value,
)
from diffsmith.runtime.worktree import (
    TESTS_MODIFIED,
    evaluate_test_diff_policy,
    run_sandboxed,
)


def _trace_exec(tmp_path: Path, code: str, call_expr: str) -> TraceDocument:
    mod_file = tmp_path / "mod.py"
    mod_file.write_text(code, encoding="utf-8")
    ns: dict[str, object] = {}
    exec(compile(code, str(mod_file), "exec"), ns)
    with DiffScopedTracer(repo_root=tmp_path, target_files=[mod_file], deep_window=(0, 500)) as tracer:
        try:
            eval(call_expr, ns)
        except Exception:
            pass
    return TraceDocument(status=tracer.status, status_detail=tracer.status_detail, events=tracer.events)


def test_decorated_function_traces_inner(tmp_path: Path) -> None:
    code = (
        "import functools\n"
        "def dec(fn):\n"
        "    @functools.wraps(fn)\n"
        "    def wrapper(*a, **kw):\n"
        "        return fn(*a, **kw)\n"
        "    return wrapper\n"
        "@dec\n"
        "def target(x):\n"
        "    return x + 1\n"
    )
    doc = _trace_exec(tmp_path, code, "target(5)")
    assert any(e.func == "target" and e.event_type == "return" and e.return_val == 6 for e in doc.events)


def test_recursive_function_alignment(tmp_path: Path) -> None:
    code = (
        "def fact(n):\n"
        "    if n <= 1:\n"
        "        return 1\n"
        "    return n * fact(n - 1)\n"
    )
    b_doc = _trace_exec(tmp_path, code, "fact(3)")
    h_doc = _trace_exec(tmp_path, code, "fact(3)")
    res = align_traces(b_doc, h_doc, "")
    assert res.classifications
    assert all(v == EQUIVALENT for v in res.classifications.values())


def test_caught_vs_unhandled_exception(tmp_path: Path) -> None:
    base_code = "def f(x):\n    return x + 1\n"
    caught_code = (
        "def f(x):\n"
        "    try:\n"
        "        raise ValueError('handled')\n"
        "    except ValueError:\n"
        "        return x + 1\n"
    )
    b_doc = _trace_exec(tmp_path, base_code, "f(1)")
    c_doc = _trace_exec(tmp_path, caught_code, "f(1)")
    res_caught = align_traces(b_doc, c_doc, "")
    assert not any(
        f.rule_id == DYN003_CONTROL_FLOW_SHIFT and "exception" in f.message.lower()
        for f in res_caught.findings
    )

    unhandled_code = "def f(x):\n    raise RuntimeError('boom')\n"
    u_doc = _trace_exec(tmp_path, unhandled_code, "f(1)")
    res_unhandled = align_traces(b_doc, u_doc, "")
    assert any(
        f.rule_id == DYN003_CONTROL_FLOW_SHIFT and "exception" in f.message.lower()
        for f in res_unhandled.findings
    )


def test_infinite_loop_timeout_enforcement(tmp_path: Path) -> None:
    res = run_sandboxed(
        [sys.executable, "-c", "while True: pass"],
        cwd=tmp_path,
        timeout_s=0.3,
    )
    assert res.timed_out is True


def test_circular_and_complex_objects_no_recursion_error() -> None:
    a: dict[str, object] = {}
    b: list[object] = [a]
    a["self"] = b
    snap = sanitize_value(a)
    assert isinstance(snap, dict)


def test_concurrency_and_active_tracer_refusal(tmp_path: Path) -> None:
    def _dummy(frame, event, arg):  # type: ignore[no-untyped-def]
        return _dummy

    sys.settrace(_dummy)
    try:
        with pytest.raises(TracerError):
            DiffScopedTracer(repo_root=tmp_path).start()
    finally:
        sys.settrace(None)

    async def _async_check() -> None:
        with pytest.raises(UnsupportedConcurrencyError):
            DiffScopedTracer(repo_root=tmp_path).start()

    asyncio.run(_async_check())

    evt = threading.Event()
    t = threading.Thread(target=evt.wait, args=(1.0,))
    t.start()
    try:
        with pytest.raises(UnsupportedConcurrencyError):
            DiffScopedTracer(repo_root=tmp_path).start()
    finally:
        evt.set()
        t.join(timeout=2.0)


def test_modified_test_file_policy() -> None:
    diff = "diff --git a/tests/test_app.py b/tests/test_app.py\n--- a/tests/test_app.py\n+++ b/tests/test_app.py\n"
    res = evaluate_test_diff_policy(diff, ["tests/test_app.py", "tests/test_other.py"])
    assert res.status == TESTS_MODIFIED
    assert res.unchanged_tests == ["tests/test_other.py"]
