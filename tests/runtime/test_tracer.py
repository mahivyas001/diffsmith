"""Unit tests for diffsmith.runtime.io_observer and diffsmith.runtime.tracer_py."""

from __future__ import annotations

import asyncio
import random
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from diffsmith.runtime.io_observer import IOObserver, NetworkBlockedError
from diffsmith.runtime.schema import TRACE_TRUNCATED
from diffsmith.runtime.tracer_py import (
    DiffScopedTracer,
    TracerError,
    UnsupportedConcurrencyError,
    sanitize_value,
)


def test_io_observer_determinism_and_file_write(tmp_path: Path) -> None:
    out_file = tmp_path / "out.txt"
    with IOObserver(repo_root=tmp_path, seed=42, freeze_time=True, time_start=100.0, time_step=1.0) as obs:
        t1 = time.time()
        t2 = time.monotonic()
        r1 = random.randint(1, 1000)
        with open(out_file, "w", encoding="utf-8") as fh:
            fh.write("hello")

    assert t1 == 100.0
    assert t2 == 101.0
    assert isinstance(r1, int)
    assert any(e["op"] == "file_write" and "out.txt" in e["path"] for e in obs.observed_events)


def test_io_observer_deny_network(tmp_path: Path) -> None:
    with IOObserver(repo_root=tmp_path, deny_network=True) as obs:
        with pytest.raises(NetworkBlockedError):
            urllib.request.urlopen("http://example.com")

    assert any(e["op"] == "urllib_urlopen" and e["blocked"] is True for e in obs.observed_events)


def test_sanitize_value_primitives_and_circular() -> None:
    assert sanitize_value(42) == 42
    assert sanitize_value("abc") == "abc"
    assert sanitize_value([1, [2, [3]]]) == [1, [2, "<list>"]]

    circular: list[object] = []
    circular.append(circular)
    assert sanitize_value(circular) == ["<list>"]

    class CustomObj:
        pass

    assert sanitize_value(CustomObj()) == "<CustomObj>"


def test_tracer_pass1_and_truncation(tmp_path: Path) -> None:
    mod_file = tmp_path / "sample.py"
    mod_file.write_text(
        "def compute(x):\n"
        "    y = x + 1\n"
        "    return y * 2\n",
        encoding="utf-8",
    )

    ns: dict[str, object] = {}
    exec(compile(mod_file.read_text(encoding="utf-8"), str(mod_file), "exec"), ns)
    compute = ns["compute"]

    with DiffScopedTracer(repo_root=tmp_path, target_files=[mod_file], max_events=50) as tracer:
        res = compute(3)  # type: ignore[operator]

    assert res == 8
    assert tracer.status is None
    assert any(e.event_type == "call" and e.func == "compute" for e in tracer.events)
    assert any(e.event_type == "return" and e.func == "compute" for e in tracer.events)

    with DiffScopedTracer(repo_root=tmp_path, target_files=[mod_file], max_events=2) as trunc_tracer:
        compute(3)  # type: ignore[operator]

    assert trunc_tracer.status == TRACE_TRUNCATED
    assert len(trunc_tracer.events) == 2


def test_tracer_pass2_deep_window(tmp_path: Path) -> None:
    mod_file = tmp_path / "deep.py"
    mod_file.write_text(
        "def make_val(n):\n"
        "    a = n + 5\n"
        "    return a\n",
        encoding="utf-8",
    )
    ns: dict[str, object] = {}
    exec(compile(mod_file.read_text(encoding="utf-8"), str(mod_file), "exec"), ns)
    make_val = ns["make_val"]

    with DiffScopedTracer(
        repo_root=tmp_path,
        target_files=[mod_file],
        deep_window=(0, 20),
    ) as tracer:
        make_val(10)  # type: ignore[operator]

    ret_events = [e for e in tracer.events if e.event_type == "return" and e.func == "make_val"]
    assert ret_events
    assert ret_events[0].return_val == 15
    assert ret_events[0].locals_snapshot.get("a") == 15


def test_tracer_refuses_active_gettrace_and_asyncio(tmp_path: Path) -> None:
    def dummy_trace(frame, event, arg):  # type: ignore[no-untyped-def]
        return dummy_trace

    sys.settrace(dummy_trace)
    try:
        tracer = DiffScopedTracer(repo_root=tmp_path)
        with pytest.raises(TracerError, match="sys.gettrace"):
            tracer.start()
    finally:
        sys.settrace(None)

    async def _run_in_loop() -> None:
        tracer = DiffScopedTracer(repo_root=tmp_path)
        with pytest.raises(UnsupportedConcurrencyError, match="asyncio"):
            tracer.start()

    asyncio.run(_run_in_loop())
