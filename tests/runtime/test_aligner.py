"""Unit tests for diffsmith.runtime.aligner."""

from __future__ import annotations

from diffsmith.runtime.aligner import (
    COLLATERAL_DIVERGENCE,
    DIVERGENT,
    DYN001_NEW_EXTERNAL_IO,
    DYN002_VALUE_DIVERGENCE,
    DYN003_CONTROL_FLOW_SHIFT,
    EQUIVALENT,
    INTENDED_SURFACE,
    UNCERTAIN,
    align_traces,
)
from diffsmith.runtime.schema import TRACE_TRUNCATED, TraceDocument, TraceEvent


def _ev(
    step: int,
    event_type: str,
    func: str,
    file: str,
    line: int,
    *,
    inv: int = 1,
    ret: object = None,
    io_detail: dict | None = None,
) -> TraceEvent:
    return TraceEvent(
        step=step,
        event_type=event_type,
        func=func,
        file=file,
        line=line,
        call_depth=1,
        invocation_idx=inv,
        return_val=ret,
        io_detail=io_detail,
    )


def test_intended_fix() -> None:
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def calc(x):\n"
        "-    return x - 1\n"
        "+    return x + 1\n"
    )
    base = TraceDocument(events=[
        _ev(0, "call", "calc", "app.py", 1),
        _ev(1, "line", "calc", "app.py", 2),
        _ev(2, "return", "calc", "app.py", 2, ret=4),
    ])
    head = TraceDocument(events=[
        _ev(0, "call", "calc", "app.py", 1),
        _ev(1, "line", "calc", "app.py", 2),
        _ev(2, "return", "calc", "app.py", 2, ret=6),
    ])
    res = align_traces(base, head, diff)
    assert res.classifications[("calc", (), 1)] == DIVERGENT
    assert len(res.findings) == 1
    assert res.findings[0].rule_id == DYN002_VALUE_DIVERGENCE
    assert res.findings[0].provenance == INTENDED_SURFACE
    assert res.findings[0].severity == "INFO"


def test_collateral_regression_and_new_io() -> None:
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def helper(x):\n"
        "-    return x\n"
        "+    return x * 2\n"
    )
    base = TraceDocument(events=[
        _ev(0, "call", "caller", "caller.py", 10),
        _ev(1, "line", "caller", "caller.py", 11),
        _ev(2, "return", "caller", "caller.py", 11, ret=5),
    ])
    head = TraceDocument(events=[
        _ev(0, "call", "caller", "caller.py", 10),
        _ev(1, "line", "caller", "caller.py", 12),
        _ev(2, "io_obs", "<io>", "caller.py", 12, io_detail={"op": "http_client"}),
        _ev(3, "return", "caller", "caller.py", 12, ret=10),
    ])
    res = align_traces(base, head, diff)
    rules = {f.rule_id for f in res.findings}
    assert DYN001_NEW_EXTERNAL_IO in rules
    assert DYN002_VALUE_DIVERGENCE in rules
    assert DYN003_CONTROL_FLOW_SHIFT in rules
    assert all(f.provenance == COLLATERAL_DIVERGENCE for f in res.findings)
    assert all(f.severity == "WARNING" for f in res.findings)


def test_refactor_and_formatting_only_diff() -> None:
    fmt_diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def f(x):\n"
        "-    return  x+1\n"
        "+    return x + 1\n"
    )
    base = TraceDocument(events=[
        _ev(0, "call", "f", "app.py", 1),
        _ev(1, "line", "f", "app.py", 2),
        _ev(2, "return", "f", "app.py", 2, ret=2),
    ])
    head = TraceDocument(events=[
        _ev(0, "call", "f", "app.py", 1),
        _ev(1, "line", "f", "app.py", 2),
        _ev(2, "return", "f", "app.py", 2, ret=2),
    ])
    res = align_traces(base, head, fmt_diff)
    assert res.classifications[("f", (), 1)] == EQUIVALENT
    assert res.findings == []


def test_truncated_trace_marks_uncertain() -> None:
    base = TraceDocument(status=TRACE_TRUNCATED, events=[
        _ev(0, "call", "f", "app.py", 1),
        _ev(1, "return", "f", "app.py", 2, ret=1),
    ])
    head = TraceDocument(events=[
        _ev(0, "call", "f", "app.py", 1),
        _ev(1, "return", "f", "app.py", 2, ret=1),
    ])
    res = align_traces(base, head, "")
    assert res.classifications[("f", (), 1)] == UNCERTAIN
