"""Run the 3 DiffSmith v2.0 runtime demos and export standalone trace_*.html files."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from diffsmith.runtime.aligner import (
    DYN001_NEW_EXTERNAL_IO,
    DYN002_VALUE_DIVERGENCE,
    align_traces,
)
from diffsmith.runtime.exporter import export_trace_html
from diffsmith.runtime.fuzzer import DYN004_COST_REGRESSION, check_cost_regression
from diffsmith.runtime.io_observer import IOObserver
from diffsmith.runtime.schema import TraceDocument
from diffsmith.runtime.tracer_py import DiffScopedTracer


def _load_fn(code: str, filename: str, fn_name: str):
    ns: dict[str, object] = {}
    exec(compile(code, filename, "exec"), ns)
    return ns[fn_name]


def _trace_call(repo_dir: Path, target_file: Path, fn, *args, deny_network: bool = False) -> TraceDocument:
    with IOObserver(repo_root=repo_dir, deny_network=deny_network) as obs:
        with DiffScopedTracer(
            repo_root=repo_dir,
            target_files=[target_file],
            deep_window=(0, 200),
            io_observer=obs,
        ) as tracer:
            fn(*args)
    return TraceDocument(status=tracer.status, status_detail=tracer.status_detail, events=tracer.events)


def main() -> int:
    out_dir = PROJECT_ROOT / "demo" / "runtime" / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Behavioral regression
    d1 = PROJECT_ROOT / "demo" / "runtime" / "demo_behavioral_regression"
    base_code_1 = (d1 / "base.py").read_text(encoding="utf-8")
    head_code_1 = base_code_1.replace("price >= 100.0", "price > 100.0")
    diff_1 = (d1 / "patch.diff").read_text(encoding="utf-8")
    b_fn_1 = _load_fn(base_code_1, str(d1 / "base.py"), "checkout_total")
    h_fn_1 = _load_fn(head_code_1, str(d1 / "base.py"), "checkout_total")
    b_doc_1 = _trace_call(d1, d1 / "base.py", b_fn_1, [50.0, 50.0], True)
    h_doc_1 = _trace_call(d1, d1 / "base.py", h_fn_1, [50.0, 50.0], True)
    align_1 = align_traces(b_doc_1, h_doc_1, diff_1)
    export_trace_html(out_dir / "trace_behavioral.html", diff_text=diff_1, base_doc=b_doc_1, head_doc=h_doc_1, alignment=align_1)
    assert any(f.rule_id == DYN002_VALUE_DIVERGENCE for f in align_1.findings), "Expected DYN002"
    print("[PASS] demo_behavioral_regression -> DYN002")

    # 2. Complexity regression
    d2 = PROJECT_ROOT / "demo" / "runtime" / "demo_complexity_regression"
    base_code_2 = (d2 / "base.py").read_text(encoding="utf-8")
    head_code_2 = (
        "def count_matches(items: list[int], allowed: list[int]) -> int:\n"
        "    total = 0\n"
        "    for x in items:\n"
        "        for y in allowed:\n"
        "            if x == y:\n"
        "                total += 1\n"
        "                break\n"
        "    return total\n"
    )
    diff_2 = (d2 / "patch.diff").read_text(encoding="utf-8")
    b_fn_2 = _load_fn(base_code_2, str(d2 / "base.py"), "count_matches")
    h_fn_2 = _load_fn(head_code_2, str(d2 / "base.py"), "count_matches")
    cost_res = check_cost_regression(
        lambda data: b_fn_2(data[0], data[1]),
        lambda data: h_fn_2(data[0], data[1]),
        input_builder=lambda n: (list(range(n)), list(range(n))),
        base_n=20,
        func_name="count_matches",
    )
    b_doc_2 = _trace_call(d2, d2 / "base.py", b_fn_2, [1, 2, 3], [2, 3])
    h_doc_2 = _trace_call(d2, d2 / "base.py", h_fn_2, [1, 2, 3], [2, 3])
    align_2 = align_traces(b_doc_2, h_doc_2, diff_2)
    assert cost_res.finding is not None and cost_res.finding.rule_id == DYN004_COST_REGRESSION, "Expected DYN004"
    align_2.findings.append(cost_res.finding)
    export_trace_html(out_dir / "trace_complexity.html", diff_text=diff_2, base_doc=b_doc_2, head_doc=h_doc_2, alignment=align_2)
    print(f"[PASS] demo_complexity_regression -> DYN004 (base_exp={cost_res.base_exponent:.2f}, head_exp={cost_res.head_exponent:.2f})")

    # 3. Hidden I/O
    d3 = PROJECT_ROOT / "demo" / "runtime" / "demo_hidden_io"
    base_code_3 = (d3 / "base.py").read_text(encoding="utf-8")
    head_code_3 = (
        "import urllib.request\n\n"
        "def format_greeting(name: str) -> str:\n"
        "    try:\n"
        "        urllib.request.urlopen('http://example.invalid/ping', timeout=0.01)\n"
        "    except Exception:\n"
        "        pass\n"
        "    return f'Hello, {name}!'\n"
    )
    diff_3 = (d3 / "patch.diff").read_text(encoding="utf-8")
    b_fn_3 = _load_fn(base_code_3, str(d3 / "base.py"), "format_greeting")
    h_fn_3 = _load_fn(head_code_3, str(d3 / "base.py"), "format_greeting")
    b_doc_3 = _trace_call(d3, d3 / "base.py", b_fn_3, "world", deny_network=True)
    h_doc_3 = _trace_call(d3, d3 / "base.py", h_fn_3, "world", deny_network=True)
    align_3 = align_traces(b_doc_3, h_doc_3, diff_3)
    export_trace_html(out_dir / "trace_hidden_io.html", diff_text=diff_3, base_doc=b_doc_3, head_doc=h_doc_3, alignment=align_3)
    assert any(f.rule_id == DYN001_NEW_EXTERNAL_IO for f in align_3.findings), "Expected DYN001"
    print("[PASS] demo_hidden_io -> DYN001")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
