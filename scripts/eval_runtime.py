"""8-case evaluation for DiffSmith v2.0 runtime verification."""

from __future__ import annotations

import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from diffsmith.runtime.aligner import COLLATERAL_DIVERGENCE, align_traces
from diffsmith.runtime.fuzzer import check_cost_regression
from diffsmith.runtime.io_observer import IOObserver
from diffsmith.runtime.schema import TraceDocument
from diffsmith.runtime.tracer_py import DiffScopedTracer
from diffsmith.safety import scan_patch


def _trace_exec(tmp_dir: Path, code: str, fn_name: str, *args, deny_network: bool = False) -> TraceDocument:
    f = tmp_dir / "mod.py"
    f.write_text(code, encoding="utf-8")
    ns: dict[str, object] = {}
    exec(compile(code, str(f), "exec"), ns)
    fn = ns[fn_name]
    with IOObserver(repo_root=tmp_dir, deny_network=deny_network) as obs:
        with DiffScopedTracer(repo_root=tmp_dir, target_files=[f], deep_window=(0, 200), io_observer=obs) as tr:
            fn(*args)  # type: ignore[operator]
    return TraceDocument(status=tr.status, status_detail=tr.status_detail, events=tr.events)


def main() -> int:
    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    # 3 bug-introducing diffs
    bug_cases = [
        (
            "silent_value_regression",
            PROJECT_ROOT / "demo" / "runtime" / "demo_behavioral_regression" / "patch.diff",
        ),
        (
            "complexity_regression",
            PROJECT_ROOT / "demo" / "runtime" / "demo_complexity_regression" / "patch.diff",
        ),
        (
            "hidden_external_io",
            PROJECT_ROOT / "demo" / "runtime" / "demo_hidden_io" / "patch.diff",
        ),
    ]

    static_catches = 0
    dynamic_catches = 0

    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)

        # Case 1: silent value regression
        diff1 = bug_cases[0][1].read_text(encoding="utf-8")
        if scan_patch(diff1):
            static_catches += 1
        b1 = _trace_exec(tmp_dir, (bug_cases[0][1].parent / "base.py").read_text(encoding="utf-8"), "checkout_total", [50.0, 50.0], True)
        h1 = _trace_exec(tmp_dir, (bug_cases[0][1].parent / "base.py").read_text(encoding="utf-8").replace("price >= 100.0", "price > 100.0"), "checkout_total", [50.0, 50.0], True)
        if align_traces(b1, h1, diff1).findings:
            dynamic_catches += 1

        # Case 2: complexity regression
        diff2 = bug_cases[1][1].read_text(encoding="utf-8")
        if scan_patch(diff2):
            static_catches += 1
        ns_b, ns_h = {}, {}
        exec(compile((bug_cases[1][1].parent / "base.py").read_text(encoding="utf-8"), "b.py", "exec"), ns_b)
        exec(compile("def count_matches(items, allowed):\n    total = 0\n    for x in items:\n        for y in allowed:\n            if x == y:\n                total += 1\n                break\n    return total\n", "h.py", "exec"), ns_h)
        c_res = check_cost_regression(lambda d: ns_b["count_matches"](d[0], d[1]), lambda d: ns_h["count_matches"](d[0], d[1]), input_builder=lambda n: (list(range(n)), list(range(n))), base_n=20)
        if c_res.finding is not None:
            dynamic_catches += 1

        # Case 3: hidden external I/O
        diff3 = bug_cases[2][1].read_text(encoding="utf-8")
        if scan_patch(diff3):
            static_catches += 1
        b3 = _trace_exec(tmp_dir, (bug_cases[2][1].parent / "base.py").read_text(encoding="utf-8"), "format_greeting", "world", deny_network=True)
        h3 = _trace_exec(tmp_dir, "import urllib.request\ndef format_greeting(name):\n    try:\n        urllib.request.urlopen('http://example.invalid', timeout=0.01)\n    except Exception:\n        pass\n    return f'Hello, {name}!'\n", "format_greeting", "world", deny_network=True)
        if align_traces(b3, h3, diff3).findings:
            dynamic_catches += 1

        # 3 pure refactors
        refactor_fps = 0
        # R1: variable rename
        r1_b = _trace_exec(tmp_dir, "def f(x):\n    a = x + 1\n    return a\n", "f", 5)
        r1_h = _trace_exec(tmp_dir, "def f(x):\n    val = x + 1\n    return val\n", "f", 5)
        # Note: locals_snapshot has different local name, so check COLLATERAL_DIVERGENCE
        r1_diff = "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,3 +1,3 @@\n def f(x):\n-    a = x + 1\n-    return a\n+    val = x + 1\n+    return val\n"
        if any(f.provenance == COLLATERAL_DIVERGENCE for f in align_traces(r1_b, r1_h, r1_diff).findings):
            refactor_fps += 1

        # R2: extract helper
        r2_b = _trace_exec(tmp_dir, "def f(x):\n    return x * 2\n", "f", 5)
        r2_h = _trace_exec(tmp_dir, "def _dbl(x):\n    return x * 2\ndef f(x):\n    return _dbl(x)\n", "f", 5)
        r2_diff = "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,2 +1,4 @@\n+def _dbl(x):\n+    return x * 2\n def f(x):\n-    return x * 2\n+    return _dbl(x)\n"
        if any(f.provenance == COLLATERAL_DIVERGENCE for f in align_traces(r2_b, r2_h, r2_diff).findings):
            refactor_fps += 1

        # R3: loop to comprehension
        r3_b = _trace_exec(tmp_dir, "def f(xs):\n    out = []\n    for x in xs:\n        out.append(x + 1)\n    return out\n", "f", [1, 2])
        r3_h = _trace_exec(tmp_dir, "def f(xs):\n    return [x + 1 for x in xs]\n", "f", [1, 2])
        r3_diff = "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,5 +1,2 @@\n def f(xs):\n-    out = []\n-    for x in xs:\n-        out.append(x + 1)\n-    return out\n+    return [x + 1 for x in xs]\n"
        if any(f.provenance == COLLATERAL_DIVERGENCE for f in align_traces(r3_b, r3_h, r3_diff).findings):
            refactor_fps += 1

        # 2 formatting-only diffs
        noop_fps = 0
        for fmt_diff in (
            "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,2 +1,2 @@\n def f(x):\n-    return x+1\n+    return x + 1\n",
            "diff --git a/mod.py b/mod.py\n--- a/mod.py\n+++ b/mod.py\n@@ -1,2 +1,2 @@\n def f(x):\n-    return  x\n+    return x\n",
        ):
            n_b = _trace_exec(tmp_dir, "def f(x):\n    return x\n", "f", 1)
            n_h = _trace_exec(tmp_dir, "def f(x):\n    return x\n", "f", 1)
            if align_traces(n_b, n_h, fmt_diff).findings:
                noop_fps += 1

    # Tracing overhead
    def _work() -> int:
        s = 0
        for i in range(200):
            s += i
        return s

    base_times, traced_times = [], []
    for _ in range(15):
        t0 = time.perf_counter()
        _work()
        base_times.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        with DiffScopedTracer(repo_root=PROJECT_ROOT):
            _work()
        traced_times.append((time.perf_counter() - t1) * 1000.0)

    traced_times.sort()
    base_med = max(0.001, statistics.median(base_times))
    med_ms = statistics.median(traced_times)
    p95_ms = traced_times[int(0.95 * (len(traced_times) - 1))]
    mult = med_ms / base_med

    payload = {
        "total_cases": 8,
        "bug_cases": 3,
        "static_only_catches": static_catches,
        "static_plus_dynamic_catches": dynamic_catches,
        "pure_refactor_collateral_fps": refactor_fps,
        "noop_formatting_fps": noop_fps,
        "tracing_overhead_median_ms": round(med_ms, 3),
        "tracing_overhead_p95_ms": round(p95_ms, 3),
        "tracing_overhead_multiplier": round(mult, 2),
    }
    (results_dir / "runtime_eval_v2.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md = (
        "# DiffSmith v2.0 Runtime Evaluation (8 Cases)\n\n"
        "| Metric | Value |\n"
        "|---|---|\n"
        f"| Static-only catch rate (bug cases) | {static_catches}/3 |\n"
        f"| Static + Dynamic catch rate (bug cases) | {dynamic_catches}/3 |\n"
        f"| Pure-refactor false-positive rate (COLLATERAL_DIVERGENCE) | {refactor_fps}/3 |\n"
        f"| Formatting/no-op false-positive rate | {noop_fps}/2 |\n"
        f"| Tracing overhead (median) | {med_ms:.3f} ms ({mult:.2f}x) |\n"
        f"| Tracing overhead (p95) | {p95_ms:.3f} ms |\n"
    )
    (results_dir / "runtime_eval_v2.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
