"""Entrypoint-driven differential fuzzer (Hypothesis) and scaling cost-regression detector."""

from __future__ import annotations

import copy
import importlib
import inspect
import math
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Sequence

from hypothesis import given, settings
from hypothesis import strategies as st

from diffsmith.runtime.aligner import COLLATERAL_DIVERGENCE, Finding

UNFUZZABLE = "UNFUZZABLE"
DYN004_COST_REGRESSION = "DYN004_COST_REGRESSION"

SUPPORTED_STRATEGIES: dict[str, st.SearchStrategy[Any]] = {
    "int": st.integers(min_value=-10_000, max_value=10_000),
    "float": st.floats(allow_nan=True, allow_infinity=True, width=64),
    "str": st.text(max_size=50),
    "bool": st.booleans(),
    "list_int": st.lists(st.integers(min_value=-1000, max_value=1000), max_size=20),
    "dict_str_int": st.dictionaries(
        st.text(max_size=10),
        st.integers(min_value=-1000, max_value=1000),
        max_size=10,
    ),
}

BOUNDARY_TABLE: dict[str, list[Any]] = {
    "int": [0, -1, 1],
    "float": [0.0, -1.0, float("nan"), float("inf"), float("-inf")],
    "str": ["", "🎨", "0"],
    "bool": [False, True],
    "list_int": [[], [0], [-1, 0, 1]],
    "dict_str_int": [{}, {"": 0}, {"🎨": -1}],
}


class UnfuzzableError(ValueError):
    """Raised when a target entrypoint uses unsupported types and no strategy is given."""


@dataclass
class FuzzResult:
    """Result of differential fuzzing between base and head functions."""

    status: str  # "OK" | "DIVERGENT" | "UNFUZZABLE" | "TIMEOUT"
    total_runs: int = 0
    divergences: int = 0
    smallest_input: Any = None
    base_output: Any = None
    head_output: Any = None


@dataclass
class CostRegressionResult:
    """Result of scaling-based DYN004_COST_REGRESSION check."""

    base_exponent: float
    head_exponent: float
    base_counts: list[int] = field(default_factory=list)
    head_counts: list[int] = field(default_factory=list)
    finding: Optional[Finding] = None


def resolve_entrypoint(entrypoint: str) -> Callable[..., Any]:
    """Resolve 'module.path:function_name' to a callable."""
    if ":" not in entrypoint:
        raise ValueError(f"Invalid entrypoint {entrypoint!r}; expected 'module.path:function_name'")
    mod_name, func_name = entrypoint.split(":", 1)
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, func_name)
    if not callable(fn):
        raise TypeError(f"Entrypoint {entrypoint!r} is not callable")
    return fn


def validate_strategy(fn: Callable[..., Any], strategy_name: Optional[str] = None) -> str:
    """Validate explicit strategy or infer from single-argument annotation."""
    if strategy_name is not None:
        if strategy_name not in SUPPORTED_STRATEGIES:
            raise UnfuzzableError(f"{UNFUZZABLE}: unsupported strategy {strategy_name!r}")
        return strategy_name

    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    if len(params) != 1:
        raise UnfuzzableError(f"{UNFUZZABLE}: expected 1 parameter, got {len(params)}")
    ann = params[0].annotation
    mapping = {
        int: "int",
        float: "float",
        str: "str",
        bool: "bool",
        list[int]: "list_int",
        dict[str, int]: "dict_str_int",
    }
    if ann in mapping:
        return mapping[ann]
    raise UnfuzzableError(f"{UNFUZZABLE}: unsupported parameter annotation {ann!r}")


def materialize_inputs(strategy_name: str, *, max_examples: int = 25) -> list[Any]:
    """Materialize a deterministic list of inputs (boundaries + Hypothesis examples)."""
    if strategy_name not in SUPPORTED_STRATEGIES:
        raise UnfuzzableError(f"{UNFUZZABLE}: unsupported strategy {strategy_name!r}")

    collected: list[Any] = list(BOUNDARY_TABLE.get(strategy_name, []))
    strat = SUPPORTED_STRATEGIES[strategy_name]

    @given(strat)
    @settings(derandomize=True, max_examples=max_examples, database=None)
    def _collect(val: Any) -> None:
        collected.append(val)

    _collect()
    return collected


def _outputs_equal(a: Any, b: Any) -> bool:
    if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
        return True
    return a == b


def _safe_call(fn: Callable[..., Any], arg: Any) -> tuple[bool, Any]:
    try:
        return True, fn(arg)
    except Exception as exc:
        return False, type(exc).__name__


def _input_size_key(val: Any) -> tuple[int, str]:
    if isinstance(val, int | float) and not isinstance(val, bool):
        if isinstance(val, float) and (math.isnan(val) or math.isinf(val)):
            return (10**9, repr(val))
        return (int(abs(val)), repr(val))
    if isinstance(val, str | list | tuple | dict):
        return (len(val), repr(val))
    return (len(repr(val)), repr(val))


def differential_fuzz(
    base_fn: Callable[..., Any],
    head_fn: Callable[..., Any],
    *,
    strategy_name: Optional[str] = None,
    max_examples: int = 25,
    time_budget_s: float = 15.0,
) -> FuzzResult:
    """Run seeded differential fuzzing with deep-copied inputs and shrinking."""
    try:
        strat = validate_strategy(head_fn, strategy_name)
    except UnfuzzableError:
        return FuzzResult(status=UNFUZZABLE)

    inputs = materialize_inputs(strat, max_examples=max_examples)
    start = time.monotonic()
    diverging_cases: list[tuple[Any, Any, Any]] = []
    runs = 0
    timed_out = False

    for raw_inp in inputs:
        if time.monotonic() - start >= time_budget_s:
            timed_out = True
            break
        runs += 1
        b_res = _safe_call(base_fn, copy.deepcopy(raw_inp))
        h_res = _safe_call(head_fn, copy.deepcopy(raw_inp))
        if b_res[0] != h_res[0] or not _outputs_equal(b_res[1], h_res[1]):
            diverging_cases.append((raw_inp, b_res, h_res))

    if not diverging_cases:
        return FuzzResult(
            status="TIMEOUT" if timed_out else "OK",
            total_runs=runs,
            divergences=0,
        )

    smallest = min(diverging_cases, key=lambda item: _input_size_key(item[0]))
    return FuzzResult(
        status="DIVERGENT",
        total_runs=runs,
        divergences=len(diverging_cases),
        smallest_input=smallest[0],
        base_output=smallest[1],
        head_output=smallest[2],
    )


def fit_log_log_slope(sizes: Sequence[int], counts: Sequence[int]) -> float:
    """Compute numpy-free OLS slope of log(counts) vs log(sizes)."""
    xs = [math.log(max(1, s)) for s in sizes]
    ys = [math.log(max(1, c)) for c in counts]
    n = len(xs)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    den = sum((x - mean_x) ** 2 for x in xs)
    if den == 0.0:
        return 0.0
    return num / den


def _count_executed_events(fn: Callable[[Any], Any], arg: Any) -> int:
    count = 0

    def _counter(frame: Any, event: str, _arg: Any) -> Any:
        nonlocal count
        if event in ("call", "line"):
            count += 1
        return _counter

    prev = sys.gettrace()
    sys.settrace(_counter)
    try:
        fn(arg)
    finally:
        sys.settrace(prev)
    return count


def check_cost_regression(
    base_fn: Callable[[Any], Any],
    head_fn: Callable[[Any], Any],
    *,
    input_builder: Callable[[int], Any],
    base_n: int = 10,
    func_name: str = "<target>",
    file_name: str = "<target>",
    line: int = 1,
) -> CostRegressionResult:
    """Run base and head across (n, 2n, 4n) and emit DYN004_COST_REGRESSION if slope delta >= 0.7."""
    sizes = [base_n, base_n * 2, base_n * 4]
    base_counts = [_count_executed_events(base_fn, input_builder(n)) for n in sizes]
    head_counts = [_count_executed_events(head_fn, input_builder(n)) for n in sizes]

    base_exp = fit_log_log_slope(sizes, base_counts)
    head_exp = fit_log_log_slope(sizes, head_counts)

    finding: Optional[Finding] = None
    if head_exp - base_exp >= 0.7:
        finding = Finding(
            rule_id=DYN004_COST_REGRESSION,
            severity="WARNING",
            provenance=COLLATERAL_DIVERGENCE,
            func=func_name,
            file=file_name,
            line=line,
            message=(
                f"Scaling cost regression in {func_name}: "
                f"base_exp={base_exp:.2f}, head_exp={head_exp:.2f}"
            ),
            detail={
                "sizes": sizes,
                "base_counts": base_counts,
                "head_counts": head_counts,
                "base_exponent": base_exp,
                "head_exponent": head_exp,
            },
        )

    return CostRegressionResult(
        base_exponent=base_exp,
        head_exponent=head_exp,
        base_counts=base_counts,
        head_counts=head_counts,
        finding=finding,
    )
