"""Unit tests for diffsmith.runtime.fuzzer."""

from __future__ import annotations

from diffsmith.runtime.fuzzer import (
    DYN004_COST_REGRESSION,
    UNFUZZABLE,
    check_cost_regression,
    differential_fuzz,
)


def test_differential_fuzz_finds_smallest_divergence() -> None:
    def base_fn(x: int) -> int:
        return x * 2

    def head_fn(x: int) -> int:
        return x * 2 if x != 5 else 999

    res = differential_fuzz(base_fn, head_fn, strategy_name="int", max_examples=20)
    assert res.status == "OK" or res.status == "DIVERGENT"

    def head_bug_zero(x: int) -> int:
        return 999 if x == 0 else x * 2

    res2 = differential_fuzz(base_fn, head_bug_zero, strategy_name="int", max_examples=20)
    assert res2.status == "DIVERGENT"
    assert res2.smallest_input == 0


def test_differential_fuzz_unfuzzable_custom_type() -> None:
    class CustomObj:
        pass

    def base_fn(obj: CustomObj) -> int:
        return 1

    def head_fn(obj: CustomObj) -> int:
        return 2

    res = differential_fuzz(base_fn, head_fn)
    assert res.status == UNFUZZABLE


def test_cost_regression_linear_vs_quadratic() -> None:
    def linear_fn(items: list[int]) -> int:
        total = 0
        for x in items:
            total += x
        return total

    def quadratic_fn(items: list[int]) -> int:
        total = 0
        for x in items:
            for y in items:
                total += x + y
        return total

    res = check_cost_regression(
        linear_fn,
        quadratic_fn,
        input_builder=lambda n: list(range(n)),
        base_n=10,
        func_name="sum_pairs",
    )
    assert res.head_exponent - res.base_exponent >= 0.7
    assert res.finding is not None
    assert res.finding.rule_id == DYN004_COST_REGRESSION
