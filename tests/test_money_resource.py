"""Resource-exhaustion and validation-ordering regression tests for money conversion.

Issue #103 review requirements: the zero-mantissa short-circuit must never
bypass currency validation, syntax validation or amount restrictions, and
hostile exponents or excessively long inputs must be decided in bounded work.
Mirrors the ordering tests in ts/test/money.test.ts.
"""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.money import is_minor_amount, to_minor


def test_zero_mantissa_does_not_bypass_currency_validation():
    with pytest.raises(ValueError, match="currency"):
        to_minor("0e999999999", "")
    with pytest.raises(ValueError, match="currency"):
        to_minor("0e999999999", None)


def test_zero_mantissa_does_not_bypass_syntax_validation():
    # Zero-ish shapes that violate the grammar reject before any arithmetic.
    for malformed in ("0e", "0e+", "0x0", "00e1.5", "zero"):
        with pytest.raises(ValueError):
            to_minor(malformed, "GBP")


def test_zero_conversion_is_never_a_valid_wire_amount():
    # Conversion returning zero does not manufacture a payable amount:
    # the wire-validity predicate refuses zero regardless of currency.
    assert to_minor("0e999999999", "GBP") == 0
    assert not is_minor_amount(0)
    assert not is_minor_amount(to_minor("0e999999999", "JPY"))


def test_hostile_exponents_and_lengths_decide_in_bounded_time():
    hostiles = [
        "0e999999999",
        "1e999999999",
        "1e-999999999",
        "9" * 999,
        "9" * 1001,
        "0." + "0" * 499 + "1e499",
        "1e" + "9" * 50,
        "2.5e" + "1" * 60,
        "5e-999999999999999999",
    ]
    start = time.perf_counter()
    for _ in range(50):
        for h in hostiles:
            try:
                to_minor(h, "GBP")
            except ValueError:
                pass
    elapsed = time.perf_counter() - start
    # 450 hostile conversions. Correct answers arrive in microseconds; the
    # generous ceiling exists only to catch a complexity regression, never
    # to pass or fail on hardware speed.
    assert elapsed < 5.0, f"hostile conversions took {elapsed:.2f}s — unbounded construction regression"


def test_compensating_exponent_exactness():
    # Long inputs whose exponent compensates their length remain exact.
    assert to_minor("0." + "0" * 499 + "1e499", "GBP") == 10
    assert to_minor("1" + "0" * 499 + "e-490", "JPY") == 1000000000


def test_hostile_integer_conversion_limit_cannot_influence_outcomes():
    # Python's int-conversion digit limit is process-configurable down to 640.
    # Conversion manipulates digit strings and validates magnitude before any
    # int() call, so a hostile limit must not change any outcome.
    import sys as _sys

    probes = [
        ("0." + "0" * 499 + "1e499", "GBP"),   # compensating exactness, 10 pence
        ("1" + "0" * 499 + "e-490", "JPY"),    # compensating exactness, 10^9 at exponent 0
        ("1" + "0" * 699 + "e-691", "GBP"),    # discriminating: 700 intermediate digits exceed a
        # 640-digit hostile limit, yet the exact result is small; an
        # implementation converting the intermediate would fail here
        ("9" * 999, "GBP"),                    # overflow at the length boundary
        ("49.99", "GBP"),                      # ordinary
    ]

    def evaluate():
        out = []
        for probe, currency in probes:
            try:
                out.append(("ok", to_minor(probe, currency)))
            except ValueError as exc:
                out.append(("error", type(exc).__name__))
        return out

    baseline = evaluate()
    if hasattr(_sys, "set_int_max_str_digits"):
        try:
            _sys.set_int_max_str_digits(640)
            assert evaluate() == baseline, "hostile int limit changed conversion outcomes"
        finally:
            _sys.set_int_max_str_digits(4300)
