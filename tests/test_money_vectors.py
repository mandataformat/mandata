"""Money conformance - spec/drafts/vectors/money-exponents.json.

Mirrors ts/test/money.test.ts: same vector file, same verdicts. The vectors
pin minor-unit conversion across currency exponents (0, 2, 3, 4), precision
refusal, input-shape agreement, overflow boundaries at the shared
safe-integer ceiling, rendering and wire validity, so the Python reference
and the TypeScript port cannot diverge on the amount edge the whole
enforcement surface depends on.
"""

import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.money import from_minor, is_minor_amount, to_minor

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent
     / "spec/drafts/vectors/money-exponents.json").read_text()
)


def _error_kind(exc: Exception) -> str:
    msg = str(exc)
    if "more precision" in msg:
        return "precision"
    if "maximum representable" in msg:
        return "overflow"
    return "not_decimal"


def test_vector_file_is_non_trivial():
    assert len(VECTORS) >= 40
    ops = {v["op"] for v in VECTORS}
    assert ops == {"to_minor", "from_minor", "is_minor_amount"}


@pytest.mark.parametrize("v", [v for v in VECTORS if v["op"] == "to_minor"],
                         ids=lambda v: v["id"])
def test_to_minor_vectors(v):
    inp = v["input"]
    expect = v["expect"]
    if "minor" in expect:
        # The Decimal form is tested alongside the string form wherever the
        # input is representable as a Decimal at all. Inputs whose exponent
        # exceeds the decimal module's representable range (e.g. 0e<50 nines>)
        # have no Decimal form; the string form is authoritative there.
        try:
            decimal_form = Decimal(inp)
        except Exception:  # noqa: BLE001 — any constructor failure means no Decimal form exists
            decimal_form = None
        forms = (inp,) if decimal_form is None else (inp, decimal_form)
        for form in forms:
            got = to_minor(form, v["currency"])
            assert got == expect["minor"], (
                f"{v['id']}: to_minor({inp!r}, {v['currency']}) = {got}, "
                f"want {expect['minor']} ({v['note']})"
            )
    else:
        with pytest.raises(ValueError) as excinfo:
            to_minor(inp, v["currency"])
        kind = _error_kind(excinfo.value)
        assert kind == expect["error"], (
            f"{v['id']}: error kind {kind!r}, want {expect['error']!r} ({v['note']})"
        )


@pytest.mark.parametrize("v", [v for v in VECTORS if v["op"] == "from_minor"],
                         ids=lambda v: v["id"])
def test_from_minor_vectors(v):
    got = from_minor(v["input"], v["currency"])
    assert got == v["expect"]["render"], (
        f"{v['id']}: from_minor({v['input']}, {v['currency']}) = {got!r}, "
        f"want {v['expect']['render']!r} ({v['note']})"
    )


@pytest.mark.parametrize("v", [v for v in VECTORS if v["op"] == "is_minor_amount"],
                         ids=lambda v: v["id"])
def test_is_minor_amount_vectors(v):
    got = is_minor_amount(v["input"])
    assert got == v["expect"]["valid"], (
        f"{v['id']}: is_minor_amount({v['input']}) = {got}, "
        f"want {v['expect']['valid']} ({v['note']})"
    )


@pytest.mark.parametrize("v", [v for v in VECTORS if v["op"] == "to_minor"
                               and "minor" in v["expect"]],
                         ids=lambda v: v["id"])
def test_round_trip_every_exact_conversion(v):
    """Every exact conversion must render back to the same minor units."""
    minor = to_minor(v["input"], v["currency"])
    rendered = from_minor(minor, v["currency"])
    assert to_minor(rendered, v["currency"]) == minor, (
        f"{v['id']}: round trip through {rendered!r} changed the amount"
    )


def test_bool_is_not_a_valid_amount():
    assert not is_minor_amount(True)
    assert not is_minor_amount(False)


def test_float_input_refused_at_conversion():
    with pytest.raises(TypeError):
        to_minor(49.99, "GBP")

# --- end-to-end enforcement in exponent-0 currencies ---------------------------

def test_enforcement_path_is_exact_in_xof():
    """A mandate denominated in XOF enforces in integer francs: cap comparison,
    budget accumulation and deny boundaries carry no scaling error. One franc
    below the cap must pass; one franc at the boundary must obey it exactly.
    """
    from mandata import Bounds, Mandate, enforce

    t0 = 1_700_000_000.0
    m = Mandate("alice", "agent-1", Bounds(max_amount=10_000, currency="XOF"),
                issued_at=t0)
    at_cap = enforce(m, "landlord", 10_000, "XOF", at=t0 + 60)
    assert at_cap.allowed, "exactly at cap must pass"
    over = enforce(m, "landlord", 10_001, "XOF", at=t0 + 120, tx_id="tx-over")
    assert not over.allowed and over.check == "CAP_EXCEEDED", "one franc over must deny"


def test_enforcement_path_is_exact_in_kwd():
    """Exponent-3: 1.234 KWD is 1234 minor units at the gate; a cap expressed
    in minor units binds exactly."""
    from mandata import Bounds, Mandate, enforce

    t0 = 1_700_000_000.0
    minor = to_minor("1.234", "KWD")
    assert minor == 1234
    m = Mandate("alice", "agent-1", Bounds(max_amount=minor, currency="KWD"),
                issued_at=t0)
    assert enforce(m, "supplier", minor, "KWD", at=t0 + 60).allowed
    over = enforce(m, "supplier", minor + 1, "KWD", at=t0 + 120, tx_id="tx-kwd-over")
    assert not over.allowed and over.check == "CAP_EXCEEDED"


def test_xof_budget_accumulates_in_integer_francs():
    """Repeated spends accumulate exactly: no minor-unit drift across the
    budget window in an exponent-0 currency."""
    from mandata import Bounds, Mandate, enforce

    t0 = 1_700_000_000.0
    m = Mandate("alice", "agent-1",
                Bounds(max_amount=5_000, total_budget=9_000, currency="XOF"),
                issued_at=t0)
    assert enforce(m, "a", 5_000, "XOF", at=t0 + 60, tx_id="t1").allowed
    assert enforce(m, "a", 4_000, "XOF", at=t0 + 120, tx_id="t2").allowed
    over = enforce(m, "a", 1, "XOF", at=t0 + 180, tx_id="t3")
    assert not over.allowed and over.check == "BUDGET", (
        "one franc beyond the accumulated budget must deny"
    )

# --- decimal-context independence (the P1 regression) --------------------------

def test_conversion_is_exact_under_hostile_decimal_contexts():
    """The reviewer's reproductions, pinned: conversion and rendering must not
    depend on the process decimal arithmetic context."""
    from decimal import localcontext

    for prec in (3, 10, 28, 50):
        with localcontext() as ctx:
            ctx.prec = prec
            assert to_minor("1.234", "KWD") == 1234, (
                f"conversion corrupted under context precision {prec}"
            )
            assert from_minor(9007199254740991, "USD") == "90071992547409.91", (
                f"rendering corrupted under context precision {prec}"
            )
            assert to_minor("49.99", "USD") == 4999
            assert to_minor("100", "XOF") == 100


def test_high_significance_input_never_rounds_to_acceptance():
    """Inputs with more significant digits than any context precision must
    reject for precision, never round into acceptance."""
    from decimal import localcontext

    for prec in (3, 28):
        with localcontext() as ctx:
            ctx.prec = prec
            with pytest.raises(ValueError):
                to_minor("1.00000000000000000000000000001", "XOF")


def test_decimal_instances_convert_exactly_regardless_of_context():
    """Decimal inputs bypass string parsing but not exactness: as_tuple
    extraction is context-free by construction."""
    from decimal import localcontext

    with localcontext() as ctx:
        ctx.prec = 3
        assert to_minor(Decimal("1.234"), "KWD") == 1234
        with pytest.raises(ValueError):
            to_minor(Decimal("1.2345"), "KWD")


def test_resource_bound_on_hostile_exponents():
    """Astronomical scientific exponents refuse in milliseconds, in both
    directions, and zero inputs never construct the power at all."""
    import time

    for inp in ("1e999999999", "1e-999999999", "0e999999999"):
        start = time.monotonic()
        try:
            to_minor(inp, "USD")
        except ValueError:
            pass
        assert time.monotonic() - start < 0.5, f"{inp} was not bounded"

