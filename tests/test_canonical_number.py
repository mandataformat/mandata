"""Canonical-number conformance — spec/drafts/vectors/canonical-number.json.

The frozen specification renders fractional timestamps "in the canonical
number form of §5.6" without §5.6 ever stating the form; these vectors pin
the rule across the divergence surface — exponent expansion in both
directions, negative zero, shortest-round-trip artifacts — so independent
implementations cannot agree on every integral vector and diverge on the
first fractional timestamp.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.models import canonical_number

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent
     / "spec/drafts/vectors/canonical-number.json").read_text()
)


def test_vector_file_is_non_trivial():
    assert len(VECTORS) >= 20


def test_every_vector_matches():
    for v in VECTORS:
        got = canonical_number(float(v["input"]))
        assert got == v["expected"], (
            f"{v['id']}: canonical_number({v['input']}) = {got!r}, "
            f"expected {v['expected']!r} — {v['note']}"
        )


def test_rendering_preserves_value():
    # corpus soundness: the canonical rendering must parse back to the
    # identical double the input described — a rendering that loses value
    # is useless for hashing regardless of its textual form
    for v in VECTORS:
        assert float(v["expected"]) == float(v["input"]), (
            f"{v['id']}: {v['expected']!r} does not round-trip to {v['input']!r}"
        )


def test_mutation_exponent_form_is_caught():
    # a divergent implementation emitting scientific notation must fail the
    # corpus — the vectors exist because integral-only agreement is worthless
    assert canonical_number(1e-7) != "1e-7"
    assert canonical_number(1e21) != "1e+21"


def test_mutation_trailing_zero_is_caught():
    assert canonical_number(100.0) != "100.0"
    assert canonical_number(0.5) != "0.50"


def test_output_invariant_under_decimal_precision_changes():
    """Regression for the v0.4.28 defect: the implementation routed through
    Decimal.normalize(), which rounds to the ambient decimal-context
    precision — an application changing getcontext().prec for its own
    arithmetic silently altered every hash Mandata produced. Canonicalisation
    must depend only on the input value."""
    import decimal

    samples = [
        1798600000.1234567,  # the reviewer's reproduction case
        49.99, 1e-7, 0.1, 1 / 3, 1700000000.5, 1e21, 1e-21,
        0.30000000000000004, 123456789.12345679, 1.5e-10,
    ]
    baseline = {x: canonical_number(x) for x in samples}
    original_prec = decimal.getcontext().prec
    try:
        for prec in (6, 12, 17, 20, 50, 100):
            decimal.getcontext().prec = prec
            for x in samples:
                assert canonical_number(x) == baseline[x], (
                    f"canonical_number({x!r}) changed under precision {prec}: "
                    f"{canonical_number(x)!r} != {baseline[x]!r}"
                )
    finally:
        decimal.getcontext().prec = original_prec


def test_integer_domain_is_the_double_domain():
    """Integers render only when exactly representable as IEEE-754 doubles —
    anything larger has no cross-implementation meaning because JavaScript
    cannot hold it distinctly at all (spec/drafts §3.0)."""
    # exactly representable: render exactly
    assert canonical_number(2**53) == "9007199254740992"
    assert canonical_number(2**53 - 1) == "9007199254740991"
    assert canonical_number(-(2**53)) == "-9007199254740992"
    assert canonical_number(0) == "0"
    # beyond the double domain: reject, never render different bytes
    import pytest
    for x in (2**53 + 1, 10**25, 10**400, -(2**53) - 1):
        with pytest.raises(ValueError):
            canonical_number(x)


def test_int_and_float_inputs_render_identically():
    """The canonical form is a property of the binary64 VALUE, not of which
    Python type the caller passed: 1000000000000000128 as int and as float
    are the identical double and must produce identical bytes — str(x) would
    render the exact integer digits where shortest round-trip renders …100."""
    x = 1000000000000000128
    assert canonical_number(x) == canonical_number(float(x)) == "1000000000000000100"
    # the agreement is uniform, not specific to the reviewed value: sweep
    # exactly-representable integers across the exponent range
    import random
    random.seed(7)
    for _ in range(300):
        v = random.randint(-(2**53), 2**53)
        assert canonical_number(v) == canonical_number(float(v))
    # integer-valued floats in the fractional range likewise agree
    for v in (2.0, 100.0, -7.0, 1700000000.0):
        assert canonical_number(int(v)) == canonical_number(v)


def test_v0428_defect_would_have_been_caught():
    """Mutation verification for the regression test itself: the old
    Decimal-based implementation MUST fail the invariance test — otherwise
    the test proves nothing."""
    import decimal
    from decimal import Decimal

    def old_impl(x):
        d = Decimal(repr(float(x))).normalize()
        s = format(d, "f")
        return "0" if s in ("-0", "") else s

    x = 1798600000.1234567
    original_prec = decimal.getcontext().prec
    try:
        decimal.getcontext().prec = 28
        baseline = old_impl(x)
        decimal.getcontext().prec = 12
        assert old_impl(x) != baseline, (
            "the old implementation no longer exhibits the defect — "
            "the regression test's premise is gone and it should be re-derived"
        )
    finally:
        decimal.getcontext().prec = original_prec
