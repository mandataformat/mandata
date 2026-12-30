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
