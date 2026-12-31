"""MMF v0.6 canonical encoder: byte-exactness, distinctness and determinism."""

import pytest

from mandata.canon import (
    entry,
    lp,
    v_bool,
    v_collection,
    v_int,
    v_null,
    v_string,
    v_tuple,
)


class TestLengthPrefixing:
    def test_counts_bytes_not_characters(self):
        # é is two bytes in UTF-8; a character-counting implementation would say 1
        assert lp("é".encode()) == b"2:\xc3\xa9"

    def test_ascii(self):
        assert lp(b"abc") == b"3:abc"

    def test_empty(self):
        assert lp(b"") == b"0:"


class TestEntries:
    def test_entry_layout(self):
        assert entry("max_amount", b"i", b"1000") == b"10:max_amount1:i4:1000"

    def test_entries_with_same_value_in_different_fields_differ(self):
        """The cross-field substitution class: a value moved between fields
        can never produce identical canonical bytes, because the field name
        is inside the encoding."""
        a = entry("field_a", b"s", b"same")
        b = entry("field_b", b"s", b"same")
        assert a != b


class TestTypeDistinctness:
    def test_null_empty_zero_false_are_all_distinct(self):
        encodings = {
            entry("f", *v_null()),
            entry("f", *v_collection([])),
            entry("f", *v_int(0)),
            entry("f", *v_bool(False)),
            entry("f", *v_string("")),
        }
        assert len(encodings) == 5, "absence, emptiness, zero, false and empty string must never collide"

    def test_bool_true_is_not_int_one(self):
        assert entry("f", *v_bool(True)) != entry("f", *v_int(1))

    def test_int_rejects_bool(self):
        with pytest.raises(TypeError):
            v_int(True)

    def test_int_rejects_float(self):
        """No floats anywhere: a float-typed canonical value is a spec violation
        by construction, not something the encoder accommodates."""
        with pytest.raises(TypeError):
            v_int(1.0)  # type: ignore[arg-type]

    def test_int_negative(self):
        assert v_int(-500) == (b"i", b"-500")


class TestCollections:
    def test_insertion_order_does_not_affect_set_like_encoding(self):
        a = entry("payees", *v_collection([v_string("zeta"), v_string("alpha"), v_string("mu")]))
        b = entry("payees", *v_collection([v_string("mu"), v_string("zeta"), v_string("alpha")]))
        assert a == b

    def test_order_significant_collection_preserves_order(self):
        a = entry("steps", *v_collection([v_string("b"), v_string("a")], order_significant=True))
        b = entry("steps", *v_collection([v_string("a"), v_string("b")], order_significant=True))
        assert a != b

    def test_duplicates_preserved(self):
        a = entry("f", *v_collection([v_string("x"), v_string("x")]))
        b = entry("f", *v_collection([v_string("x")]))
        assert a != b

    def test_empty_collection_distinct_from_null(self):
        assert entry("f", *v_collection([])) != entry("f", *v_null())

    def test_byte_wise_sorting_is_not_lexicographic_by_length(self):
        """Sorting is over encoded bytes. Pin the exact order so both language
        implementations reproduce it: 'aa' sorts before 'b' byte-wise."""
        _tag, val = v_collection([v_string("b"), v_string("aa")])
        # encoded items: lp(b"s")+lp(b"aa") and lp(b"s")+lp(b"b"); byte compare decides
        items = sorted([lp(b"s") + lp(b"aa"), lp(b"s") + lp(b"b")])
        body = b"2:" + b"".join(items)
        assert val == body


class TestTuples:
    def test_destination_triple_encoding(self):
        tag, val = v_tuple([
            ("payee", *v_string("ibrahim")),
            ("namespace", *v_string("bank-ng")),
            ("account", *v_string("0123456789")),
        ])
        assert tag == b"t"
        assert val.startswith(b"3:")
        assert lp(b"payee") in val and lp(b"namespace") in val and lp(b"account") in val

    def test_nested_collection_of_tuples_deterministic(self):
        t1 = v_tuple([("payee", *v_string("a")), ("namespace", *v_string("n")), ("account", *v_string("1"))])
        t2 = v_tuple([("payee", *v_string("b")), ("namespace", *v_string("n")), ("account", *v_string("2"))])
        a = entry("destinations", *v_collection([t1, t2]))
        b = entry("destinations", *v_collection([t2, t1]))
        assert a == b, "set-like collections of structured entries sort deterministically"


class TestNoDelimiterSensitivity:
    def test_commas_and_pipes_in_values_are_inert(self):
        """The v0.5 defect class: delimiters inside values must be semantically
        inert because every boundary is a counted length."""
        a = entry("payees", *v_collection([v_string("x,y"), v_string("z")]))
        b = entry("payees", *v_collection([v_string("x"), v_string("y,z")]))
        assert a != b, "comma-shifted collections must encode distinctly"
        c = entry("f", *v_string("a|b"))
        d = entry("f", *v_string("a") ) + entry("g", *v_string("b"))
        assert c != d
