"""P1 artifact serialization conformance (EXPERIMENTAL).

Pins the shared vectors in spec/vectors/experimental-artifacts.json: positive
vectors must encode to the exact pinned bytes and round-trip; negative vectors
must reject. The TypeScript suite runs the identical file, so byte-identity
and identical rejection are verified cross-language against one source."""

import json
from pathlib import Path

import pytest

from mandata.experimental.artifacts import (
    MAX_ARTIFACT_BYTES,
    MAX_COLLECTION_ITEMS,
    ArtifactError,
    ArtifactSchema,
    decode_artifact,
    encode_artifact,
    parse_canonical_int,
)

VECTORS = json.loads(
    (Path(__file__).parent.parent / "spec" / "vectors" / "experimental-artifacts.json").read_text()
)


def schema(i):
    s = VECTORS["schemas"][i]
    return ArtifactSchema(s["artifact_type"], s["version"], tuple(tuple(f) for f in s["fields"]))


REGISTRY = {(s["artifact_type"], s["version"]): schema(i) for i, s in enumerate(VECTORS["schemas"])}


def untagged(spec):
    t = spec["t"]
    if t == "n":
        return None
    if t == "y":
        return bytes.fromhex(spec["v"])
    return spec["v"]


def values_of(p):
    return {k: untagged(v) for k, v in p["values"].items()}


@pytest.mark.parametrize(
    "p",
    VECTORS["positive"] + VECTORS["corpus"],
    ids=[f"positive-{i}" for i in range(len(VECTORS["positive"]))]
    + [f"corpus-{i}" for i in range(len(VECTORS["corpus"]))],
)
def test_positive_vector_exact_bytes(p):
    vals = values_of(p)
    encoded = encode_artifact(schema(p["schema"]), vals)
    assert encoded.hex() == p["canonical_hex"]
    _, back = decode_artifact(encoded, REGISTRY)
    assert back == vals


@pytest.mark.parametrize(
    "n", VECTORS["negative"], ids=[n["description"] for n in VECTORS["negative"]]
)
def test_negative_vector_rejects(n):
    with pytest.raises(ArtifactError):
        decode_artifact(bytes.fromhex(n["hex"]), REGISTRY)


def test_schema_validation_rejects_duplicate_fields():
    with pytest.raises(ValueError):
        ArtifactSchema("x", 1, (("a", "string"), ("a", "string")))


def test_schema_validation_rejects_unknown_kind():
    with pytest.raises(ValueError):
        ArtifactSchema("x", 1, (("a", "float"),))


def test_encode_requires_exact_field_set():
    s = schema(0)
    vals = values_of(VECTORS["positive"][0])
    del vals["key_version"]
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)
    vals = values_of(VECTORS["positive"][0])
    vals["extra"] = "nope"
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_encode_rejects_out_of_safe_range_int():
    s = schema(0)
    vals = values_of(VECTORS["positive"][0])
    vals["key_version"] = 2**53
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)
    vals["key_version"] = -(2**53)
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)
    vals["key_version"] = 2**53 - 1
    encode_artifact(s, vals)  # boundary value accepted


def test_determinism_repeated_encoding_identical():
    vals = values_of(VECTORS["positive"][0])
    assert encode_artifact(schema(0), vals) == encode_artifact(schema(0), vals)


def test_multibyte_utf8_roundtrip():
    s = schema(1)
    vals = {"identity": "agent-ünicode- agents", "revoked_at_ms": 1, "reason": "€"}
    data = encode_artifact(s, vals)
    _, back = decode_artifact(data, REGISTRY)
    assert back == vals


def test_encode_rejects_lone_surrogate():
    """Python rejects lone surrogates at encode time because str.encode raises;
    the property under test is rejection, not the exception type. JavaScript
    silently corrupts them into U+FFFD unless guarded, which is why the
    TypeScript vString carries scalar validation: two distinct runtime inputs
    must never share one canonical encoding."""
    s = schema(1)
    vals = {"identity": "lone\ud800surrogate", "revoked_at_ms": 1, "reason": None}
    with pytest.raises((UnicodeEncodeError, ArtifactError, ValueError)):
        encode_artifact(s, vals)
    vals["identity"] = "lone\udcfflow"
    with pytest.raises((UnicodeEncodeError, ArtifactError, ValueError)):
        encode_artifact(s, vals)


def test_encode_rejects_oversize_output():
    s = schema(1)
    vals = {"identity": "x" * (1024 * 1024), "revoked_at_ms": 1, "reason": None}
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_decode_rejects_oversize_input():
    with pytest.raises(ArtifactError):
        decode_artifact(b"9" * (1024 * 1024 + 1), REGISTRY)


def test_encode_rejects_oversized_collection():
    s = schema(0)
    vals = values_of(VECTORS["positive"][0])
    vals["roles"] = [f"role-{i}" for i in range(4097)]
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_encode_rejects_duplicate_collection_elements():
    s = schema(0)
    vals = values_of(VECTORS["positive"][0])
    vals["roles"] = ["a", "a"]
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_composed_decomposed_unicode_distinct_and_preserved():
    """No normalization anywhere in the contract: composed and decomposed
    forms are distinct artifacts with distinct bytes, each preserved exactly."""
    s = schema(1)
    composed = {"identity": "caf\u00e9", "revoked_at_ms": 1, "reason": None}
    decomposed = {"identity": "cafe\u0301", "revoked_at_ms": 1, "reason": None}
    cb = encode_artifact(s, composed)
    db = encode_artifact(s, decomposed)
    assert cb != db
    _, back_c = decode_artifact(cb, REGISTRY)
    _, back_d = decode_artifact(db, REGISTRY)
    assert back_c["identity"] == "caf\u00e9"
    assert back_d["identity"] == "cafe\u0301"


def test_mutation_invariant_seeded():
    """Property test, deterministic: for seeded mutations of valid artifacts,
    decode either rejects or the accepted bytes are canonical (re-encoding
    them reproduces them exactly). A decoder that silently repairs a
    non-canonical input fails this test, because the repair would not
    reproduce the input bytes."""
    import random

    rng = random.Random(777)
    for p in VECTORS["positive"] + VECTORS["corpus"][:20]:
        data = bytes.fromhex(p["canonical_hex"])
        rejected = 0
        for _ in range(8):
            blob = bytearray(data)
            pos = rng.randrange(len(blob))
            blob[pos] = rng.randrange(256)
            try:
                schema_out, vals = decode_artifact(bytes(blob), REGISTRY)
                assert encode_artifact(schema_out, vals) == bytes(blob), (
                    "accepted mutation is not its own canonical re-encoding: "
                    "the decoder silently repaired something"
                )
            except ArtifactError:
                rejected += 1
        assert rejected > 0


def test_roundtrip_both_directions_on_corpus():
    """decode(encode(x)) = x for every corpus value, and encode(decode(b)) = b
    for every pinned canonical byte string: the two directions together are
    the canonical-uniqueness property."""
    for p in VECTORS["positive"] + VECTORS["corpus"]:
        vals = values_of(p)
        encoded = encode_artifact(schema(p["schema"]), vals)
        schema_out, back = decode_artifact(encoded, REGISTRY)
        assert back == vals
        assert encode_artifact(schema_out, back) == encoded


# --- mandatory regression battery: resource bounds, counts, integer conversion ----


def test_collection_exactly_at_maximum_accepted():
    s = ArtifactSchema("capped", 1, (("roles", "strings"),))
    vals = {"roles": [f"r{i:04d}" for i in range(MAX_COLLECTION_ITEMS)]}
    _, back = decode_artifact(encode_artifact(s, vals), {("capped", 1): s})
    assert back == vals


def test_collection_one_beyond_maximum_rejected():
    s = ArtifactSchema("capped", 1, (("roles", "strings"),))
    vals = {"roles": [f"r{i:04d}" for i in range(MAX_COLLECTION_ITEMS + 1)]}
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_oversized_individual_string_field_rejected_before_encoding():
    s = ArtifactSchema("bigstr", 1, (("note", "string"),))
    with pytest.raises(ArtifactError):
        encode_artifact(s, {"note": "x" * (MAX_ARTIFACT_BYTES + 1)})


def test_oversized_individual_bytes_field_rejected_before_encoding():
    s = ArtifactSchema("bigbin", 1, (("blob", "bytes"),))
    with pytest.raises(ArtifactError):
        encode_artifact(s, {"blob": b"\x00" * (MAX_ARTIFACT_BYTES + 1)})


def test_individually_valid_fields_combined_oversize_rejected_incrementally():
    s = ArtifactSchema("combo", 1, (("a", "string"), ("b", "string"), ("c", "string")))
    third = MAX_ARTIFACT_BYTES // 3
    vals = {"a": "x" * third, "b": "y" * third, "c": "z" * third}
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_artifact_integer_of_five_thousand_digits_rejected_unconverted():
    s = ArtifactSchema("bigint", 1, (("n", "int"),))
    huge = b"9" * 5000
    env = _frame_artifact("bigint", 1, [("n", b"i", huge)])
    with pytest.raises(ArtifactError):
        decode_artifact(env, {("bigint", 1): s})


def test_integer_conversion_independent_of_interpreter_limit():
    import sys

    if not hasattr(sys, "set_int_max_str_digits"):
        pytest.skip("interpreter without configurable int conversion limit")
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        # a 700-digit integer exceeds the reduced conversion limit: direct
        # conversion would raise a plain ValueError, but the artifact
        # primitive rejects at 16 digits before conversion is ever reached,
        # so behavior is identical under any configured limit
        with pytest.raises(ArtifactError):
            parse_canonical_int("9" * 700)
        # and a valid in-range integer parses fine under the reduced limit
        assert parse_canonical_int("42") == 42
        with pytest.raises(ArtifactError):
            parse_canonical_int(str(2**53))
        with pytest.raises(ValueError):
            int("9" * 700)  # confirms the interpreter limit is genuinely active
    finally:
        sys.set_int_max_str_digits(old)


def test_unsafe_schema_version_rejected():
    with pytest.raises(ValueError):
        ArtifactSchema("vertest", 2**53, (("n", "int"),))
    with pytest.raises(ValueError):
        ArtifactSchema("vertest", 2**53 + 1000000, (("n", "int"),))
    s = ArtifactSchema("vertest", 2**53 - 1, (("n", "int"),))
    assert s.version == 2**53 - 1


def test_collection_supplied_as_string_rejected():
    s = ArtifactSchema("colltest", 1, (("roles", "strings"),))
    with pytest.raises(TypeError):
        encode_artifact(s, {"roles": "ab"})


def test_collection_supplied_as_mapping_rejected():
    s = ArtifactSchema("colltest", 1, (("roles", "strings"),))
    with pytest.raises(TypeError):
        encode_artifact(s, {"roles": {"a": 1, "b": 2}})


def test_collection_supplied_as_bytes_rejected():
    s = ArtifactSchema("colltest", 1, (("roles", "strings"),))
    with pytest.raises(TypeError):
        encode_artifact(s, {"roles": b"ab"})


def _frame_artifact(type_name, version, fields):
    from mandata.canon import entry

    body_parts = []
    for fname, tag, val in fields:
        body_parts.append(
            bytes(str(len(fname)), "ascii")
            + b":"
            + fname.encode()
            + bytes(str(len(tag)), "ascii")
            + b":"
            + tag
            + bytes(str(len(val)), "ascii")
            + b":"
            + val
        )
    tup = bytes(str(len(fields)), "ascii") + b":" + b"".join(body_parts)
    return b"".join(
        [
            entry("format", b"s", b"MMF-EXP-ARTIFACT-v1"),
            entry("artifact_type", b"s", type_name.encode()),
            entry("artifact_version", b"i", str(version).encode()),
            entry("body", b"t", tup),
        ]
    )


def test_collection_declaring_one_item_carrying_more_rejected():
    s = ArtifactSchema("collx", 1, (("roles", "strings"),))
    item = b"1:s4:role"
    coll = b"1:" + item + item  # declares 1, carries 2
    env = _frame_artifact("collx", 1, [("roles", b"l", coll)])
    with pytest.raises(ArtifactError):
        decode_artifact(env, {("collx", 1): s})


def test_body_declaring_field_count_inconsistent_with_schema_rejected():
    s = ArtifactSchema("twofield", 1, (("a", "string"), ("b", "string")))
    env = _frame_artifact("twofield", 1, [("a", b"s", b"x")])  # count 1 vs schema 2
    with pytest.raises(ArtifactError):
        decode_artifact(env, {("twofield", 1): s})


def test_artifact_exactly_at_maximum_size_accepted():
    s = ArtifactSchema("maxsz", 1, (("pad", "bytes"),))

    def try_size(n):
        try:
            return len(encode_artifact(s, {"pad": b"\x00" * n}))
        except ArtifactError:
            return None

    # binary search the largest pad size whose encoding is exactly within budget
    lo, hi = 0, MAX_ARTIFACT_BYTES
    while lo < hi:
        mid = (lo + hi + 1) // 2
        result = try_size(mid)
        if result is not None and result <= MAX_ARTIFACT_BYTES:
            lo = mid
        else:
            hi = mid - 1
    vals = {"pad": b"\x00" * lo}
    enc = encode_artifact(s, vals)
    assert len(enc) == MAX_ARTIFACT_BYTES, f"exact-boundary artifact exists (got {len(enc)})"
    _, back = decode_artifact(enc, {("maxsz", 1): s})
    assert back == vals
    # one byte beyond the maximum rejects at decode
    with pytest.raises(ArtifactError):
        decode_artifact(enc + b"\x00", {("maxsz", 1): s})
    # and a pad one byte larger fails at encode
    result = try_size(lo + 1)
    assert result is None or result > MAX_ARTIFACT_BYTES


def test_unicode_bom_preserved_byte_exactly():
    s = ArtifactSchema("bomt", 1, (("note", "string"),))
    vals = {"note": "\ufeffleading-bom"}
    enc = encode_artifact(s, vals)
    assert enc.find(b"\xef\xbb\xbf") != -1
    _, back = decode_artifact(enc, {("bomt", 1): s})
    assert back == vals
    assert back["note"].startswith("\ufeff")


# --- final acceptance battery ---------------------------------------------------


def test_oversized_individual_collection_member_rejected_early():
    s = ArtifactSchema("memberbig", 1, (("roles", "strings"),))
    with pytest.raises(ArtifactError):
        encode_artifact(s, {"roles": ["x" * MAX_ARTIFACT_BYTES]})


def test_collection_aggregate_budget_crossing_rejected():
    # 4096 distinct members of 1024 characters: within the count limit but
    # several times the artifact size budget in aggregate
    s = ArtifactSchema("aggtest", 1, (("roles", "strings"),))
    members = [f"m{i:04d}".ljust(1024, "x") for i in range(MAX_COLLECTION_ITEMS)]
    assert len(set(members)) == len(members)
    with pytest.raises(ArtifactError):
        encode_artifact(s, {"roles": members})


def test_collection_processing_stops_at_budget_before_invalid_member():
    # ordering proof without instrumentation: a late member that would raise
    # TypeError sits behind early members whose aggregate cost crosses the
    # budget. ArtifactError (budget) rather than TypeError (type) can only
    # surface if processing stopped at the crossing member.
    s = ArtifactSchema("ordtest", 1, (("roles", "strings"),))
    vals = {
        "roles": [
            "f" * (MAX_ARTIFACT_BYTES // 2),
            "g" * (MAX_ARTIFACT_BYTES // 2),
            42,  # invalid member behind the budget crossing: never reached
        ]
    }
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_special_property_field_names_roundtrip_identically():
    s = ArtifactSchema(
        "special-names",
        1,
        (("__proto__", "string"), ("constructor", "string"), ("toString", "string")),
    )
    vals = {"__proto__": "p", "constructor": "c", "toString": "t"}
    enc = encode_artifact(s, vals)
    _, back = decode_artifact(enc, {("special-names", 1): s})
    assert back == vals
    assert back["__proto__"] == "p"
    assert back["constructor"] == "c"
    assert back["toString"] == "t"


def test_non_ascii_integer_bytes_rejected_directly():
    s = ArtifactSchema("asciitest", 1, (("n", "int"),))
    # 0xb1 masks to "1" under Node's ascii decoding: must reject, never become 1
    env = _frame_artifact("asciitest", 1, [("n", b"i", b"\xb1")])
    with pytest.raises(ArtifactError):
        decode_artifact(env, {("asciitest", 1): s})


def test_non_ascii_version_bytes_rejected_directly():
    s = ArtifactSchema("vertest2", 1, (("n", "int"),))
    env = _frame_artifact("vertest2", 1, [("n", b"i", b"1")])
    # splice high-bit bytes into the version position
    env_bad = env.replace(b"artifact_version1:i1:1", b"artifact_version1:i1:\xb1")
    assert env_bad != env
    with pytest.raises(ArtifactError):
        decode_artifact(env_bad, {("vertest2", 1): s})


def test_unhashable_trailing_member_never_processed():
    # the exact reproduction case from review: an unhashable trailing member
    # behind a budget crossing must never be reached, so ArtifactError
    # (budget) surfaces, never TypeError from premature set construction
    s = ArtifactSchema("unhashtest", 1, (("roles", "strings"),))
    vals = {
        "roles": [
            "f" * (MAX_ARTIFACT_BYTES // 2),
            "g" * (MAX_ARTIFACT_BYTES // 2),
            [],  # unhashable: any preliminary set traversal crashes here
        ]
    }
    with pytest.raises(ArtifactError):
        encode_artifact(s, vals)


def test_unhashable_member_in_budgeted_region_is_type_error():
    # when the budget does NOT stop processing first, a non-string member
    # rejects with TypeError through ordinary type validation
    s = ArtifactSchema("unhash2", 1, (("roles", "strings"),))
    with pytest.raises(TypeError):
        encode_artifact(s, {"roles": ["fine", []]})


def test_duplicate_detection_inside_memberwise_loop():
    s = ArtifactSchema("duptest", 1, (("roles", "strings"),))
    with pytest.raises(ArtifactError, match="duplicate"):
        encode_artifact(s, {"roles": ["a", "b", "a"]})


def test_schema_immutable_against_original_container_mutation():
    fields = [["identity", "string"]]
    s = ArtifactSchema("example", 1, fields)
    fields[0][1] = "int"  # mutating the original container must not reach the schema
    assert s.fields[0][1] == "string"
    fields.append(["extra", "string"])
    assert len(s.fields) == 1
    # and the normalized tuples are themselves immutable
    with pytest.raises(TypeError):
        s.fields[0][1] = "int"
    with pytest.raises(AttributeError):
        s.fields = ()


def test_schema_rejects_invalid_field_names():
    with pytest.raises(ValueError):
        ArtifactSchema("nametest", 1, (("", "string"),))
    with pytest.raises(ValueError):
        ArtifactSchema("nametest", 1, (("lone\ud800surrogate", "string"),))
    with pytest.raises(ValueError):
        ArtifactSchema("nametest", 1, ((42, "string"),))
    # valid unicode names including astral characters are admissible
    ok = ArtifactSchema("nametest", 1, (("valid-\U0001d518", "string"),))
    assert ok.fields[0][0] == "valid-\U0001d518"
