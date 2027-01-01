"""P1 artifact serialization conformance (EXPERIMENTAL).

Pins the shared vectors in spec/vectors/experimental-artifacts.json: positive
vectors must encode to the exact pinned bytes and round-trip; negative vectors
must reject. The TypeScript suite runs the identical file, so byte-identity
and identical rejection are verified cross-language against one source."""

import json
from pathlib import Path

import pytest

from mandata.experimental.artifacts import (
    ArtifactError,
    ArtifactSchema,
    decode_artifact,
    encode_artifact,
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
