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
    "p", VECTORS["positive"], ids=[f"positive-{i}" for i in range(len(VECTORS["positive"]))]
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
