"""P1: versioned canonical artifact serialization (EXPERIMENTAL).

The shared primitive every experimental artifact is built on: instructions,
provenance declarations, approval artifacts, presentation proofs,
attestations and registration records all need canonical byte representation
with the v0.6 discipline, extended for artifact versioning and binary field
values. This module is an extension of the production canonical machinery,
never a parallel construction: every encoding below is composed from the
primitives of ``mandata.canon``.

The envelope. An artifact encodes as canonical entries in fixed order:

    format            string constant ARTIFACT_FORMAT
    artifact_type     string, e.g. "registration-record"
    artifact_version  integer schema version of the type
    body              tuple of the schema's fields in schema-fixed order

Fail-closed decoding. Decoding is adversarial-input machinery and strict in
every dimension: length prefixes must be minimal decimal, structure must be
complete with nothing trailing, field order and types must match the schema
exactly, set-like collections must be in canonical sorted order, and unknown
artifact types or versions reject outright. Unsupported profiles fail closed
rather than being interpreted leniently, because a lenient parser of
security artifacts is a confusion attack waiting for a victim.

Collection semantics, stated exactly. The "strings" kind is a set: element
order is not semantic content, so encoding sorts canonically over the
encoded byte form of each element (length-prefixed tagged bytes, NOT
codepoint order: the two orderings differ whenever element lengths differ,
and both implementations sort the encoded form identically). Decoding
returns elements in that canonical order. Duplicates are meaningless in a
set but would encode to distinct bytes, so both directions reject them:
canonical uniqueness is the rule that a valid artifact has exactly one
canonical byte representation, and silent deduplication would violate it as
surely as preserving them would.
"""

from __future__ import annotations

import dataclasses

from ..canon import (
    MAX_SAFE_MS,
    entry,
    lp,
    v_bool,
    v_bytes,
    v_collection,
    v_int,
    v_null,
    v_string,
    v_tuple,
)

ARTIFACT_FORMAT = "MMF-EXP-ARTIFACT-v1"

# Exact-integer range of IEEE-754 doubles, the same bound the canonical
# timestamp machinery uses: artifact integers are confined to it so Python's
# unbounded ints and TypeScript's doubles make identical decisions.
MAX_SAFE_INT = MAX_SAFE_MS

# Resource bounds, enforced identically in both implementations before any
# allocation, iteration or conversion: decoders face adversarial input, and
# the findings from the monetary conversion work apply here exactly. Length
# validation precedes everything. Artifacts are small security objects; the
# bounds are generous for every legitimate use and unreachable in any of
# them.
MAX_ARTIFACT_BYTES = 1_048_576  # 1 MiB; canonical mandates are hundreds of bytes
MAX_COLLECTION_ITEMS = 4096  # roles, scopes and identity lists are single digits in practice
_MAX_LENGTH_DIGITS = len(str(MAX_ARTIFACT_BYTES))  # longer digit strings reject unconverted

# Nesting depth needs no numeric limit because the schema kinds admit none:
# the single container kind is a flat collection of scalar strings, so
# structure is fixed-depth by construction (envelope, body tuple, field,
# collection item) and recursion cannot arise. That is the stronger form of
# bound: not a depth counter but a grammar in which deep input is inexpressible.

# Encoding kinds schema fields may declare. Optional kinds encode explicit
# null when absent: nothing is ever represented by omission, per the v0.6
# rule that null, empty, zero and false are four distinct encodings.
KINDS = (
    "string",
    "string?",
    "int",
    "int?",
    "bool",
    "bytes",
    "bytes?",
    "strings",
)


class ArtifactError(ValueError):
    """Any malformed, non-canonical, unknown or schema-violating artifact."""


@dataclasses.dataclass(frozen=True)
class ArtifactSchema:
    """One versioned artifact schema: the type name, integer version and the
    ordered (name, kind) field list. Field order is the canonical order,
    fixed by the schema and never derived at runtime."""

    artifact_type: str
    version: int
    fields: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if not self.artifact_type or not isinstance(self.artifact_type, str):
            raise ValueError("artifact schema requires a non-empty type name")
        if not all(c.isascii() and (c.isalnum() or c in "-_") for c in self.artifact_type):
            raise ValueError(
                "artifact type names are a closed vocabulary: ASCII alphanumerics, "
                "hyphen and underscore only, so registry keys cannot be ambiguous and "
                "type names carry no control characters into canonical bytes"
            )
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ValueError("artifact schema version must be a positive integer")
        names = [n for n, _ in self.fields]
        if len(set(names)) != len(names):
            raise ValueError("artifact schema field names must be unique")
        for name, kind in self.fields:
            if kind not in KINDS:
                raise ValueError(f"unknown artifact field kind {kind!r} for {name!r}")


def encode_artifact(schema: ArtifactSchema, values: dict) -> bytes:
    """Canonical bytes of one artifact under its schema. Every schema field
    must be present in the values (None explicitly for optional fields) and
    no other key may be: completeness is what makes equality of encodings
    mean equality of artifacts."""
    if not isinstance(schema, ArtifactSchema):
        raise TypeError("encode_artifact requires an ArtifactSchema")
    expected = {n for n, _ in schema.fields}
    if set(values) != expected:
        raise ArtifactError(
            f"artifact {schema.artifact_type!r} fields must be exactly {sorted(expected)}"
        )
    body = v_tuple(
        [(name, *_encode_value_pair(kind, values[name])) for name, kind in schema.fields]
    )
    out = b"".join(
        [
            entry("format", *v_string(ARTIFACT_FORMAT)),
            entry("artifact_type", *v_string(schema.artifact_type)),
            entry("artifact_version", *v_int(schema.version)),
            entry("body", *body),
        ]
    )
    if len(out) > MAX_ARTIFACT_BYTES:
        raise ArtifactError(
            "encoded artifact exceeds the maximum artifact size: the size bound is "
            "enforced at encode as well as decode so the two directions cannot disagree"
        )
    return out


def _encode_value_pair(kind: str, value) -> tuple[bytes, bytes]:
    """The (tag, value) pair for a field value, factored so the body tuple
    encoding and the standalone entry encoding can never diverge."""
    optional = kind.endswith("?")
    base = kind[:-1] if optional else kind
    if value is None:
        if not optional:
            raise ArtifactError(f"non-optional field of kind {kind!r} may not be null")
        return v_null()
    if base == "string":
        return v_string(value)
    if base == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"artifact int field expected int, got {type(value).__name__}")
        if abs(value) > MAX_SAFE_INT:
            raise ArtifactError(
                "artifact integer outside the exact-integer range of IEEE-754 doubles: "
                "cross-language parity requires identical accept/reject decisions, so "
                "artifact integers are bounded to the safe range in both implementations"
            )
        return v_int(value)
    if base == "bool":
        return v_bool(value)
    if base == "bytes":
        return v_bytes(value)
    if base == "strings":
        if len(value) > MAX_COLLECTION_ITEMS:
            raise ArtifactError("collection exceeds the maximum item count")
        if len(set(value)) != len(value):
            raise ArtifactError(
                "duplicate elements in a set collection: duplicates are meaningless "
                "in a set yet would encode to distinct bytes, so canonical uniqueness "
                "requires rejecting them rather than encoding or silently deduplicating"
            )
        return v_collection([v_string(v) for v in value])
    raise ArtifactError(f"unknown artifact field kind {kind!r}")


# --- strict parsing -------------------------------------------------------------


def _parse_lp(data: bytes, pos: int) -> tuple[bytes, int]:
    """Parse one length-prefixed value at pos. Strict: the decimal length
    must be minimal (no leading zeros beyond the zero length itself), the
    colon must follow the digits immediately, and exactly the declared
    number of bytes must be present."""
    if pos >= len(data):
        raise ArtifactError("truncated length prefix")
    end = data.find(b":", pos)
    if end == -1:
        raise ArtifactError("length prefix missing colon")
    digits = data[pos:end]
    if not digits or not all(48 <= c <= 57 for c in digits):
        raise ArtifactError("length prefix is not decimal digits")
    if len(digits) > 1 and digits[0] == 48:
        raise ArtifactError("length prefix has a leading zero: non-canonical")
    if len(digits) > _MAX_LENGTH_DIGITS:
        raise ArtifactError("length prefix digit count exceeds the maximum encodable length")
    length = int(digits)
    start = end + 1
    if start + length > len(data):
        raise ArtifactError("declared length exceeds remaining bytes")
    return data[start : start + length], start + length


def _parse_entry(data: bytes, pos: int) -> tuple[tuple[str, bytes, bytes], int]:
    """Parse one canonical entry into (name, tag, value)."""
    name_b, pos = _parse_lp(data, pos)
    try:
        name = name_b.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ArtifactError("entry name is not valid UTF-8") from exc
    tag, pos = _parse_lp(data, pos)
    value, pos = _parse_lp(data, pos)
    return (name, tag, value), pos


def _parse_items(data: bytes) -> list[tuple[bytes, bytes]]:
    """Parse the concatenated lp(tag) lp(value) items of a collection body."""
    items = []
    pos = 0
    while pos < len(data):
        tag, pos = _parse_lp(data, pos)
        value, pos = _parse_lp(data, pos)
        items.append((tag, value))
    return items


def _parse_tuple_body(data: bytes) -> list[tuple[str, bytes, bytes]]:
    """Parse the concatenated entries of a tuple body."""
    fields = []
    pos = 0
    while pos < len(data):
        field, pos = _parse_entry(data, pos)
        fields.append(field)
    return fields


def _parse_counted(data: bytes) -> tuple[bytes, int]:
    """Split a container value into its count digits and body. The count
    must be minimal decimal, and the declared count is validated by the
    caller against the actual item count."""
    end = data.find(b":")
    if end == -1:
        raise ArtifactError("container missing count colon")
    digits = data[:end]
    if not digits or not all(48 <= c <= 57 for c in digits):
        raise ArtifactError("container count is not decimal digits")
    if len(digits) > 1 and digits[0] == 48:
        raise ArtifactError("container count has a leading zero: non-canonical")
    return data[end + 1 :], int(digits)


def decode_artifact(
    data: bytes, registry: dict[tuple[str, int], ArtifactSchema]
) -> tuple[ArtifactSchema, dict]:
    """Strictly decode canonical artifact bytes against a schema registry.

    registry maps (artifact_type, version) to schemas; unknown pairs fail
    closed. Returns the schema and the decoded field values. Every layer of
    strictness is load-bearing: structural canonicality, schema conformance
    and container ordering are each verified, because bytes that parse but
    are not canonical are an ambiguity the verifier and signer could
    disagree about."""
    if not isinstance(data, bytes):
        raise TypeError("decode_artifact requires bytes")
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ArtifactError("artifact exceeds the maximum artifact size")
    pos = 0
    envelope = []
    while pos < len(data) and len(envelope) < 4:
        ent, pos = _parse_entry(data, pos)
        envelope.append(ent)
    if pos != len(data):
        raise ArtifactError("trailing bytes after the fourth envelope entry")
    if len(envelope) != 4:
        raise ArtifactError("artifact envelope requires exactly four entries")
    names = [n for n, _, _ in envelope]
    if names != ["format", "artifact_type", "artifact_version", "body"]:
        raise ArtifactError(f"envelope entries out of order or misnamed: {names}")
    fmt_tag, fmt_val = envelope[0][1], envelope[0][2]
    if fmt_tag != b"s" or fmt_val != ARTIFACT_FORMAT.encode():
        raise ArtifactError("unsupported artifact format")
    type_tag, type_val = envelope[1][1], envelope[1][2]
    ver_tag, ver_val = envelope[2][1], envelope[2][2]
    if type_tag != b"s" or ver_tag != b"i":
        raise ArtifactError("envelope type or version entry has wrong tag")
    try:
        artifact_type = type_val.decode("utf-8")
        version = int(ver_val.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ArtifactError("envelope type or version undecodable") from exc
    schema = registry.get((artifact_type, version))
    if schema is None:
        raise ArtifactError(f"unsupported artifact type/version: {artifact_type!r} v{version}")
    body_tag, body_val = envelope[3][1], envelope[3][2]
    if body_tag != b"t":
        raise ArtifactError("artifact body is not a tuple")
    body_bytes, count = _parse_counted(body_val)
    fields = _parse_tuple_body(body_bytes)
    if len(fields) != count:
        raise ArtifactError("tuple count does not match its entry count")
    schema_fields = list(schema.fields)
    if len(fields) != len(schema_fields):
        raise ArtifactError("body field count does not match schema")
    values = {}
    for (name, kind), (fname, ftag, fval) in zip(schema_fields, fields):
        if fname != name:
            raise ArtifactError(f"body field {fname!r} out of schema order, expected {name!r}")
        values[name] = _decode_value(kind, fname, ftag, fval)
    if encode_artifact(schema, values) != data:
        raise ArtifactError("artifact bytes are not the canonical encoding of their content")
    return schema, values


def _decode_value(kind: str, name: str, tag: bytes, value: bytes):
    """Decode one field value against its schema kind, strictly. Optional
    kinds accept explicit null; nothing else may be null, and every
    container is validated for the canonical ordering its kind requires."""
    optional = kind.endswith("?")
    base = kind[:-1] if optional else kind
    if tag == b"n":
        if not optional or value != b"":
            raise ArtifactError(f"null encoding invalid for field {name!r}")
        return None
    if base == "string":
        if tag != b"s":
            raise ArtifactError(f"field {name!r} expected string tag")
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ArtifactError(f"field {name!r} string is not valid UTF-8") from exc
    if base == "int":
        if tag != b"i":
            raise ArtifactError(f"field {name!r} expected integer tag")
        try:
            text = value.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ArtifactError(f"field {name!r} integer is not ASCII") from exc
        if not text or (text[0] == "-" and len(text) == 1):
            raise ArtifactError(f"field {name!r} integer malformed")
        body_text = text[1:] if text[0] == "-" else text
        if not body_text.isdigit():
            raise ArtifactError(f"field {name!r} integer malformed")
        if len(body_text) > 1 and body_text[0] == "0":
            raise ArtifactError(f"field {name!r} integer has leading zeros: non-canonical")
        if text == "-0":
            raise ArtifactError(f"field {name!r} integer is negative zero: non-canonical")
        parsed = int(text)
        if abs(parsed) > MAX_SAFE_INT:
            raise ArtifactError(f"field {name!r} integer outside the cross-language safe range")
        return parsed
    if base == "bool":
        if tag != b"b" or value not in (b"0", b"1"):
            raise ArtifactError(f"field {name!r} boolean malformed")
        return value == b"1"
    if base == "bytes":
        if tag != b"y":
            raise ArtifactError(f"field {name!r} expected bytes tag")
        return value
    if base == "strings":
        if tag != b"l":
            raise ArtifactError(f"field {name!r} expected collection tag")
        body_bytes, count = _parse_counted(value)
        if count > MAX_COLLECTION_ITEMS:
            raise ArtifactError(f"field {name!r} collection exceeds the maximum item count")
        items = _parse_items(body_bytes)
        if len(items) != count:
            raise ArtifactError(f"field {name!r} collection count mismatch")
        out = []
        for itag, ival in items:
            if itag != b"s":
                raise ArtifactError(f"field {name!r} collection item is not a string")
            try:
                out.append(ival.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise ArtifactError(f"field {name!r} collection item not valid UTF-8") from exc
        encoded = [lp(b"s") + lp(v.encode("utf-8")) for v in out]
        if encoded != sorted(encoded):
            raise ArtifactError(f"field {name!r} collection is not in canonical sorted order")
        if len(set(out)) != len(out):
            raise ArtifactError(
                f"field {name!r} collection carries duplicates, which no valid encoding contains"
            )
        return out
    raise ArtifactError(f"unknown artifact field kind {kind!r}")
