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

Field names are arbitrary valid strings, and no name behaves differently
from any other in either implementation. Python dicts store every key
without incident; the TypeScript decoder installs decoded fields as own
data properties via defineProperty, because ordinary assignment to
"__proto__" would invoke the inherited setter instead. Encoding reads own
properties only, so the contract holds across languages: names like
"__proto__", "constructor" and "toString" round-trip identically.

Binary ownership at the decode boundary: Python bytes are immutable, so no
sharing question arises. The TypeScript decoder returns independently owned
copies, because Buffer.subarray shares storage with the input. Ownership
isolation is not immutability: consumers of decoded key, signature or
commitment material receive storage belonging to the decoded artifact
alone, and later verification primitives must operate on that captured
representation consistently.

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

# Allocation semantics, stated exactly: leaf values are encoded exactly
# once, and trivially computable oversize cases (raw length beyond the
# maximum) reject before that single encoding. The incremental budget in
# encode_artifact then stops further field encodings the moment the running
# cost crosses the bound, so total allocation is bounded by the input the
# caller already holds plus one leaf encoding. Canonical encoding is
# length-explicit with no compression anywhere, so amplification beyond
# that is structurally impossible.
#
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
    "bool?",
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
        if (
            isinstance(self.version, bool)
            or not isinstance(self.version, int)
            or self.version < 1
            or self.version > MAX_SAFE_INT
        ):
            raise ValueError(
                "artifact schema version must be a positive integer within the "
                "cross-language safe range"
            )
        # Normalize to independently owned immutable tuples at construction:
        # frozen dataclass freezing is shallow, so a caller retaining and
        # mutating the original lists would otherwise mutate the schema
        # after construction. A mutable schema is a moving verification
        # target, and the TypeScript mirror deep-freezes for the same reason.
        normalized = tuple(tuple(pair) for pair in self.fields)
        object.__setattr__(self, "fields", normalized)
        names = []
        for name, kind in normalized:
            if not isinstance(name, str) or not name:
                raise ValueError("artifact schema field names must be non-empty strings")
            try:
                name.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"artifact schema field name {name!r} is not valid Unicode: "
                    "field names enter canonical bytes, so lone surrogates are "
                    "inadmissible at construction"
                ) from exc
            names.append(name)
            if kind not in KINDS:
                raise ValueError(f"unknown artifact field kind {kind!r} for {name!r}")
        if len(set(names)) != len(names):
            raise ValueError("artifact schema field names must be unique")


def _lp_cost(n: int) -> int:
    """Byte cost of a length-prefixed payload of n bytes, computed
    arithmetically: payload + decimal digit count + the colon. Measurement
    never allocates the prefix it measures."""
    return n + len(str(n)) + 1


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
    envelope_cost = sum(
        len(e)
        for e in (
            entry("format", *v_string(ARTIFACT_FORMAT)),
            entry("artifact_type", *v_string(schema.artifact_type)),
            entry("artifact_version", *v_int(schema.version)),
        )
    )
    # Incremental budget, exact and arithmetic: every cost below is computed
    # from lengths alone, never by allocating a length prefix to measure it.
    # The complete framing is accounted: the three leading envelope entries,
    # the body entry's own lp framing, the tuple count prefix, and the tuple
    # length prefix whose digit width is recomputed exactly at each step.
    # The total is a strict lower bound of the final encoding size at every
    # point, so early rejection never refuses a valid artifact, and the
    # final byte check remains authoritative as defence in depth.
    count_prefix = len(str(len(schema.fields))) + 1
    body_entry_fixed = _lp_cost(4) + _lp_cost(1)  # lp("body") + lp("t")

    def total_cost(fields_cost: int) -> int:
        tuple_len = count_prefix + fields_cost
        return envelope_cost + body_entry_fixed + _lp_cost(tuple_len)

    body_parts: list[tuple[str, bytes, bytes]] = []
    fields_cost = 0
    for name, kind in schema.fields:
        remaining = MAX_ARTIFACT_BYTES - total_cost(fields_cost)
        pair = _encode_value_pair(kind, values[name], remaining, name)
        field_cost = _lp_cost(len(name.encode())) + _lp_cost(len(pair[0])) + _lp_cost(len(pair[1]))
        if total_cost(fields_cost + field_cost) > MAX_ARTIFACT_BYTES:
            raise ArtifactError(
                f"encoded cost exceeds the maximum artifact size at field {name!r}: "
                "the budget is enforced incrementally as each field completes, "
                "before subsequent fields are encoded"
            )
        fields_cost += field_cost
        body_parts.append((name, pair[0], pair[1]))
    body = v_tuple(body_parts)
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


def _encode_value_pair(kind: str, value, budget: int, name: str) -> tuple[bytes, bytes]:
    """The (tag, value) pair for a field value, factored so the body tuple
    encoding and the standalone entry encoding can never diverge. budget is
    the remaining artifact-size allowance in bytes: collection members are
    encoded one at a time against it and processing stops at the member
    whose cumulative cost crosses it, never after the whole collection."""
    optional = kind.endswith("?")
    base = kind[:-1] if optional else kind
    if value is None:
        if not optional:
            raise ArtifactError(f"non-optional field of kind {kind!r} may not be null")
        return v_null()
    if base == "string":
        if not isinstance(value, str):
            raise TypeError(f"artifact string field expected str, got {type(value).__name__}")
        if len(value) > MAX_ARTIFACT_BYTES:
            raise ArtifactError(
                "string field exceeds the maximum artifact size even at one byte per "
                "character: rejected before encoding, so no allocation occurs"
            )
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
        if not isinstance(value, bytes):
            raise TypeError(f"artifact bytes field expected bytes, got {type(value).__name__}")
        if len(value) > MAX_ARTIFACT_BYTES:
            raise ArtifactError(
                "bytes field exceeds the maximum artifact size: rejected before encoding"
            )
        return v_bytes(value)
    if base == "strings":
        if not isinstance(value, (list, tuple)):
            raise TypeError(
                "collection fields accept exactly list or tuple containers: strings, "
                "mappings, binary containers, sets and other iterables are rejected "
                "before any iteration, because iterating them would silently "
                "reinterpret the structure the caller supplied"
            )
        if len(value) > MAX_COLLECTION_ITEMS:
            raise ArtifactError("collection exceeds the maximum item count")
        # Memberwise enforcement, all of it inside one loop: type validation,
        # budget accounting and duplicate detection advance together member
        # by member, so nothing beyond the stopping point is ever examined.
        # A preliminary len(set(value)) traversal would hash every member
        # first, crashing on unhashable trailing members that processing
        # should never have reached and spending work the budget is meant
        # to bound. Duplicates are meaningless in a set yet would encode to
        # distinct bytes, so canonical uniqueness requires rejecting them
        # rather than encoding or silently deduplicating.
        collection_cost = len(str(len(value))) + 1  # the count prefix
        encoded_items = []
        seen = set()
        for member in value:
            if not isinstance(member, str):
                raise TypeError(f"collection member expected str, got {type(member).__name__}")
            if len(member) > budget - collection_cost:
                raise ArtifactError(
                    f"collection member of field {name!r} exceeds the remaining artifact "
                    "size budget even at one byte per character: rejected before encoding"
                )
            member_pair = v_string(member)
            collection_cost += _lp_cost(len(member_pair[0])) + _lp_cost(len(member_pair[1]))
            if collection_cost > budget:
                raise ArtifactError(
                    f"collection of field {name!r} exceeds the remaining artifact size "
                    "budget: stopped at the crossing member, before encoding the rest"
                )
            if member in seen:
                raise ArtifactError(f"duplicate element in set collection field {name!r}")
            seen.add(member)
            encoded_items.append(member_pair)
        return v_collection(encoded_items)
    raise ArtifactError(f"unknown artifact field kind {kind!r}")


# --- bounded canonical integers ---------------------------------------------------
#
# One primitive for every integer the artifact layer parses or validates:
# grammar first, digit count before conversion, magnitude last. The ordering
# is the correction the monetary work established: Python's configurable
# integer conversion limit raises a plain ValueError for very long digit
# strings, so conversion must be unreachable for inputs that could trigger
# it, and rejection behavior must not depend on interpreter configuration.
# 2**53 - 1 is 16 digits, so any digit string beyond 16 digits is outside
# the safe range no matter its value and rejects unconverted.

MAX_INT_DIGITS = 16  # len(str(2**53 - 1))


def parse_canonical_int(text: str, *, positive: bool = False) -> int:
    """Parse a canonical decimal integer with strict grammar, magnitude
    bounded before conversion. Rejects leading zeros, negative zero,
    non-digit content, excessive digit counts and magnitudes outside the
    exact-integer range of IEEE-754 doubles; with positive=True additionally
    requires value >= 1 (schema versions). Conversion is reached only for
    digit strings of at most 16 characters, far below any interpreter
    conversion limit, so behavior is independent of sys.set_int_max_str_digits."""
    if not isinstance(text, str) or not text:
        raise ArtifactError("integer is empty or not text")
    body = text[1:] if text[0] == "-" else text
    if not body or not body.isdigit() or not body.isascii():
        raise ArtifactError("integer malformed: not decimal digits")
    if len(body) > 1 and body[0] == "0":
        raise ArtifactError("integer has leading zeros: non-canonical")
    if text == "-0":
        raise ArtifactError("integer is negative zero: non-canonical")
    if len(body) > MAX_INT_DIGITS:
        raise ArtifactError("integer digit count exceeds the safe-range maximum")
    parsed = int(text)
    if abs(parsed) > MAX_SAFE_INT:
        raise ArtifactError("integer outside the cross-language safe range")
    if positive and parsed < 1:
        raise ArtifactError("integer must be positive")
    return parsed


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
    # Digit-count rejection precedes content iteration and conversion, in
    # both implementations alike: validation before the consumption it guards.
    if not digits:
        raise ArtifactError("length prefix is not decimal digits")
    if len(digits) > _MAX_LENGTH_DIGITS:
        raise ArtifactError("length prefix digit count exceeds the maximum encodable length")
    if not all(48 <= c <= 57 for c in digits):
        raise ArtifactError("length prefix is not decimal digits")
    if len(digits) > 1 and digits[0] == 48:
        raise ArtifactError("length prefix has a leading zero: non-canonical")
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


def _parse_items(data: bytes, count: int) -> list[tuple[bytes, bytes]]:
    """Parse exactly count lp(tag) lp(value) items of a collection body and
    require the input to end there. The declared count is the parsing bound:
    a body declaring one item but carrying thousands never has the extras
    read, because parsing stops at the declared structure and the bytes that
    follow are rejected as trailing rather than consumed."""
    items = []
    pos = 0
    for _ in range(count):
        tag, pos = _parse_lp(data, pos)
        value, pos = _parse_lp(data, pos)
        items.append((tag, value))
    if pos != len(data):
        raise ArtifactError("trailing bytes after the declared collection items")
    return items


def _parse_tuple_body(data: bytes, count: int) -> list[tuple[str, bytes, bytes]]:
    """Parse exactly count entries of a tuple body and require the input to
    end there, so unexpected trailing bytes reject immediately after the
    expected structure completes."""
    fields = []
    pos = 0
    for _ in range(count):
        field, pos = _parse_entry(data, pos)
        fields.append(field)
    if pos != len(data):
        raise ArtifactError("trailing bytes after the declared tuple entries")
    return fields


def _parse_counted(data: bytes) -> tuple[bytes, int]:
    """Split a container value into its count digits and body. The count
    must be minimal decimal, and the declared count is validated by the
    caller against the actual item count."""
    end = data.find(b":")
    if end == -1:
        raise ArtifactError("container missing count colon")
    digits = data[:end]
    if not digits:
        raise ArtifactError("container count is not decimal digits")
    if len(digits) > _MAX_LENGTH_DIGITS:
        raise ArtifactError("container count digit count exceeds the maximum encodable length")
    if not all(48 <= c <= 57 for c in digits):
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
        version_text = ver_val.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ArtifactError("envelope type or version undecodable") from exc
    try:
        version = parse_canonical_int(version_text, positive=True)
    except ArtifactError as exc:
        raise ArtifactError(f"envelope version: {exc}") from exc
    schema = registry.get((artifact_type, version))
    if schema is None:
        raise ArtifactError(f"unsupported artifact type/version: {artifact_type!r} v{version}")
    body_tag, body_val = envelope[3][1], envelope[3][2]
    if body_tag != b"t":
        raise ArtifactError("artifact body is not a tuple")
    body_bytes, count = _parse_counted(body_val)
    schema_fields = list(schema.fields)
    if count != len(schema_fields):
        raise ArtifactError("tuple count does not match the schema field count")
    fields = _parse_tuple_body(body_bytes, count)
    values = {}
    for (name, kind), (fname, ftag, fval) in zip(schema_fields, fields):
        if fname != name:
            raise ArtifactError(f"body field {fname!r} out of schema order, expected {name!r}")
        values[name] = _decode_value(kind, fname, ftag, fval)
    if encode_artifact(schema, values) != data:
        raise ArtifactError("artifact bytes are not the canonical encoding of their content")
    return schema, values


# Python's utf-8 codec never strips a leading U+FEFF (that is utf-8-sig's
# behavior, which this layer does not use). The TypeScript side must
# explicitly pass ignoreBOM to match, because the WHATWG default strips it:
# the divergence was caught by the BOM conformance test and is documented
# there. Every byte is content; canonicalization has no byte-order signatures.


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
        try:
            return parse_canonical_int(text)
        except ArtifactError as exc:
            raise ArtifactError(f"field {name!r}: {exc}") from exc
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
        items = _parse_items(body_bytes, count)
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
