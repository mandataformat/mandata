"""MMF v0.6 canonical encoding primitives (spec: drafts/mmf-v0.6-canonical-format.md).

Byte-native throughout: canonicalization security depends on byte lengths,
and byte lengths only exist honestly in bytes. Every entry carries its field
name, a type tag, and a length-prefixed value. Nothing is conditionally
omitted; null, empty, zero and false are four distinct encodings. There are
no floats anywhere in the canonical form: timestamps are integer Unix
milliseconds and money is integer minor units, so no cross-language float
formatting question can ever arise.

The TypeScript implementation mirrors this file function for function; the
conformance vectors pin the exact bytes.
"""

from __future__ import annotations

# --- primitives ---------------------------------------------------------------


def lp(data: bytes) -> bytes:
    """Length-prefix: decimal byte length in base 10, a colon, then raw bytes.
    Lengths count bytes, never characters, so multibyte UTF-8 is unambiguous."""
    return str(len(data)).encode("ascii") + b":" + data


def entry(name: str, tag: bytes, value: bytes) -> bytes:
    """One canonical entry: lp(field_name) lp(type_tag) lp(value)."""
    return lp(name.encode()) + lp(tag) + lp(value)


# --- typed value encoders: each returns the (tag, value_bytes) pair ------------


def v_string(s: str) -> tuple[bytes, bytes]:
    """Byte-exact UTF-8, no normalization. Byte-exactness is the only property
    Python and TypeScript can both guarantee; normalization is a validation
    concern above this layer."""
    if not isinstance(s, str):
        raise TypeError(f"canonical string expected str, got {type(s).__name__}")
    return b"s", s.encode()


def v_int(i: int) -> tuple[bytes, bytes]:
    """Base-10 ASCII integer. bool is rejected explicitly: in Python bool is an
    int subclass, and silently encoding True as the integer 1 would conflate
    two encodings the canonical form is required to keep distinct."""
    if isinstance(i, bool) or not isinstance(i, int):
        raise TypeError(f"canonical integer expected int, got {type(i).__name__}")
    return b"i", str(i).encode("ascii")


def v_bool(b: bool) -> tuple[bytes, bytes]:
    if not isinstance(b, bool):
        raise TypeError(f"canonical boolean expected bool, got {type(b).__name__}")
    return b"b", b"1" if b else b"0"


def v_null() -> tuple[bytes, bytes]:
    """Explicit absence: present as an entry, empty as a value. Distinct from
    every other state, so nothing is ever represented by omission."""
    return b"n", b""


def v_bytes(data: bytes) -> tuple[bytes, bytes]:
    """Opaque binary, tagged "y" ("b" is boolean). Keys, signatures and
    blinding factors are bytes, not text: encoding them as strings would
    invite encoding-layer confusion, and byte-exactness is the whole point."""
    if not isinstance(data, bytes):
        raise TypeError(f"canonical bytes expected bytes, got {type(data).__name__}")
    return b"y", data


def v_collection(
    items: list[tuple[bytes, bytes]], *, order_significant: bool = False
) -> tuple[bytes, bytes]:
    """Count-prefixed concatenation of tagged entries. Set-like collections
    (the default) sort byte-wise over the encoded items, so insertion order
    never affects canonical bytes. Duplicates are preserved: the canonical
    layer encodes what is; deduplication is a validation concern."""
    encoded = [lp(tag) + lp(value) for tag, value in items]
    if not order_significant:
        encoded.sort()
    body = str(len(encoded)).encode("ascii") + b":" + b"".join(encoded)
    return b"l", body


def v_tuple(fields: list[tuple[str, bytes, bytes]]) -> tuple[bytes, bytes]:
    """A structured tuple: count-prefixed concatenation of its fields, each
    recursively encoded as a full named entry. Field order within a tuple is
    the order given, which the schema fixes; tuples are not sorted because
    their fields are heterogeneous."""
    encoded = [entry(name, tag, value) for name, tag, value in fields]
    body = str(len(encoded)).encode("ascii") + b":" + b"".join(encoded)
    return b"t", body


# --- canonical timestamps --------------------------------------------------------
#
# Integer Unix milliseconds, exact conversion, conservative direction by
# purpose: issuance and not-before ceiling, expiry floor, verification instants
# floor with an exclusive expiry boundary, so normalization can neither expand
# an authorization window nor accept outside one. New timestamps should be
# generated integer-native; where a
# float-seconds timestamp is supplied, the conversion below is exact because
# repr() of a double round-trips, so exact rational arithmetic on it is exact
# arithmetic on the supplied value. Fraction arithmetic depends on no ambient
# state: the decimal-context dependence that made the earlier Decimal-based
# conversion unsound cannot occur.

import math
from fractions import Fraction

MAX_SAFE_MS = 2**53 - 1  # exact-integer range of IEEE-754 doubles (TypeScript)


def _exact_ms(x) -> Fraction:
    """Exact millisecond value of a seconds timestamp as a Fraction.

    Fraction arithmetic is exact by construction and involves no ambient
    precision context: an application that manipulates decimal.getcontext()
    for its own arithmetic cannot alter canonical conversion, the same
    defect class the monetary work documented in Decimal.normalize()."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        raise TypeError(f"canonical timestamp must be numeric, got {type(x).__name__}")
    if isinstance(x, float) and (math.isinf(x) or math.isnan(x)):
        raise ValueError("canonical timestamp must be finite")
    return Fraction(x) * 1000


def ms_ceil(seconds) -> int:
    ceiled = math.ceil(_exact_ms(seconds))
    if not 0 <= ceiled <= MAX_SAFE_MS:
        raise ValueError(f"canonical timestamp {ceiled} outside safe integer millisecond range")
    return ceiled


def expiry_ms_from(issued_at_seconds, expires_in_days: int) -> int:
    """The expiry boundary in canonical integer milliseconds, computed once
    in exact arithmetic: the exact millisecond value of issuance plus the
    integer window, floored. One definition shared by credential signing,
    verification and enforcement so the layers can never disagree about
    where authority ends. Flooring never extends the window."""
    exact = Fraction(issued_at_seconds) * 1000 + expires_in_days * 86_400_000
    floored = math.floor(exact)
    if not 0 <= floored <= MAX_SAFE_MS:
        raise ValueError(f"expiry timestamp {floored} outside safe integer millisecond range")
    return floored


def ms_floor(seconds) -> int:
    floored = math.floor(_exact_ms(seconds))
    if not 0 <= floored <= MAX_SAFE_MS:
        raise ValueError(f"canonical timestamp {floored} outside safe integer millisecond range")
    return floored


# --- composition ----------------------------------------------------------------


def canonical_bytes(entries: list[bytes]) -> bytes:
    """Concatenate entries in caller-specified order. Ordering is a schema
    property fixed by the canonical field list, never derived at runtime."""
    return b"".join(entries)


# --- field classification registry (MMF v0.6 section 4) -------------------------
#
# Every field of Mandate and Bounds is classified exactly once, here. The
# registry is load-bearing machinery, not documentation: reflective tests
# enumerate the dataclasses and fail on any unclassified field, the canonical
# constructor consumes exactly the signed classes in canonical order, and
# per-field mutation coverage is generated from this table. Adding a model
# field without touching this file fails CI. That is the point.

import dataclasses

IDENTITY = "identity"  # binds the credential to this mandate instance
AUTHORITY = "authority"  # widens or redirects what may be done
POLICY = "policy"  # shapes evaluation without widening authority
LIFECYCLE = "lifecycle"  # mutable state transitions; never signed
RUNTIME = "runtime"  # operational state; never signed
CONTAINER = "container"  # recurses into the nested registry

SIGNED_CLASSES = (IDENTITY, AUTHORITY, POLICY)


@dataclasses.dataclass(frozen=True)
class FieldSpec:
    cls: str
    kind: str | None = None  # encoding kind, required for signed fields
    path: str | None = None  # attribute path on Mandate, e.g. "bounds.max_amount"


# Classification of every Mandate and Bounds field. Signed fields carry their
# encoding kind and attribute path; unsigned fields need only their class.
FIELD_REGISTRY: dict[str, FieldSpec] = {
    # Mandate-level identity
    "principal": FieldSpec(IDENTITY, "string", "principal"),
    "agent": FieldSpec(IDENTITY, "string", "agent"),
    "mandate_id": FieldSpec(IDENTITY, "string", "mandate_id"),
    "issued_at": FieldSpec(IDENTITY, "timestamp_ms", "issued_at"),
    "parent_mandate_id": FieldSpec(IDENTITY, "string?", "parent_mandate_id"),
    # Mandate-level unsigned
    "bounds": FieldSpec(CONTAINER),
    "revoked": FieldSpec(LIFECYCLE),
    "revalidated_at": FieldSpec(LIFECYCLE),
    "_state": FieldSpec(RUNTIME),
    "_lock": FieldSpec(RUNTIME),
    "_parent": FieldSpec(RUNTIME),
    # Bounds: hard authority dimensions
    "max_amount": FieldSpec(AUTHORITY, "int", "bounds.max_amount"),
    "currency": FieldSpec(AUTHORITY, "string", "bounds.currency"),
    "allowed_payees": FieldSpec(AUTHORITY, "strings", "bounds.allowed_payees"),
    "expires_in_days": FieldSpec(AUTHORITY, "int", "bounds.expires_in_days"),
    "velocity_limit": FieldSpec(AUTHORITY, "int", "bounds.velocity_limit"),
    "total_budget": FieldSpec(AUTHORITY, "int?", "bounds.total_budget"),
    "budget_window_days": FieldSpec(AUTHORITY, "int", "bounds.budget_window_days"),
    "merchant_categories": FieldSpec(AUTHORITY, "strings", "bounds.merchant_categories"),
    "geo_scope": FieldSpec(AUTHORITY, "strings", "bounds.geo_scope"),
    "action_kinds": FieldSpec(AUTHORITY, "strings", "bounds.action_kinds"),
    "allowed_destinations": FieldSpec(AUTHORITY, "destinations", "bounds.allowed_destinations"),
    # Bounds: policy shaping
    "clamp": FieldSpec(POLICY, "bool", "bounds.clamp"),
    "confirm_above": FieldSpec(POLICY, "int?", "bounds.confirm_above"),
    "confirm_new_payee": FieldSpec(POLICY, "bool", "bounds.confirm_new_payee"),
    "confirm_ttl_seconds": FieldSpec(POLICY, "int", "bounds.confirm_ttl_seconds"),
    "decay_halflife_days": FieldSpec(POLICY, "int?", "bounds.decay_halflife_days"),
    "revalidate_after_days": FieldSpec(POLICY, "int?", "bounds.revalidate_after_days"),
}

# The canonical field order. Fixed by the specification, append-only across
# future versions, never sorted or derived at runtime.
CANONICAL_ORDER: tuple[str, ...] = (
    "principal",
    "agent",
    "mandate_id",
    "issued_at",
    "parent_mandate_id",
    "max_amount",
    "currency",
    "allowed_payees",
    "expires_in_days",
    "velocity_limit",
    "total_budget",
    "budget_window_days",
    "clamp",
    "merchant_categories",
    "geo_scope",
    "action_kinds",
    "allowed_destinations",
    "confirm_above",
    "confirm_new_payee",
    "confirm_ttl_seconds",
    "decay_halflife_days",
    "revalidate_after_days",
)


def _timestamp_ms(seconds: float) -> int:
    """Canonical mandate timestamps are issuance-side values, so they ceiling:
    moving a validity start later can only contract authority (MMF v0.6
    timestamp rules). Exact conversion, never float arithmetic."""
    return ms_ceil(seconds)


def _encode_field(name: str, kind: str, value) -> bytes:
    if kind == "string":
        return entry(name, *v_string(value))
    if kind == "string?":
        return entry(name, *v_null()) if value is None else entry(name, *v_string(value))
    if kind == "int":
        return entry(name, *v_int(value))
    if kind == "int?":
        return entry(name, *v_null()) if value is None else entry(name, *v_int(value))
    if kind == "bool":
        return entry(name, *v_bool(value))
    if kind == "timestamp_ms":
        return entry(name, *v_int(_timestamp_ms(value)))
    if kind == "strings":
        return entry(name, *v_collection([v_string(v) for v in value]))
    if kind == "destinations":
        triples = [
            v_tuple(
                [
                    ("payee", *v_string(payee)),
                    ("namespace", *v_string(namespace)),
                    ("account", *v_string(account)),
                ]
            )
            for payee, namespace, account in value
        ]
        return entry(name, *v_collection(triples))
    raise ValueError(f"unknown canonical kind {kind!r} for field {name!r}")


def canonical_mandate_bytes(mandate) -> bytes:
    """The complete canonical encoding of a mandate's signed field set, in
    spec-fixed order. Complete means complete: every registry field of a
    signed class is present, nulls and empties included, so two mandates
    encode identically if and only if every signed field is equal."""
    parts = []
    for name in CANONICAL_ORDER:
        spec = FIELD_REGISTRY[name]
        if spec.cls not in SIGNED_CLASSES:
            raise ValueError(f"canonical order contains unsigned field {name!r}")
        value = mandate
        for attr in spec.path.split("."):
            value = getattr(value, attr)
        parts.append(_encode_field(name, spec.kind, value))
    return canonical_bytes(parts)
