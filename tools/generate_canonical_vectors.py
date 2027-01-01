"""Generate the MMF v0.6 cross-language canonical conformance vectors.

Every case pins exact bytes, never just hashes: canonical serialization is a
byte-level cryptographic contract, and two implementations that produce
different bytes are different protocols whether or not their hashes happen to
match on the probed inputs. Consumed by both the Python and TypeScript
suites; regeneration is deterministic."""

import copy
import json

from mandata.canon import (
    canonical_mandate_bytes,
    expiry_ms_from,
    ms_ceil,
    ms_floor,
    v_bool,
    v_collection,
    v_int,
    v_null,
    v_string,
    v_tuple,
)
from mandata.models import Bounds, Mandate


def hexenc(b):
    return b.hex()


def primitive_vectors():
    cases = []

    def add(id_, note, make):
        tag, value = make()
        cases.append({
            "id": id_,
            "kind": "canonical-primitive",
            "note": note,
            "expected": {"tag_hex": tag.hex(), "value_hex": value.hex()},
        })

    add("P01", "ASCII string: byte length equals character count here and only here.",
        lambda: v_string("hello"))
    add("P02", "Multibyte UTF-8: the length prefix counts bytes, never characters. "
        "'café' is 4 characters and 5 bytes; an implementation counting characters "
        "produces a different length prefix and a different canonical stream.",
        lambda: v_string("café"))
    add("P03", "CJK multibyte: 3 bytes per character in UTF-8.",
        lambda: v_string(""))
    add("P04", "Emoji outside the BMP: surrogate pairs in UTF-16 are single scalars; "
        "the encoding is the 4-byte UTF-8 sequence, and a UTF-16-length-counting "
        "implementation diverges here.",
        lambda: v_string("pay💸"))
    add("P05", "Empty string: present, zero-length, distinct from null.",
        lambda: v_string(""))
    add("P06", "Zero integer: distinct encoding from null, empty and false.",
        lambda: v_int(0))
    add("P07", "Negative integer: base-10 ASCII with sign.",
        lambda: v_int(-42))
    add("P08", "Large integer at the safe boundary: 2^53-1.",
        lambda: v_int(2**53 - 1))
    add("P09", "Boolean true encodes as exactly '1'; false as '0' — and neither may "
        "be produced by the integer encoder, because bool is not int in the canonical type system.",
        lambda: v_bool(True))
    add("P10", "Boolean false.",
        lambda: v_bool(False))
    add("P11", "Null: present as an entry, empty as a value.",
        lambda: v_null())
    add("P12", "Set-like collection: input order must not affect the encoding. "
        "This vector supplies ['b', 'a', 'c'] and the canonical form sorts byte-wise.",
        lambda: v_collection([v_string("b"), v_string("a"), v_string("c")]))
    add("P13", "Duplicate members are preserved: the canonical layer encodes what is. "
        "A deduplicating implementation produces a different count and different bytes.",
        lambda: v_collection([v_string("x"), v_string("x")]))
    add("P14", "Empty collection: count zero, distinct from null and from an absent entry.",
        lambda: v_collection([]))
    add("P15", "Comma-bearing members: the v0.5 defect class pinned at the primitive layer. "
        "['x,y', 'z'] length-prefixes each member, so no delimiter interpretation exists.",
        lambda: v_collection([v_string("x,y"), v_string("z")]))
    add("P16", "Nested tuple: a destination triple as structured fields in schema-fixed order.",
        lambda: v_tuple([("payee", *v_string("tesco")),
                         ("namespace", *v_string("bank-ng")),
                         ("account", *v_string("0123456789"))]))
    add("P17", "Collection of tuples: nested destination triples inside a sorted collection.",
        lambda: v_collection([
            v_tuple([("payee", *v_string("b-payee")), ("namespace", *v_string("n")), ("account", *v_string("1"))]),
            v_tuple([("payee", *v_string("a-payee")), ("namespace", *v_string("n")), ("account", *v_string("2"))]),
        ]))
    return cases


def timestamp_vectors():
    probes = [
        ("T01", 1.0002, "the reviewer's boundary case: exact value is fractional in ms"),
        ("T02", 1700000000.0, "exact integer second: conversion is exact identity"),
        ("T03", 1700000000.0002, ("epoch-magnitude fractional: double cannot represent "
         "integer ms exactly here; conversion is exact arithmetic on the actual double value")),
        ("T04", 0.1, "the classic non-representable decimal"),
        ("T05", 1e-7, "small magnitude: sub-millisecond positive value floors to zero"),
        ("T06", 1798730916.759, "ms-snapped float that round-trips non-exactly at epoch magnitude"),
        ("T07", 0.001, "one millisecond at small magnitude, exactly representable enough to probe"),
        ("T08", 9007199254.740991, "near the 2^53-1 millisecond safe boundary in seconds"),
    ]
    cases = []
    for id_, seconds, note in probes:
        cases.append({
            "id": id_,
            "kind": "canonical-timestamp",
            "note": note,
            "inputs": {"seconds": seconds},
            "expected": {
                "floor_ms": ms_floor(seconds),
                "ceil_ms": ms_ceil(seconds),
            },
        })
    cases.append({
        "id": "T09",
        "kind": "canonical-expiry",
        "note": "expiry derives once in exact arithmetic: exact issuance milliseconds plus the "
        "integer window, floored. Implementations must agree bit-for-bit.",
        "inputs": {"issued_at": 1700000000.0002, "expires_in_days": 30},
        "expected": {"expiry_ms": expiry_ms_from(1700000000.0002, 30)},
    })
    cases.append({
        "id": "T10",
        "kind": "canonical-expiry",
        "note": "exact integer-second issuance: expiry is exact to the millisecond.",
        "inputs": {"issued_at": 1700000000.0, "expires_in_days": 30},
        "expected": {"expiry_ms": expiry_ms_from(1700000000.0, 30)},
    })
    return cases


def mandate_vectors():
    def build(spec):
        b = spec["bounds"]
        m = Mandate(
            principal=spec["principal"], agent=spec["agent"],
            mandate_id=spec["mandate_id"], issued_at=spec["issued_at"],
            parent_mandate_id=spec.get("parent_mandate_id") or None,
            bounds=Bounds(
                max_amount=b["max_amount"], currency=b.get("currency", "GBP"),
                allowed_payees=b.get("allowed_payees", []),
                expires_in_days=b.get("expires_in_days", 30),
                velocity_limit=b.get("velocity_limit", 0),
                total_budget=b.get("total_budget"),
                budget_window_days=b.get("budget_window_days", 30),
                clamp=b.get("clamp", False),
                merchant_categories=b.get("merchant_categories", []),
                geo_scope=b.get("geo_scope", []),
                action_kinds=b.get("action_kinds", []),
                allowed_destinations=[tuple(t) for t in b.get("allowed_destinations", [])],
                confirm_above=b.get("confirm_above"),
                confirm_new_payee=b.get("confirm_new_payee", False),
                confirm_ttl_seconds=b.get("confirm_ttl_seconds", 86400),
                decay_halflife_days=b.get("decay_halflife_days"),
                revalidate_after_days=b.get("revalidate_after_days"),
            ),
        )
        return m

    base = {
        "principal": "alice@corp", "agent": "procurement-bot",
        "mandate_id": "m-root", "issued_at": 1700000000.0,
        "bounds": {
            "max_amount": 50000, "currency": "GBP",
            "allowed_payees": ["tesco.com", "amazon.co.uk"],
            "expires_in_days": 30, "velocity_limit": 10,
            "total_budget": 200000, "budget_window_days": 30,
        },
    }

    cases = []

    def add(id_, note, mutate=None):
        spec = copy.deepcopy(base)
        if mutate:
            mutate(spec)
        m = build(spec)
        cases.append({
            "id": id_,
            "kind": "canonical-mandate",
            "note": note,
            "inputs": spec,
            "expected": {"canonical_hex": canonical_mandate_bytes(m).hex()},
        })
        return cases[-1]

    add("M01", "Reference mandate: the complete canonical byte stream, pinned exactly. "
        "Any implementation whose bytes differ is a different protocol.")
    add("M02", "Empty restrictions: no payee list, no scope, no destinations. Null, empty "
        "and absent states must each be visible in the encoding.",
        lambda s: s["bounds"].update({"allowed_payees": [], "total_budget": None}))
    add("M03", "Fully populated: every authority and policy field set, including nested "
        "destination triples and the confirmation/decay/revalidation policy fields.",
        lambda s: s["bounds"].update({
            "merchant_categories": ["5411", "5912"], "geo_scope": ["GB", "US"],
            "action_kinds": ["purchase"],
            "allowed_destinations": [["tesco.com", "bank-ng", "0123456789"]],
            "confirm_above": 1000, "confirm_new_payee": True, "confirm_ttl_seconds": 3600,
            "decay_halflife_days": 7, "revalidate_after_days": 30, "clamp": True,
        }))
    add("M04", "Unicode in signed fields: UTF-8 byte lengths throughout.",
        lambda s: s.update({"principal": "zoë@example.com", "agent": "-bot"}))
    add("M05", "Collection order invariance: the same payees in reverse order must produce "
        "the identical canonical bytes as M01.",
        lambda s: s["bounds"].update({"allowed_payees": ["amazon.co.uk", "tesco.com"]}))
    add("M06", "Duplicate collection members are preserved, changing the bytes relative to M01.",
        lambda s: s["bounds"].update({"allowed_payees": ["tesco.com", "amazon.co.uk", "tesco.com"]}))
    add("M07", "Destination triple nesting: member substitution inside one triple.",
        lambda s: s["bounds"].update({
            "allowed_destinations": [["tesco.com", "bank-ng", "0123456789"],
                                     ["amazon.co.uk", "bank-gh", "9876543210"]],
        }))
    add("M08", "Fractional issuance timestamp: conversion ceilings exactly.",
        lambda s: s.update({"issued_at": 1700000000.0002}))
    add("M09", "Delegation linkage: parent_mandate_id populated versus null.",
        lambda s: s.update({"parent_mandate_id": "parent-abc"}))

    # delimiter-collision pairs: each pair must encode differently
    pairs = []
    for id_, list_a, list_b in [
        ("D01", ["x,y", "z"], ["x", "y,z"]),
        ("D02", ["a,b", "c"], ["a", "b,c"]),
    ]:
        sa = copy.deepcopy(base)
        sa["bounds"]["allowed_payees"] = list_a
        sb = copy.deepcopy(base)
        sb["bounds"]["allowed_payees"] = list_b
        ha = canonical_mandate_bytes(build(sa)).hex()
        hb = canonical_mandate_bytes(build(sb)).hex()
        pairs.append({
            "id": id_,
            "kind": "canonical-collision",
            "note": "The v0.5 comma-join defect class: these two collections were byte-identical "
            "under the vulnerable encoding. Under the length-prefixed canonical form they MUST "
            "differ. Both encodings are pinned; a conforming implementation must reproduce both "
            "and they must be unequal.",
            "inputs": {"collection_a": list_a, "collection_b": list_b,
                       "template": base},
            "expected": {"hex_a": ha, "hex_b": hb, "must_differ": True},
        })
    return cases + pairs


def main():
    vectors = primitive_vectors() + timestamp_vectors() + mandate_vectors()
    doc = {
        "kind": "mmf-v06-canonical-conformance",
        "format": "MMF-CREDENTIAL-v1",
        "note": "Cross-language canonical conformance. Every case pins exact bytes or exact "
        "integer outputs, never hashes alone. Both implementations consume this file; "
        "divergence in any case is a conformance failure by definition.",
        "vectors": vectors,
    }
    with open("spec/vectors/canonical.json", "w") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")
    print(f"wrote {len(vectors)} canonical conformance vectors")


if __name__ == "__main__":
    main()
