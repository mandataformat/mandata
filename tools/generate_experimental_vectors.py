"""Generate the experimental-artifact conformance vectors (dev tool).

Emits spec/vectors/experimental-artifacts.json: positive vectors pin the
exact canonical bytes of sample artifacts; negative vectors pin byte strings
every implementation must reject. Both test suites consume this file, so
cross-language byte-identity and identical rejection behavior verify against
one source of truth. Deterministic throughout.

Negative construction: semantic violations are assembled manually with
correct outer lengths, so each negative isolates exactly one defect class
rather than cascading into an incidental length error. Structural violations
(truncation, trailing bytes, non-minimal lengths) are inherently malformed
at the byte layer and are spliced raw.

Values are tagged for typed reconstruction: {"t":"s"|"i"|"b"|"y"|"ss"|"n"}.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from mandata.canon import entry, lp, v_bytes, v_int, v_null, v_string
from mandata.experimental.artifacts import (
    ARTIFACT_FORMAT,
    ArtifactError,
    ArtifactSchema,
    decode_artifact,
    encode_artifact,
)

SCHEMAS = [
    {
        "artifact_type": "registration-record",
        "version": 1,
        "fields": [
            ["identity", "string"],
            ["key", "bytes"],
            ["key_version", "int"],
            ["active", "bool"],
            ["external_ref", "string?"],
            ["roles", "strings"],
        ],
    },
    {
        "artifact_type": "revocation-event",
        "version": 1,
        "fields": [
            ["identity", "string"],
            ["revoked_at_ms", "int"],
            ["reason", "string?"],
        ],
    },
]


def schema(i):
    s = SCHEMAS[i]
    return ArtifactSchema(s["artifact_type"], s["version"], tuple(tuple(f) for f in s["fields"]))


POSITIVE_VALUES = [
    {
        "identity": "agent-0001",
        "key": bytes(range(32)),
        "key_version": 3,
        "active": True,
        "external_ref": None,
        "roles": ["machine-agent", "presenter"],
    },
    {
        "identity": "authority-7",
        "key": b"",
        "key_version": 0,
        "active": False,
        "external_ref": "x-e edging",
        "roles": [],
    },
    {
        "identity": "agent-0001",
        "revoked_at_ms": 1700000000000,
        "reason": "key compromise",
    },
]


def tagged(v):
    if v is None:
        return {"t": "n"}
    if isinstance(v, bool):
        return {"t": "b", "v": v}
    if isinstance(v, int):
        return {"t": "i", "v": v}
    if isinstance(v, bytes):
        return {"t": "y", "v": v.hex()}
    if isinstance(v, str):
        return {"t": "s", "v": v}
    if isinstance(v, list):
        return {"t": "ss", "v": v}
    raise TypeError(type(v))


positives = []
for i, vals in enumerate(POSITIVE_VALUES):
    schema_idx = 0 if i < 2 else 1
    data = encode_artifact(schema(schema_idx), vals)
    positives.append(
        {
            "schema": schema_idx,
            "values": {k: tagged(v) for k, v in vals.items()},
            "canonical_hex": data.hex(),
        }
    )

base = bytes.fromhex(positives[0]["canonical_hex"])
negatives = []


def neg(description, data):
    negatives.append({"description": description, "hex": data.hex()})


def replace_once(data, old, new):
    idx = data.find(old)
    assert idx != -1, f"mutation target missing: {old!r}"
    return data[:idx] + new + data[idx + len(old) :]


def assemble(body_entries, artifact_type="registration-record", version=1):
    """Assemble an artifact envelope from raw body entry bytes, with correct
    outer lengths, so semantic violations stay isolated."""
    count = str(len(body_entries)).encode("ascii")
    tuple_value = count + b":" + b"".join(body_entries)
    return b"".join(
        [
            entry("format", *v_string(ARTIFACT_FORMAT)),
            entry("artifact_type", *v_string(artifact_type)),
            entry("artifact_version", *v_int(version)),
            entry("body", b"t", tuple_value),
        ]
    )


REG_FIELDS = [
    ("identity", lambda: entry("identity", *v_string("agent-0001"))),
    ("key", lambda: entry("key", *v_bytes(bytes(range(32))))),
    ("key_version", lambda: entry("key_version", *v_int(3))),
    ("active", lambda: entry("active", b"b", b"1")),
    ("external_ref", lambda: entry("external_ref", *v_null())),
    (
        "roles",
        lambda: entry(
            "roles", b"l", b"2:" + lp(b"s") + lp(b"machine-agent") + lp(b"s") + lp(b"presenter")
        ),
    ),
]


def reg_entries(**overrides):
    out = []
    for name, make in REG_FIELDS:
        out.append(overrides.get(name, make)())
    return out


# --- structural negatives (raw splices) ------------------------------------------

neg("trailing bytes after envelope", base + b"\x00")
neg("truncated final byte", base[:-1])
neg("truncated mid-envelope", base[:40])
neg("leading-zero length prefix", replace_once(base, b"6:format", b"06:format"))
neg("wrong format constant", replace_once(base, b"MMF-EXP-ARTIFACT-v1", b"MMF-EXP-ARTIFACT-v2"))
neg("declared length exceeds remaining bytes", replace_once(base, b"6:format", b"9:format"))
neg(
    "unregistered artifact version",
    replace_once(base, b"artifact_version1:i1:1", b"artifact_version1:i2:99"),
)

# --- semantic negatives (correctly assembled) -------------------------------------

# unknown artifact type
neg("unknown artifact type", assemble(reg_entries(), artifact_type="unregistered-type"))

# body fields out of schema order: key before identity
ordered = reg_entries()
neg("body fields out of schema order", assemble([ordered[1], ordered[0]] + ordered[2:]))

# integer with leading zeros in key_version
neg(
    "integer with leading zero",
    assemble(reg_entries(key_version=lambda: entry("key_version", b"i", b"03"))),
)

# negative zero integer
neg(
    "negative zero integer",
    assemble(reg_entries(key_version=lambda: entry("key_version", b"i", b"-0"))),
)

# integer outside the cross-language safe range (2**53)
neg(
    "integer outside cross-language safe range",
    assemble(
        reg_entries(key_version=lambda: entry("key_version", b"i", str(2**53).encode("ascii")))
    ),
)

# unsorted set collection: presenter before machine-agent
neg(
    "unsorted set collection",
    assemble(
        reg_entries(
            roles=lambda: entry(
                "roles", b"l", b"2:" + lp(b"s") + lp(b"presenter") + lp(b"s") + lp(b"machine-agent")
            )
        )
    ),
)

# null encoding in the non-optional active field
neg(
    "null encoding in non-optional field",
    assemble(reg_entries(active=lambda: entry("active", *v_null()))),
)

# non-empty null value
neg(
    "non-empty null encoding",
    assemble(reg_entries(external_ref=lambda: entry("external_ref", b"n", b"x"))),
)

# wrong tag: integer field carrying a string
neg(
    "wrong type tag for field",
    assemble(reg_entries(key_version=lambda: entry("key_version", *v_string("3")))),
)

# tuple count mismatch: count says 7, six entries present
miscounted = reg_entries()
count = b"7:"
tuple_value = count + b"".join(miscounted)
neg(
    "tuple count mismatch",
    b"".join(
        [
            entry("format", *v_string(ARTIFACT_FORMAT)),
            entry("artifact_type", *v_string("registration-record")),
            entry("artifact_version", *v_int(1)),
            entry("body", b"t", tuple_value),
        ]
    ),
)

# missing body field: five entries only
neg("body field missing", assemble(reg_entries()[:5]))

# collection count mismatch
neg(
    "collection count mismatch",
    assemble(
        reg_entries(
            roles=lambda: entry(
                "roles", b"l", b"3:" + lp(b"s") + lp(b"machine-agent") + lp(b"s") + lp(b"presenter")
            )
        )
    ),
)

out = {
    "format": "experimental-artifact-vectors-v1",
    "schemas": SCHEMAS,
    "positive": positives,
    "negative": negatives,
}

path = Path(__file__).parent.parent / "spec" / "vectors" / "experimental-artifacts.json"
path.write_text(json.dumps(out, indent=1) + "\n")

# self-check: positives round-trip, every negative rejects with ArtifactError
registry = {(s["artifact_type"], s["version"]): schema(i) for i, s in enumerate(SCHEMAS)}
failures = []
for p in positives:
    vals = {
        k: (bytes.fromhex(v["v"]) if v["t"] == "y" else v.get("v")) for k, v in p["values"].items()
    }
    vals = {k: (None if p["values"][k]["t"] == "n" else v) for k, v in vals.items()}
    _, back = decode_artifact(bytes.fromhex(p["canonical_hex"]), registry)
    if back != vals:
        failures.append(f"positive round-trip mismatch: {back!r} vs {vals!r}")
for n in negatives:
    try:
        decode_artifact(bytes.fromhex(n["hex"]), registry)
        failures.append(n["description"])
    except ArtifactError:
        pass
    except Exception as exc:  # noqa: BLE001 - the self-check distinguishes correct ArtifactError rejections from wrong failure modes, so catching broadly is the point
        failures.append(f"{n['description']} (wrong exception: {type(exc).__name__})")
if failures:
    print("VECTOR SELF-CHECK FAILURES:", failures)
    sys.exit(1)
print(f"wrote {len(positives)} positive and {len(negatives)} negative vectors; self-check passed")
