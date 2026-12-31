"""Generate spec/vectors/credential.json for the MMF-CREDENTIAL-v1 canonical format.

The positive vector pins the exact canonical bytes, bounds hash, payload and
deterministic Ed25519 signature for fixed inputs, so independent (TypeScript)
implementations can prove byte-equivalence. Negative vectors pin the rejection
surface: signature forgery, key substitution, authority mutation including the
scope fields whose omission was the defect-D vulnerability, and the format
downgrade/substitution classes that single-version verification exists to
close.
"""

import dataclasses
import json

from nacl.signing import SigningKey

from mandata.canon import canonical_mandate_bytes
from mandata.credentials import (
    CREDENTIAL_FORMAT,
    Credential,
    bounds_hash,
    expiry_ms,
    issue_credential,
)
from mandata.models import Bounds, Mandate

SEED = "01" * 32

INPUTS = {
    "mandate_id": "m-root",
    "principal": "alice@corp",
    "agent": "procurement-bot",
    "issued_at": 1700000000.0,
    "parent_mandate_id": "",
    "expires_at": 1702592000.0,
    "bounds": {
        "max_amount": 50000,
        "currency": "GBP",
        "allowed_payees": ["tesco.com", "amazon.co.uk"],
        "expires_in_days": 30,
        "velocity_limit": 10,
        "total_budget": 200000,
        "budget_window_days": 30,
    },
}


def build(inputs):
    b = inputs["bounds"]
    bounds = Bounds(
        max_amount=b["max_amount"], currency=b["currency"],
        allowed_payees=b["allowed_payees"], expires_in_days=b["expires_in_days"],
        velocity_limit=b["velocity_limit"], total_budget=b["total_budget"],
        budget_window_days=b["budget_window_days"],
        merchant_categories=b.get("merchant_categories") or (),
        geo_scope=b.get("geo_scope") or (),
    )
    return Mandate(
        principal=inputs["principal"], agent=inputs["agent"], bounds=bounds,
        mandate_id=inputs["mandate_id"], issued_at=inputs["issued_at"],
        parent_mandate_id=inputs["parent_mandate_id"] or None,
    )


def cred_dict(c: Credential) -> dict:
    d = dataclasses.asdict(c)
    return d


def main():
    key = SigningKey(bytes.fromhex(SEED))
    m = build(INPUTS)
    cred = issue_credential(m, key)

    vectors = [{
        "id": "C01",
        "kind": "credential-signature",
        "note": (
            "MMF-CREDENTIAL-v1 canonical format (MMF v0.6). A conforming implementation MUST "
            "reproduce canonical_mandate_hex and payload_hex byte-for-byte: named type-tagged "
            "length-prefixed entries in spec-fixed order, integer-millisecond timestamps "
            "(issuance ceiled, expiry floored), no floats, byte-exact UTF-8. Ed25519 is "
            "deterministic, so the signature must reproduce exactly under the fixed seed. "
            "Supersedes the v0.5 vector of the same identifier, which is archived with the "
            "vulnerable format it pins."
        ),
        "format": CREDENTIAL_FORMAT,
        "seed_hex": SEED,
        "public_key_hex": key.verify_key.encode().hex(),
        "inputs": INPUTS,
        "expected": {
            "canonical_mandate_hex": canonical_mandate_bytes(m).hex(),
            "bounds_hash": bounds_hash(m),
            "expires_at_ms": expiry_ms(m),
            "payload_hex": cred.payload().hex(),
            "signature": cred.signature,
        },
    }]

    def negative(vid, kind, note, mutated_cred: Credential, valid=False):
        vectors.append({
            "id": vid, "kind": kind, "note": note,
            "credential": cred_dict(mutated_cred),
            "principal_public_key_hex": key.verify_key.encode().hex(),
            "mandate_inputs": INPUTS,
            "expected": {"valid": valid},
        })

    negative("C02", "bad-signature", "A signature of zeroed bytes MUST fail verification.",
             dataclasses.replace(cred, signature="00" * 64))
    negative("C03", "bounds-mutation",
             "A credential whose bounds_hash commits to different authority MUST fail: the "
             "hash is recomputed from the presented mandate.",
             dataclasses.replace(cred, bounds_hash="00" * 32))
    negative("C04", "wrong-mandate", "A credential presented for a different mandate identity MUST fail.",
             dataclasses.replace(cred, mandate_id="m-other"))
    negative("C05", "format-absent",
             "A credential with no format version fails closed: missing versions are never "
             "interpreted as a legacy format.",
             dataclasses.replace(cred, credential_format=""))
    negative("C06", "format-downgrade",
             "A credential declaring a legacy or foreign format fails closed even when every "
             "other field is genuine: verification is single-version and never retries.",
             dataclasses.replace(cred, credential_format="MMF-CREDENTIAL-v0"))
    negative("C07", "format-forward-substitution",
             "A future format the verifier does not implement fails closed: unknown is never "
             "read as compatible.",
             dataclasses.replace(cred, credential_format="MMF-CREDENTIAL-v2"))
    negative("C08", "expiry-type-confusion",
             "A fractional-millisecond expiry is malformed under the integer-millisecond "
             "contract. The value is unambiguously non-integral in every language: JSON "
             "cannot express the int/float type distinction of any implementation "
             "language, so the cross-language type-confusion contract pins the case "
             "every implementation can detect. (Stricter typing internal to one "
             "implementation, such as Python's int/float distinction for numerically "
             "integral values, is an implementation strictness beyond the shared "
             "contract and is pinned in that implementation's own suite.)",
             dataclasses.replace(cred, expires_at_ms=1702592000000.5))

    # Wire-format integer-range vectors (MMF v0.6): the artifact expiry must
    # be integer-valued and inside the exact-integer range of IEEE-754
    # doubles, because JSON parsers in other languages represent integers as
    # doubles. These credentials are GENUINELY SIGNED over their expiry
    # values, so verification outcome isolates the range rule rather than
    # the signature check. C09 pins acceptance of the boundary itself.
    def signed_with_expiry(ms):
        crafted = dataclasses.replace(cred, expires_at_ms=ms)
        sig = key.sign(crafted.payload()).signature.hex()
        return dataclasses.replace(crafted, signature=sig)

    negative("C09", "expiry-max-safe-integer",
             "The maximum exactly-representable integer millisecond value "
             "(2**53 - 1) is inside the wire range and the credential is "
             "genuinely signed, so verification MUST accept it at a "
             "verification instant inside the validity window. This pins "
             "the boundary itself: an implementation rejecting the maximum "
             "safe integer diverges from the shared contract.",
             signed_with_expiry(2**53 - 1), valid=True)
    negative("C10", "expiry-unsafe-integer",
             "An expiry of 2**53 is outside the exact-integer range of "
             "IEEE-754 doubles. It parses exactly in Python but rounds "
             "silently in JavaScript, so accepting it in either language "
             "would diverge verification outcomes. The credential is "
             "genuinely signed over the value; rejection MUST come from the "
             "range rule alone.",
             signed_with_expiry(2**53))
    negative("C11", "expiry-negative",
             "A negative expiry is outside the wire range and MUST be "
             "rejected as malformed even though it is integer-valued, "
             "exactly representable and genuinely signed.",
             signed_with_expiry(-1))

    with open("spec/vectors/credential.json", "w") as fh:
        json.dump(vectors, fh, indent=1)
    print(f"wrote {len(vectors)} vectors; C01 signature {cred.signature[:32]}...")


if __name__ == "__main__":
    main()
