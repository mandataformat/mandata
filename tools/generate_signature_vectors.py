#!/usr/bin/env python3
"""Generate the P2 signature conformance vectors (EXPERIMENTAL).

Byte-exactness model: preimages, ed25519-only artifacts and ed25519 public
keys reproduce byte-identically across languages because Ed25519 is
deterministic. ML-DSA-87 signing is hedged in production and this generator
uses the Python cryptography library, so hybrid artifacts are NOT pinned
byte-exact; instead the vector carries the Python-generated hybrid artifact
for cross-verification, and tools/generate_signature_vectors_ts.mjs emits
the TypeScript-signed counterparts into the same file for the reverse
direction. Run the Python generator first, then the TypeScript one.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from nacl.signing import SigningKey

from mandata.experimental.artifacts import encode_artifact
from mandata.experimental.signatures import (
    PREIMAGE_SCHEMA,
    PROFILE_ED25519,
    PROFILE_HYBRID,
    sign_payload,
)

ED_SEED = bytes(range(32))
PQ_SEED = bytes(range(32, 64))

CASES = [
    {
        "name": "approval-minimal",
        "purpose": "approval",
        "signer": "authority-7",
        "key_version": 1,
        "payload": b"canonical-payload-one",
    },
    {
        "name": "checkpoint-large-version",
        "purpose": "checkpoint",
        "signer": "checkpoint-service",
        "key_version": 4503599627370495,  # MAX_SAFE_INT boundary
        "payload": bytes(range(256)) * 4,
    },
    {
        "name": "empty-payload",
        "purpose": "approval",
        "signer": "authority-7",
        "key_version": 2,
        "payload": b"",
    },
    {
        "name": "unicode-signer",
        "purpose": "credential",
        "signer": "authority-é-🔒",
        "key_version": 3,
        "payload": "payloadé🔒".encode(),
    },
]


def main() -> None:
    ed_sk = SigningKey(ED_SEED)
    pq_sk = MLDSA87PrivateKey.from_seed_bytes(PQ_SEED)
    out = {
        "format": "experimental-signatures-v1",
        "ed25519_seed_hex": ED_SEED.hex(),
        "mldsa_seed_hex": PQ_SEED.hex(),
        "ed25519_public_hex": bytes(ed_sk.verify_key).hex(),
        "mldsa_public_hex": pq_sk.public_key().public_bytes_raw().hex(),
        "cases": [],
    }
    for case in CASES:
        payload = case["payload"]
        base = {
            "name": case["name"],
            "purpose": case["purpose"],
            "signer": case["signer"],
            "key_version": case["key_version"],
            "payload_hex": payload.hex(),
        }
        for profile, pq in ((PROFILE_ED25519, None), (PROFILE_HYBRID, pq_sk)):
            entry = dict(base)
            entry["profile"] = profile
            entry["preimage_hex"] = encode_artifact(
                PREIMAGE_SCHEMA,
                {
                    "profile": profile,
                    "purpose": case["purpose"],
                    "signer": case["signer"],
                    "key_version": case["key_version"],
                    "payload": payload,
                },
            ).hex()
            artifact = sign_payload(
                ed_sk,
                profile,
                case["purpose"],
                case["signer"],
                case["key_version"],
                payload,
                pq_signing_key=pq,
            )
            entry["artifact_hex"] = artifact.hex()
            entry["python_generated"] = True
            out["cases"].append(entry)
    path = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-signatures.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {len(out['cases'])} cases to {path}")
    # Self-check: reload and byte-verify every case.
    loaded = json.loads(path.read_text())
    assert loaded == out, "round-trip mismatch"


if __name__ == "__main__":
    main()
