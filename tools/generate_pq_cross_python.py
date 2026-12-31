"""Regenerate the cross-verification fixture signed by the Python
implementation under the v0.6 canonical contract. The TypeScript gate
consumes this fixture: hedged production-mode ML-DSA signatures (never
deterministic) must verify cross-language. The v0.5-era fixture is archived
in spec/drafts/vectors/archive/."""

import json

from nacl.signing import SigningKey

from mandata.models import Bounds, Mandate
from mandata.pq import (
    CONTEXT_CHECKPOINT,
    checkpoint_payload,
    issue_credential,
    keypair_from_seed,
    public_key_hex,
    sign,
)

ED_SEED = "01" * 32
PQ_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"


def main():
    ed_key = SigningKey(bytes.fromhex(ED_SEED))
    pq_sk = keypair_from_seed(bytes.fromhex(PQ_SEED_HEX))
    pq_pk_hex = public_key_hex(pq_sk)
    m = Mandate(
        principal="alice@corp", agent="procurement-bot", mandate_id="m-root",
        issued_at=1700000000.0,
        bounds=Bounds(
            max_amount=50000, currency="GBP",
            allowed_payees=["tesco.com", "amazon.co.uk"],
            expires_in_days=30, velocity_limit=10,
            total_budget=200000, budget_window_days=30,
        ),
    )
    cred = issue_credential(m, ed_key, pq_sk)

    head = "ab" * 32
    cp_payload = checkpoint_payload(head, 5, 1700000500.0)
    cp_sig = sign(cp_payload, pq_sk, CONTEXT_CHECKPOINT)

    fixture = [{
        "id": "PQ-XV-PY-1",
        "kind": "pq-cross-verification",
        "status": "EXPERIMENTAL",
        "note": "Hybrid credential and checkpoint signed by the Python implementation "
        "(dilithium-py, HEDGED production mode) under the MMF v0.6 canonical contract. "
        "The TypeScript implementation MUST verify both. The credential payload is the "
        "canonical-entry hybrid form with the profile and credential format constants "
        "inside both signatures; expires_at_ms is integer Unix milliseconds. "
        "Verification time 1700000100.0 is inside the validity window.",
        "inputs": {
            "mandate": {
                "mandate_id": "m-root", "principal": "alice@corp", "agent": "procurement-bot",
                "issued_at": 1700000000.0, "parent_mandate_id": "",
                "bounds": {
                    "max_amount": 50000, "currency": "GBP",
                    "allowed_payees": ["tesco.com", "amazon.co.uk"],
                    "expires_in_days": 30, "velocity_limit": 10,
                    "total_budget": 200000, "budget_window_days": 30,
                },
            },
            "verify_at": 1700000100.0,
        },
        "credential": {
            "mandate_id": cred.mandate_id,
            "agent": cred.agent,
            "bounds_hash": cred.bounds_hash,
            "expires_at_ms": cred.expires_at_ms,
            "signature": cred.signature,
            "public_key": cred.public_key,
            "pq_algorithm": cred.pq_algorithm,
            "pq_public_key": cred.pq_public_key,
            "pq_signature": cred.pq_signature,
            "profile": cred.profile,
            "credential_format": cred.credential_format,
        },
        "checkpoint": {
            "head_hash": head,
            "record_count": 5,
            "timestamp": 1700000500.0,
            "pq_algorithm": "ML-DSA-87",
            "pq_public_key": pq_pk_hex,
            "pq_signature": cp_sig,
            "profile": "MMF-PQ-HYBRID-1",
        },
        "expected": {"credential_valid": True, "checkpoint_valid": True},
    }]
    with open("spec/drafts/vectors/pq-cross-python.json", "w") as fh:
        json.dump(fixture, fh, indent=1)
        fh.write("\n")
    print("regenerated pq-cross-python.json under v0.6")


if __name__ == "__main__":
    main()
