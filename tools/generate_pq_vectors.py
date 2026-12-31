"""Dev-only generator for the pq-*.json conformance vectors (EXPERIMENTAL).

Uses dilithium-py purely as a vector-generation tool, because the production
libraries (pyca/cryptography, node:crypto) expose no deterministic ML-DSA
mode — which is exactly what draft §3.5 wants: a running gate can never sign
deterministically. Deterministic vectors exist so implementations can agree
on known answers; conformance is cross-verification, not byte-identity of
production signatures.

Run: .venv2/bin/python tools/generate_pq_vectors.py
Regenerating must reproduce pq-credential-sign.json byte-for-byte; if it does
not, the generation chain has drifted and the diff needs review, not silence.
"""

import json
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_87
from nacl.signing import SigningKey

from mandata.pq import CONTEXT_CREDENTIAL, hybrid_payload

ROOT = Path(__file__).parent.parent / "spec" / "drafts" / "vectors"

ED_SEED_HEX = "01" * 32
PQ_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

# Same mandate as the frozen classic credential vector C01, so the only delta
# is the profile-prefixed payload and the PQ component.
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
def _live_mandate():
    """The vector mandate under the MMF-CREDENTIAL-v1 canonical format (v0.6):
    hash and expiry are derived, never hardcoded, so the generator cannot drift
    from the canonical contract it encodes."""
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
    from mandata.models import Bounds, Mandate
    b = INPUTS["bounds"]
    return Mandate(
        principal=INPUTS["principal"], agent=INPUTS["agent"],
        bounds=Bounds(
            max_amount=b["max_amount"], currency=b["currency"],
            allowed_payees=b["allowed_payees"], expires_in_days=b["expires_in_days"],
            velocity_limit=b["velocity_limit"], total_budget=b["total_budget"],
            budget_window_days=b["budget_window_days"],
        ),
        mandate_id=INPUTS["mandate_id"], issued_at=INPUTS["issued_at"],
    )


def _derived():
    from mandata.credentials import bounds_hash, expiry_ms
    m = _live_mandate()
    return bounds_hash(m), expiry_ms(m)


BOUNDS_HASH, EXPIRES_AT_MS = None, None  # bound in main() before use


def flip_first_byte(hexsig: str) -> str:
    """Deterministic tamper: xor the first signature byte with 0x01."""
    b = bytearray(bytes.fromhex(hexsig))
    b[0] ^= 0x01
    return b.hex()


def main() -> None:
    global BOUNDS_HASH, EXPIRES_AT_MS
    BOUNDS_HASH, EXPIRES_AT_MS = _derived()
    ed_key = SigningKey(bytes.fromhex(ED_SEED_HEX))
    pq_pk, pq_sk = ML_DSA_87.key_derive(bytes.fromhex(PQ_SEED_HEX))

    payload = hybrid_payload(
        INPUTS["mandate_id"], INPUTS["agent"], BOUNDS_HASH, EXPIRES_AT_MS
    )
    ed_sig = ed_key.sign(payload).signature.hex()
    pq_sig = ML_DSA_87.sign(pq_sk, payload, ctx=CONTEXT_CREDENTIAL, deterministic=True).hex()

    base = {
        "kind": "pq-hybrid-credential-signature",
        "profile": "MMF-PQ-HYBRID-1",
        "status": "EXPERIMENTAL",
        "ed25519_seed_hex": ED_SEED_HEX,
        "ed25519_public_key_hex": ed_key.verify_key.encode().hex(),
        "mldsa87_seed_hex": PQ_SEED_HEX,
        "mldsa87_public_key_hex": pq_pk.hex(),
        "inputs": {
            "mandate_id": INPUTS["mandate_id"],
            "agent": INPUTS["agent"],
            "bounds_hash": BOUNDS_HASH,
            "expires_at_ms": EXPIRES_AT_MS,
        },
    }

    sign_vectors = []

    c01 = dict(base)
    c01["id"] = "PQ-C01"
    c01["note"] = (
        "First hybrid credential vector. Same mandate, agent, bounds_hash and Ed25519 seed as the "
        "frozen classic vector C01, so the only delta is the profile-prefixed payload and the added "
        "ML-DSA-87 component. Payload per draft 3.2 under the v0.6 canonical contract: named type-tagged "
        "entries for profile, credential format, mandate_id, agent, bounds_hash and "
        "integer-millisecond expiry. ML-DSA uses context 'MMF-PQ-1/credential' in deterministic "
        "test-vector mode (draft 3.5); production signing is hedged and signature bytes will differ, "
        "but MUST still verify. A conforming implementation MUST reproduce both public keys "
        "byte-for-byte from the seeds, MUST verify both signatures, and MUST reject when either "
        "component is wrong."
    )
    c01["expected"] = {
        "payload_hex": payload.hex(),
        "ed25519_signature": ed_sig,
        "mldsa87_signature_deterministic": pq_sig,
        "valid": True,
    }
    sign_vectors.append(c01)

    c02 = dict(base)
    c02["id"] = "PQ-C02"
    c02["note"] = (
        "Ed25519 component tampered (first signature byte xor 0x01); the ML-DSA-87 component is "
        "valid. Verification is AND, so the credential MUST be rejected with reason "
        "'invalid ed25519 signature' even though the PQ component verifies."
    )
    c02["expected"] = {
        "payload_hex": payload.hex(),
        "ed25519_signature": flip_first_byte(ed_sig),
        "mldsa87_signature_deterministic": pq_sig,
        "valid": False,
        "reason": "invalid ed25519 signature",
    }
    sign_vectors.append(c02)

    c03 = dict(base)
    c03["id"] = "PQ-C03"
    c03["note"] = (
        "ML-DSA-87 component tampered (first signature byte xor 0x01); the Ed25519 component is "
        "valid. Verification is AND, so the credential MUST be rejected with reason "
        "'invalid ml-dsa signature' even though the classical component verifies."
    )
    c03["expected"] = {
        "payload_hex": payload.hex(),
        "ed25519_signature": ed_sig,
        "mldsa87_signature_deterministic": flip_first_byte(pq_sig),
        "valid": False,
        "reason": "invalid ml-dsa signature",
    }
    sign_vectors.append(c03)

    (ROOT / "pq-credential-sign.json").write_text(
        json.dumps(sign_vectors, indent=1) + "\n"
    )
    print(f"wrote {len(sign_vectors)} signature vectors")

    # ---------------------------------------------------------- policy vectors
    # Classic payload/signature for the same mandate (no profile prefix) —
    # needed for the downgrade and cross-profile cases.
    from mandata.credentials import _payload as classic_payload

    cpayload = classic_payload(
        INPUTS["mandate_id"], INPUTS["agent"], BOUNDS_HASH, EXPIRES_AT_MS
    )
    classic_sig = ed_key.sign(cpayload).signature.hex()

    hybrid_artifact = {
        "profile": "MMF-PQ-HYBRID-1",
        "mandate_id": INPUTS["mandate_id"],
        "agent": INPUTS["agent"],
        "bounds_hash": BOUNDS_HASH,
        "expires_at_ms": EXPIRES_AT_MS,
        "signature": ed_sig,
        "public_key": ed_key.verify_key.encode().hex(),
        "pq_algorithm": "ML-DSA-87",
        "pq_public_key": pq_pk.hex(),
        "pq_signature": pq_sig,
    }
    classic_artifact = {
        "mandate_id": INPUTS["mandate_id"],
        "agent": INPUTS["agent"],
        "bounds_hash": BOUNDS_HASH,
        "expires_at_ms": EXPIRES_AT_MS,
        "signature": classic_sig,
        "public_key": ed_key.verify_key.encode().hex(),
    }

    def policy_entry(id_, note, artifact, min_profile, valid, reason):
        return {
            "id": id_,
            "kind": "pq-credential-policy",
            "status": "EXPERIMENTAL",
            "note": note,
            "inputs": {
                "mandate": INPUTS,
                "artifact": artifact,
                "verifier": {
                    "min_profile": min_profile,
                    "expected_public_key": ed_key.verify_key.encode().hex(),
                    "expected_pq_public_key": pq_pk.hex(),
                },
            },
            "expected": {"valid": valid, "reason": reason},
        }

    # Attacker key substitution artifacts (PQ-K01, PQ-K02). The attacker
    # generates their own keypairs and signs the CORRECT hybrid payload with
    # them, so each artifact is fully self-consistent: every embedded
    # signature verifies against every embedded key. Only the verifier-side
    # trusted-key comparison can reject them.
    attacker_ed_key = SigningKey(bytes.fromhex("02" * 32))
    ATTACKER_PQ_SEED_HEX = "ff" * 32
    attacker_pq_pk, attacker_pq_sk = ML_DSA_87.key_derive(bytes.fromhex(ATTACKER_PQ_SEED_HEX))
    attacker_ed_sig = attacker_ed_key.sign(payload).signature.hex()
    attacker_pq_sig = ML_DSA_87.sign(attacker_pq_sk, payload, ctx=CONTEXT_CREDENTIAL, deterministic=True).hex()

    attacker_pq_artifact = dict(hybrid_artifact)
    attacker_pq_artifact["pq_public_key"] = attacker_pq_pk.hex()
    attacker_pq_artifact["pq_signature"] = attacker_pq_sig

    attacker_ed_artifact = dict(hybrid_artifact)
    attacker_ed_artifact["public_key"] = attacker_ed_key.verify_key.encode().hex()
    attacker_ed_artifact["signature"] = attacker_ed_sig

    stripped = dict(hybrid_artifact)
    stripped["pq_public_key"] = ""
    stripped["pq_signature"] = ""

    dressed = dict(hybrid_artifact)
    dressed["signature"] = classic_sig  # classic sig dressed in hybrid fields

    presented_as_classic = dict(classic_artifact)
    presented_as_classic["signature"] = ed_sig  # hybrid sig verified as classic

    edited = dict(hybrid_artifact)
    edited["profile"] = "MMF-CLASSIC-1"  # weaker profile declared on a hybrid artifact

    fmt_absent = dict(hybrid_artifact)
    fmt_absent["credential_format"] = ""

    fmt_legacy = dict(hybrid_artifact)
    fmt_legacy["credential_format"] = "MMF-CREDENTIAL-v0"

    fmt_forward = dict(hybrid_artifact)
    fmt_forward["credential_format"] = "MMF-CREDENTIAL-v99"

    policy_vectors = [
        policy_entry(
            "PQ-D01",
            "Downgrade: a classic-only credential (no PQ component ever present) is offered to a "
            "verifier configured with min_profile MMF-PQ-HYBRID-1. MUST be rejected with the "
            "distinct reason PROFILE_DOWNGRADE, not a generic bad-signature error (draft 3.4).",
            classic_artifact, "MMF-PQ-HYBRID-1", False, "PROFILE_DOWNGRADE",
        ),
        policy_entry(
            "PQ-D02",
            "Downgrade: a hybrid credential with the PQ fields stripped empty, offered under "
            "min_profile MMF-PQ-HYBRID-1. MUST be rejected as PROFILE_DOWNGRADE.",
            stripped, "MMF-PQ-HYBRID-1", False, "PROFILE_DOWNGRADE",
        ),
        policy_entry(
            "PQ-D03",
            "Downgrade: the artifact declares the weaker profile MMF-CLASSIC-1 on fields that were "
            "signed hybrid. The verifier constructs the payload for the hybrid profile only when "
            "the artifact is hybrid; a classic-declared artifact is verified as classic, and the "
            "hybrid Ed25519 signature does not verify over the classic payload. The declared "
            "profile cannot lower the requirement because the requirement is verifier-side.",
            edited, "MMF-PQ-HYBRID-1", False, "PROFILE_DOWNGRADE",
        ),
        policy_entry(
            "PQ-X01",
            "Cross-profile replay: a classic signature (made over the payload WITHOUT the profile "
            "prefix) is dressed in hybrid fields alongside a valid ML-DSA component. The Ed25519 "
            "component MUST fail over the hybrid payload — 'invalid ed25519 signature'.",
            dressed, "MMF-PQ-HYBRID-1", False, "invalid ed25519 signature",
        ),
        policy_entry(
            "PQ-X02",
            "Cross-profile replay, reverse: the hybrid Ed25519 signature (made over the "
            "profile-prefixed payload) is presented in a classic-shaped artifact. Verified as "
            "classic it MUST fail — 'invalid signature'. Under a hybrid requirement the same "
            "artifact is rejected as PROFILE_DOWNGRADE before signature verification.",
            presented_as_classic, "MMF-CLASSIC-1", False, "invalid signature",
        ),
        policy_entry(
            "PQ-C04",
            "Positive control for the policy layer: the intact hybrid credential under a hybrid "
            "requirement MUST verify as 'credential valid'.",
            hybrid_artifact, "MMF-PQ-HYBRID-1", True, "credential valid",
        ),
        policy_entry(
            "PQ-C05",
            "Coexistence control: the classic credential under the default (classic) requirement "
            "MUST verify as before — nothing changes for operators who do not opt in.",
            classic_artifact, "MMF-CLASSIC-1", True, "credential valid",
        ),
        policy_entry(
            "PQ-F01",
            "Format tampering, absent: the artifact is an otherwise fully valid hybrid credential "
            "but carries an empty credential_format. Both signatures are genuine and untampered, so "
            "only the format gate can reject it: the version constant is part of the cryptographic "
            "contract, and a missing format fails closed before any cryptographic material is "
            "examined (MMF v0.6 no-fallback rule).",
            fmt_absent, "MMF-PQ-HYBRID-1", False, "unsupported credential format",
        ),
        policy_entry(
            "PQ-F02",
            "Format tampering, legacy downgrade: the artifact declares the pre-v0.6 marker "
            "MMF-CREDENTIAL-v0. Genuine signatures cannot save it: a legacy declaration is "
            "rejected outright, and there is no code path that retries verification under the "
            "legacy format.",
            fmt_legacy, "MMF-PQ-HYBRID-1", False, "unsupported credential format",
        ),
        policy_entry(
            "PQ-F03",
            "Format tampering, forward substitution: the artifact declares MMF-CREDENTIAL-v99, a "
            "format the verifier does not know. Unknown or future formats fail closed exactly like "
            "legacy ones; accepting them would let an attacker smuggle semantics the verifier "
            "never agreed to.",
            fmt_forward, "MMF-PQ-HYBRID-1", False, "unsupported credential format",
        ),
        policy_entry(
            "PQ-K01",
            "Trusted-key binding: the artifact's pq_public_key is an attacker-generated ML-DSA-87 "
            "key, and its pq_signature is validly made with that key over the correct hybrid "
            "payload — the artifact is fully self-consistent. The verifier's trusted pair still "
            "names the principal's key, so the artifact MUST be rejected with reason 'credential "
            "signed by unexpected pq key' before any signature verification runs (draft 3.2 "
            "trusted-key binding). A verifier that instead accepts this artifact is accepting any "
            "self-consistent credential, which is the substitution shape section 3.4 exists to "
            "prevent.",
            attacker_pq_artifact, "MMF-PQ-HYBRID-1", False, "credential signed by unexpected pq key",
        ),
        policy_entry(
            "PQ-K02",
            "Trusted-key binding, classical side: the artifact's public_key and signature are an "
            "attacker-generated Ed25519 pair, self-consistently signed over the correct hybrid "
            "payload, while the ML-DSA-87 component is the principal's own and valid. MUST be "
            "rejected with reason 'credential signed by unexpected key' — the Ed25519 comparison "
            "precedes the ML-DSA-87 comparison in the mandated order.",
            attacker_ed_artifact, "MMF-PQ-HYBRID-1", False, "credential signed by unexpected key",
        ),
    ]

    (ROOT / "pq-credential-policy.json").write_text(
        json.dumps(policy_vectors, indent=1) + "\n"
    )
    print(f"wrote {len(policy_vectors)} policy vectors")

    generate_coverage_vectors()





def generate_coverage_vectors() -> None:
    """PQ-E: checkpoint coverage — the vector group exercising draft §3.3's
    recomputation, which the cross-verification vectors cannot because they
    carry no chain.

    The chain is real: five evidence records with correct linkage, generated
    through the reference implementation's own canonical serialization, with
    each record's expected hash pinned so implementations verify their
    reconstruction before they verify coverage. The checkpoint carries a
    fractional timestamp — canonical-number rendering is exercised in situ.
    Mutations are structured operations, not pre-mutated copies, so both
    harnesses apply the identical tamper to the identical bytes.
    """
    import hashlib
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
    from mandata.models import EvidenceRecord
    from mandata.pq import CONTEXT_CHECKPOINT, checkpoint_payload

    # five deterministic records — a small but real enforcement history:
    # two authorizations, a claim, a denial, a settle
    seeds = [
        {"mandate_id": "m-root", "agent": "procurement-bot", "payee": "tesco.com",
             "amount": 1200, "allowed": True, "check": "OK", "status": "AUTHORIZED",
             "currency": "GBP", "tx_id": "tx-001", "event": "DECISION",
             "timestamp": 1700000000.125},
        {"mandate_id": "m-root", "agent": "procurement-bot", "payee": "amazon.co.uk",
             "amount": 3400, "allowed": True, "check": "OK", "status": "AUTHORIZED",
             "currency": "GBP", "tx_id": "tx-002", "event": "DECISION",
             "timestamp": 1700000100.25},
        {"mandate_id": "m-root", "agent": "procurement-bot", "payee": "tesco.com",
             "amount": 1200, "allowed": True, "check": "CLAIM", "status": "CLAIMED",
             "currency": "GBP", "tx_id": "tx-001", "event": "CLAIM",
             "reference": "camt.053-entry-0001", "timestamp": 1700000200.375},
        {"mandate_id": "m-root", "agent": "procurement-bot", "payee": "unknown-shop.example",
             "amount": 500, "allowed": False, "check": "PAYEE", "status": "DENIED",
             "currency": "GBP", "tx_id": "tx-003", "event": "DECISION",
             "timestamp": 1700000300.5},
        {"mandate_id": "m-root", "agent": "procurement-bot", "payee": "amazon.co.uk",
             "amount": 3400, "allowed": True, "check": "SETTLE", "status": "SETTLED",
             "currency": "GBP", "tx_id": "tx-002", "event": "SETTLE",
             "reference": "camt.053-entry-0002", "timestamp": 1700000400.625},
    ]
    prev = "0" * 64
    chain = []
    for seed in seeds:
        rec = EvidenceRecord(prev_hash=prev, detail="", **seed)
        chain.append({
            **{k: seed[k] for k in (
                "mandate_id", "agent", "payee", "amount", "currency",
                "allowed", "check", "status", "tx_id", "event", "timestamp")},
            "reference": seed.get("reference", ""),
            "expected_prev_hash": prev,
            "expected_hash": rec.hash,
        })
        prev = rec.hash

    # checkpoint over all five — fractional timestamp exercises the
    # canonical-number rule inside a real signed payload
    cp_ts = 1700000500.5
    payload = checkpoint_payload(chain[-1]["expected_hash"], len(chain), cp_ts)
    pq_pk, pq_sk = ML_DSA_87.key_derive(bytes.fromhex(PQ_SEED_HEX))
    pq_sig = ML_DSA_87.sign(pq_sk, payload, ctx=CONTEXT_CHECKPOINT, deterministic=True).hex()

    # payload hash pinned so implementations can verify payload construction
    # before they verify the signature over it
    vector = {
        "id": "PQ-E",
        "kind": "pq-checkpoint-coverage",
        "status": "EXPERIMENTAL",
        "note": (
            "Coverage means recomputation (draft 3.3): a conforming implementation MUST recompute "
            "the hash chain over the first record_count records and require it to end at head_hash. "
            "The chain below is real — correct linkage, pinned per-record hashes. Each case applies "
            "the structured mutation to the pristine chain or checkpoint and states the coverage "
            "verdict. Signature validity is out of scope here: these vectors test the recomputation "
            "logic, not signature verification (pq-credential-sign.json covers that). The checkpoint "
            "signature is nevertheless valid and deterministic, so the positive case is end-to-end."
        ),
        "ed25519_seed_hex": ED_SEED_HEX,
        "mldsa87_seed_hex": PQ_SEED_HEX,
        "mldsa87_public_key_hex": pq_pk.hex(),
        "chain": chain,
        "checkpoint": {
            "head_hash": chain[-1]["expected_hash"],
            "record_count": len(chain),
            "timestamp": cp_ts,
            "payload_hex": payload.hex(),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "mldsa87_signature_deterministic": pq_sig,
        },
        "cases": [
            {
                "id": "PQ-E01",
                "mutation": {"op": "none"},
                "expected_coverage": True,
                "note": "Pristine chain, pristine checkpoint — coverage MUST verify.",
            },
            {
                "id": "PQ-E02",
                "mutation": {"op": "set_field", "index": 1, "field": "amount", "value": 3401},
                "expected_coverage": False,
                "note": (
                    "Content of a middle record altered. The recomputed hash of record 1 no longer "
                    "matches the prev_hash carried by record 2 — linkage breaks. History cannot be "
                    "rewritten without breaking coverage."
                ),
            },
            {
                "id": "PQ-E03",
                "mutation": {"op": "truncate", "length": 4},
                "expected_coverage": False,
                "note": (
                    "Chain shorter than record_count. Coverage MUST fail rather than verify a "
                    "truncated prefix — the checkpoint's claim about how much history it covers "
                    "is itself binding."
                ),
            },
            {
                "id": "PQ-E04",
                "mutation": {"op": "swap", "a": 1, "b": 2},
                "expected_coverage": False,
                "note": (
                    "Two records reordered. Every record carries its position implicitly in its "
                    "prev_hash, so reordering breaks linkage at the first swapped boundary — "
                    "history cannot be resequenced."
                ),
            },
            {
                "id": "PQ-E05",
                "mutation": {"op": "checkpoint_count", "value": 6},
                "expected_coverage": False,
                "note": (
                    "Checkpoint claims more records than the chain holds. The count is part of "
                    "the signed claim; a chain too short to satisfy it MUST fail coverage."
                ),
            },
            {
                "id": "PQ-E06",
                "mutation": {"op": "set_field", "index": 4, "field": "payee", "value": "attacker.example"},
                "expected_coverage": False,
                "note": (
                    "Content of the final covered record altered. No subsequent linkage can catch "
                    "this — the terminal recomputed hash itself must differ from head_hash. The "
                    "case exists because an implementation that checks linkage but forgets the "
                    "final comparison passes E02–E05 and fails here."
                ),
            },
        ],
    }
    # directory convention: every pq-*.json file is a list of entries, so the
    # generic parametrized consumer can iterate it; the coverage entry is a
    # single group object consumed by the dedicated harnesses
    (ROOT / "pq-checkpoint-coverage.json").write_text(
        json.dumps([vector], indent=1) + "\n"
    )
    print(f"wrote coverage vector file with {len(vector['cases'])} cases over a {len(chain)}-record chain")

if __name__ == "__main__":
    main()
