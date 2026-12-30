"""Signed revalidation instructions (intent/CONFIRM draft §2.3.1).

Revalidation extends effective spending authority — it restores decayed
confirmation thresholds and renews stale mandates — so it receives the same
security treatment as granting authority in the first place. The instruction
is an artifact signed by the principal; a bare caller reaching
``revalidate()`` can do nothing without the principal's key.

Replay protection is three independent mechanisms, each closing a different
reuse shape: freshness (the instruction is a short-lived delivery artifact),
monotonicity (an older signed instruction cannot rewind the clock once a
newer signal has landed), and uniqueness (the evidence chain is the replay
registry for instruction identifiers).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .models import canonical_number, lp_fields

PROFILE_REVALIDATION = "MMF-REVALIDATION-1"


def revalidation_id_for(
    mandate_id: str,
    principal: str,
    revalidated_at: float,
    instruction_expires_at: float,
) -> str:
    """The content-addressed instruction identifier (draft §2.3.1): a digest
    of everything the instruction asserts, so the evidence chain's hashed
    ``reference`` field commits to the instruction's content — not to a
    random nonce that says nothing about it. The signature is excluded from
    the digest: the id identifies the authorised content, while a separate
    artifact commitment binds the complete signed instruction — two distinct
    properties, neither relying on signature uniqueness.
    """
    digest = hashlib.sha256(
        lp_fields(
            PROFILE_REVALIDATION,
            mandate_id,
            principal,
            canonical_number(revalidated_at),
            canonical_number(instruction_expires_at),
        ).encode()
    ).hexdigest()
    return "rv_" + digest


def revalidation_payload(
    revalidation_id: str,
    mandate_id: str,
    principal: str,
    revalidated_at: float,
    instruction_expires_at: float,
) -> bytes:
    """Canonical signed message (draft §2.3.1): profile first, then the five
    instruction fields, length-prefixed so no field boundary can shift."""
    return lp_fields(
        PROFILE_REVALIDATION,
        revalidation_id,
        mandate_id,
        principal,
        canonical_number(revalidated_at),
        canonical_number(instruction_expires_at),
    ).encode()


@dataclass
class RevalidationInstruction:
    """A principal-signed renewal of the freshness signal on one mandate.

    Carries no public key: the verifier's trust input is the pinned principal
    key from its own configuration, exactly as with credentials. An artifact
    that arrives naming its own authority is accepted on nobody's terms.
    """

    revalidation_id: str
    mandate_id: str
    principal: str
    revalidated_at: float
    instruction_expires_at: float
    signature: str  # hex — Ed25519 over revalidation_payload

    def payload(self) -> bytes:
        return revalidation_payload(
            self.revalidation_id,
            self.mandate_id,
            self.principal,
            self.revalidated_at,
            self.instruction_expires_at,
        )


def sign_revalidation(
    mandate_id: str,
    principal: str,
    revalidated_at: float,
    instruction_expires_at: float,
    seed: bytes,
) -> RevalidationInstruction:
    """Principal-side: sign a revalidation instruction. ``seed`` is the
    principal's raw 32-byte Ed25519 seed — the same key whose verify half the
    verifier pins for this principal's credentials. The identifier is
    content-addressed: callers neither choose nor influence it."""
    rid = revalidation_id_for(
        mandate_id, principal, revalidated_at, instruction_expires_at
    )
    payload = revalidation_payload(
        rid, mandate_id, principal, revalidated_at, instruction_expires_at
    )
    sig = SigningKey(seed).sign(payload).signature.hex()
    return RevalidationInstruction(
        revalidation_id=rid,
        mandate_id=mandate_id,
        principal=principal,
        revalidated_at=revalidated_at,
        instruction_expires_at=instruction_expires_at,
        signature=sig,
    )


def artifact_digest_for(instruction: RevalidationInstruction) -> str:
    """Full SHA-256 commitment to the complete canonical signed instruction —
    every content field plus the signature itself. This is the evidence
    commitment carried in the REVALIDATED record's hashed payload. It does
    not rely on any signature-uniqueness property: the chain commits
    byte-for-byte to the artifact as presented, so replacing any bit of it —
    content or signature — is detectable regardless of how the signature
    was produced."""
    return hashlib.sha256(
        lp_fields(
            PROFILE_REVALIDATION,
            instruction.revalidation_id,
            instruction.mandate_id,
            instruction.principal,
            canonical_number(instruction.revalidated_at),
            canonical_number(instruction.instruction_expires_at),
            instruction.signature,
        ).encode()
    ).hexdigest()


def instruction_json(instruction: RevalidationInstruction) -> str:
    """The complete signed instruction as canonical JSON (sorted keys,
    numbers in MMF canonical form) — the form embedded in the REVALIDATED
    evidence record's advisory detail, so the chain itself carries the
    artifact an assessor needs to verify the authorisation."""
    fields = {
        "instruction_expires_at": canonical_number(instruction.instruction_expires_at),
        "mandate_id": json.dumps(instruction.mandate_id),
        "principal": json.dumps(instruction.principal),
        "revalidated_at": canonical_number(instruction.revalidated_at),
        "revalidation_id": json.dumps(instruction.revalidation_id),
        "signature": json.dumps(instruction.signature),
    }
    return "{" + ",".join(f'"{k}":{v}' for k, v in sorted(fields.items())) + "}"


def verify_revalidation_signature(
    instruction: RevalidationInstruction, expected_public_key_hex: str
) -> bool:
    """Verify the instruction signature against the verifier-pinned principal
    key — never against any key the instruction might carry."""
    try:
        VerifyKey(bytes.fromhex(expected_public_key_hex)).verify(
            instruction.payload(), bytes.fromhex(instruction.signature)
        )
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False
