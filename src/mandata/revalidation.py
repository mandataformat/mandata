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

import secrets
from dataclasses import dataclass

from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

from .models import canonical_number, lp_fields

PROFILE_REVALIDATION = "MMF-REVALIDATION-1"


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
    revalidation_id: str | None = None,
) -> RevalidationInstruction:
    """Principal-side: sign a revalidation instruction. ``seed`` is the
    principal's raw 32-byte Ed25519 seed — the same key whose verify half the
    verifier pins for this principal's credentials."""
    rid = revalidation_id or "rv_" + secrets.token_hex(16)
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
