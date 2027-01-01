"""Credential signing — bind a mandate cryptographically to an agent identity.

MMF v0.6 canonical credential format (spec: drafts/mmf-v0.6-canonical-format.md).
A credential is the portable, verifiable form of a mandate: the principal's
key signs the canonical encoding of the format constant, mandate identity,
agent, bounds hash and expiry. Verification is single-version with no legacy
path: anything that is not exactly MMF-CREDENTIAL-v1 fails closed, because
every pre-v0.6 canonicalization is vulnerable (issue #106 audit) and a
verifier that retries older formats after failure is itself the attack
surface.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .canon import (
    MAX_SAFE_MS,
    canonical_mandate_bytes,
    entry,
    expiry_ms_from,
    ms_ceil,
    ms_floor,
    v_int,
    v_string,
)
from .models import Mandate

# The format version is a cryptographic contract, independent of the
# specification and package versions. It is inside the signed payload, so
# changing the declared format invalidates the signature.
CREDENTIAL_FORMAT = "MMF-CREDENTIAL-v1"

def expiry_ms(mandate: Mandate) -> int:
    """The credential expiry in integer milliseconds: floor of issuance plus
    validity window. Computed from the un-normalized issuance and floored
    once, so normalization never expands either boundary of the intended
    window: issuance ceilings in the canonical mandate encoding, expiry
    floors here, and the signed window is never longer than the principal's
    duration."""
    return expiry_ms_from(mandate.issued_at, mandate.bounds.expires_in_days)


def bounds_hash(mandate: Mandate) -> str:
    """Canonical hash over the complete signed field set of the mandate:
    every identity, authority and policy field in the classification
    registry, in spec-fixed order, with null, empty, zero and false all
    distinctly encoded. Coverage completeness is enforced structurally by
    the registry tests, not by this docstring."""
    return hashlib.sha256(canonical_mandate_bytes(mandate)).hexdigest()


def chain_digest(chain) -> str:
    """Digest of a full delegation chain's authority: SHA-256 over the
    count-prefixed concatenation of each node's canonical encoding plus a
    tagged entry carrying its effective expiry boundary, in chain order.
    Stored with every authorization so dispatch can verify that the
    authority the decision was made under is the authority still presented —
    a freshly issued credential for mutated authority must not legitimize an
    existing authorization.

    The expiry entry is required because canonical issuance rounds upward
    (ms_ceil) while the effective expiry derives from the exact issuance
    timestamp and rounds downward: two issuance timestamps inside the same
    millisecond share canonical bytes yet can end authority one millisecond
    apart. Binding the derived boundary makes the digest commit to the full
    effective validity window, so no mutation invisible to the canonical
    form can move where authority ends."""
    nodes = list(chain)
    body = str(len(nodes)).encode("ascii") + b":" + b"".join(
        canonical_mandate_bytes(node) + entry("effective_expiry_ms", *v_int(node.expires_at_ms()))
        for node in nodes
    )
    return hashlib.sha256(body).hexdigest()


def _payload(mandate_id: str, agent: str, bh: str, expires_at_ms: int) -> bytes:
    """The signed bytes: canonical entries in spec-fixed order, format
    constant first so the version itself is inside the signature."""
    return b"".join([
        entry("credential_format", *v_string(CREDENTIAL_FORMAT)),
        entry("mandate_id", *v_string(mandate_id)),
        entry("agent", *v_string(agent)),
        entry("bounds_hash", *v_string(bh)),
        entry("expires_at", *v_int(expires_at_ms)),
    ])


@dataclass(frozen=True)
class Credential:
    """A signed binding: principal's key vouches for (mandate, agent, bounds, expiry).

    ``expires_at_ms`` is integer Unix milliseconds, floor-normalized.
    ``credential_format`` identifies the cryptographic contract; it is not
    optional metadata."""

    mandate_id: str
    agent: str
    bounds_hash: str
    expires_at_ms: int
    signature: str  # hex
    public_key: str  # hex — principal's verify key
    credential_format: str = CREDENTIAL_FORMAT

    def payload(self) -> bytes:
        return _payload(self.mandate_id, self.agent, self.bounds_hash, self.expires_at_ms)


def issue_credential(mandate: Mandate, signing_key: SigningKey) -> Credential:
    """Principal signs a credential for a mandate + agent. The only migration
    path for legacy credentials: fresh issuance, from mandate definitions the
    principal independently trusts — never automated upgrade of a potentially
    altered mandate object."""
    bh = bounds_hash(mandate)
    exp = expiry_ms(mandate)
    signature = signing_key.sign(_payload(mandate.mandate_id, mandate.agent, bh, exp))
    return Credential(
        mandate_id=mandate.mandate_id,
        agent=mandate.agent,
        bounds_hash=bh,
        expires_at_ms=exp,
        signature=signature.signature.hex(),
        public_key=signing_key.verify_key.encode().hex(),
    )


def verify_credential(
    credential: Credential,
    mandate: Mandate,
    expected_public_key: str,
    at: float | None = None,
) -> tuple[bool, str]:
    """Verify a credential against a mandate + the principal's known public key.

    Single-version verification. The format check is first and unconditional:
    a missing, foreign or legacy format rejects before any cryptographic
    material is examined, and there is no code path that retries verification
    under an older format after failure. Authenticity checks (format, key
    binding, canonical hash, signature) precede the validity window: a
    credential is first established as genuine, then evaluated for currency.
    The verification clock floors and the expiry boundary is exclusive, so
    normalization can never accept before signed issuance or beyond signed
    expiry. Returns (ok, reason)."""
    at = time.time() if at is None else at

    if getattr(credential, "credential_format", None) != CREDENTIAL_FORMAT:
        return False, "unsupported credential format"
    if (
        not isinstance(credential.expires_at_ms, int)
        or isinstance(credential.expires_at_ms, bool)
        or not 0 <= credential.expires_at_ms <= MAX_SAFE_MS
    ):
        # Wire-format integer rule (MMF v0.6): artifact integer fields must be
        # integer-valued AND inside the IEEE-754 exact-integer range, because
        # a JSON parser in another language represents them as doubles. An
        # out-of-range value parses exactly in Python but rounds silently in
        # JavaScript, so accepting it here would diverge the verification
        # outcome across implementations. Python's internal interface may be
        # stricter (rejecting integral floats); the wire outcomes are identical.
        return False, "malformed credential expiry"
    if credential.public_key != expected_public_key:
        return False, "credential signed by unexpected key"
    if credential.mandate_id != mandate.mandate_id:
        return False, "credential is for a different mandate"
    if credential.agent != mandate.agent:
        return False, "credential is for a different agent"
    if credential.bounds_hash != bounds_hash(mandate):
        return False, "bounds altered since credential issued"
    try:
        # The verifier constructs the canonical payload from the fields rather
        # than trusting the artifact's own payload construction, so a foreign
        # or hybrid artifact type verifies against bytes its signer never made.
        VerifyKey(bytes.fromhex(credential.public_key)).verify(
            _payload(
                credential.mandate_id,
                credential.agent,
                credential.bounds_hash,
                credential.expires_at_ms,
            ),
            bytes.fromhex(credential.signature),
        )
    except (BadSignatureError, ValueError, TypeError):
        return False, "invalid signature"
    # Validity window in integer milliseconds: signed issuance (ceiled) to
    # signed expiry (floored), with the verification instant floored and the
    # expiry boundary exclusive. Flooring the verification clock can never
    # accept before issuance or beyond the floored expiry: the normalization
    # of every boundary is in the authority-contracting direction.
    now_ms = ms_floor(at)
    if now_ms < ms_ceil(mandate.issued_at):
        return False, "credential not yet valid"
    if now_ms >= credential.expires_at_ms:
        return False, "credential expired"
    return True, "credential valid"


