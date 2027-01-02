"""P6 production evidence integration (EXPERIMENTAL).

Trust-sequence anchor records are appended to the production evidence chain
as the typed TRUST-ANCHOR record version, carrying the digest of the anchor
artifact. This gives one audit surface: the production chain itself commits
to which anchor artifacts existed and in which order they were recorded,
so removal or reordering of anchor references is as detectable as any other
evidence tampering.

The integration is strictly additive. It never modifies v0.6.0 record
types, fields, hash computation or verification semantics: the digest
field is tagged and appended only when present, so records without it
serialise byte-identically to the frozen baseline. Historical records are
never reinterpreted or re-canonicalized. When the experimental integration
is not used, no TRUST-ANCHOR record is ever created and operation is
byte-identical v0.6.0 behavior.
"""

from __future__ import annotations

import hashlib

from ..evidence import EvidenceLog


class IntegrationError(ValueError):
    """Integration contract violations."""


def anchor_artifact_digest(artifact_bytes: bytes) -> str:
    """The lowercase hex SHA-256 digest binding one anchor artifact into a
    production TRUST-ANCHOR record. The artifact bytes are the canonical
    artifact exactly as validated; the digest commits byte-for-byte, so a
    substituted artifact can never match the record."""
    if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
        raise IntegrationError("the anchor artifact must be non-empty bytes")
    return hashlib.sha256(artifact_bytes).hexdigest()


def record_trust_anchor(evidence_log: EvidenceLog, artifact_bytes: bytes, timestamp: float) -> object:
    """Append one TRUST-ANCHOR record binding a validated anchor artifact
    into the production evidence chain. The artifact must already be
    validated: this function binds bytes, it does not establish their
    validity, and recording an unvalidated artifact would commit the chain
    to evidence that was never verified. Operational fields are empty
    because trust anchoring is infrastructure operation, not a payment
    decision: no mandate, agent or amount semantics attach."""
    if not isinstance(evidence_log, EvidenceLog):
        raise IntegrationError("integration appends to the production evidence log")
    digest = anchor_artifact_digest(artifact_bytes)
    return evidence_log.append(
        mandate_id="",
        agent="",
        payee="",
        amount=None,
        allowed=False,
        check="trust-anchor",
        timestamp=timestamp,
        event="TRUST-ANCHOR",
        anchor_digest=digest,
    )
