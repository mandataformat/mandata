"""P6 anchor and observation artifacts: creation and validation (EXPERIMENTAL).

The authenticated context binding of the contract: the canonical
trust-anchor-context bytes are the ONLY source of the five context fields.
A verifier extracting domain, sequence identity, format version, position
or head from unauthenticated artifact metadata, or accepting a context not
covering all five, is a conformance failure. The schemas make the rule
structural: context bytes are opaque inside the anchor artifact, so the
only way to know the context is to decode the authenticated bytes.
"""

from __future__ import annotations

import dataclasses

from .anchorschemas import ANCHOR_CONTEXT_SCHEMA, ANCHOR_SCHEMA, ANCHOR_SCHEMAS, OBSERVATION_SCHEMA
from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .trustchain import CHAIN_FORMAT_VERSION, chain_head


class AnchorError(ValueError):
    """Malformed anchor or observation artifacts, or violations of the
    context-binding rules. Fail-closed refusals, never silent corrections."""


def _require_bytes(value: bytes, what: str) -> None:
    if not isinstance(value, bytes) or not value:
        raise AnchorError(f"{what} must be non-empty bytes")


def encode_anchor_context(
    trust_domain: str,
    sequence_identity: bytes,
    position: int,
    chain_head_bytes: bytes,
) -> bytes:
    """The canonical authenticated context: all five fields or nothing."""
    if not isinstance(trust_domain, str) or not trust_domain:
        raise AnchorError("trust domain must be a non-empty string")
    if not isinstance(sequence_identity, bytes) or len(sequence_identity) != 32:
        raise AnchorError("sequence identity must be a 32-byte digest")
    if isinstance(position, bool) or not isinstance(position, int) or position < 1:
        raise AnchorError("anchor positions are positive integers")
    if not isinstance(chain_head_bytes, bytes) or len(chain_head_bytes) != 32:
        raise AnchorError("chain head must be a 32-byte digest")
    return encode_artifact(
        ANCHOR_CONTEXT_SCHEMA,
        {
            "trust_domain": trust_domain,
            "sequence_identity": sequence_identity,
            "chain_format_version": CHAIN_FORMAT_VERSION,
            "position": position,
            "chain_head": chain_head_bytes,
        },
    )


def decode_anchor_context(data: bytes) -> dict:
    """Strictly decode authenticated context bytes. Unknown versions fail
    closed; the format version in the context must be one this implementation
    constructs, because comparing or verifying across versions silently is
    exactly the confusion the version field exists to prevent."""
    try:
        schema, values = decode_artifact(data, ANCHOR_SCHEMAS)
    except ArtifactError as exc:
        raise AnchorError(f"malformed anchor context: {exc}") from exc
    if schema is not ANCHOR_CONTEXT_SCHEMA:
        raise AnchorError("artifact is not an anchor context")
    if values["chain_format_version"] != CHAIN_FORMAT_VERSION:
        raise AnchorError("unsupported chain format version: cross-version verification never happens silently")
    return values


def build_anchor_artifact(
    anchor_context: bytes,
    medium_identity: str,
    medium_proof: bytes,
    witness_material: bytes | None = None,
) -> bytes:
    """Assemble the typed anchor artifact. The context must itself decode
    strictly: an artifact wrapping malformed authenticated bytes is malformed,
    because validating the wrapper while ignoring the payload would invert
    the authentication's purpose."""
    decode_anchor_context(anchor_context)
    if not isinstance(medium_identity, str) or not medium_identity:
        raise AnchorError("anchor artifacts require the medium identity")
    _require_bytes(medium_proof, "medium proof")
    if witness_material is not None and not isinstance(witness_material, bytes):
        raise AnchorError("witness material must be bytes or absent")
    return encode_artifact(
        ANCHOR_SCHEMA,
        {
            "anchor_context": anchor_context,
            "medium_identity": medium_identity,
            "medium_proof": medium_proof,
            "witness_material": witness_material,
        },
    )


@dataclasses.dataclass(frozen=True)
class DecodedAnchor:
    """An anchor artifact with every layer validated except the medium proof
    and witness evaluation: context strictly decoded, structure strict."""

    context: dict
    context_bytes: bytes
    medium_identity: str
    medium_proof: bytes
    witness_material: bytes | None


def decode_anchor(data: bytes) -> DecodedAnchor:
    """Strictly decode an anchor artifact and its embedded context. The
    context fields are available ONLY from the authenticated bytes: this is
    the structural enforcement of the context-binding rule."""
    try:
        schema, values = decode_artifact(data, ANCHOR_SCHEMAS)
    except ArtifactError as exc:
        raise AnchorError(f"malformed anchor artifact: {exc}") from exc
    if schema is not ANCHOR_SCHEMA:
        raise AnchorError("artifact is not a trust anchor")
    context = decode_anchor_context(values["anchor_context"])
    return DecodedAnchor(
        context=context,
        context_bytes=values["anchor_context"],
        medium_identity=values["medium_identity"],
        medium_proof=values["medium_proof"],
        witness_material=values["witness_material"],
    )


def create_anchor(events, trust_domain: str, position: int, medium, witness_material: bytes | None = None) -> bytes:
    """Compute the chain to position and anchor it through the medium.

    The artifact is assembled only after the medium returns proof bytes:
    an anchor that claims coverage without a validated medium interaction
    never exists, because creating artifact-shaped bytes first and hoping
    for proof later is how false availability is born. Medium unavailability
    propagates as MediumUnavailable, distinct from validation failure."""
    events = tuple(events)
    if isinstance(position, bool) or not isinstance(position, int) or position < 1 or position > len(events):
        raise AnchorError("anchor position must cover committed history")
    head = chain_head(events[:position], trust_domain)
    from .trustchain import sequence_identity_for

    seq_id = sequence_identity_for(trust_domain, events[0].event_bytes)
    context = encode_anchor_context(trust_domain, seq_id, position, head)
    proof = medium.submit(context)  # raises MediumUnavailable when down
    return build_anchor_artifact(context, medium.identity, proof, witness_material)


def encode_observation(
    trust_domain: str,
    sequence_identity: bytes,
    position: int,
    chain_head_bytes: bytes,
    observed_at_ms: int,
    observer: str,
    authentication: str,
) -> bytes:
    """The content-bound observation artifact. Every binding mandatory:
    domain, sequence identity, format version, position, head, trusted time
    and provenance. An observation missing any of these is not
    security-relevant and must not be consumed as one."""
    if not isinstance(observer, str) or not observer:
        raise AnchorError("observations require an observer identity: anonymous evidence has no evaluable weight")
    if not isinstance(authentication, str) or not authentication:
        raise AnchorError("observations require an authentication claim")
    if isinstance(observed_at_ms, bool) or not isinstance(observed_at_ms, int) or observed_at_ms < 0:
        raise AnchorError("observation time must be a non-negative integer millisecond value")
    if not isinstance(trust_domain, str) or not trust_domain:
        raise AnchorError("trust domain must be a non-empty string")
    if not isinstance(sequence_identity, bytes) or len(sequence_identity) != 32:
        raise AnchorError("sequence identity must be a 32-byte digest")
    if isinstance(position, bool) or not isinstance(position, int) or position < 1:
        raise AnchorError("observed positions are positive integers")
    if not isinstance(chain_head_bytes, bytes) or len(chain_head_bytes) != 32:
        raise AnchorError("chain head must be a 32-byte digest")
    return encode_artifact(
        OBSERVATION_SCHEMA,
        {
            "trust_domain": trust_domain,
            "sequence_identity": sequence_identity,
            "chain_format_version": CHAIN_FORMAT_VERSION,
            "position": position,
            "chain_head": chain_head_bytes,
            "observed_at_ms": observed_at_ms,
            "observer": observer,
            "authentication": authentication,
        },
    )


def decode_observation(data: bytes) -> dict:
    try:
        schema, values = decode_artifact(data, ANCHOR_SCHEMAS)
    except ArtifactError as exc:
        raise AnchorError(f"malformed observation: {exc}") from exc
    if schema is not OBSERVATION_SCHEMA:
        raise AnchorError("artifact is not an observation")
    if values["chain_format_version"] != CHAIN_FORMAT_VERSION:
        raise AnchorError("unsupported chain format version")
    return values


@dataclasses.dataclass(frozen=True)
class AnchorValidation:
    """The outcome of validating one anchor artifact against a medium.
    valid is true only when the artifact is well-formed AND the medium's
    proof validates over the exact authenticated context bytes. reason is
    machine-readable. unavailable is distinct: validation could not be
    attempted because the medium is unreachable, which composes differently
    in outage logic than invalidity does."""

    valid: bool
    reason: str
    anchor: DecodedAnchor | None
    # The authenticated timestamp extracted from the validated medium proof,
    # or None when the proof carries none. Integrity-protected by the
    # medium's signature over the receipt bytes: this is the only recording
    # time anchoring operations ever trust.
    proof_timestamp_ms: int | None = None


def validate_anchor(data: bytes, medium) -> AnchorValidation:
    """Validate an anchor artifact against its medium integration.

    The medium identity inside the artifact must match the medium being
    asked: presenting a valid artifact to the wrong integration is invalid,
    because the medium binding is part of what the proof authenticates.
    The proof validates over the exact authenticated context bytes, never
    over a reconstruction: validation recomputes nothing and trusts nothing
    outside the signed bytes."""
    try:
        anchor = decode_anchor(data)
    except AnchorError as exc:
        return AnchorValidation(False, f"malformed: {exc}", None)
    if anchor.medium_identity != medium.identity:
        return AnchorValidation(False, "medium_identity_mismatch", anchor)
    if not medium.validate_proof(anchor.context_bytes, anchor.medium_proof):
        return AnchorValidation(False, "medium_proof_invalid", anchor)
    proof_time = None
    extractor = getattr(medium, "proof_timestamp_ms", None)
    if callable(extractor):
        proof_time = extractor(anchor.context_bytes, anchor.medium_proof)
    return AnchorValidation(True, "valid", anchor, proof_time)
