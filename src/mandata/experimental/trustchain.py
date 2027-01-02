"""P6: trust-sequence integrity chain construction (EXPERIMENTAL).

The retained detached proofs authenticate each event's authorization. They
do not authenticate the sequence: positions are numbers the store assigns,
and nothing in any artifact claims membership in a particular history. This
module is the canonical construction that closes that gap: a sequential
hash chain over everything P4/P5 retains per committed event, computable
from the exported sequence alone, byte-identical across languages.

Per the approved contract (spec/drafts/mmf-p6-evidence-anchoring-contract.md):

- Each link commits, in one length-prefixed domain-separated canonical form:
  the chain purpose/version separator, chain format version, trust domain,
  stable sequence identity, event position, canonical event bytes exactly
  as committed, every retained proof byte string under its role, the trusted
  application time and the predecessor link hash.
- The genesis link commits the empty predecessor: 32 zero bytes.
- The stable sequence identity derives from the domain and the first event's
  canonical bytes, so a re-bootstrapped domain produces a different identity
  and commitments across instantiations can never be confused.
- Verification is total: positions must be exactly the dense 1-based
  sequence, every field must be present and well-formed, and there is no
  partial-verification mode.
- The chain is sequential by deliberate decision: no Merkle construction.
  Extension verification is linear in the distance between checkpoints.

This module performs construction and recomputation only. It does not know
what anchoring media, witnesses or policies are: those live in the anchor
and policy modules. It also does not authenticate anything by itself: the
chain is the commitment substrate anchors and observations bind.
"""

from __future__ import annotations

import hashlib

from ..canon import canonical_bytes, entry, v_bytes, v_int, v_null, v_string
from .store import MAX_TIME_MS

CHAIN_FORMAT_VERSION = 1
LINK_SEPARATOR = "MMF-TRUSTCHAIN-LINK-v1"
SEQUENCE_ID_SEPARATOR = "MMF-TRUST-SEQUENCE-ID-v1"

# The empty predecessor of the first link: 32 zero bytes, matching the
# production chain's genesis discipline of a fixed distinguished value that
# no real hash output can meaningfully collide with by construction.
GENESIS_PREDECESSOR = bytes(32)


class ChainError(ValueError):
    """Chain construction or continuity violations: malformed inputs,
    non-dense positions, wrong types. These are fail-closed refusals."""


def _validate_link_inputs(
    trust_domain: str,
    sequence_identity: bytes,
    position: int,
    event_bytes: bytes,
    applied_at_ms: int,
    predecessor_hash: bytes,
) -> None:
    if not isinstance(trust_domain, str) or not trust_domain:
        raise ChainError("trust domain must be a non-empty string")
    if not isinstance(sequence_identity, bytes) or len(sequence_identity) != 32:
        raise ChainError("sequence identity must be a 32-byte digest")
    if isinstance(position, bool) or not isinstance(position, int) or position < 1:
        raise ChainError("chain positions are positive integers")
    if not isinstance(event_bytes, bytes) or not event_bytes:
        raise ChainError("event bytes must be non-empty bytes")
    if isinstance(applied_at_ms, bool) or not isinstance(applied_at_ms, int):
        raise ChainError("application time must be an integer millisecond value")
    if applied_at_ms < 0 or applied_at_ms > MAX_TIME_MS:
        raise ChainError("application time outside the representable integer millisecond range")
    if not isinstance(predecessor_hash, bytes) or len(predecessor_hash) != 32:
        raise ChainError("predecessor hash must be a 32-byte digest")


def encode_proofs(proofs) -> bytes:
    """Canonical encoding of the retained proof mapping: a count-prefixed
    concatenation of full canonical entries, one per role, sorted byte-wise
    over the encoded entry form. Sorting the encoded entries (never the
    role strings themselves) keeps the ordering identical across languages,
    because Python's codepoint order and JavaScript's UTF-16 code-unit order
    diverge exactly where a naive string sort would. Absent proofs encode
    as explicit null: nothing is ever represented by omission.

    Roles must be non-empty strings and unique by construction of the
    mapping. Two roles whose entries encoded identically would be the same
    role, so duplicate confusion cannot arise."""
    items = []
    for role, proof in proofs.items():
        if not isinstance(role, str) or not role:
            raise ChainError("proof roles must be non-empty strings")
        if proof is None:
            tag, value = v_null()
        elif isinstance(proof, bytes):
            tag, value = v_bytes(proof)
        else:
            raise ChainError("proofs must be bytes or explicit null")
        items.append(entry(role, tag, value))
    items.sort()
    return str(len(items)).encode("ascii") + b":" + b"".join(items)


def encode_link_preimage(
    trust_domain: str,
    sequence_identity: bytes,
    position: int,
    event_bytes: bytes,
    proofs,
    applied_at_ms: int,
    predecessor_hash: bytes,
) -> bytes:
    """The canonical link preimage: entries in fixed order, composed entirely
    from production canonical primitives. The proofs mapping encodes as a
    canonical count-prefixed collection under the "proofs" field, tagged as
    opaque bytes of the collection body so the field structure is uniform."""
    _validate_link_inputs(
        trust_domain, sequence_identity, position, event_bytes, applied_at_ms, predecessor_hash
    )
    proof_body = encode_proofs(proofs or {})
    return canonical_bytes(
        [
            entry("separator", *v_string(LINK_SEPARATOR)),
            entry("chain_format_version", *v_int(CHAIN_FORMAT_VERSION)),
            entry("trust_domain", *v_string(trust_domain)),
            entry("sequence_identity", *v_bytes(sequence_identity)),
            entry("position", *v_int(position)),
            entry("event_bytes", *v_bytes(event_bytes)),
            entry("proofs", b"y", proof_body),
            entry("applied_at_ms", *v_int(applied_at_ms)),
            entry("predecessor_hash", *v_bytes(predecessor_hash)),
        ]
    )


def compute_link_hash(
    trust_domain: str,
    sequence_identity: bytes,
    position: int,
    event_bytes: bytes,
    proofs,
    applied_at_ms: int,
    predecessor_hash: bytes,
) -> bytes:
    """sha256 of the canonical link preimage: 32 bytes."""
    return hashlib.sha256(
        encode_link_preimage(
            trust_domain,
            sequence_identity,
            position,
            event_bytes,
            proofs,
            applied_at_ms,
            predecessor_hash,
        )
    ).digest()


def sequence_identity_for(trust_domain: str, genesis_event_bytes: bytes) -> bytes:
    """The stable sequence identity: sha256 of a canonical binding of the
    trust domain and the first event's canonical bytes. Distinct from the
    domain itself, so a re-bootstrapped domain (new genesis, whether
    legitimate recovery or adversarial reset) produces a different identity
    and no commitment can migrate across instantiations. Derivation is
    deterministic and content-bound: deployments do not choose identities,
    because a chosen identity could be chosen to collide.

    The replay property is deliberate and load-bearing: an identical genesis
    replayed in the same domain derives the SAME identity, never a new one,
    so a replay cannot masquerade as a fresh sequence escaping the original's
    checkpoint continuity requirements. Legitimate re-bootstrap therefore
    REQUIRES a distinct, independently authorized genesis: distinct content
    is what makes the new sequence distinguishable, and independent
    authorization is what makes it legitimate."""
    if not isinstance(trust_domain, str) or not trust_domain:
        raise ChainError("trust domain must be a non-empty string")
    if not isinstance(genesis_event_bytes, bytes) or not genesis_event_bytes:
        raise ChainError("genesis event bytes must be non-empty bytes")
    preimage = canonical_bytes(
        [
            entry("separator", *v_string(SEQUENCE_ID_SEPARATOR)),
            entry("trust_domain", *v_string(trust_domain)),
            entry("genesis_event_bytes", *v_bytes(genesis_event_bytes)),
        ]
    )
    return hashlib.sha256(preimage).digest()


def chain_head(events, trust_domain: str, sequence_identity: bytes | None = None) -> bytes:
    """Fold the authoritative event sequence into its chain head.

    events is the dense sequence of AppliedEvent (or any objects exposing
    position, event_bytes, proofs, applied_at_ms) in position order, exactly
    as store.events_to() returns. Totality: positions must be exactly
    1..N in order with no gaps or duplicates, because a chain over a
    non-dense presentation would legitimize omission at the construction
    layer itself. The sequence identity defaults to derivation from the
    first event, and any supplied identity must match that derivation:
    computing a chain under the wrong identity is never a meaningful
    operation, only a confusion."""
    events = tuple(events)
    if not events:
        raise ChainError("the empty sequence has no chain head: there is nothing to commit to")
    derived = sequence_identity_for(trust_domain, events[0].event_bytes)
    if sequence_identity is not None and sequence_identity != derived:
        raise ChainError("supplied sequence identity does not match the sequence's own derivation")
    predecessor = GENESIS_PREDECESSOR
    head = predecessor
    for expected, event in enumerate(events, start=1):
        for attr in ("position", "event_bytes", "proofs", "applied_at_ms"):
            if not hasattr(event, attr):
                raise ChainError(f"chain inputs must expose {attr}: supply applied events, not partial data")
        if event.position != expected:
            raise ChainError(
                "positions must be the dense 1-based sequence with no gaps or duplicates: "
                "a chain over a non-dense presentation would legitimize omission"
            )
        head = compute_link_hash(
            trust_domain,
            derived,
            event.position,
            event.event_bytes,
            event.proofs,
            event.applied_at_ms,
            predecessor,
        )
        predecessor = head
    return head


def verify_extension(events, trust_domain: str, earlier_position: int, earlier_head: bytes) -> bool:
    """The extension check of the cross-check rule: given the event sequence
    of a longer history, recompute the chain to earlier_position and require
    equality with a previously committed head. The sequence must extend at
    least to earlier_position, and events beyond it are irrelevant by design:
    extension is a prefix property. Returns False rather than raising when
    the sequence is too short to decide, because a short sequence is
    insufficient evidence, not malformed input; genuinely malformed content
    (non-dense positions, wrong types) still raises, since feeding corrupt
    input to a verification procedure is a caller defect, not a verdict."""
    events = tuple(events)
    if isinstance(earlier_position, bool) or not isinstance(earlier_position, int) or earlier_position < 1:
        raise ChainError("earlier position must be a positive integer")
    if not isinstance(earlier_head, bytes) or len(earlier_head) != 32:
        raise ChainError("earlier head must be a 32-byte digest")
    if len(events) < earlier_position:
        return False
    return chain_head(events[:earlier_position], trust_domain) == earlier_head
