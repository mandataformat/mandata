"""P6 independently trusted checkpoints (EXPERIMENTAL).

Regression protection may never depend exclusively on records inside the
backing store under evaluation, because under the threat model that store
is adversary-controlled. This module is the verifier-side independent
retention: validated commitments accumulate here, advancement is
monotonic and extension-verified, acceptance is never destructive, and the
absence of reference material is reported as absence, never as consistency.

Trusted configuration identifies the expected sequence identity for each
trust domain the verifier tracks. A re-bootstrapped sequence (new genesis,
new identity) does not silently reset checkpoint history and does not
satisfy continuity requirements its predecessor's checkpoints enforce:
accepting a new sequence is an explicit deployment authorization decision,
recorded as such, after which the new identity accrues its own checkpoints
with the old identity's history preserved intact.

This reference implementation is in-memory verifier-side state. Its
persistence is a deployment property exactly as the authoritative store's
backing is; the conformance suite pins the semantics any backing must
provide.
"""

from __future__ import annotations

import dataclasses
import threading

from .crosscheck import (
    CONSISTENT,
    DIVERGENT,
    INCOMPARABLE,
    INSUFFICIENT,
    REGRESSIVE,
    Commitment,
    compare_commitments,
)

UNEXPECTED_SEQUENCE = "unexpected_sequence"


class CheckpointError(ValueError):
    """Checkpoint contract violations."""


@dataclasses.dataclass(frozen=True)
class RecordOutcome:
    """The outcome of presenting one commitment for recording. outcome is
    machine-readable: consistent, divergent, regressive, incomparable,
    insufficient_evidence or unexpected_sequence. accepted means the
    commitment joined the retained checkpoint set and advanced the maximum
    verified position; note that trivially consistent re-presentations are
    retained without advancing anything, and divergent or regressive
    evidence is retained as evidence without advancing either."""

    outcome: str
    detail: str
    accepted: bool


@dataclasses.dataclass(frozen=True)
class RetainedCheckpoint:
    commitment: Commitment
    provenance: str
    recorded_at_ms: int


class CheckpointStore:
    """Verifier-side independent retention of trusted checkpoints.

    expected_sequences maps trust domain to the trusted sequence identity
    bytes, the trusted configuration of section 8.1 rule 6. The mapping is
    copied at construction; mutating the caller's dict afterward changes
    nothing, because trusted configuration is never caller-mutable after
    binding. Construction validation is strict: domains non-empty strings,
    identities 32-byte digests."""

    def __init__(self, expected_sequences: dict) -> None:
        copied = {}
        for domain, identity in (expected_sequences or {}).items():
            if not isinstance(domain, str) or not domain:
                raise CheckpointError("expected-sequence domains must be non-empty strings")
            if not isinstance(identity, bytes) or len(identity) != 32:
                raise CheckpointError("expected-sequence identities must be 32-byte digests")
            copied[domain] = bytes(identity)
        self._expected = copied
        self._lock = threading.Lock()
        # sequence identity hex -> {"max_position": int, "retained": [RetainedCheckpoint]}
        self._by_sequence: dict[str, dict] = {}
        # domains of explicitly authorized sequences beyond the initial configuration
        self._authorized: dict[str, bytes] = {}

    def authorize_sequence(self, trust_domain: str, sequence_identity: bytes) -> None:
        """The explicit deployment authorization decision of the sequence
        continuity rule: a new sequence identity is accepted for a domain
        only by deliberate act, recorded as such. Prior checkpoint history
        of any predecessor identity is preserved intact and never reset."""
        if not isinstance(trust_domain, str) or not trust_domain:
            raise CheckpointError("domains must be non-empty strings")
        if not isinstance(sequence_identity, bytes) or len(sequence_identity) != 32:
            raise CheckpointError("sequence identities must be 32-byte digests")
        with self._lock:
            self._authorized[trust_domain] = bytes(sequence_identity)

    def _expected_identity(self, trust_domain: str) -> bytes | None:
        if trust_domain in self._authorized:
            return self._authorized[trust_domain]
        return self._expected.get(trust_domain)

    def record(self, commitment: Commitment, provenance: str, recorded_at_ms: int, events=None) -> RecordOutcome:
        """Present a validated commitment for retention.

        provenance names what authenticated this commitment (medium identity
        for anchors, observer authentication for observations), because a
        checkpoint's weight in dispute is evaluable only with its provenance.
        recorded_at_ms is trusted verifier-side time, strictly validated."""
        if not isinstance(commitment, Commitment):
            raise CheckpointError("checkpoints record validated commitments only")
        if not isinstance(provenance, str) or not provenance:
            raise CheckpointError("checkpoints require provenance: unauthenticated evidence has no evaluable weight")
        if isinstance(recorded_at_ms, bool) or not isinstance(recorded_at_ms, int) or recorded_at_ms < 0:
            raise CheckpointError("recording time must be a non-negative integer millisecond value")
        key = commitment.sequence_identity.hex()
        with self._lock:
            expected = self._expected_identity(commitment.trust_domain)
            if expected is None or expected != commitment.sequence_identity:
                return RecordOutcome(
                    UNEXPECTED_SEQUENCE,
                    "the sequence identity is not the trusted configuration's expected identity "
                    "for this domain: accepting a re-bootstrapped sequence is an explicit "
                    "deployment authorization decision, never silent continuity",
                    False,
                )
            state = self._by_sequence.setdefault(key, {"max_position": 0, "retained": []})
            retained = state["retained"]
            entry = RetainedCheckpoint(commitment=commitment, provenance=provenance, recorded_at_ms=recorded_at_ms)
            if state["max_position"] == 0:
                retained.append(entry)
                state["max_position"] = commitment.position
                return RecordOutcome(CONSISTENT, "first checkpoint for the sequence", True)
            # Compare against the maximum-position retained commitment.
            current = max(retained, key=lambda r: r.commitment.position)
            comparison = compare_commitments(current.commitment, commitment, events)
            if comparison.outcome == CONSISTENT:
                retained.append(entry)
                if commitment.position > state["max_position"]:
                    state["max_position"] = commitment.position
                return RecordOutcome(CONSISTENT, comparison.detail, True)
            # Divergent and regressive evidence is preserved, never advancing:
            # the evidence value of anchoring lies in accumulation, and a
            # store that forgets old inconsistencies forgives them.
            if comparison.outcome in (DIVERGENT, REGRESSIVE):
                retained.append(entry)
                return RecordOutcome(comparison.outcome, comparison.detail, False)
            return RecordOutcome(comparison.outcome, comparison.detail, False)

    def max_position(self, sequence_identity: bytes) -> int:
        """The maximum verified position for a sequence, 0 when nothing is
        retained: the comparison-point lookup verification depends on."""
        if not isinstance(sequence_identity, bytes) or len(sequence_identity) != 32:
            raise CheckpointError("sequence identities must be 32-byte digests")
        with self._lock:
            state = self._by_sequence.get(sequence_identity.hex())
            return 0 if state is None else state["max_position"]

    def retained(self, sequence_identity: bytes) -> tuple:
        """All retained checkpoints for a sequence, in retention order.
        Non-destructive acceptance means this accumulation IS the evidence."""
        if not isinstance(sequence_identity, bytes) or len(sequence_identity) != 32:
            raise CheckpointError("sequence identities must be 32-byte digests")
        with self._lock:
            state = self._by_sequence.get(sequence_identity.hex())
            return tuple() if state is None else tuple(state["retained"])
