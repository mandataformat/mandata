"""The shared authoritative state store contract (EXPERIMENTAL).

P4 and P5 both perform security-sensitive state mutations, and their joint
correctness depends on those mutations linearizing against ONE authoritative
event sequence: registration ceremonies must evaluate registrar effectiveness
inside the same atomic transaction as the registration mutation, and
revocation acts must order against registration events in a single history.
Two stores would be two histories, and two histories are a race.

This module is the reference in-memory implementation of the store contract.
The contract, not the storage technology, is the security boundary:
deployments may back the same interface with real infrastructure, and the
conformance suite pins the semantics any backing must provide.

The contract in five parts.

Positions. Events append at strictly monotonic positions, 1-based, one
sequence across all event kinds. The head position is the store's commitment
point: observations bind state, head position and observation time together.

Atomicity. Mutations apply through transact(): the authorization evaluation
and the state mutation commit together or not at all. There is no
interleaving in which authorization verifies but the mutation partially
applies, and no path in which the mutation applies against a head position
other than the one the caller claimed. Compare-and-claim on the exact
expected position, never read-then-write.

Idempotency. Every event carries a unique event identity. Re-delivery of the
byte-identical event is idempotent: same acceptance, no duplicate effect.
Delivery of DIFFERENT bytes under an already-applied event identity is a
conflict and refuses, because identical identifiers naming different content
are either corruption or attack.

Immutability. Applied events never change. Historical reconstruction is a
fold over the event sequence to a declared position. Corrections are new
events, never edits.

Time. The store never reads wall-clock time itself. Callers supply trusted
evaluation time explicitly, and the store records the maximum observation
time it has seen: supplying a time earlier than a prior observation is
detected clock rollback and fails closed, because revocation-state time
confusion is authority confusion.
"""

from __future__ import annotations

import dataclasses
import hashlib
import threading


class StoreError(ValueError):
    """Store contract violations: position conflicts, event conflicts,
    rollback detection. These are fail-closed refusals, never silent
    corrections."""


@dataclasses.dataclass(frozen=True)
class AppliedEvent:
    """One committed event in the authoritative sequence."""

    position: int
    event_id: str
    event_bytes: bytes
    kind: str  # "registration-event" or "effectiveness-act"; content stays opaque to the store


@dataclasses.dataclass(frozen=True)
class TransactResult:
    """committed is true only when the mutation is part of the authoritative
    sequence. position is the head position after the operation. reason is
    machine-readable for evidence."""

    committed: bool
    position: int
    reason: str  # "committed", "idempotent_redelivery", "position_conflict", "event_conflict", "authorization_refused", "clock_rollback"


class AuthoritativeStore:
    """The in-memory reference implementation. A threading.Lock serializes
    every transaction, which is what makes the in-memory implementation an
    honest reference for the contract: concurrent callers linearize exactly
    as the contract requires any backing store to linearize them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: list[AppliedEvent] = []
        self._by_id: dict[str, bytes] = {}
        self._max_observed_ms = 0

    def head_position(self) -> int:
        """The current authoritative head. 0 means empty."""
        with self._lock:
            return len(self._events)

    def check_clock(self, now_ms: int) -> None:
        """Trusted-time discipline. now_ms must be a non-negative integer
        millisecond value not earlier than any prior observation the store
        has recorded. Rollback is unavailability, and unavailability fails
        closed."""
        if not isinstance(now_ms, int) or isinstance(now_ms, bool) or now_ms < 0:
            raise StoreError("evaluation time must be a non-negative integer millisecond value")
        with self._lock:
            if now_ms < self._max_observed_ms:
                raise StoreError(
                    "evaluation time precedes a prior authoritative observation: detected "
                    "clock rollback fails closed"
                )
            self._max_observed_ms = now_ms

    def transact(
        self,
        expected_position: int,
        event_id: str,
        event_bytes: bytes,
        kind: str,
        now_ms: int,
        authorize,
    ) -> TransactResult:
        """The single mutation path. The caller claims the head position the
        mutation applies against. authorize receives a read-only snapshot of
        the event history up to that head and returns either a refusal
        reason string or None for acceptance. Evaluation and append commit
        atomically under the store lock: no interleaving exists in which
        another mutation commits between evaluation and append.

        Idempotent re-delivery: if event_id is already applied with
        byte-identical content, the transaction reports idempotent success
        without re-evaluation. Conflicting content under the same identity
        refuses regardless of positions."""
        if not isinstance(event_id, str) or not event_id:
            raise StoreError("events require a non-empty unique event identity")
        if kind not in ("registration-event", "effectiveness-act"):
            raise StoreError("unknown event kind: the store admits registry and effectiveness events only")
        if not isinstance(event_bytes, bytes):
            raise TypeError("event bytes must be bytes")
        with self._lock:
            if now_ms < self._max_observed_ms:
                return TransactResult(False, len(self._events), "clock_rollback")
            self._max_observed_ms = max(self._max_observed_ms, now_ms)
            prior = self._by_id.get(event_id)
            if prior is not None:
                if prior == event_bytes:
                    return TransactResult(True, len(self._events), "idempotent_redelivery")
                return TransactResult(False, len(self._events), "event_conflict")
            head = len(self._events)
            if expected_position != head:
                return TransactResult(False, head, "position_conflict")
            refusal = authorize(tuple(self._events))
            if refusal is not None:
                return TransactResult(False, head, refusal)
            self._events.append(
                AppliedEvent(
                    position=head + 1,
                    event_id=event_id,
                    event_bytes=bytes(event_bytes),
                    kind=kind,
                )
            )
            self._by_id[event_id] = bytes(event_bytes)
            return TransactResult(True, head + 1, "committed")

    def events_to(self, position: int | None = None) -> tuple[AppliedEvent, ...]:
        """Immutable event history to a position (default: head). The basis
        of every historical reconstruction: consumers fold, never mutate."""
        with self._lock:
            end = len(self._events) if position is None else min(position, len(self._events))
            return tuple(self._events[:end])

    def event_exists(self, event_id: str) -> bool:
        with self._lock:
            return event_id in self._by_id


def event_id_for(event_bytes: bytes) -> str:
    """Content-derived event identity for events that do not carry their
    own: the sha256 of the canonical bytes, hex. Act and registration
    artifacts carry explicit identities inside signed content; this helper
    exists for the genesis path and for idempotency cross-checking."""
    return hashlib.sha256(event_bytes).hexdigest()
