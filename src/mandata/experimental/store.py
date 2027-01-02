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

The substrate admits events by domain: registration and effectiveness acts
of the trust layer, and lifecycle events of the instruction state machine.
Admission is a substrate function, not an ownership claim: each domain owns
the semantics of its own events, and admitting a domain's events never makes
them another domain's.

The contract in six parts.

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
events, never edits. Snapshots are deeply immutable by construction:
AppliedEvent is frozen, event bytes and proof bytes are immutable Python
bytes and the proofs mapping is an immutable proxy, so sharing the objects
shares nothing mutable. The TypeScript runtime cannot rely on immutable
bytes and instead copies every object and buffer into independent ownership
at the snapshot boundary; the contract both implementations provide is
identical: no mutation of a returned snapshot can alter authoritative
history.

Time. The store never reads wall-clock time itself. Callers supply trusted
evaluation time explicitly, and every entry point validates it strictly:
integer milliseconds within the representable range, never boolean, never
fractional, never NaN or infinite. The store records the maximum observation
time it has seen: supplying a time earlier than a prior observation is
detected clock rollback and fails closed, because revocation-state time
confusion is authority confusion.

Evidence. Every committed event retains the detached cryptographic proofs
that authorized it, copied defensively at commit time, together with the
application time. Historical reconstruction of authorization, not merely of
state, must remain possible within retention: an anchor (P6) can commit to
what exists, but nothing can recover proofs that were never retained.
"""

from __future__ import annotations

import dataclasses
import hashlib
import threading
from types import MappingProxyType

from .rolepolicy import TrustedRoleProfilePolicy

# The exact-integer range both languages enforce identically. JavaScript
# numbers are exact integers only to 2**53 - 1, and P1's canonical integer
# range is bounded there for the same reason: a timestamp Python accepts
# but TypeScript rejects (or rounds) is a cross-language divergence in
# authority evaluation, which the parity contract forbids.
MAX_TIME_MS = 2**53 - 1


class StoreError(ValueError):
    """Store contract violations: position conflicts, event conflicts,
    rollback detection. These are fail-closed refusals, never silent
    corrections."""


def validate_time_ms(now_ms: int) -> None:
    """The single strict time validation every store entry point shares.
    Booleans are integers in Python and are rejected explicitly; floats,
    including NaN and infinity, fail the type check; the range bound keeps
    arithmetic total in both languages."""
    if isinstance(now_ms, bool) or not isinstance(now_ms, int):
        raise StoreError("evaluation time must be an integer millisecond value")
    if now_ms < 0 or now_ms > MAX_TIME_MS:
        raise StoreError("evaluation time outside the representable integer millisecond range")


@dataclasses.dataclass(frozen=True)
class AppliedEvent:
    """One committed event in the authoritative sequence. proofs is an
    immutable mapping of proof role to detached signature artifact bytes:
    the cryptographic authorization of the event, retained for independent
    reconstruction. applied_at_ms is the trusted time the mutation committed."""

    position: int
    event_id: str
    event_bytes: bytes
    kind: str  # "registration-event" or "effectiveness-act"; content stays opaque to the store
    proofs: object  # MappingProxyType[str, bytes]
    applied_at_ms: int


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

    def __init__(self, role_profile_policy=None) -> None:
        # The deployment's cryptographic profile requirements for
        # authority-exercising roles bind HERE, at construction of the
        # authoritative store, never as a decision-time input to any
        # application path. A deployment without profile restrictions binds
        # nothing (or an explicitly empty policy); a deployment with
        # requirements binds exactly one immutable policy object, and every
        # ceremony committing against this store answers to it. Substituting
        # a different policy requires constructing a different store, which
        # is the deployment's trust decision, not a caller's.
        if role_profile_policy is not None and not isinstance(role_profile_policy, TrustedRoleProfilePolicy):
            raise TypeError("the role profile policy must be the trusted deployment configuration object")
        self._role_profile_policy = role_profile_policy
        self._lock = threading.Lock()
        self._events: list[AppliedEvent] = []
        self._by_id: dict[str, bytes] = {}
        self._max_observed_ms = 0
        # Thread-local reentrancy state. Authorization callbacks receive the
        # exact snapshot they must evaluate; every store entry point refuses
        # for the duration of that evaluation, because a recursive transact
        # would mutate the very history the outer transaction commits
        # against, and even recursive reads would confuse the snapshot the
        # callback was given with live state it must not consult.
        self._local = threading.local()

    @property
    def role_profile_policy(self):
        """The deployment policy bound at construction, or None for an
        unrestricted deployment. Read-only: there is no setter and no other
        interface through which the binding can change."""
        return self._role_profile_policy

    def _check_not_authorizing(self) -> None:
        if getattr(self._local, "authorizing", False):
            raise StoreError(
                "store entry points refuse during authorization evaluation: authorize callbacks "
                "must evaluate against the snapshot they receive, never recursively against the store"
            )

    def head_position(self) -> int:
        """The current authoritative head. 0 means empty."""
        self._check_not_authorizing()
        with self._lock:
            return len(self._events)

    def check_clock(self, now_ms: int) -> None:
        """Trusted-time discipline. Rollback is unavailability, and
        unavailability fails closed."""
        self._check_not_authorizing()
        validate_time_ms(now_ms)
        with self._lock:
            if now_ms < self._max_observed_ms:
                raise StoreError(
                    "evaluation time precedes a prior authoritative observation: detected "
                    "clock rollback fails closed"
                )
            self._max_observed_ms = now_ms

    def observe_history(self, now_ms: int) -> tuple:
        """Atomic authoritative capture: time validation, ceiling update and
        the event history snapshot under ONE lock acquisition. Consumers
        binding observations to a head position and observation time must
        capture through this path: a clock read and a history read under
        separate acquisitions can interleave a mutation between the two
        halves of what is supposed to be one observation."""
        self._check_not_authorizing()
        validate_time_ms(now_ms)
        with self._lock:
            if now_ms < self._max_observed_ms:
                raise StoreError(
                    "evaluation time precedes a prior authoritative observation: detected "
                    "clock rollback fails closed"
                )
            self._max_observed_ms = now_ms
            return tuple(self._events)

    def transact(
        self,
        expected_position: int,
        event_id: str,
        event_bytes: bytes,
        kind: str,
        now_ms: int,
        authorize,
        proofs: dict | None = None,
    ) -> TransactResult:
        """The single mutation path. The caller claims the head position the
        mutation applies against, authenticated inside the signed artifact
        content (P4/P5 bind the expected predecessor position by signature;
        this parameter is that signed value, never a caller convenience).
        authorize receives a read-only snapshot of the event history up to
        that head and returns either a refusal reason string or None for
        acceptance. Evaluation and append commit atomically under the store
        lock: no interleaving exists in which another mutation commits
        between evaluation and append.

        Idempotent re-delivery: if event_id is already applied with
        byte-identical content, the transaction reports idempotent success
        without re-evaluation. Conflicting content under the same identity
        refuses regardless of positions."""
        self._check_not_authorizing()
        validate_time_ms(now_ms)
        if isinstance(expected_position, bool) or not isinstance(expected_position, int) or expected_position < 0:
            raise StoreError("expected position must be a non-negative integer")
        if not isinstance(event_id, str) or not event_id:
            raise StoreError("events require a non-empty unique event identity")
        if kind not in ("registration-event", "effectiveness-act", "lifecycle-event", "freshness-event"):
            raise StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only")
        if not isinstance(event_bytes, bytes):
            raise TypeError("event bytes must be bytes")
        proof_copy = {}
        for role, proof in (proofs or {}).items():
            if not isinstance(role, str) or not role:
                raise StoreError("proof roles must be non-empty strings")
            if proof is not None and not isinstance(proof, bytes):
                raise TypeError("proofs must be bytes or None")
            proof_copy[role] = bytes(proof) if proof is not None else None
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
            self._local.authorizing = True
            try:
                refusal = authorize(tuple(self._events))
            finally:
                self._local.authorizing = False
            if refusal is not None:
                return TransactResult(False, head, refusal)
            self._events.append(
                AppliedEvent(
                    position=head + 1,
                    event_id=event_id,
                    event_bytes=bytes(event_bytes),
                    kind=kind,
                    proofs=MappingProxyType(proof_copy),
                    applied_at_ms=now_ms,
                )
            )
            self._by_id[event_id] = bytes(event_bytes)
            return TransactResult(True, head + 1, "committed")

    def transact_group(
        self,
        expected_position: int,
        items: tuple,
        time_source,
        authorize,
    ) -> TransactResult:
        """The multi-event atomic mutation path. One serialized decision
        commits every item in the group or none of them: this is the
        composition primitive owning layers use when a transition and its
        freshness facts must conserve together, because two separate
        transactions are a check-then-act window however small.

        Time is established INSIDE the serialization: time_source is a
        trusted clock callable the store samples under the lock, before
        evaluation, and the single sample governs authorization, continuity
        checking and the recorded application time of every item alike.
        A caller-supplied timestamp evaluated outside the boundary cannot
        diverge from the committed time because it does not exist.

        authorize receives the read-only snapshot and the boundary time:
        authorize(snapshot, now_ms) returning a refusal string or None.
        Evaluation of every item's preconditions happens in this one call,
        so no item's acceptance can outlive another's refusal.

        Idempotent re-delivery of the whole group: every event identity
        already applied with byte-identical content reports idempotent
        success without re-evaluation. Partial overlap is impossible for
        atomic groups honestly constructed, so it refuses as conflict."""
        self._check_not_authorizing()
        if isinstance(expected_position, bool) or not isinstance(expected_position, int) or expected_position < 0:
            raise StoreError("expected position must be a non-negative integer")
        if not isinstance(items, (tuple, list)) or not items:
            raise StoreError("a transaction group requires at least one item")
        if not callable(time_source):
            raise StoreError("the trusted time source must be callable")
        if not callable(authorize):
            raise StoreError("the authorization evaluation must be callable")
        prepared = []
        seen_ids = set()
        for item in items:
            event_id = item["event_id"]
            event_bytes = item["event_bytes"]
            kind = item["kind"]
            proofs = item.get("proofs")
            if not isinstance(event_id, str) or not event_id:
                raise StoreError("events require a non-empty unique event identity")
            if event_id in seen_ids:
                raise StoreError("duplicate event identity within a transaction group")
            seen_ids.add(event_id)
            if kind not in ("registration-event", "effectiveness-act", "lifecycle-event", "freshness-event"):
                raise StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only")
            if not isinstance(event_bytes, bytes):
                raise TypeError("event bytes must be bytes")
            proof_copy = {}
            for role, proof in (proofs or {}).items():
                if not isinstance(role, str) or not role:
                    raise StoreError("proof roles must be non-empty strings")
                if proof is not None and not isinstance(proof, bytes):
                    raise TypeError("proofs must be bytes or None")
                proof_copy[role] = bytes(proof) if proof is not None else None
            prepared.append((event_id, bytes(event_bytes), kind, proof_copy))
        with self._lock:
            sample = time_source()
            validate_time_ms(sample)
            now_ms = sample
            if now_ms < self._max_observed_ms:
                return TransactResult(False, len(self._events), "clock_rollback")
            priors = [(pid, self._by_id.get(pid)) for pid, _pbytes, _kind, _proofs in prepared]
            existing = [(pid, prior) for pid, prior in priors if prior is not None]
            if existing:
                all_redelivered = len(existing) == len(prepared) and all(
                    prior == pbytes for (pid, prior), (_pid2, pbytes, _k, _pr) in zip(existing, prepared)
                )
                if all_redelivered:
                    self._max_observed_ms = max(self._max_observed_ms, now_ms)
                    return TransactResult(True, len(self._events), "idempotent_redelivery")
                return TransactResult(False, len(self._events), "event_conflict")
            head = len(self._events)
            if expected_position != head:
                return TransactResult(False, head, "position_conflict")
            self._max_observed_ms = max(self._max_observed_ms, now_ms)
            self._local.authorizing = True
            try:
                refusal = authorize(tuple(self._events), now_ms)
            finally:
                self._local.authorizing = False
            if refusal is not None:
                return TransactResult(False, head, refusal)
            for offset, (event_id, event_bytes, kind, proof_copy) in enumerate(prepared, start=1):
                self._events.append(
                    AppliedEvent(
                        position=head + offset,
                        event_id=event_id,
                        event_bytes=event_bytes,
                        kind=kind,
                        proofs=MappingProxyType(proof_copy),
                        applied_at_ms=now_ms,
                    )
                )
                self._by_id[event_id] = event_bytes
            return TransactResult(True, head + len(prepared), "committed")

    def events_to(self, position: int | None = None) -> tuple[AppliedEvent, ...]:
        """Immutable event history to a position (default: head). Positions
        are exact: negative values, non-integers and positions beyond the
        head are contract violations, never silent clamping, because a
        historical query answered for the wrong position is a wrong answer
        delivered with confidence."""
        self._check_not_authorizing()
        with self._lock:
            if position is None:
                return tuple(self._events)
            if isinstance(position, bool) or not isinstance(position, int):
                raise StoreError("positions must be integers")
            if position < 0 or position > len(self._events):
                raise StoreError("position outside the authoritative history")
            return tuple(self._events[:position])

    def event_exists(self, event_id: str) -> bool:
        self._check_not_authorizing()
        with self._lock:
            return event_id in self._by_id


def event_id_for(event_bytes: bytes) -> str:
    """Content-derived event identity for events that do not carry their
    own: the sha256 of the canonical bytes, hex. Act and registration
    artifacts carry explicit identities inside signed content; this helper
    exists for the genesis path and for idempotency cross-checking."""
    return hashlib.sha256(event_bytes).hexdigest()
