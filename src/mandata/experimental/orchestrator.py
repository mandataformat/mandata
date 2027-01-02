"""P6 anchoring operations: the state machine (EXPERIMENTAL).

The anchoring operation has four ordered acts per the contract: chain
computation to the target position; submission to the medium; receipt of
the medium's proof; validation and persistence of the anchor artifact,
including update of independently trusted checkpoints. Each boundary is a
crash window, and the state machine is recoverable at every one.

Governing invariant: recovery restores established assurance. It never
manufactures new assurance merely because the system restarted. Three
consequences, each mechanically enforced:

- Recovery continuity. Recovery runs every persisted artifact through the
  SAME validation, sequence-continuity and extension-verified checkpoint
  recording path as normal anchoring. Authenticating a medium proof alone
  is never sufficient: an artifact whose commitment does not extend the
  independently retained checkpoint history restores nothing.
- Recovery freshness. The trusted recording time of anchoring assurance is
  persisted with the artifact and restored verbatim across restart. A
  restart cannot reset the age of retained assurance, because freshness is
  a statement about exposure since anchoring, and restarts do not shrink
  exposure.
- Decision-time binding. Retained assurance binds the actual authoritative
  sequence state: the stable sequence identity AND the chain-head content
  commitment at the anchored position, never position alone. Evaluation
  recomputes the binding against the presented sequence at every call, with
  no memoisation: sequence identity pins the genesis, not the immutability
  of subsequently presented content, and detecting unauthorised changes to
  that content is the reason P6 exists. Evaluation fails closed on any
  mismatch: assurance established for one sequence incarnation is never
  consumed by another.
- Time provenance. An authentic anchor does not necessarily establish
  authenticated freshness. The recording time's tier decides what the
  freshness property may claim: medium-authenticated proof time permits
  freshness evaluation; an injected trusted time source permits it under
  the deployment's documented trust assumptions; unauthenticated operator
  time and absent time leave freshness unestablished, and the evaluation
  outcome says so rather than borrowing arithmetic vocabulary. Only
  medium-authenticated time survives restart with provenance intact:
  recovered timestamps without proof authentication degrade to
  operator-unauthenticated, because operator-side metadata is not
  integrity-protected.
- Clock continuity. Evaluation times must be non-decreasing, enforced
  within the service lifetime and across restart through a persisted
  high-water mark. This guards against broken or accidental clock
  regression; it is exactly as strong as the persistence of the mark and
  the honesty of the configured time source, and deployments requiring
  stronger guarantees must inject a trusted clock provider. The
  implementation claims no more than that.

Availability isolation is mechanical: medium interaction happens outside
every lock the evaluation path touches. Anchor operations serialize among
themselves on an operation lock; authority evaluation takes only the state
lock, so a hung or slow medium can delay anchoring but can never block a
decision.
"""

from __future__ import annotations

import dataclasses
import threading

from .anchorpolicy import TrustedCadencePolicy
from .anchors import AnchorError, create_anchor, validate_anchor
from .assurance import (
    TIME_MEDIUM_AUTHENTICATED,
    TIME_OPERATOR_UNAUTHENTICATED,
    TIME_VERIFIER_TRUSTED,
    AssuranceEvaluation,
    evaluate_assurance,
)
from .checkpoints import CheckpointStore
from .crosscheck import CONSISTENT, Commitment, commitment_from_anchor_context
from .medium import MediumUnavailable
from .store import validate_time_ms
from .trustchain import chain_head, sequence_identity_for


class OrchestratorError(ValueError):
    """Anchoring state machine contract violations."""


@dataclasses.dataclass(frozen=True)
class AssuranceState:
    """The validated, retained anchoring state authoritative transactions
    consume. The binding is content-exact: sequence identity and the
    chain-head commitment at the anchored position, not position alone.
    max_anchored_position is None when nothing validated is retained."""

    max_anchored_position: int | None
    anchor_recorded_ms: int | None
    validation_ok: bool
    consistency_ok: bool
    sequence_identity: bytes | None
    chain_head: bytes | None
    # The recording time's provenance tier: what the freshness property may
    # claim. None until anything validated is retained.
    time_provenance: str | None = None


class InMemoryAnchorPersistence:
    """Reference persistence for anchor artifacts and their recording
    times. Deployment infrastructure substitutes real durable storage; the
    semantics required are exactly what the fault matrix tests: atomic
    visibility (a persisted artifact is either fully stored or absent), and
    the recording time persisted with the bytes, because freshness must
    survive restart. The persisted time is operator-side metadata: the
    authoritative recording time is always recomputed from the artifact's
    authenticated proof at recovery, and disagreement is tamper evidence.
    The evaluation-clock high-water mark persisted here extends clock
    continuity across restarts; it is exactly as strong as this
    persistence, and the implementation claims no more."""

    def __init__(self) -> None:
        self.entries: list[tuple[bytes, int]] = []
        self.clock_highwater: int | None = None
        self.fail_next_store = False  # fault-injection hook
        self.corrupt_next_read = False  # fault-injection hook

    def store_clock_highwater(self, now_ms: int) -> None:
        """Persist the evaluation-clock high-water mark: continuity across
        restart reads it back. Monotonic by construction."""
        validate_time_ms(now_ms)
        self.clock_highwater = now_ms if self.clock_highwater is None else max(now_ms, self.clock_highwater)

    def load_clock_highwater(self):
        """The persisted high-water mark, or None when none exists. Absence
        degrades continuity enforcement to the service lifetime, documented
        rather than hidden."""
        return self.clock_highwater

    def store_artifact(self, artifact: bytes, recorded_at_ms: int) -> None:
        if self.fail_next_store:
            self.fail_next_store = False
            raise OrchestratorError("injected persistence failure")
        self.entries.append((bytes(artifact), recorded_at_ms))

    def load_artifacts(self) -> tuple:
        if self.corrupt_next_read:
            self.corrupt_next_read = False
            return tuple(self.entries) + ((b"corrupted-partial-artifact", 0),)
        return tuple(self.entries)


@dataclasses.dataclass(frozen=True)
class AnchorCycleResult:
    outcome: str  # "anchored", "medium_unavailable", "persistence_failed", "validation_failed"
    position: int
    detail: str


class AnchoringService:
    """The anchoring state machine, bound to one trust domain, one medium,
    one checkpoint store and one persistence layer at construction.

    Two locks with disjoint purposes. The operation lock serializes anchor
    operations among themselves; it is held across medium interaction and
    authority evaluation NEVER takes it. The state lock guards the retained
    assurance snapshot; it is taken only for reads and the final mutation,
    never across any external interaction. A hung medium therefore delays
    anchoring operations but cannot block authority evaluation, which is
    the availability-isolation requirement made mechanical."""

    def __init__(self, trust_domain: str, medium, persistence, checkpoints: CheckpointStore, cadence_policy: TrustedCadencePolicy, trusted_time_source=None) -> None:
        if not isinstance(trust_domain, str) or not trust_domain:
            raise OrchestratorError("the anchoring service binds one non-empty trust domain")
        if not isinstance(cadence_policy, TrustedCadencePolicy):
            raise OrchestratorError("the cadence policy must be the trusted deployment configuration object")
        if not isinstance(checkpoints, CheckpointStore):
            raise OrchestratorError("the checkpoint store must be the verifier-side independent retention object")
        self._domain = trust_domain
        self._medium = medium
        self._persistence = persistence
        self._checkpoints = checkpoints
        self._policy = cadence_policy
        self._op_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._max_anchored_position: int | None = None
        self._anchor_recorded_ms: int | None = None
        self._validation_ok = False
        self._consistency_ok = False
        self._sequence_identity: bytes | None = None
        self._anchored_chain_head: bytes | None = None
        self._time_provenance: str | None = None
        self._last_evaluation_ms: int | None = None
        # Optional injected trusted time source for media whose proofs carry
        # no authenticated timestamp. Its contract is the deployment's
        # documented trust assumption; the reference implementation itself
        # claims nothing about it.
        if trusted_time_source is not None and not callable(trusted_time_source):
            raise OrchestratorError("a trusted time source must be a callable producing strict integer milliseconds")
        self._trusted_time_source = trusted_time_source
        # Restart-spanning clock continuity: the high-water mark of
        # evaluation times, restored from persistence when available.
        restored_mark = self._persistence.load_clock_highwater()
        if restored_mark is not None:
            self._last_evaluation_ms = restored_mark

    def anchor_now(self, events, position: int, now_ms: int) -> AnchorCycleResult:
        """One anchoring cycle: compute, submit, validate, persist, record.

        Failures compose by class: medium unavailability propagates as the
        operational condition it is, never as a validation failure;
        validation failure means the medium answered but its answer does
        not verify; persistence failure means the artifact is valid but
        not yet durable. The distinction is what operations diagnoses."""
        validate_time_ms(now_ms)
        events = tuple(events)
        with self._op_lock:
            # Medium interaction happens here, inside the operation lock only.
            # Authority evaluation never touches this lock, so this network
            # boundary cannot block decisions however badly the medium behaves.
            try:
                artifact = create_anchor(events, self._domain, position, self._medium)
            except MediumUnavailable:
                return AnchorCycleResult("medium_unavailable", position, "the medium is unreachable: commitment continues, assurance does not advance")
            except AnchorError as exc:
                raise OrchestratorError(f"anchor construction failed on locally valid inputs: {exc}") from exc
            validation = validate_anchor(artifact, self._medium)
            if not validation.valid:
                return AnchorCycleResult("validation_failed", position, validation.reason)
            return self._accept_validated_artifact(artifact, validation, events, now_ms, position, fresh=True)

    def _read_trusted_time(self) -> int:
        """A strict reading from the injected trusted time source. The
        deployment's trust assumptions are documented at configuration;
        malformed readings are configuration failures, never silently
        degraded to operator time, because silent degradation is how
        provenance claims inflate."""
        value = self._trusted_time_source()
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise OrchestratorError("the trusted time source must produce non-negative integer milliseconds")
        return value

    def _accept_validated_artifact(self, artifact, validation, events, operator_ms: int, position: int, fresh: bool) -> AnchorCycleResult:
        """The shared acceptance path for normal anchoring and recovery:
        persist (normal path only), record through the independently retained
        checkpoint machinery with full sequence-continuity and extension
        enforcement, and advance assurance state only on verified consistency
        — with the binding carried as sequence identity and chain head.

        The recording time is the medium-authenticated proof timestamp
        whenever the proof carries one: it sits inside the medium-signed
        bytes, so the operator cannot rewrite it without invalidating the
        proof that gives the anchor its force. Persisted timestamp metadata
        is at most a cross-check, never the source of truth. Only when the
        medium authenticates no time does the operator-supplied value apply,
        documented honestly as lacking that protection."""
        commitment: Commitment = commitment_from_anchor_context(validation.anchor.context)
        # Time provenance resolution, exactly the contract's tier table:
        # medium-authenticated proof time permits freshness evaluation; an
        # injected trusted verifier source permits it under the deployment's
        # documented assumptions; the unauthenticated operator argument never
        # does. On recovery (fresh=False) there is no legitimate second tier:
        # operator-side persisted metadata is not integrity-protected, so
        # anything without proof authentication degrades to unauthenticated.
        if validation.proof_timestamp_ms is not None:
            recorded_ms = validation.proof_timestamp_ms
            provenance = TIME_MEDIUM_AUTHENTICATED
        elif fresh and self._trusted_time_source is not None:
            recorded_ms = self._read_trusted_time()
            provenance = TIME_VERIFIER_TRUSTED
        else:
            recorded_ms = operator_ms
            provenance = TIME_OPERATOR_UNAUTHENTICATED
        if fresh:
            try:
                self._persistence.store_artifact(artifact, recorded_ms)
            except Exception as exc:  # noqa: BLE001 — persistence backing failures are operational outcomes, never crashes of the state machine
                return AnchorCycleResult("persistence_failed", position, str(exc))
        # Checkpoint recording is the SAME machinery in both paths: sequence
        # continuity, unexpected-identity refusal and extension-verified
        # advancement apply identically to fresh anchors and recovered ones.
        record = self._checkpoints.record(commitment, self._medium.identity, recorded_ms, events)
        consistent = record.outcome == CONSISTENT
        with self._state_lock:
            if consistent:
                self._max_anchored_position = commitment.position
                self._anchor_recorded_ms = recorded_ms
                self._time_provenance = provenance
                self._validation_ok = True
                self._consistency_ok = True
                self._sequence_identity = commitment.sequence_identity
                self._anchored_chain_head = commitment.chain_head
            else:
                # A valid anchor that does not extend our checkpoints is
                # evidence of trouble, not assurance: retain the doubt.
                self._validation_ok = True
                self._consistency_ok = False
        return AnchorCycleResult("anchored", position, record.detail if not consistent else "anchored and checkpointed")

    def assurance_state(self) -> AssuranceState:
        """A snapshot of the validated assurance state for in-transaction
        evaluation. Snapshots are immutable values; the service is the only
        writer, so evaluation never races advancement within a thread."""
        with self._state_lock:
            return AssuranceState(
                self._max_anchored_position,
                self._anchor_recorded_ms,
                self._validation_ok,
                self._consistency_ok,
                self._sequence_identity,
                self._anchored_chain_head,
                self._time_provenance,
            )

    def evaluate_for_decision(self, events, now_ms: int) -> AssuranceEvaluation:
        """The pure in-transaction evaluation shape: retained validated
        state, the authoritative sequence being decided on, trusted time.
        No network, no external interaction, and no operation-lock access:
        medium behaviour cannot block this evaluation.

        The assurance consumed is bound to THIS sequence: the stable identity
        must match what assurance was established for, and the chain head at
        the anchored position recomputed from the presented content must
        equal the retained content commitment. Position-only binding would
        let a re-bootstrapped or substituted sequence consume assurance it
        never established."""
        validate_time_ms(now_ms)
        events = tuple(events)
        # Trusted clock continuity: freshness arithmetic assumes time moves
        # forward. A clock that runs backwards invalidates every elapsed-time
        # comparison this service has already made, so regression within the
        # service lifetime refuses closed rather than computing on a broken
        # time base.
        with self._state_lock:
            last = self._last_evaluation_ms
            if last is not None and now_ms < last:
                raise OrchestratorError(
                    f"evaluation clock regressed from {last}ms to {now_ms}ms: trusted clock continuity violated, refusing rather than evaluating on a broken time base"
                )
            self._last_evaluation_ms = now_ms
        # The high-water mark persists across restart, so continuity is a
        # deployment property rather than a process-lifetime accident. The
        # guarantee is exactly as strong as the persistence of the mark.
        self._persistence.store_clock_highwater(now_ms)
        state = self.assurance_state()
        consistent = state.consistency_ok
        if state.max_anchored_position is not None:
            if not events:
                consistent = False
            else:
                identity = sequence_identity_for(self._domain, events[0].event_bytes)
                if identity != state.sequence_identity or len(events) < state.max_anchored_position:
                    consistent = False
                else:
                    # No memoisation: sequence identity pins the genesis, not
                    # the immutability of subsequently presented content, and
                    # detecting unauthorised changes to that content is the
                    # reason P6 exists. Correctness over optimisation: the
                    # chain head is recomputed at every evaluation until an
                    # independently trusted immutable snapshot mechanism can
                    # establish cache validity.
                    recomputed = chain_head(events[: state.max_anchored_position], self._domain)
                    if state.chain_head is None or recomputed != state.chain_head:
                        consistent = False
        return evaluate_assurance(
            state.max_anchored_position,
            state.anchor_recorded_ms,
            len(events),
            now_ms,
            self._policy,
            state.validation_ok,
            consistent,
            state.time_provenance if state.time_provenance is not None else TIME_OPERATOR_UNAUTHENTICATED,
        )

    def recover(self, events, now_ms: int) -> tuple:
        """Restart recovery: reload persisted artifacts and restore whatever
        assurance genuinely survives verification. Every artifact runs the
        SAME validation, continuity and extension-verified recording path as
        normal anchoring — authenticating a medium proof alone restores
        nothing. The original trusted recording time is restored with the
        artifact, because freshness measures exposure since anchoring and a
        restart does not shrink exposure. events is the authoritative
        sequence as it exists now, required for extension verification exactly
        as in normal anchoring. Returns the outcomes per artifact."""
        validate_time_ms(now_ms)
        events = tuple(events)
        outcomes = []
        with self._op_lock:
            for artifact, persisted_ms in self._persistence.load_artifacts():
                validation = validate_anchor(artifact, self._medium)
                if not validation.valid:
                    outcomes.append(("rejected", validation.reason))
                    continue
                commitment = commitment_from_anchor_context(validation.anchor.context)
                # The authoritative recording time is recomputed from the
                # artifact's own authenticated proof, never trusted from
                # operator-side persistence metadata. A disagreement is
                # evidence the metadata was tampered with: reported as such,
                # with the authenticated value prevailing.
                tamper_noted = ""
                if validation.proof_timestamp_ms is not None and persisted_ms != validation.proof_timestamp_ms:
                    tamper_noted = "; persisted timestamp disagrees with the authenticated proof time, metadata tampering evident"
                result = self._accept_validated_artifact(artifact, validation, events, persisted_ms, commitment.position, fresh=False)
                # restore is outcome-transparent: continuity failure is
                # reported as what it is, never as restored assurance
                if result.detail == "anchored and checkpointed":
                    outcomes.append(("restored", f"position {commitment.position}{tamper_noted}"))
                else:
                    outcomes.append(("not_restored", result.detail + tamper_noted))
            return tuple(outcomes)
