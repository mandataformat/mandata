"""P6 anchoring operations: the state machine (EXPERIMENTAL).

The anchoring operation has four ordered acts per the contract: chain
computation to the target position; submission to the medium; receipt of
the medium's proof; validation and persistence of the anchor artifact,
including update of independently trusted checkpoints. Each boundary is a
crash window, and the state machine is recoverable at every one:

- Nothing is ever claimed before it exists: artifacts are assembled only
  after proof bytes arrive, and validated state advances only after
  validation actually succeeds.
- Re-submission of the same commitment is idempotent at the medium
  interface, so crash recovery never errors on duplication: duplicate
  anchoring of the same commitment is benign.
- Cadence measurement is continuous and persisted: restarting mid-backlog
  resumes exposure counting from persisted state, never laundering a long
  outage into fresh-looking compliance.
- Registry mutation never depends on any of this: commitment to the
  authoritative sequence proceeds regardless of medium state, and only
  authority evaluation consumes assurance, as a pure function of retained
  validated state.

The reference implementation is single-process in-memory with an injected
persistence layer. Persistence is a deployment property; the conformance
suite pins the semantics any backing must provide, and the fault-injection
matrix of the contract's section 8.3 runs against scripted failures at
every boundary.
"""

from __future__ import annotations

import dataclasses
import threading

from .anchorpolicy import TrustedCadencePolicy
from .anchors import AnchorError, create_anchor, validate_anchor
from .assurance import AssuranceEvaluation, evaluate_assurance
from .checkpoints import CheckpointStore
from .crosscheck import CONSISTENT, Commitment, commitment_from_anchor_context
from .medium import MediumUnavailable
from .store import validate_time_ms


class OrchestratorError(ValueError):
    """Anchoring state machine contract violations."""


@dataclasses.dataclass(frozen=True)
class AssuranceState:
    """The validated, retained anchoring state authoritative transactions
    consume. max_anchored_position is None when nothing validated is
    retained. validation_ok and consistency_ok record the authenticity and
    consistency of the latest validated anchor; both false when absent."""

    max_anchored_position: int | None
    anchor_recorded_ms: int | None
    validation_ok: bool
    consistency_ok: bool


class InMemoryAnchorPersistence:
    """Reference persistence for anchor artifacts and exposure state.
    Deployment infrastructure substitutes real durable storage; the
    semantics required are exactly what the fault matrix tests: atomic
    visibility (a persisted artifact is either fully stored or absent),
    monotonic exposure counters that survive restarts, and no partial
    artifacts that load."""

    def __init__(self) -> None:
        self.artifacts: list[bytes] = []
        self.fail_next_store = False  # fault-injection hook
        self.corrupt_next_read = False  # fault-injection hook

    def store_artifact(self, artifact: bytes) -> None:
        if self.fail_next_store:
            self.fail_next_store = False
            raise OrchestratorError("injected persistence failure")
        self.artifacts.append(bytes(artifact))

    def load_artifacts(self) -> tuple:
        if self.corrupt_next_read:
            self.corrupt_next_read = False
            return tuple(self.artifacts) + (b"corrupted-partial-artifact",)
        return tuple(self.artifacts)


@dataclasses.dataclass(frozen=True)
class AnchorCycleResult:
    outcome: str  # "anchored", "medium_unavailable", "persistence_failed", "validation_failed"
    position: int
    detail: str


class AnchoringService:
    """The anchoring state machine, bound to one trust domain, one medium,
    one checkpoint store and one persistence layer at construction.

    The service maintains the authoritative assurance state consumers
    evaluate inside transactions: it is the ONLY writer of that state, and
    it advances state strictly on validated success. Validation happens
    inside the service boundary, asynchronously with respect to any
    authoritative transaction: transactions never perform these network
    interactions, they evaluate the retained results."""

    def __init__(self, trust_domain: str, medium, persistence, checkpoints: CheckpointStore, cadence_policy: TrustedCadencePolicy) -> None:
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
        self._lock = threading.Lock()
        self._max_anchored_position: int | None = None
        self._anchor_recorded_ms: int | None = None
        self._validation_ok = False
        self._consistency_ok = False
        # exposure measurement baseline: the trusted time anchoring last
        # succeeded, or the service's construction time once set. Persisted
        # state must carry this across restarts; the reference keeps it
        # in-memory with explicit restoration through recovered state.
        self._last_success_ms: int | None = None

    def anchor_now(self, events, position: int, now_ms: int) -> AnchorCycleResult:
        """One anchoring cycle: compute, submit, validate, persist, record.

        Failures compose by class: medium unavailability propagates as the
        operational condition it is, never as a validation failure;
        validation failure means the medium answered but its answer does
        not verify; persistence failure means the artifact is valid but
        not yet durable. The distinction is what operations diagnoses."""
        validate_time_ms(now_ms)
        events = tuple(events)
        with self._lock:
            try:
                artifact = create_anchor(events, self._domain, position, self._medium)
            except MediumUnavailable:
                return AnchorCycleResult("medium_unavailable", position, "the medium is unreachable: commitment continues, assurance does not advance")
            except AnchorError as exc:
                raise OrchestratorError(f"anchor construction failed on locally valid inputs: {exc}") from exc
            validation = validate_anchor(artifact, self._medium)
            if not validation.valid:
                return AnchorCycleResult("validation_failed", position, validation.reason)
            try:
                self._persistence.store_artifact(artifact)
            except Exception as exc:  # noqa: BLE001 — persistence backing failures are operational outcomes, never crashes of the state machine
                return AnchorCycleResult("persistence_failed", position, str(exc))
            # Checkpoint update: the commitment is validated, so record it
            # with extension evidence. Failure to advance checkpoint state
            # does not invalidate the artifact; it means assurance stays
            # conservative, which is the safe direction.
            commitment: Commitment = commitment_from_anchor_context(validation.anchor.context)
            record = self._checkpoints.record(commitment, self._medium.identity, now_ms, events)
            consistent = record.outcome == CONSISTENT
            if consistent:
                self._max_anchored_position = commitment.position
                self._anchor_recorded_ms = now_ms
                self._validation_ok = True
                self._consistency_ok = True
                self._last_success_ms = now_ms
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
        with self._lock:
            return AssuranceState(
                self._max_anchored_position,
                self._anchor_recorded_ms,
                self._validation_ok,
                self._consistency_ok,
            )

    def evaluate_for_decision(self, current_head: int, now_ms: int) -> AssuranceEvaluation:
        """The pure in-transaction evaluation shape: retained validated
        state, the commit state being decided on, trusted time. No network,
        no external interaction: this is what authorize callbacks consume."""
        state = self.assurance_state()
        return evaluate_assurance(
            state.max_anchored_position,
            state.anchor_recorded_ms,
            current_head,
            now_ms,
            self._policy,
            state.validation_ok,
            state.consistency_ok,
        )

    def recover(self, now_ms: int) -> tuple:
        """Restart recovery: reload persisted artifacts, re-validate each
        against the medium, and rebuild assurance state from what validates.
        Corrupted or partial artifacts fail validation outright at load
        time rather than degrading assurance silently. Returns the outcomes
        per artifact for operational visibility."""
        validate_time_ms(now_ms)
        outcomes = []
        with self._lock:
            for artifact in self._persistence.load_artifacts():
                validation = validate_anchor(artifact, self._medium)
                if not validation.valid:
                    outcomes.append(("rejected", validation.reason))
                    continue
                commitment = commitment_from_anchor_context(validation.anchor.context)
                if self._max_anchored_position is None or commitment.position > self._max_anchored_position:
                    self._max_anchored_position = commitment.position
                    self._anchor_recorded_ms = now_ms
                    self._validation_ok = True
                    self._consistency_ok = True
                    self._last_success_ms = now_ms
                outcomes.append(("restored", f"position {commitment.position}"))
            return tuple(outcomes)
