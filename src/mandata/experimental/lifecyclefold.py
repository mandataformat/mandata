"""P7 lifecycle state reconstruction: folding the authoritative sequence (EXPERIMENTAL).

The lifecycle state machine keeps no mutable state of its own. Every fact
the machine acts on is folded from the committed lifecycle events of the
authoritative sequence, exactly as the trust layer folds registrations:
a tampered current-state cache cannot create execution authority, only
unavailability, which fails closed. Reconstruction is total and
deterministic, so two honest folds of one history are byte-identical
states, which is what makes cross-language state-history conformance
meaningful.

The fold produces facts, never authority: registration records, version
lineage positions, consumption facts, reservation facts, observation
history. Eligibility decisions combine those facts with trusted boundary
time and present-tense inputs at the authority-granting boundary, per the
contract rule that historical event state and current executability are
distinct questions.

Integrity boundary, restated from the trust layer because it binds here
with exactly the same force. Folding reconstructs what the store
ACCEPTED. It does not independently authenticate that history: integrity
assurance belongs to P6 anchoring, within its exact boundary, and the
unanchored tail is protected only by the local sequence machinery with
detection conditional on independent content-bound observation.
"""

from __future__ import annotations

import dataclasses

from .artifacts import ArtifactError, decode_artifact
from .lifecycleschemas import LIFECYCLE_EVENT_SCHEMA

LIFECYCLE_REGISTRY = {("lifecycle-event", 1): LIFECYCLE_EVENT_SCHEMA}


class LifecycleFoldError(ValueError):
    """History inconsistency detected during reconstruction. A fold that
    encounters events violating the machine's own invariants fails loudly:
    silently reconstructing around corruption would convert tampering into
    authoritative-looking state."""


@dataclasses.dataclass(frozen=True)
class RegistrationFacts:
    """One origination registration: the key triple is the dictionary key
    of the fold's registrations mapping; these facts are the registered
    value, plus whether the registration is authenticated or legacy mode.
    The distinction is part of the facts because every downstream consumer
    must keep the assurance levels distinguishable."""

    original_content_commitment: bytes
    recurrence_authorization: bool
    entitlement_identity: str
    origination_mode: str
    position: int


@dataclasses.dataclass(frozen=True)
class VersionFacts:
    """One immutable instruction version. The version identifier is the
    blinded commitment digest bytes; content never appears in the fold,
    only the commitment. State is per-version: active until retired, then
    superseded forever, with no path back."""

    lineage: str
    version_number: int
    predecessor: bytes | None
    content_commitment: bytes
    retired: bool
    position: int


@dataclasses.dataclass(frozen=True)
class ApprovalFacts:
    """One intake approval artifact's consumption-relevant facts. Consumed
    is final under every outcome: the consuming authorization identity is
    recorded with it, and no later event can clear it, because approval
    was the customer's act and the world does not give it back."""

    version_binding: bytes
    approving_authority: str
    valid_until_ms: int
    occurrence_binding: str | None
    consumed: bool
    consuming_authorization: str | None
    position: int


@dataclasses.dataclass(frozen=True)
class AttemptFacts:
    """One transaction attempt's lifecycle facts across the dispatch and
    entitlement dimensions. State values: authorized, claimed, voided,
    blocked, resolved. The reservation and claim fields track the dispatch
    dimension independently, because the dimensions fail independently."""

    lineage: str
    version: bytes
    state: str
    authorization_identity: str | None
    consumed_approval: str | None
    claimant: str | None
    void_cause: str | None
    authorized_at_ms: int
    position: int


@dataclasses.dataclass(frozen=True)
class ObservationFacts:
    """One append-only settlement observation. Observations accumulate and
    nothing is ever un-observed; recording survives cancellation, expiry
    and every terminal lifecycle state, because lifecycle termination is
    never evidence cleanup."""

    transaction: str
    lineage: str
    outcome: str
    evidence_commitment: bytes | None
    recorded_at_ms: int
    position: int


@dataclasses.dataclass(frozen=True)
class LineageFacts:
    """One lineage's folded facts. State values: active, halted, cancelled,
    executed, expired. The entitlement dimension is tracked independently
    of lifecycle state: free, reserved, blocked, consumed, terminated.
    A lineage can be cancelled AND carry consumed entitlement AND still
    accumulate settlement observations: the dimensions are independent
    because their failure shapes are independent."""

    state: str
    origination_mode: str
    recurring: bool
    head_version: bytes | None
    head_version_number: int
    entitlement: str
    entitlement_holder: str | None
    halt_reason: str | None
    state_entered_at_ms: int
    position: int
    # Transaction identities claimed and never resolved, preserved through
    # cancellation and expiry exactly as the contract requires: termination
    # ends execution eligibility, never reconciliation accounting. A
    # lineage can be permanently cancelled, ineligible for further
    # execution, awaiting reconciliation of an earlier attempt and
    # subsequently associated with authenticated settlement evidence, all
    # at once, and the four facts never collapse into one another.
    awaiting_reconciliation: tuple = ()
    # Recurring lineages conserve entitlement per authenticated occurrence,
    # never per lineage: one recurring authorization cannot be spent twice
    # on the same occurrence or skipped across occurrences. The mapping is
    # occurrence identity to (state, holder) and exists only for recurring
    # lineages; one-shot lineages use the scalar fields above with their
    # single implicit occurrence. Frozen dataclass shallow-immutability
    # note: the mapping is rebuilt on every transition, never mutated in
    # place, so sharing the facts object shares nothing mutable in effect.
    occurrences: tuple = ()


@dataclasses.dataclass(frozen=True)
class LifecycleState:
    """The complete folded state: immutable facts mappings, never
    authority. Consumers evaluate executability at boundaries against
    these facts plus trusted time; nothing in this object is a decision."""

    registrations: dict
    lineages: dict
    versions: dict
    approvals: dict
    attempts: dict
    observations: tuple
    events_folded: int


def occurrence_state(lin, occurrence: str) -> tuple:
    """The (state, holder) pair for one occurrence of a recurring lineage,
    or ("free", None) for an occurrence nothing has ever reserved. New
    occurrences of a live recurring lineage begin free: conservation binds
    per occurrence, and an occurrence nobody has used yet carries no
    history."""
    for entry in lin.occurrences:
        if entry[0] == occurrence:
            return entry[1], entry[2]
    return "free", None


def with_occurrence(lin, occurrence: str, state: str, holder):
    """The occurrences tuple with one entry replaced or appended. Rebuilt,
    never mutated: shared facts objects share nothing mutable in effect."""
    entries = list(lin.occurrences)
    for i, entry in enumerate(entries):
        if entry[0] == occurrence:
            entries[i] = (occurrence, state, holder)
            return tuple(entries)
    entries.append((occurrence, state, holder))
    return tuple(entries)


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise LifecycleFoldError(message)


def fold_lifecycle_events(events) -> LifecycleState:
    """Fold the authoritative sequence's lifecycle events into state facts.

    events is the snapshot tuple the store provides (or any export of it);
    non-lifecycle events in a shared sequence are skipped, because the
    substrate admits events by domain and each domain folds its own.
    Refuses loudly on structural inconsistency: double registration,
    version without lineage, consumption of unknown approvals and every
    other violation of the machine's own event invariants."""
    registrations: dict = {}
    lineages: dict = {}
    versions: dict = {}
    approvals: dict = {}
    attempts: dict = {}
    observations: list = []
    folded = 0

    for applied in events:
        if applied.kind != "lifecycle-event":
            continue
        folded += 1
        try:
            _schema, fields = decode_artifact(applied.event_bytes, LIFECYCLE_REGISTRY)
        except ArtifactError as exc:
            raise LifecycleFoldError(f"committed lifecycle event at position {applied.position} does not decode: {exc}") from exc
        transition = fields["transition"]
        lineage_id = fields["lineage"]
        version = fields["version"]
        tx = fields["transaction"]

        if transition == "proposal":
            # An operational proposal confers nothing and allocates nothing:
            # it is evidence of what the agent proposed, and the evidence is
            # the immutable event itself. Reconstruction has no state to
            # derive from it, but a committed proposal must never break the
            # fold, because recovery is reconstruction and legitimate history
            # contains proposals.
            continue

        if transition == "origination-registration":
            key = (
                fields["principal_identity"],
                fields["origination_authority"],
                fields["instruction_identifier"],
            )
            value = RegistrationFacts(
                original_content_commitment=fields["original_content_commitment"],
                recurrence_authorization=bool(fields["recurrence_authorization"]),
                entitlement_identity=fields["entitlement_identity"],
                origination_mode=fields["origination_mode"],
                position=applied.position,
            )
            existing = registrations.get(key)
            if existing is not None:
                identical = (
                    existing.original_content_commitment == value.original_content_commitment
                    and existing.recurrence_authorization == value.recurrence_authorization
                    and existing.entitlement_identity == value.entitlement_identity
                    and existing.origination_mode == value.origination_mode
                )
                _require(
                    identical,
                    "conflicting origination registration in committed history: the same key "
                    "carries two different values, which the machine's own acceptance rules forbid",
                )
                continue
            registrations[key] = value
            continue

        if transition == "lineage-registration":
            _require(lineage_id not in lineages, "duplicate lineage registration in committed history")
            lineages[lineage_id] = LineageFacts(
                state="active",
                origination_mode=fields["origination_mode"],
                recurring=bool(fields["recurring"]),
                head_version=None,
                head_version_number=0,
                entitlement="free",
                entitlement_holder=None,
                halt_reason=None,
                state_entered_at_ms=fields["boundary_time_ms"],
                position=applied.position,
                occurrences=(),
            )
            continue

        if transition == "version-recording":
            _require(lineage_id in lineages, "version recording for unknown lineage")
            _require(version not in versions, "duplicate version identity in committed history")
            predecessor = fields["predecessor_version"]
            if predecessor is not None:
                _require(predecessor in versions, "version predecessor unknown in committed history")
                prior = versions[predecessor]
                versions[predecessor] = dataclasses.replace(prior, retired=True)
            versions[version] = VersionFacts(
                lineage=lineage_id,
                version_number=fields["version_number"],
                predecessor=predecessor,
                content_commitment=fields["version_content_commitment"],
                retired=False,
                position=applied.position,
            )
            lin = lineages[lineage_id]
            # A clarification or correction of a halted lineage resolves the
            # halt: the new head is executable subject to ordinary
            # enforcement. Cancellation and expiry are terminal and never
            # reverse; a version recording against either is refused at
            # acceptance, so the fold never sees one.
            new_state = "active" if lin.state == "halted" else lin.state
            lineages[lineage_id] = dataclasses.replace(
                lin, state=new_state, head_version=version, head_version_number=fields["version_number"],
                state_entered_at_ms=fields["boundary_time_ms"] if new_state != lin.state else lin.state_entered_at_ms,
            )
            # The state-dependent supersession table is part of THIS atomic
            # act, per the contract: every transaction referencing the
            # retired version under every transaction identity is treated
            # by its actual state, in the same event, so there is never a
            # moment when predecessor and successor can both dispatch.
            # Authorized-unclaimed invalidates here; claimed-unresolved is
            # untouched because its blocking is independent uncertainty
            # machinery; settled is history no transition rewrites.
            if predecessor is not None:
                for tx_id, att in list(attempts.items()):
                    if att.version == predecessor and att.state == "authorized":
                        attempts[tx_id] = dataclasses.replace(att, state="voided", void_cause="supersession")
                        cur = lineages[lineage_id]
                        if cur.entitlement_holder == tx_id:
                            # Supersession retires the version, not the
                            # lineage: the single entitlement is preserved
                            # for eligible fresh evaluation of the successor.
                            lineages[lineage_id] = dataclasses.replace(cur, entitlement="free", entitlement_holder=None)
                        else:
                            for entry in cur.occurrences:
                                if entry[2] == tx_id:
                                    lineages[lineage_id] = dataclasses.replace(
                                        cur, occurrences=with_occurrence(cur, entry[0], "free", None)
                                    )
                                    break
            continue

        if transition in ("halt", "cancel", "expire"):
            _require(lineage_id in lineages, f"{transition} for unknown lineage")
            lin = lineages[lineage_id]
            if transition == "halt":
                lineages[lineage_id] = dataclasses.replace(
                    lin, state="halted", halt_reason=fields["detail"], state_entered_at_ms=fields["boundary_time_ms"]
                )
            elif transition == "cancel":
                lineages[lineage_id] = dataclasses.replace(
                    lin, state="cancelled", entitlement="terminated", entitlement_holder=None,
                    state_entered_at_ms=fields["boundary_time_ms"],
                )
                # Cancellation's transaction-layer effects are part of the
                # same atomic act: every outstanding unclaimed authorization
                # under every transaction identity invalidates; claimed-
                # unresolved attempts stay blocked for reconciliation.
                for tx_id, att in list(attempts.items()):
                    if att.lineage == lineage_id and att.state == "authorized":
                        attempts[tx_id] = dataclasses.replace(att, state="voided", void_cause="cancellation")
            else:
                lineages[lineage_id] = dataclasses.replace(
                    lin, state="expired", entitlement="terminated", entitlement_holder=None,
                    state_entered_at_ms=fields["boundary_time_ms"],
                )
            continue

        if transition == "approval-intake":
            approval_id = fields["approval_identity"]
            _require(approval_id not in approvals, "duplicate approval intake in committed history")
            approvals[approval_id] = ApprovalFacts(
                version_binding=fields["approval_binding_version"],
                approving_authority=fields["detail"] or "",
                valid_until_ms=fields["approval_valid_until_ms"] or 0,
                occurrence_binding=fields["approval_occurrence_binding"],
                consumed=False,
                consuming_authorization=None,
                position=applied.position,
            )
            continue

        if transition == "authorization":
            _require(tx is not None and tx not in attempts, "duplicate or missing transaction in authorization history")
            approval_id = fields["approval_identity"]
            if approval_id is not None:
                _require(approval_id in approvals, "authorization consuming unknown approval")
                prior = approvals[approval_id]
                _require(not prior.consumed, "approval consumed twice in committed history")
                approvals[approval_id] = dataclasses.replace(
                    prior, consumed=True, consuming_authorization=fields["authorization_identity"]
                )
            attempts[tx] = AttemptFacts(
                lineage=lineage_id,
                version=version,
                state="authorized",
                authorization_identity=fields["authorization_identity"],
                consumed_approval=approval_id,
                claimant=None,
                void_cause=None,
                authorized_at_ms=fields["boundary_time_ms"],
                position=applied.position,
            )
            lin = lineages[lineage_id]
            occurrence = fields["occurrence_identity"]
            if lin.recurring and occurrence is not None:
                lineages[lineage_id] = dataclasses.replace(
                    lin, occurrences=with_occurrence(lin, occurrence, "reserved", tx)
                )
            else:
                lineages[lineage_id] = dataclasses.replace(lin, entitlement="reserved", entitlement_holder=tx)
            continue

        if transition == "claim":
            _require(tx in attempts, "claim for unknown transaction")
            att = attempts[tx]
            attempts[tx] = dataclasses.replace(att, state="claimed", claimant=fields["claimant"])
            # A claimed attempt whose outcome is not yet authoritatively
            # resolved IS the uncertain-execution state: the entitlement
            # dimension moves from reserved to blocked, and blocking is
            # preserved in full until a reconciliation consequence resolves
            # it. Uncertainty never becomes a dispatch basis.
            lin = lineages[lineage_id]
            if tx not in lin.awaiting_reconciliation:
                lin = dataclasses.replace(lin, awaiting_reconciliation=lin.awaiting_reconciliation + (tx,))
                lineages[lineage_id] = lin
            if lin.entitlement_holder == tx and lin.entitlement == "reserved":
                lineages[lineage_id] = dataclasses.replace(lin, entitlement="blocked")
            else:
                for entry in lin.occurrences:
                    if entry[2] == tx and entry[1] == "reserved":
                        lineages[lineage_id] = dataclasses.replace(
                            lin, occurrences=with_occurrence(lin, entry[0], "blocked", tx)
                        )
                        break
            continue

        if transition == "void":
            _require(tx in attempts, "void for unknown transaction")
            att = attempts[tx]
            attempts[tx] = dataclasses.replace(att, state="voided", void_cause=fields["cause"])
            lin = lineages[lineage_id]
            cause = fields["cause"]
            if lin.recurring and cause not in ("cancellation", "expiry"):
                # Recurring occurrences release per occurrence; cancellation
                # and expiry terminate the whole lineage below regardless.
                for entry in lin.occurrences:
                    if entry[2] == tx:
                        lineages[lineage_id] = dataclasses.replace(
                            lin, occurrences=with_occurrence(lin, entry[0], "free", None)
                        )
                        break
            elif cause in ("cancellation", "expiry"):
                lineages[lineage_id] = dataclasses.replace(lin, entitlement="terminated", entitlement_holder=None)
            else:
                lineages[lineage_id] = dataclasses.replace(lin, entitlement="free", entitlement_holder=None)
            continue

        if transition == "settlement-observation":
            observations.append(
                ObservationFacts(
                    transaction=tx,
                    lineage=lineage_id,
                    outcome=fields["observation_outcome"],
                    evidence_commitment=fields["observation_evidence_commitment"],
                    recorded_at_ms=fields["boundary_time_ms"],
                    position=applied.position,
                )
            )
            continue

        if transition in ("execution-consequence", "non-execution-consequence", "reversal-observation"):
            _require(tx in attempts, "consequence for unknown transaction")
            att = attempts[tx]
            lin = lineages[lineage_id]
            # Resolution always completes the dispatch dimension and clears
            # the awaiting-reconciliation accounting, whatever the lineage's
            # lifecycle state. Termination never erases financial history.
            attempts[tx] = dataclasses.replace(att, state="resolved")
            awaiting = tuple(t for t in lin.awaiting_reconciliation if t != tx)
            lin = dataclasses.replace(lin, awaiting_reconciliation=awaiting)
            terminal = lin.state in ("cancelled", "expired")
            if transition == "reversal-observation":
                # Reversal: historical consumption is preserved absolutely.
                # The observation is append-only; no entitlement state moves.
                lineages[lineage_id] = lin
                continue
            if terminal:
                # A consequence applying to an attempt claimed before
                # termination resolves dispatch and records the financial
                # outcome only. Execution eligibility is never revived and
                # terminal history is never overwritten: a cancelled lineage
                # whose attempt later proves executed remains cancelled AND
                # carries the authenticated execution, which is exactly the
                # discrepancy reconciliation exists to surface.
                lineages[lineage_id] = lin
                continue
            occurrence = fields["occurrence_identity"]
            if transition == "execution-consequence":
                if lin.recurring and occurrence is not None:
                    # Per-occurrence consumption: the occurrence closes
                    # permanently, the lineage stays active, and every other
                    # occurrence is unaffected.
                    lineages[lineage_id] = dataclasses.replace(
                        lin, occurrences=with_occurrence(lin, occurrence, "consumed", None)
                    )
                else:
                    new_state = "executed" if not lin.recurring else lin.state
                    lineages[lineage_id] = dataclasses.replace(
                        lin, state=new_state, entitlement="consumed", entitlement_holder=None
                    )
            else:
                if lin.recurring and occurrence is not None:
                    lineages[lineage_id] = dataclasses.replace(
                        lin, occurrences=with_occurrence(lin, occurrence, "free", None)
                    )
                else:
                    lineages[lineage_id] = dataclasses.replace(lin, entitlement="free", entitlement_holder=None)
            continue

        raise LifecycleFoldError(f"unknown lifecycle transition {transition!r} in committed history")

    return LifecycleState(
        registrations=registrations,
        lineages=lineages,
        versions=versions,
        approvals=approvals,
        attempts=attempts,
        observations=tuple(observations),
        events_folded=folded,
    )
