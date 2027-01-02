"""P6 independent audit: historical authorization reconstruction (EXPERIMENTAL).

Detached-proof signature verification alone does not establish that a
historical registration or revocation was properly authorized. This module
reconstructs authorization faithfully by REPLAYING the exported sequence
through the same application machinery the live system uses: the same
verification pipeline, the same temporal semantics, the same ceremony rules,
the same exceptions. Audit cannot diverge from live semantics because it
runs them.

The five determinations of the contract, reported per event:

1. mathematical signature validity;
2. historical registration and role validity;
3. effectiveness at the original application time;
4. applicable historical policy and ceremony requirements;
5. sequence integrity against independently trusted anchors (reported once
   per sequence, not per event).

Granularity, stated exactly: when replay authorizes an event wholesale,
determinations 1 through 4 are verified together, because the live pipeline
verifies them in one composition and there is no faithful way to verify
them separately except by running it. When replay refuses, the refusal
reason maps to the determination the live pipeline assigns it to, and the
other determinations are reported as not independently established. This is
the honest granularity the pipeline's structure affords, and inventing
finer-grained re-verification would duplicate the pipeline with different
code, which is how audit diverges from the system it audits.

Ceremony exceptions are preserved because the pipeline itself carries
them: genesis bootstrap verifies through initialize_genesis against the
independently trusted configuration, self-revocation is exempt from revoker
policy exactly as in the live system, and no retrospective requirement is
ever added. Historical policy comes from resolvers the deployment supplies:
where the resolver cannot produce the configuration in force at a position,
the affected determinations are incomplete, never inferred.

Outcomes are three-valued per determination and overall: verified, refuted,
incomplete. Incomplete is first-class: missing proof material, unavailable
historical configuration or absent checkpoint references produce explicit
incomplete outcomes naming what could not be determined.
"""

from __future__ import annotations

import dataclasses

from .checkpoints import CheckpointStore
from .registry import (
    _decode_event,
    apply_registration_event,
    initialize_genesis,
)
from .revocation import apply_act
from .store import AuthoritativeStore
from .trustchain import ChainError, chain_head, sequence_identity_for

VERIFIED = "verified"
REFUTED = "refuted"
INCOMPLETE = "incomplete"

# The resolver sentinel for deployments that ran with no role profile
# policy in force. None from a resolver means the configuration is
# UNAVAILABLE (incomplete); NO_POLICY means reconstruction establishes
# the configuration was empty. The distinction matters: conflating them
# would treat unrecoverable history as if it were permissive history.
NO_POLICY = "no-policy-in-force"

# The refusal-reason-to-determination mapping, from the live pipeline's
# machine-readable refusal vocabulary. Reasons absent from this table are
# structural or store-level (position conflicts, rollback) and report as
# replay-structural findings rather than authorization determinations.
DETERMINATION_BY_REFUSAL = {
    # 1: mathematical signature validity
    "control_proof_invalid": 1,
    "continuity_proof_invalid": 1,
    "genesis_proof_invalid": 1,
    "act_signature_invalid": 1,
    "act_signature_malformed": 1,
    # 2: historical registration and role validity
    "class_role_violation": 2,
    "key_already_registered": 2,
    "version_violation": 2,
    "identity_already_registered": 2,
    "predecessor_violation": 2,
    "class_mutation": 2,
    "role_mutation": 2,
    "actor_unregistered": 2,
    "entity_unknown": 2,
    "binding_unknown": 2,
    "registrar_unauthorized": 2,
    "actor_not_revoker": 2,
    # 3: effectiveness at the original application time
    "continuity_predecessor_not_effective": 3,
    "continuity_from_revoked_key": 3,
    "actor_not_effective": 3,
    "terminal_state_revoked": 3,
    "invalid_transition": 3,
    # 4: applicable historical policy and ceremony requirements
    "registrar_profile_policy_violation": 4,
    "actor_profile_policy_violation": 4,
    "continuity_proof_required": 4,
    "self_authorization": 4,
    "succession_requires_revoked_predecessor": 4,
    "genesis_requires_empty_store": 4,
    "domain_violation": 4,
}

DETERMINATION_NAMES = {
    1: "mathematical signature validity",
    2: "historical registration and role validity",
    3: "effectiveness at the original application time",
    4: "applicable historical policy and ceremony requirements",
    5: "sequence integrity against independently trusted anchors",
}


class AuditError(ValueError):
    """Malformed audit inputs. Audit OUTCOMES are values; malformed input
    to the audit procedure itself is a caller defect."""


@dataclasses.dataclass(frozen=True)
class Determination:
    outcome: str
    detail: str


@dataclasses.dataclass(frozen=True)
class EventAudit:
    position: int
    event_id: str
    determinations: tuple  # (Determination, ...) for determinations 1-4
    overall: str
    detail: str


@dataclasses.dataclass(frozen=True)
class AuditReport:
    events: tuple
    sequence_integrity: Determination
    overall: str
    detail: str


def _determination(number: int, outcome: str, detail: str) -> Determination:
    return Determination(outcome, f"determination {number} ({DETERMINATION_NAMES[number]}): {detail}")


def audit_sequence(
    events,
    trust_domain: str,
    policy_resolver=None,
    genesis_resolver=None,
    checkpoints: CheckpointStore | None = None,
) -> AuditReport:
    """Reconstruct historical authorization for an exported sequence.

    events: the full exported sequence of applied events in position order,
    exactly as the authoritative store retains them (positions, canonical
    bytes, proofs, application times). trust_domain: the domain the sequence
    claims. policy_resolver: callable(position) returning the role profile
    policy in force at that position, or None when the deployment cannot
    produce it. genesis_resolver: callable() returning the trusted genesis
    configuration, or None. checkpoints: verifier-side independent retention
    for the sequence-integrity determination, or None when the auditor has
    no independently trusted reference, which is itself an incomplete."""
    events = tuple(events)
    if not events:
        raise AuditError("audit requires a non-empty sequence: there is nothing to reconstruct")
    if not isinstance(trust_domain, str) or not trust_domain:
        raise AuditError("audit requires the claimed trust domain")
    seq_id = sequence_identity_for(trust_domain, events[0].event_bytes)

    # Determination 5, evaluated once for the sequence: chain totality plus
    # consistency against independently trusted checkpoints where they exist.
    sequence_integrity = _evaluate_sequence_integrity(events, trust_domain, seq_id, checkpoints)

    event_audits = []
    store = None
    current_policy = object()  # sentinel forces first-position construction
    broken_at = None
    for event in events:
        if broken_at is not None:
            # Reconstruction is positional: once any event fails to commit to
            # the replay store, every later event's signed expected position
            # cannot match the reconstructed head. Downstream refusals are
            # cascade artifacts of the gap, never evidence about those events
            # themselves, so they are incomplete with the dependency named.
            # Anything else would launder one missing or invalid event into
            # either false verification or false refutation of its successors.
            dets = tuple(
                _determination(n, INCOMPLETE, f"reconstruction depends on unresolved position {broken_at}: cascade outcomes are not evidence")
                for n in (1, 2, 3, 4)
            )
            event_audits.append(
                EventAudit(event.position, event.event_id, dets, INCOMPLETE, f"depends on unresolved position {broken_at}")
            )
            continue
        audits, store, current_policy = _audit_one(
            event, events, store, trust_domain, policy_resolver, genesis_resolver, current_policy
        )
        event_audits.append(audits)
        if audits.overall != VERIFIED:
            broken_at = event.position

    overall = VERIFIED
    notes = []
    for ea in event_audits:
        if ea.overall == REFUTED:
            overall = REFUTED
            notes.append(f"position {ea.position} refuted: {ea.detail}")
        elif ea.overall == INCOMPLETE and overall != REFUTED:
            overall = INCOMPLETE
            notes.append(f"position {ea.position} incomplete: {ea.detail}")
    if sequence_integrity.outcome == REFUTED:
        overall = REFUTED
        notes.append(sequence_integrity.detail)
    elif sequence_integrity.outcome == INCOMPLETE and overall == VERIFIED:
        overall = INCOMPLETE
        notes.append(sequence_integrity.detail)
    detail = "reconstruction complete" if not notes else "; ".join(notes[:4])
    return AuditReport(tuple(event_audits), sequence_integrity, overall, detail)


def _evaluate_sequence_integrity(events, trust_domain, seq_id, checkpoints) -> Determination:
    try:
        chain_head(events, trust_domain)  # totality of construction
    except (ChainError, TypeError, ValueError) as exc:
        return _determination(5, REFUTED, f"the sequence is not a valid dense total chain: {exc}")
    if checkpoints is None:
        return _determination(5, INCOMPLETE, "no independently trusted checkpoints available: consistency unestablished")
    max_pos = checkpoints.max_position(seq_id)
    if max_pos == 0:
        return _determination(5, INCOMPLETE, "no independently retained reference for this sequence: absence, not consistency")
    if max_pos > len(events):
        return _determination(5, INCOMPLETE, "the independently retained reference extends beyond the presented sequence: withholding or truncation cannot be distinguished here")
    retained = checkpoints.retained(seq_id)
    reference = None
    for entry in retained:
        if entry.commitment.position == max_pos:
            reference = entry.commitment
    if reference is None:
        return _determination(5, INCOMPLETE, "no checkpoint at the maximum position")
    presented = chain_head(events[:max_pos], trust_domain)
    if presented != reference.chain_head:
        return _determination(5, REFUTED, "the presented sequence diverges from the independently retained commitment")
    return _determination(5, VERIFIED, "the presented sequence recomputes to the independently retained commitment")


def _audit_one(event, events, store, trust_domain, policy_resolver, genesis_resolver, current_policy):
    """Replay one event through the live application machinery and map the
    outcome onto determinations. The replay store is constructed lazily with
    the policy in force at the event's position: policy changes reconstruct
    as a new store at the change position, because the store binds policy
    at construction exactly as the live system does."""
    proofs = dict(event.proofs)
    now_ms = event.applied_at_ms

    # Missing proof material is incomplete determination 1 before anything
    # else runs: reconstruction cannot even be attempted faithfully.
    required = {"registration-event": ("control",), "effectiveness-act": ("act_authorization",)}
    missing = [role for role in required.get(event.kind, ()) if not proofs.get(role)]
    if event.kind == "registration-event":
        # genesis and registrar ceremonies carry additional proof roles;
        # absence of registrar/continuity material is evaluated by the
        # pipeline itself where the ceremony requires it, so only the
        # universally required control proof gates replay here.
        pass
    if missing or event.kind not in required:
        det = (
            _determination(1, INCOMPLETE, f"proof material unavailable: {', '.join(missing) or 'unknown event kind'}")
            if event.kind in required
            else _determination(1, INCOMPLETE, f"unknown event kind {event.kind!r}: no pipeline exists to reconstruct it")
        )
        others = tuple(_determination(n, INCOMPLETE, "not established: reconstruction cannot be attempted") for n in (2, 3, 4))
        ea = EventAudit(event.position, event.event_id, (det,) + others, INCOMPLETE, "missing proof material or unknown kind")
        return ea, store, current_policy

    # Resolve the policy in force at this position. The resolver returning
    # None is the incomplete outcome of the contract: historical policy
    # unavailable, determination 4 unverifiable, and because policy gates
    # the authorization composition itself, faithful wholesale replay is
    # impossible — all pipeline determinations report incomplete.
    policy = policy_resolver(event.position) if policy_resolver is not None else None
    if store is None or policy is not current_policy:
        store = AuthoritativeStore(None if policy == NO_POLICY else policy)
        current_policy = policy
        replay_from_scratch = True
    else:
        replay_from_scratch = False
    if replay_from_scratch:
        # Rebuild prior state into the new store before this event. This is
        # the price of policy binding at construction: faithful, and linear
        # in sequence length per policy change only.
        for prior in events[: event.position - 1]:
            _replay_event(store, prior, trust_domain, genesis_resolver)

    if policy_resolver is None or policy is None:
        det = _determination(4, INCOMPLETE, "historical configuration unavailable: the policy in force cannot be recovered")
        others = tuple(
            _determination(n, INCOMPLETE, "not independently established: the policy composition cannot be reconstructed")
            for n in (1, 2, 3)
        )
        ea = EventAudit(event.position, event.event_id, (others[0], others[1], others[2], det), INCOMPLETE, "historical policy unrecoverable")
        return ea, store, current_policy

    try:
        if event.kind == "registration-event":
            _decode_event(event.event_bytes)
    except Exception:  # noqa: BLE001 — adversarial evidence must never crash the audit; any decode failure is a finding
        det_all = tuple(
            _determination(n, REFUTED, "the event bytes do not decode as their claimed artifact: the evidence is not even well-formed")
            for n in (1, 2, 3, 4)
        )
        return EventAudit(event.position, event.event_id, det_all, REFUTED, "event bytes undecodable"), store, current_policy

    result, refusal = _replay_event(store, event, trust_domain, genesis_resolver, event_now=now_ms)

    if refusal is None and result is not None and getattr(result, "committed", False):
        dets = tuple(
            _determination(n, VERIFIED, "the live pipeline reconstructs authorization wholesale")
            for n in (1, 2, 3, 4)
        )
        return EventAudit(event.position, event.event_id, dets, VERIFIED, "reconstruction verified"), store, current_policy

    reason = refusal if refusal is not None else getattr(result, "reason", "unknown")
    if reason in ("position_conflict", "event_conflict", "clock_rollback"):
        det_all = tuple(
            _determination(n, REFUTED, f"the recorded sequence is structurally impossible to replay: {reason}")
            for n in (1, 2, 3, 4)
        )
        return EventAudit(event.position, event.event_id, det_all, REFUTED, f"structural replay failure: {reason}"), store, current_policy

    if reason == "genesis_configuration_unavailable":
        dets = tuple(
            _determination(n, INCOMPLETE, "the trusted genesis configuration cannot be recovered: bootstrap ceremony reconstruction impossible")
            for n in (1, 2, 3, 4)
        )
        return EventAudit(event.position, event.event_id, dets, INCOMPLETE, "genesis configuration unavailable"), store, current_policy

    if reason == "boundary_failure:ArtifactError":
        # The event bytes themselves were decode-verified before replay, so
        # artifact failure here is the proof or signed-payload material: it
        # cannot even parse as a signature, which is determination 1.
        dets = [_determination(1, REFUTED, "proof material fails to decode as a valid signed payload")]
        for n in (2, 3, 4):
            dets.append(_determination(n, INCOMPLETE, "not independently established: the pipeline refuses at determination 1"))
        return EventAudit(event.position, event.event_id, tuple(dets), REFUTED, "proof material undecodable"), store, current_policy

    failing = DETERMINATION_BY_REFUSAL.get(reason)
    if failing is None:
        dets = tuple(
            _determination(n, REFUTED, f"authorization refused under faithful replay: {reason}")
            for n in (1, 2, 3, 4)
        )
        return EventAudit(event.position, event.event_id, dets, REFUTED, f"unmapped refusal {reason}"), store, current_policy
    dets = []
    for n in (1, 2, 3, 4):
        if n == failing:
            dets.append(_determination(n, REFUTED, f"refused under faithful replay: {reason}"))
        else:
            dets.append(_determination(n, INCOMPLETE, f"not independently established: the pipeline refuses at determination {failing}"))
    return EventAudit(event.position, event.event_id, tuple(dets), REFUTED, f"refused: {reason}"), store, current_policy


def _replay_event(store, event, trust_domain, genesis_resolver, event_now=None):
    """Apply one exported event to the replay store through the exact live
    application path. Returns (result, refusal_reason_or_None). Genesis
    events route through initialize_genesis; without a genesis resolver the
    ceremony cannot reconstruct and the event reports refusal-shaped
    incomplete upstream."""
    now_ms = event.applied_at_ms if event_now is None else event_now
    proofs = dict(event.proofs)
    try:
        if event.kind == "effectiveness-act":
            result = apply_act(store, event.event_bytes, proofs.get("act_authorization"), now_ms)
            return result, None if result.committed else result.reason
        if event.kind == "registration-event":
            efields, _rf = _decode_event(event.event_bytes)
            if efields["genesis_config_hash"] is not None:
                config = genesis_resolver() if genesis_resolver is not None else None
                if config is None:
                    return None, "genesis_configuration_unavailable"
                result = initialize_genesis(
                    store,
                    config,
                    event.event_bytes,
                    proofs.get("control"),
                    proofs.get("genesis_authorization"),
                    now_ms,
                )
                return result, None if result.committed else result.reason
            result = apply_registration_event(
                store,
                event.event_bytes,
                proofs.get("control"),
                proofs.get("registrar_authorization"),
                proofs.get("continuity"),
                now_ms,
            )
            return result, None if result.committed else result.reason
    except Exception as exc:  # noqa: BLE001 — boundary failures are replay refusals, never crashes
        return None, f"boundary_failure:{type(exc).__name__}"
    return None, "unknown_event_kind"
