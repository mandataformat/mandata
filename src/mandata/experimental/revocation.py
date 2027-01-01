"""P5: revocation and suspension state (EXPERIMENTAL).

P5 answers exactly one question: what is the effectiveness state of this
key binding or identity, now or at a declared position and evaluation time?
It owns no keys and never touches spending authority: revocation of
spending authority lives in the mandate layer, and no act here creates,
alters or revives authority in either direction.

The linearization contract. Every state-changing act applies through the
shared authoritative store's transact(), and every effectiveness check a
consumer performs inside its own authority-granting transaction reads the
same event history the mutation commits against. For the trusted local
enforcement path this is the serialization the contract requires:
revocation committing first means every later claim refuses; a claim
committing first means the outcome reconciles per lifecycle rules; state
unavailable means refusal. Distributed deployments get the explicitly
weaker bounded-staleness guarantee through the observation machinery, and
nothing here pretends the two are equivalent.

Time discipline. All evaluation time is verifier-controlled and supplied
explicitly; artifacts carry no current-time claims and none are accepted.
Validity windows are integer milliseconds, eligibility is
valid_from_ms <= now_ms < valid_until_ms with exclusive expiry, and clock
rollback against prior observations fails closed through the store.
"""

from __future__ import annotations

import dataclasses

from nacl.signing import VerifyKey

from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .registryschemas import ACT_SCHEMA, ACTS, registry_artifact_registry
from .signatures import PROFILE_HYBRID, verify_payload
from .store import AuthoritativeStore
from .trustfold import effectiveness, fold_events

_REGISTRIES = registry_artifact_registry()

PURPOSE_REVOCATION = "revocation-act"
PURPOSE_SELF_REVOCATION = "self-revocation"


class RevocationError(ValueError):
    """Malformed act input. Application refusals are transaction
    decisions; malformed bytes are exceptions."""


def encode_act(trust_domain: str, act: str, act_id: str, identity: str, key_version: int | None) -> bytes:
    if act not in ACTS:
        raise RevocationError("unknown effectiveness act")
    if act == "key-revocation" and (not isinstance(key_version, int) or key_version < 1):
        raise RevocationError("key revocation requires the exact target key version")
    if act != "key-revocation" and key_version is not None:
        raise RevocationError("identity-level acts forbid a key version: the target is the identity")
    return encode_artifact(
        ACT_SCHEMA,
        {
            "trust_domain": trust_domain,
            "act": act,
            "act_id": act_id,
            "identity": identity,
            "key_version": key_version,
        },
    )


def _verify_act_signature(fold, act_fields, proof_bytes, act_bytes, now_ms) -> str | None:
    """Authorization of the act inside the transaction. Returns a refusal
    reason or None. Self-revocation is the one safe-direction exception to
    effectiveness requirements: a key signing its own revocation can only
    revoke itself, so no authority expansion is possible, and delaying
    compromise response is the more expensive failure. All other acts
    require a currently effective registered revoker."""
    from .registry import inspect_hints

    act = act_fields["act"]
    target = act_fields["identity"]
    kv = act_fields["key_version"]
    try:
        hints = inspect_hints(proof_bytes)
    except ArtifactError:
        return "act_signature_malformed"

    is_self = (
        act == "key-revocation"
        and hints["signer"] == target
        and hints["key_version"] == kv
    )
    signer_reg = fold.registration(hints["signer"], hints["key_version"])
    if signer_reg is None or signer_reg.trust_domain != act_fields["trust_domain"]:
        return "actor_unregistered"

    if is_self:
        purpose = PURPOSE_SELF_REVOCATION
    else:
        if signer_reg.role != "revoker":
            return "actor_not_revoker"
        if signer_reg.identity_class != "principal-class":
            return "actor_not_revoker"
        state = effectiveness(fold, signer_reg.identity, signer_reg.key_version, now_ms)
        if state != "active":
            return "actor_not_effective"
        purpose = PURPOSE_REVOCATION

    decision = verify_payload(
        VerifyKey(signer_reg.ed25519_public_key),
        proof_bytes,
        signer_reg.signature_profile,
        purpose,
        act_bytes,
        pq_verify_key=(
            signer_reg.mldsa87_public_key if signer_reg.signature_profile == PROFILE_HYBRID else None
        ),
        expected_signer=hints["signer"],
        expected_key_version=hints["key_version"],
    )
    if not decision.valid:
        return "act_signature_invalid"
    return None


def apply_act(store: AuthoritativeStore, act_bytes: bytes, proof_bytes: bytes, now_ms: int):
    """Apply an effectiveness act atomically: authorization, transition
    validity and mutation inside one transaction. Transitions are strict:
    every act must change state, because no-op acts are audit noise, and
    terminal states refuse every further act targeting them."""
    if not isinstance(act_bytes, bytes) or not isinstance(proof_bytes, bytes):
        raise TypeError("act and proof must be bytes")
    aschema, afields = decode_artifact(act_bytes, _REGISTRIES)
    if aschema != ACT_SCHEMA:
        raise RevocationError("not an effectiveness-act of the supported version")

    def authorize(history) -> str | None:
        fold = fold_events(history)
        act = afields["act"]
        target = afields["identity"]
        kv = afields["key_version"]

        # Target existence and transition validity.
        latest = fold.latest_version(target)
        if latest is None:
            return "entity_unknown"
        if act == "key-revocation":
            if fold.registration(target, kv) is None:
                return "binding_unknown"
            if (target, kv) in fold.binding_revoked:
                return "terminal_state_revoked"
        elif act == "identity-suspension":
            if target in fold.identity_revoked:
                return "terminal_state_revoked"
            if target in fold.identity_suspended:
                return "invalid_transition"
        elif act == "reinstatement":
            if target in fold.identity_revoked:
                return "terminal_state_revoked"
            if target not in fold.identity_suspended:
                return "invalid_transition"
        elif act == "identity-revocation" and target in fold.identity_revoked:
            return "terminal_state_revoked"

        refusal = _verify_act_signature(fold, afields, proof_bytes, act_bytes, now_ms)
        if refusal is not None:
            return refusal
        return None

    return store.transact(
        store.head_position(), afields["act_id"], act_bytes, "effectiveness-act", now_ms, authorize
    )


# --- queries -------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Observation:
    """An authoritative observation binding: the folded state at the head,
    the head position and the observation time, bound together. Freshness
    measures when the authoritative state was observed, never when the
    last event happened: a store whose last event is weeks old yields
    fresh state when read now."""

    state: str
    head_position: int
    observed_at_ms: int


def observe_effectiveness(
    store: AuthoritativeStore, identity: str, key_version: int, now_ms: int
) -> Observation:
    """Read the authoritative state at the current head. now_ms is the
    verifier's trusted time; the store's rollback discipline applies."""
    store.check_clock(now_ms)
    events = store.events_to()
    fold = fold_events(events)
    return Observation(
        state=effectiveness(fold, identity, key_version, now_ms),
        head_position=fold.position,
        observed_at_ms=now_ms,
    )


REQUIREMENT_CLASSES = ("presentation", "approval", "dispatch", "attestation")


def assess_requirement(observation: Observation, now_ms: int, requirement_class: str, freshness_policy) -> bool:
    """The authoritative freshness enforcement interface. The freshness
    limit comes ONLY from the trusted deployment policy mapping, keyed by
    requirement class. There is deliberately no parameter through which a
    caller can supply, widen or override the limit: an actor that can
    loosen its own freshness constraint will. Unknown requirement classes
    and classes the policy does not cover fail closed."""
    limit = freshness_policy.get(requirement_class)
    if limit is None:
        return False
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise RevocationError("freshness policy limits must be non-negative integer milliseconds")
    return assess_freshness(observation, now_ms, limit)


def assess_freshness(observation: Observation, now_ms: int, policy_max_age_ms: int) -> bool:
    """Whether an observation is fresh under policy. The policy limit comes
    from trusted deployment configuration or signed policy, passed by the
    caller's trusted configuration layer: it is NEVER agent-supplied,
    because an actor that can loosen its own freshness will."""
    if policy_max_age_ms < 0:
        raise RevocationError("freshness policy must be non-negative")
    return 0 <= now_ms - observation.observed_at_ms <= policy_max_age_ms


def event_state_at(store: AuthoritativeStore, identity: str, key_version: int, position: int) -> dict:
    """What the authoritative system had RECORDED at a sequence position,
    independent of any evaluation time: registration presence, act-driven
    flags. This is the pure historical query. It deliberately does not
    answer effectiveness, because expiry can occur with no event at all."""
    fold = fold_events(store.events_to(position))
    reg = fold.registration(identity, key_version)
    return {
        "registered": reg is not None,
        "identity_revoked": identity in fold.identity_revoked,
        "identity_suspended": identity in fold.identity_suspended,
        "binding_revoked": (identity, key_version) in fold.binding_revoked,
        "retired": bool(reg.retired) if reg else False,
        "position": fold.position,
    }


def effectiveness_at(
    store: AuthoritativeStore, identity: str, key_version: int, position: int, eval_time_ms: int
) -> str:
    """Retrospective effectiveness: the event state at a position combined
    with a trusted evaluation time. This is the query that cannot report
    a key effective merely because no revocation event existed: expiry and
    not-yet-valid are time-dependent and evaluate against eval_time_ms,
    never against artifact-supplied claims."""
    fold = fold_events(store.events_to(position))
    return effectiveness(fold, identity, key_version, eval_time_ms)


def evaluate_in_transaction(history, identity: str, key_version: int, eval_time_ms: int) -> str:
    """The linearization primitive for consumers: inside a store transact
    callback, evaluate effectiveness against the exact event history the
    mutation commits against. P7's authority-granting transitions must use
    this shape rather than reading state outside the transaction, because
    check-then-commit across a transaction boundary is a race."""
    fold = fold_events(history)
    return effectiveness(fold, identity, key_version, eval_time_ms)
