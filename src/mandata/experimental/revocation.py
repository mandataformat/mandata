"""P5: revocation and suspension state (EXPERIMENTAL).

P5 answers exactly one question: what is the effectiveness state of this
key binding or identity, now or at a declared position and evaluation time?
It owns no keys and never touches spending authority: revocation of
spending authority lives in the mandate layer, and no act here creates,
alters or revives authority in either direction.

The linearization contract. Every state-changing act applies through the
shared authoritative store's transact(), and every effectiveness check a
consumer performs inside its own authority-granting transaction reads the
same event history the mutation commits against. Acts bind their intended
predecessor state by signature through expected_position: an act signed
against one head applies against exactly that head or not at all, so a
stale authority-restoring artifact requires fresh authorization.

The encoder is not the security boundary. The application boundary
independently enforces the closed act vocabulary and every target-shape
requirement, because acts arrive over the wire from other implementations.

Time discipline. All evaluation time is verifier-controlled and supplied
explicitly; artifacts carry no current-time claims and none are accepted.
Validity windows are integer milliseconds, eligibility is
valid_from_ms <= now_ms < valid_until_ms with exclusive expiry, and clock
rollback against prior observations fails closed through the store.
"""

from __future__ import annotations

import dataclasses
from types import MappingProxyType

from nacl.signing import VerifyKey

from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .registry import TrustedRoleProfilePolicy
from .registryschemas import ACT_SCHEMA, ACTS, registry_artifact_registry
from .signatures import PROFILE_HYBRID, verify_payload
from .store import MAX_TIME_MS, AuthoritativeStore
from .trustfold import effectiveness, fold_events

_REGISTRIES = registry_artifact_registry()

PURPOSE_REVOCATION = "revocation-act"
PURPOSE_SELF_REVOCATION = "self-revocation"


class RevocationError(ValueError):
    """Malformed act input. Application refusals are transaction
    decisions; malformed bytes are exceptions."""


def _validate_act_semantics(afields: dict) -> None:
    """The complete static validation of an effectiveness act, shared by
    the encoder and the application boundary: closed act vocabulary, exact
    target shape per act type, non-empty unique act identity and a signed
    non-negative expected predecessor position."""
    act = afields.get("act")
    if act not in ACTS:
        raise RevocationError("unknown effectiveness act")
    if not isinstance(afields.get("act_id"), str) or not afields["act_id"]:
        raise RevocationError("acts require a non-empty unique act identity")
    if not isinstance(afields.get("identity"), str) or not afields["identity"]:
        raise RevocationError("acts require a non-empty target identity")
    kv = afields.get("key_version")
    if act == "key-revocation":
        if isinstance(kv, bool) or not isinstance(kv, int) or kv < 1:
            raise RevocationError("key revocation requires the exact target key version")
    elif kv is not None:
        raise RevocationError("identity-level acts forbid a key version: the target is the identity")
    pos = afields.get("expected_position")
    if isinstance(pos, bool) or not isinstance(pos, int) or pos < 0:
        raise RevocationError("expected position must be a non-negative integer inside signed content")


def encode_act(
    trust_domain: str, act: str, act_id: str, identity: str, key_version: int | None, expected_position: int
) -> bytes:
    candidate = {
        "trust_domain": trust_domain,
        "act": act,
        "act_id": act_id,
        "identity": identity,
        "key_version": key_version,
        "expected_position": expected_position,
    }
    _validate_act_semantics(candidate)
    return encode_artifact(ACT_SCHEMA, candidate)


def _verify_act_signature(fold, act_fields, proof_bytes, act_bytes, now_ms, policy=None) -> str | None:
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
        # Registrar and revoker actions exercise authority over other
        # identities, so where the deployment imposes a profile requirement
        # on the revoker role, the acting key's registered profile must
        # satisfy it exactly. Self-revocation never reaches this check: it
        # exercises no authority over others, and delaying compromise
        # response is the more expensive failure.
        if policy is not None:
            required = policy.required_profile("revoker")
            if required is not None and signer_reg.signature_profile != required:
                return "actor_profile_policy_violation"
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


def apply_act(store: AuthoritativeStore, act_bytes: bytes, proof_bytes: bytes, now_ms: int, role_profile_policy=None):
    """Apply an effectiveness act atomically: authorization, transition
    validity and mutation inside one transaction. Transitions are strict:
    every act must change state, because no-op acts are audit noise, and
    terminal states refuse every further act targeting them.

    The position the mutation claims is the act's own signed
    expected_position: the revoker authorized this act against a specific
    predecessor state, and it applies against exactly that state or not at
    all. Byte-identical redelivery remains idempotent because the store's
    idempotency check precedes position evaluation."""
    if not isinstance(act_bytes, bytes) or not isinstance(proof_bytes, bytes):
        raise TypeError("act and proof must be bytes")
    if role_profile_policy is not None and not isinstance(role_profile_policy, TrustedRoleProfilePolicy):
        raise TypeError("the role profile policy must be the trusted deployment configuration object")
    aschema, afields = decode_artifact(act_bytes, _REGISTRIES)
    if aschema != ACT_SCHEMA:
        raise RevocationError("not an effectiveness-act of the supported version")
    _validate_act_semantics(afields)

    def authorize(history) -> str | None:
        fold = fold_events(history)
        act = afields["act"]
        target = afields["identity"]
        kv = afields["key_version"]

        # Single-domain store: the first committed event pins the domain.
        if fold.domain is not None and afields["trust_domain"] != fold.domain:
            return "domain_violation"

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

        refusal = _verify_act_signature(fold, afields, proof_bytes, act_bytes, now_ms, role_profile_policy)
        if refusal is not None:
            return refusal
        return None

    return store.transact(
        afields["expected_position"],
        afields["act_id"],
        act_bytes,
        "effectiveness-act",
        now_ms,
        authorize,
        proofs={"act_authorization": proof_bytes},
    )


# --- queries -------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Observation:
    """An authoritative observation binding: the folded state at the head,
    the head position and the observation time, bound together and bound to
    the exact entity triple the observation describes. Freshness measures
    when the authoritative state was observed, never when the last event
    happened: a store whose last event is weeks old yields fresh state when
    read now. The entity binding is what prevents an observation of one
    identity being presented as evidence about another.

    An observation is a point-in-time capture. It describes effectiveness
    at the captured head and time exactly, and it establishes nothing
    about effectiveness at any LATER commit point: an identity active
    when observed may be suspended a position later. Authority-granting
    operations must therefore re-evaluate effectiveness inside their own
    authoritative transaction against the exact history they commit
    against (evaluate_in_transaction is the primitive), as P7 requires.
    The observation plus freshness policy answers a different question:
    whether authoritative state was consulted recently enough to inform
    a decision, never what the state is now."""

    state: str
    head_position: int
    observed_at_ms: int
    trust_domain: str
    identity: str
    key_version: int


def observe_effectiveness(
    store: AuthoritativeStore, trust_domain: str, identity: str, key_version: int, now_ms: int
) -> Observation:
    """Read the authoritative state at the current head, capturing time and
    history atomically through the store's single-lock observation path:
    the observation time and the observed history are one capture, never
    two reads a mutation could interleave.

    The observation's domain is established FROM the authoritative store:
    the first committed event pins the store's domain, and the observation
    binds that pinned domain, never the caller's claim. The trust_domain
    parameter is an expectation the caller must hold independently; a
    mismatch is a contract violation refused before any observation is
    constructed, because an observation silently recording the wrong
    domain is evidence about the wrong trust domain delivered with
    confidence. A store with no pinned domain has no authoritative domain
    to bind, and observation fails closed."""
    events = store.observe_history(now_ms)
    fold = fold_events(events)
    if fold.domain is None:
        raise RevocationError(
            "the store has committed no events and pinned no trust domain: there is no authoritative domain to observe"
        )
    if trust_domain != fold.domain:
        raise RevocationError(
            "the requested domain is not this store's pinned trust domain: domain mismatches refuse before observation"
        )
    return Observation(
        state=effectiveness(fold, identity, key_version, now_ms),
        head_position=fold.position,
        observed_at_ms=now_ms,
        trust_domain=fold.domain,
        identity=identity,
        key_version=key_version,
    )


REQUIREMENT_CLASSES = ("presentation", "approval", "dispatch", "attestation")


def _validate_assess_time(now_ms: int) -> None:
    if isinstance(now_ms, bool) or not isinstance(now_ms, int) or now_ms < 0 or now_ms > MAX_TIME_MS:
        raise RevocationError("assessment time must be a non-negative integer millisecond value")


class TrustedFreshnessPolicy:
    """The trusted deployment policy boundary for freshness enforcement,
    constructed once by deployment configuration and immutable thereafter.
    The enforcement method has no parameter through which any limit or
    mapping can be supplied, widened or substituted: callers present an
    observation, a time, a requirement class and the entity they are
    authorizing, and the answer comes from this object's captured state or
    fails closed.

    Ownership discipline: deployment configuration constructs exactly one
    instance per trust domain and consumers obtain THAT instance from
    trusted configuration. Because enforcement is a method on the instance
    rather than a function accepting a policy parameter, there is no
    decision-time input through which a caller-selected policy can be
    substituted: the only way to use a different policy is to hold a
    different instance, and holding the instance is the trust decision.
    Consumers must never construct their own instance from caller-influenced
    limits; construction input is deployment configuration, validated and
    frozen at construction.

    Construction validates the mapping exactly: every key must be a known
    requirement class, every limit a non-negative integer millisecond
    value. A deployment misconfiguration is a construction error, never a
    runtime surprise. The mapping is copied into an immutable proxy so no
    later mutation of the constructor's input can alter enforcement."""

    def __init__(self, trust_domain: str, limits) -> None:
        if not isinstance(trust_domain, str) or not trust_domain:
            raise RevocationError("the freshness policy binds exactly one trust domain")
        unknown = [k for k in limits if k not in REQUIREMENT_CLASSES]
        if unknown:
            raise RevocationError("freshness policy keys must be known requirement classes")
        captured = {}
        for klass, limit in limits.items():
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise RevocationError("freshness policy limits must be non-negative integer milliseconds")
            captured[klass] = limit
        self._trust_domain = trust_domain
        self._limits = MappingProxyType(captured)

    @property
    def trust_domain(self) -> str:
        return self._trust_domain

    def assess(self, observation: Observation, now_ms: int, requirement_class: str, identity: str, key_version: int) -> bool:
        """Authority-bearing enforcement of effectiveness AND freshness
        together. Neither condition substitutes for the other: a fresh
        observation of a revoked, suspended, retired, expired or
        not-yet-valid binding is not authority, and a stale observation of
        an active binding is not authority either. Fails closed on:
        unknown requirement classes (regardless of anything supplied),
        classes the trusted policy does not cover, observations from a
        different trust domain, observations describing a different entity
        than the one being authorized, observations whose state is
        anything other than active, and observations older than the
        class limit. There is no input through which a caller can loosen
        any of these."""
        _validate_assess_time(now_ms)
        if not isinstance(observation, Observation):
            raise TypeError("freshness enforcement requires an authoritative observation")
        if requirement_class not in REQUIREMENT_CLASSES:
            return False
        limit = self._limits.get(requirement_class)
        if limit is None:
            return False
        if observation.trust_domain != self._trust_domain:
            return False
        if observation.identity != identity or observation.key_version != key_version:
            return False
        if observation.state != "active":
            return False
        return 0 <= now_ms - observation.observed_at_ms <= limit


def assess_freshness(observation: Observation, now_ms: int, policy_max_age_ms: int) -> bool:
    """Low-level freshness arithmetic only. This is NOT an enforcement
    interface: authority-bearing freshness decisions must go through
    TrustedFreshnessPolicy.assess, which owns the limit. This helper exists
    for diagnostics and for the policy object's own calculation."""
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
