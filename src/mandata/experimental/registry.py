"""P4: trust and registration registry (EXPERIMENTAL).

P4 answers exactly one question: is this key bound to this identity, in
this role, at this registration version? It records binding facts, never
effectiveness state (that is P5's question) and never operational authority
(that is the consuming policy's question). The three questions stay
separate because conflating them is how cryptographically valid artifacts
acquire authority nobody granted.

The corrected verification pipeline, implemented here exactly as approved:

    inspect     the artifact's signer and key_version are untrusted hints
    resolve     the registry resolves the registered keyset for those hints
    verify      P2 verifies against ONLY the resolved keyset

A signature by attacker-controlled key material declaring a victim's
identity never has the attacker's key consulted: verification runs against
the victim's registered key and fails. For hybrid profiles the keyset is
the exact registered Ed25519 plus ML-DSA-87 pair.

The encoder is not the security boundary. The receiving implementation is:
every semantic invariant enforced at encode time is enforced again,
independently, at the application boundary, because artifacts arrive from
other implementations and other trust domains' tooling. Convenience
encoders exist to produce well-formed artifacts, not to define what is
admissible.

Registration events bind their intended predecessor state by signature:
expected_position is inside the signed canonical content, and application
passes exactly that signed value to the store's compare-and-claim. An
artifact authorized against one head cannot apply against another.
"""

from __future__ import annotations

import dataclasses
import hashlib
from types import MappingProxyType

from nacl.signing import VerifyKey

from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .registryschemas import (
    CLASS_ROLE_MATRIX,
    EVENT_SCHEMA,
    EVENT_TYPES,
    PROFILES,
    REGISTRATION_SCHEMA,
    ROLES,
    registry_artifact_registry,
)
from .signatures import (
    PROFILE_ED25519,
    PROFILE_HYBRID,
    verify_payload,
)
from .store import AuthoritativeStore
from .trustfold import effectiveness, fold_events

_REGISTRIES = registry_artifact_registry()

ED25519_PUBLIC_KEY_BYTES = 32
MLDSA87_PUBLIC_KEY_BYTES = 2592

# Signature purposes of the trust layer. Registration proof purposes are
# distinct per ceremony role so a proof of control can never be presented
# as a registrar authorization or vice versa.
PURPOSE_CONTROL = "registration-control"
PURPOSE_AUTHORIZATION = "registration-authorization"
PURPOSE_CONTINUITY = "registration-continuity"

# Proof roles under which detached signatures are retained in the store's
# evidence record for each committed event.
PROOF_ROLES = ("control", "registrar_authorization", "continuity", "genesis_authorization")


class RegistryError(ValueError):
    """Malformed registry input. Verification refusals are decisions;
    malformed bytes are exceptions, consistent with P2/P3 discipline."""


def encode_registration(**fields) -> bytes:
    """Canonical bytes of a registration, with invariant validation at the
    boundary: schema-fixed composition exactness means a registration that
    violates keyset/profile composition cannot exist in canonical form."""
    _validate_registration_fields(fields)
    return encode_artifact(REGISTRATION_SCHEMA, fields)


def _validate_registration_fields(fields: dict) -> None:
    profile = fields.get("signature_profile")
    if profile not in PROFILES:
        raise RegistryError("registration signature profile must be one of the closed profile vocabulary")
    ed = fields.get("ed25519_public_key")
    pq = fields.get("mldsa87_public_key")
    if not isinstance(ed, bytes) or len(ed) != ED25519_PUBLIC_KEY_BYTES:
        raise RegistryError("ed25519 public key must be exactly 32 bytes")
    if profile == PROFILE_HYBRID:
        if not isinstance(pq, bytes) or len(pq) != MLDSA87_PUBLIC_KEY_BYTES:
            raise RegistryError("hybrid registrations require exactly 2592 bytes of ML-DSA-87 public key")
    elif pq is not None:
        raise RegistryError("classical registrations forbid pq key material: composition is exact")
    if fields.get("identity_class") not in CLASS_ROLE_MATRIX:
        raise RegistryError("identity class must be principal-class or agent-class")
    vf, vu = fields.get("valid_from_ms"), fields.get("valid_until_ms")
    if not isinstance(vf, int) or not isinstance(vu, int) or vf < 0 or vf >= vu:
        raise RegistryError("validity window must be integer milliseconds with valid_from before valid_until")
    kv = fields.get("key_version")
    if not isinstance(kv, int) or kv < 1:
        raise RegistryError("key version must be a positive integer")
    rel = fields.get("predecessor_relationship")
    if rel not in ("none", "rotation", "replacement", "succession"):
        raise RegistryError("unknown predecessor relationship")


def _validate_event_semantics(efields: dict, rfields: dict) -> None:
    """The complete semantic validation of a registration event, shared by
    the encoder, the application boundary and the genesis path. Everything
    here is a static property of the artifact pair, independent of state:
    closed vocabularies, structural exactness, per-ceremony predecessor
    relationship consistency, retirement policy and the signed predecessor
    position. Anything state-dependent lives in the transaction authorize
    callback, never here."""
    event_type = efields.get("event_type")
    if event_type not in EVENT_TYPES:
        raise RegistryError("unknown registration event type")
    if not isinstance(efields.get("event_id"), str) or not efields["event_id"]:
        raise RegistryError("events require a non-empty unique event identity")
    pos = efields.get("expected_position")
    if isinstance(pos, bool) or not isinstance(pos, int) or pos < 0:
        raise RegistryError("expected position must be a non-negative integer inside signed content")
    if efields.get("trust_domain") != rfields.get("trust_domain"):
        raise RegistryError("event and registration domains differ: domain binding must be unambiguous")
    commitment = efields.get("genesis_config_hash")
    if commitment is not None and len(commitment) != 32:
        raise RegistryError("a genesis config commitment is exactly the sha256 of the configuration excerpt")
    # Retirement policy, mandatory and atomic in both continuity ceremonies.
    retires = efields.get("retires_predecessor")
    if event_type in ("rotation", "replacement") and not retires:
        raise RegistryError(
            "continuity ceremonies must retire the predecessor atomically: overlapping key authority is not a stage 1 option"
        )
    if event_type in ("first-registration", "succession-registration") and retires:
        raise RegistryError("first and succession registrations have no predecessor to retire")
    # Predecessor relationship consistency with the ceremony type.
    rel = rfields.get("predecessor_relationship")
    expected_rel = {
        "first-registration": "none",
        "rotation": "rotation",
        "replacement": "replacement",
        "succession-registration": "succession",
    }[event_type]
    if rel != expected_rel:
        raise RegistryError("predecessor relationship inconsistent with the ceremony type")
    if event_type in ("first-registration",) and rfields.get("predecessor") != "":
        raise RegistryError("first registrations have no predecessor")
    if event_type in ("rotation", "replacement", "succession-registration") and not rfields.get("predecessor"):
        raise RegistryError("continuity and succession ceremonies require an exact predecessor reference")


def encode_event(
    trust_domain: str,
    event_type: str,
    event_id: str,
    registration_bytes: bytes,
    retires_predecessor: bool,
    expected_position: int,
    genesis_config_hash: bytes | None = None,
) -> bytes:
    if not isinstance(registration_bytes, bytes):
        raise TypeError("registration must be canonical bytes")
    _rschema, rfields = decode_artifact(registration_bytes, _REGISTRIES)
    candidate = {
        "trust_domain": trust_domain,
        "event_type": event_type,
        "event_id": event_id,
        "registration": bytes(registration_bytes),
        "retires_predecessor": bool(retires_predecessor),
        "genesis_config_hash": genesis_config_hash,
        "expected_position": expected_position,
    }
    _validate_event_semantics(candidate, rfields)
    return encode_artifact(EVENT_SCHEMA, candidate)


def inspect_hints(artifact_bytes: bytes) -> dict:
    """Extract the declared signer, key_version, purpose and profile from a
    P2 signature artifact. Everything returned is an UNTRUSTED lookup hint:
    this function establishes nothing except what the artifact claims."""
    from .signatures import ARTIFACT_SCHEMA as SIG_ARTIFACT_SCHEMA

    _schema, fields = decode_artifact(
        artifact_bytes, {(s.artifact_type, s.version): s for s in (SIG_ARTIFACT_SCHEMA,)}
    )
    return {
        "signer": fields["signer"],
        "key_version": fields["key_version"],
        "purpose": fields["purpose"],
        "profile": fields["profile"],
    }


@dataclasses.dataclass(frozen=True)
class KeysetResolution:
    """The registered keyset and binding facts for a registration triple.
    Resolution answers history: revoked, retired and expired registrations
    resolve exactly like active ones, because binding facts never die."""

    found: bool
    reason: str  # "resolved", "unregistered", "domain_mismatch"
    registration: object | None = None  # trustfold.RegistrationFacts when found


def resolve_keyset(store: AuthoritativeStore, trust_domain: str, identity: str, key_version: int) -> KeysetResolution:
    fold = fold_events(store.events_to())
    reg = fold.registration(identity, key_version)
    if reg is None:
        return KeysetResolution(False, "unregistered")
    if reg.trust_domain != trust_domain:
        return KeysetResolution(False, "domain_mismatch")
    return KeysetResolution(True, "resolved", registration=reg)


@dataclasses.dataclass(frozen=True)
class VerifiedBinding:
    """The outcome of the composed verification pipeline. valid means: the
    artifact's signature verified against the registered keyset resolved
    from its own untrusted hints, in the expected domain, for the expected
    purpose and profile, and the registration's role matches the required
    role. It does NOT mean the binding is currently effective (P5, inside
    operation transactions) or that the operation is authorized (policy)."""

    valid: bool
    reason: str
    signer: str | None = None
    key_version: int | None = None
    role: str | None = None
    identity_class: str | None = None


def verify_registered_signature(
    store: AuthoritativeStore,
    artifact_bytes: bytes,
    payload_bytes: bytes,
    *,
    expected_trust_domain: str,
    expected_profile: str,
    expected_purpose: str,
    required_role: str,
) -> VerifiedBinding:
    """The composed pipeline: inspect, resolve, verify. Presenter-supplied
    key material is never consulted. The trust domain comes from trusted
    policy (the caller), never from the artifact, and the signed canonical
    payload must bind that same domain: every trust-layer artifact carries
    a schema-fixed trust_domain field for exactly this reason."""
    hints = inspect_hints(artifact_bytes)
    # The payload must be a strict canonical artifact carrying the expected
    # domain. This check is meaningful only because P2 verification binds
    # the exact payload bytes: equality checked now is equality of the
    # signed content once verification succeeds.
    _, payload_fields = decode_artifact(payload_bytes, _REGISTRIES)
    if payload_fields.get("trust_domain") != expected_trust_domain:
        return VerifiedBinding(False, "domain_mismatch")
    if hints["profile"] != expected_profile:
        return VerifiedBinding(False, "profile_mismatch")
    resolution = resolve_keyset(store, expected_trust_domain, hints["signer"], hints["key_version"])
    if not resolution.found:
        return VerifiedBinding(False, resolution.reason)
    reg = resolution.registration
    if reg.role != required_role:
        return VerifiedBinding(False, "role_mismatch")
    # Profile exactness in both directions: the artifact's profile must
    # equal the registration's profile must equal the policy expectation.
    # A classical registration never satisfies a hybrid-only requirement,
    # and a hybrid registration never silently serves classical policy.
    if reg.signature_profile != expected_profile:
        return VerifiedBinding(False, "profile_mismatch")
    decision = verify_payload(
        VerifyKey(reg.ed25519_public_key),
        artifact_bytes,
        expected_profile,
        expected_purpose,
        payload_bytes,
        pq_verify_key=reg.mldsa87_public_key if expected_profile == PROFILE_HYBRID else None,
    )
    if not decision.valid:
        return VerifiedBinding(False, decision.reason)
    return VerifiedBinding(
        True,
        "valid",
        signer=hints["signer"],
        key_version=hints["key_version"],
        role=reg.role,
        identity_class=reg.identity_class,
    )


class TrustedRoleProfilePolicy:
    """The trusted deployment configuration boundary for cryptographic
    profile requirements on authority-exercising roles.

    Registrations record binding facts independently of operational
    policy: a registered key's profile establishes its binding, and
    whether that binding satisfies deployment policy is a separate
    question answered where authority is exercised. Registrar and revoker
    actions exercise authority over other identities, so their
    authorization paths enforce whatever requirement the deployment
    imposes through this object: the acting key's registered profile must
    equal the required profile exactly, in either direction, or the
    action refuses. Roles without an entry carry no requirement, and a
    deployment imposing nothing needs no policy object at all, which is
    how classical and mixed deployments remain supported.

    Ownership discipline: deployment configuration constructs exactly one
    instance, validates it at construction and freezes it. Ceremony
    drivers obtain THAT instance from trusted configuration and pass it
    to the application paths; the mapping is copied into an immutable
    proxy, and there is no decision-time input through which a
    requirement can be widened, narrowed or substituted per-call.
    Construction input is deployment configuration, never request-scoped
    data.

    Self-revocation is the documented exception: a key signing its own
    revocation exercises no authority over others, so this policy does
    not constrain it, and delaying compromise response is the more
    expensive failure."""

    def __init__(self, requirements) -> None:
        unknown = [r for r in requirements if r not in ROLES]
        if unknown:
            raise RegistryError("role profile requirements must name known roles")
        captured = {}
        for role, profile in requirements.items():
            if profile not in PROFILES:
                raise RegistryError("role profile requirements must be closed-vocabulary profiles")
            captured[role] = profile
        self._requirements = MappingProxyType(captured)

    def required_profile(self, role: str):
        """The exact profile the deployment requires of this role, or None
        where the deployment imposes no requirement."""
        return self._requirements.get(role)


# --- registration ceremonies ---------------------------------------------------


def _verify_proof_against_keyset(reg_fields: dict, artifact_bytes: bytes, payload_bytes: bytes, purpose: str) -> bool:
    """Proof-of-control and continuity verification: these proofs are
    inherently self-referential (the key is not yet registered, or is the
    prior key being rotated), so they verify against the key material the
    ceremony itself declares. This is the documented exception to the
    resolve-then-verify pipeline: proof of control establishes possession,
    never authority, and authority comes from the independent registrar."""
    profile = reg_fields["signature_profile"]
    decision = verify_payload(
        VerifyKey(bytes(reg_fields["ed25519_public_key"])),
        artifact_bytes,
        profile,
        purpose,
        payload_bytes,
        pq_verify_key=(
            bytes(reg_fields["mldsa87_public_key"]) if profile == PROFILE_HYBRID else None
        ),
        expected_signer=reg_fields["identity"],
        expected_key_version=reg_fields["key_version"],
    )
    return decision.valid


def _decode_event(event_bytes: bytes):
    """Strict structural decode plus the complete static semantic validation.
    This is the receiving boundary: artifacts arriving here may come from
    any implementation, so nothing the convenience encoder checks is trusted
    to have happened."""
    if not isinstance(event_bytes, bytes):
        raise TypeError("event bytes must be bytes")
    eschema, efields = decode_artifact(event_bytes, _REGISTRIES)
    if eschema != EVENT_SCHEMA:
        raise RegistryError("not a registration-event of the supported version")
    rschema, rfields = decode_artifact(bytes(efields["registration"]), _REGISTRIES)
    if rschema != REGISTRATION_SCHEMA:
        raise RegistryError("event carries no valid identity-registration")
    _validate_registration_fields(rfields)
    _validate_event_semantics(efields, rfields)
    return efields, rfields


def apply_registration_event(
    store: AuthoritativeStore,
    event_bytes: bytes,
    control_proof: bytes,
    registrar_proof: bytes,
    continuity_proof: bytes | None,
    now_ms: int,
    role_profile_policy=None,
) -> object:
    """Apply a registration event atomically. Every precondition evaluates
    inside the store transaction against the same authoritative position
    the mutation commits against: authorization and mutation are one act.

    The position the mutation claims is the artifact's own signed
    expected_position, never a convenience read of the current head: the
    registrar authorized this ceremony against a specific predecessor state,
    and it applies against exactly that state or not at all.

    Returns the store's TransactResult, whose reason is machine-readable:
    committed, idempotent_redelivery, or the specific refusal."""
    if role_profile_policy is not None and not isinstance(role_profile_policy, TrustedRoleProfilePolicy):
        raise TypeError("the role profile policy must be the trusted deployment configuration object")
    efields, rfields = _decode_event(event_bytes)
    if efields["genesis_config_hash"] is not None:
        raise RegistryError("config commitments belong to genesis events only: no other event may carry one")

    def authorize(history) -> str | None:
        fold = fold_events(history)
        identity = rfields["identity"]
        kv = rfields["key_version"]
        event_type = efields["event_type"]

        # Single-domain store: the first committed event pins the domain.
        if fold.domain is not None and efields["trust_domain"] != fold.domain:
            return "domain_violation"

        # Eligibility matrix: an agent never acquires approval authority.
        if rfields["role"] not in CLASS_ROLE_MATRIX[rfields["identity_class"]]:
            return "class_role_violation"

        # Key material is globally unique across every identity and role.
        for existing in fold.registrations.values():
            if existing.ed25519_public_key == bytes(rfields["ed25519_public_key"]):
                return "key_already_registered"
            if (
                rfields["mldsa87_public_key"] is not None
                and existing.mldsa87_public_key is not None
                and existing.mldsa87_public_key == bytes(rfields["mldsa87_public_key"])
            ):
                return "key_already_registered"

        # Version and predecessor exactness.
        latest = fold.latest_version(identity)
        if event_type in ("first-registration", "succession-registration"):
            # Both first registration and succession require a genuinely
            # unused identity. Succession establishes a NEW identity with an
            # auditable predecessor link; it never writes to an existing
            # identity's history, because registrations are immutable and
            # overwriting one would silently replace its class, role and
            # reserved key material.
            if latest is not None:
                return "identity_already_registered"
            if kv != 1:
                return "version_violation"
            if event_type == "succession-registration":
                # The predecessor identity must exist and be revoked:
                # succession never replaces a live identity.
                pred_identity = rfields["predecessor"]
                if pred_identity not in fold.identity_revoked:
                    return "succession_requires_revoked_predecessor"
        else:
            # rotation and replacement continue existing history exactly,
            # and a revoked identity admits neither: revocation is terminal,
            # recovery is succession under a new identity, never continued
            # ceremony under the revoked one.
            if identity in fold.identity_revoked:
                return "terminal_state_revoked"
            if latest is None or kv != latest + 1:
                return "version_violation"
            expected_pred = f"{identity}:{latest}"
            if rfields["predecessor"] != expected_pred:
                return "predecessor_violation"
            # The predecessor identity's class is immutable: continuity
            # events cannot change what the identity is.
            pred_reg = fold.registration(identity, latest)
            if pred_reg.identity_class != rfields["identity_class"]:
                return "class_mutation"
            if pred_reg.role != rfields["role"]:
                return "role_mutation"

        # Proof of control of the new keyset, mandatory in every ceremony.
        if not _verify_proof_against_keyset(rfields, control_proof, event_bytes, PURPOSE_CONTROL):
            return "control_proof_invalid"

        # Continuity proof for rotation: the predecessor must be currently
        # effective, not merely mathematically valid. A failed rotation
        # REJECTS here: it never downgrades to replacement, because
        # replacement is a different authority-bearing ceremony.
        if event_type == "rotation":
            if continuity_proof is None:
                return "continuity_proof_required"
            pred_reg = fold.registration(identity, latest)
            pred_state = effectiveness(fold, identity, latest, now_ms)
            if pred_state == "revoked":
                return "continuity_from_revoked_key"
            if pred_state != "active":
                return "continuity_predecessor_not_effective"
            pred_fields = {
                "signature_profile": pred_reg.signature_profile,
                "ed25519_public_key": pred_reg.ed25519_public_key,
                "mldsa87_public_key": pred_reg.mldsa87_public_key,
                "identity": identity,
                "key_version": latest,
            }
            if not _verify_proof_against_keyset(pred_fields, continuity_proof, event_bytes, PURPOSE_CONTINUITY):
                return "continuity_proof_invalid"

        # Registrar authorization through the full corrected pipeline:
        # resolve the registrar's registered keyset from the proof's
        # untrusted hints, verify against only that keyset, require the
        # registrar role, and require CURRENT effectiveness at this exact
        # position and time inside the transaction.
        hints = inspect_hints(registrar_proof)
        if hints["signer"] == identity:
            return "self_authorization"
        return _verify_registrar(
            fold, registrar_proof, event_bytes, efields["trust_domain"], now_ms, identity, rfields, role_profile_policy
        )

    return store.transact(
        efields["expected_position"],
        efields["event_id"],
        event_bytes,
        "registration-event",
        now_ms,
        authorize,
        proofs={
            "control": control_proof,
            "registrar_authorization": registrar_proof,
            "continuity": continuity_proof,
        },
    )


def _verify_registrar(fold, registrar_proof, event_bytes, domain, now_ms, subject_identity, subject_fields, policy=None):
    """The registrar must hold an active, correctly scoped registrar
    binding at the transaction's own position: not suspended, not revoked,
    not expired, never the subject of the registration itself, and where
    the deployment imposes a profile requirement on the registrar role,
    registered under exactly the required profile. Returns None when the
    authorization is valid, otherwise a machine-readable refusal reason.
    Pre-existing failure modes collapse to registrar_unauthorized exactly
    as before; the policy violation is distinct because it is a deployment
    configuration outcome, not an artifact defect."""
    try:
        hints = inspect_hints(registrar_proof)
    except ArtifactError:
        return "registrar_unauthorized"
    reg = fold.registration(hints["signer"], hints["key_version"])
    if reg is None or reg.trust_domain != domain:
        return "registrar_unauthorized"
    if reg.role != "registrar":
        return "registrar_unauthorized"
    # Registrar scope: the registrar must be eligible for the class and
    # role being registered. Stage 1 deploys domain-wide registrars as a
    # documented trust decision; the matrix constraint enforced here is
    # that registrars are principal-class, so the class/role space they
    # can grant is the whole matrix. Finer scoping is a declared extension.
    if reg.identity_class != "principal-class":
        return "registrar_unauthorized"
    # No self-grant at key granularity either: the registrar's own keys
    # cannot appear in the registration being authorized.
    if reg.ed25519_public_key == bytes(subject_fields["ed25519_public_key"]):
        return "registrar_unauthorized"
    state = effectiveness(fold, reg.identity, reg.key_version, now_ms)
    if state != "active":
        return "registrar_unauthorized"
    if policy is not None:
        required = policy.required_profile("registrar")
        if required is not None and reg.signature_profile != required:
            return "registrar_profile_policy_violation"
    decision = verify_payload(
        VerifyKey(reg.ed25519_public_key),
        registrar_proof,
        reg.signature_profile,
        PURPOSE_AUTHORIZATION,
        event_bytes,
        pq_verify_key=reg.mldsa87_public_key if reg.signature_profile == PROFILE_HYBRID else None,
        expected_signer=reg.identity,
        expected_key_version=reg.key_version,
    )
    if not decision.valid:
        return "registrar_unauthorized"
    return None


@dataclasses.dataclass(frozen=True)
class TrustedGenesisConfiguration:
    """The independently trusted deployment configuration boundary for
    bootstrap: the configuration excerpt bytes the genesis event must
    commit to, the genesis verification key fixed by deployment, the
    bootstrap signature profile the deployment requires, and the trust
    domain the deployment permits. The four form one boundary because
    splitting them invites substitution of one element under cover of
    another. The domain is part of the boundary because genesis must
    establish exactly the deployment's domain: the first committed event
    pins the store's domain, and without a configured expectation the
    artifact itself would be what determines it, which is backwards.
    Frozen at construction; the excerpt and key are copied defensively."""

    config_bytes: bytes
    genesis_verify_key: bytes
    bootstrap_profile: str
    trust_domain: str

    def __post_init__(self):
        object.__setattr__(self, "config_bytes", bytes(self.config_bytes))
        object.__setattr__(self, "genesis_verify_key", bytes(self.genesis_verify_key))
        if len(self.genesis_verify_key) != ED25519_PUBLIC_KEY_BYTES:
            raise RegistryError("the genesis verification key must be exactly 32 bytes")
        if self.bootstrap_profile not in PROFILES:
            raise RegistryError("bootstrap profile must be one of the closed profile vocabulary")
        if not isinstance(self.trust_domain, str) or not self.trust_domain:
            raise RegistryError("the genesis configuration must identify the permitted trust domain exactly")


def initialize_genesis(
    store: AuthoritativeStore,
    genesis_config: TrustedGenesisConfiguration,
    event_bytes: bytes,
    control_proof: bytes,
    genesis_proof: bytes,
    now_ms: int,
) -> object:
    """Establish the first registrar of a trust domain. The genesis event's
    authorization chain terminates outside the registry: it verifies
    against the independently trusted genesis configuration, and the event
    must record the sha256 commitment of the exact configuration excerpt.
    The deployment's required bootstrap profile is enforced explicitly: a
    hybrid-required deployment receives an explicit refusal here rather
    than a silent classical fallback, because this implementation's
    genesis verification is classical-only."""
    if not isinstance(genesis_config, TrustedGenesisConfiguration):
        raise TypeError("genesis requires the trusted deployment configuration boundary")
    if genesis_config.bootstrap_profile != PROFILE_ED25519:
        raise RegistryError(
            "this implementation supports classical-only genesis bootstrap; "
            "a hybrid-required deployment must refuse explicitly rather than fall back silently"
        )
    efields, rfields = _decode_event(event_bytes)
    if efields["event_type"] != "first-registration":
        raise RegistryError("genesis must be a first-registration event")
    if rfields["role"] != "registrar" or rfields["identity_class"] != "principal-class" or rfields["key_version"] != 1:
        raise RegistryError("genesis must register a principal-class registrar at key version 1")
    if efields["expected_position"] != 0:
        raise RegistryError("genesis commits against the empty store: expected position must be exactly 0")
    if efields["trust_domain"] != genesis_config.trust_domain:
        raise RegistryError(
            "genesis event domain is not the deployment's permitted trust domain: the domain is "
            "established by trusted configuration, never by the submitted artifact"
        )
    commitment = hashlib.sha256(bytes(genesis_config.config_bytes)).digest()
    if efields["genesis_config_hash"] != commitment:
        raise RegistryError(
            "genesis event does not commit to this deployment's configuration: the event must "
            "record the sha256 of the exact configuration excerpt authorizing it"
        )

    def authorize(history) -> str | None:
        if len(history) != 0:
            return "genesis_requires_empty_store"
        if not _verify_proof_against_keyset(rfields, control_proof, event_bytes, PURPOSE_CONTROL):
            return "control_proof_invalid"
        decision = verify_payload(
            VerifyKey(genesis_config.genesis_verify_key),
            genesis_proof,
            PROFILE_ED25519,
            PURPOSE_AUTHORIZATION,
            event_bytes,
        )
        if not decision.valid:
            return "genesis_proof_invalid"
        return None

    return store.transact(
        efields["expected_position"],
        efields["event_id"],
        event_bytes,
        "registration-event",
        now_ms,
        authorize,
        proofs={
            "control": control_proof,
            "genesis_authorization": genesis_proof,
        },
    )
