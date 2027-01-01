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

Registration events require proof of control AND independent registrar
authorization, inside the store's atomic transaction: the registrar's own
registration existence, role, effectiveness and non-self-grant are
evaluated against the same authoritative position the mutation commits
against. There is no path in which a registrar writes authority it does
not currently hold.
"""

from __future__ import annotations

import dataclasses
import hashlib

from nacl.signing import VerifyKey

from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .registryschemas import (
    CLASS_ROLE_MATRIX,
    EVENT_SCHEMA,
    EVENT_TYPES,
    PROFILES,
    REGISTRATION_SCHEMA,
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


def encode_event(
    trust_domain: str,
    event_type: str,
    event_id: str,
    registration_bytes: bytes,
    retires_predecessor: bool,
    genesis_config_hash: bytes | None = None,
) -> bytes:
    if event_type not in EVENT_TYPES:
        raise RegistryError("unknown registration event type")
    if genesis_config_hash is not None and len(genesis_config_hash) != 32:
        raise RegistryError("a genesis config commitment is exactly the sha256 of the configuration excerpt")
    _validate_retirement_flag(event_type, retires_predecessor)
    return encode_artifact(
        EVENT_SCHEMA,
        {
            "trust_domain": trust_domain,
            "event_type": event_type,
            "event_id": event_id,
            "registration": bytes(registration_bytes),
            "retires_predecessor": bool(retires_predecessor),
            "genesis_config_hash": genesis_config_hash,
        },
    )


def _validate_retirement_flag(event_type: str, retires_predecessor: bool) -> None:
    """Stage 1 key-overlap policy is deliberately narrow: one keyset
    supersedes the previous keyset for the role. Rotation and replacement
    therefore REQUIRE atomic explicit retirement of the predecessor, and
    first or succession registrations must not carry retirement at all.
    Overlapping validity may exist as a future independently authorized
    policy; it is not an unrestricted ceremony option."""
    if event_type in ("rotation", "replacement") and not retires_predecessor:
        raise RegistryError(
            "continuity ceremonies must retire the predecessor atomically: overlapping key authority is not a stage 1 option"
        )
    if event_type in ("first-registration", "succession-registration") and retires_predecessor:
        raise RegistryError("first and succession registrations have no predecessor to retire")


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


def apply_registration_event(
    store: AuthoritativeStore,
    event_bytes: bytes,
    control_proof: bytes,
    registrar_proof: bytes,
    continuity_proof: bytes | None,
    now_ms: int,
) -> object:
    """Apply a registration event atomically. Every precondition evaluates
    inside the store transaction against the same authoritative position
    the mutation commits against: authorization and mutation are one act.

    Returns the store's TransactResult, whose reason is machine-readable:
    committed, idempotent_redelivery, or the specific refusal."""
    if not isinstance(event_bytes, bytes):
        raise TypeError("event bytes must be bytes")
    eschema, efields = decode_artifact(event_bytes, _REGISTRIES)
    if eschema != EVENT_SCHEMA:
        raise RegistryError("not a registration-event of the supported version")
    rschema, rfields = decode_artifact(bytes(efields["registration"]), _REGISTRIES)
    if rschema != REGISTRATION_SCHEMA:
        raise RegistryError("event carries no valid identity-registration")
    _validate_registration_fields(rfields)
    if efields["trust_domain"] != rfields["trust_domain"]:
        raise RegistryError("event and registration domains differ: domain binding must be unambiguous")
    if efields["genesis_config_hash"] is not None:
        raise RegistryError("config commitments belong to genesis events only: no other event may carry one")
    _validate_retirement_flag(efields["event_type"], efields["retires_predecessor"])

    def authorize(history) -> str | None:
        fold = fold_events(history)
        identity = rfields["identity"]
        kv = rfields["key_version"]
        event_type = efields["event_type"]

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
        if event_type == "first-registration" or event_type == "succession-registration":
            if latest is not None and event_type == "first-registration":
                return "identity_already_registered"
            if kv != 1:
                return "version_violation"
            if rfields["predecessor_relationship"] == "none" and rfields["predecessor"] != "":
                return "predecessor_violation"
            if event_type == "succession-registration":
                if rfields["predecessor_relationship"] != "succession":
                    return "predecessor_violation"
                # The predecessor identity must exist and be revoked:
                # succession never replaces a live identity.
                pred_identity = rfields["predecessor"]
                if pred_identity not in fold.identity_revoked:
                    return "succession_requires_revoked_predecessor"
        else:
            # rotation and replacement continue existing history exactly.
            if latest is None or kv != latest + 1:
                return "version_violation"
            expected_pred = f"{identity}:{latest}"
            if rfields["predecessor"] != expected_pred:
                return "predecessor_violation"
            expected_rel = "rotation" if event_type == "rotation" else "replacement"
            if rfields["predecessor_relationship"] != expected_rel:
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

        # Continuity proof for rotation: prior key, not revoked, currently
        # within its validity window. A failed rotation REJECTS here: it
        # never downgrades to replacement, because replacement is a
        # different authority-bearing ceremony.
        if event_type == "rotation":
            if continuity_proof is None:
                return "continuity_proof_required"
            pred_reg = fold.registration(identity, latest)
            pred_state = effectiveness(fold, identity, latest, now_ms)
            if pred_state == "revoked":
                return "continuity_from_revoked_key"
            # Continuity is an authority-bearing ceremony: the predecessor
            # must be currently effective, not merely mathematically valid.
            # Suspended, expired, retired and not-yet-valid predecessors all
            # refuse; replacement is the recovery ceremony for those cases.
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
        if not _verify_registrar(fold, registrar_proof, event_bytes, efields["trust_domain"], now_ms, identity, rfields):
            return "registrar_unauthorized"
        return None

    return store.transact(
        store.head_position(),
        efields["event_id"],
        event_bytes,
        "registration-event",
        now_ms,
        authorize,
    )


def _verify_registrar(fold, registrar_proof, event_bytes, domain, now_ms, subject_identity, subject_fields) -> bool:
    """The registrar must hold an active, correctly scoped registrar
    binding at the transaction's own position: not suspended, not revoked,
    not expired, and never the subject of the registration itself."""
    try:
        hints = inspect_hints(registrar_proof)
    except ArtifactError:
        return False
    reg = fold.registration(hints["signer"], hints["key_version"])
    if reg is None or reg.trust_domain != domain:
        return False
    if reg.role != "registrar":
        return False
    # Registrar scope: the registrar must be eligible for the class and
    # role being registered. Stage 1 deploys domain-wide registrars as a
    # documented trust decision; the matrix constraint enforced here is
    # that registrars are principal-class, so the class/role space they
    # can grant is the whole matrix. Finer scoping is a declared extension.
    if reg.identity_class != "principal-class":
        return False
    # No self-grant at key granularity either: the registrar's own keys
    # cannot appear in the registration being authorized.
    if reg.ed25519_public_key == bytes(subject_fields["ed25519_public_key"]):
        return False
    state = effectiveness(fold, reg.identity, reg.key_version, now_ms)
    if state != "active":
        return False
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
    return decision.valid


def initialize_genesis(
    store: AuthoritativeStore,
    genesis_config_bytes: bytes,
    event_bytes: bytes,
    control_proof: bytes,
    genesis_proof: bytes,
    genesis_verify_key: bytes,
    now_ms: int,
) -> object:
    """Establish the first registrar of a trust domain. The genesis event's
    authorization chain terminates outside the registry: it verifies
    against the independently trusted genesis key fixed by deployment
    configuration, and the deployment binds the configuration by making
    genesis_config_bytes the attested excerpt. The event must be a
    first-registration of a principal-class registrar at key version 1,
    and it is the ONLY event the registry accepts without registrar-role
    authorization. Everything about it is visible: evidence consumers can
    recompute exactly what the deployment authorized."""
    eschema, efields = decode_artifact(event_bytes, _REGISTRIES)
    if eschema != EVENT_SCHEMA or efields["event_type"] != "first-registration":
        raise RegistryError("genesis must be a first-registration event")
    _, rfields = decode_artifact(bytes(efields["registration"]), _REGISTRIES)
    _validate_registration_fields(rfields)
    if rfields["role"] != "registrar" or rfields["identity_class"] != "principal-class" or rfields["key_version"] != 1:
        raise RegistryError("genesis must register a principal-class registrar at key version 1")
    commitment = hashlib.sha256(bytes(genesis_config_bytes)).digest()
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
            VerifyKey(genesis_verify_key),
            genesis_proof,
            PROFILE_ED25519,
            PURPOSE_AUTHORIZATION,
            event_bytes,
        )
        if not decision.valid:
            return "genesis_proof_invalid"
        return None

    return store.transact(0, efields["event_id"], event_bytes, "registration-event", now_ms, authorize)
