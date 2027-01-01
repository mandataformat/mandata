"""Shared read-only folding of the authoritative event sequence (EXPERIMENTAL).

P4 registrations and P5 effectiveness acts interleave in ONE event sequence,
and every security evaluation folds that sequence rather than trusting any
cached state: a tampered current-state cache cannot create eligibility, only
unavailability, which fails closed. This module is the single folding
implementation both primitives share, because two implementations of state
reconstruction are two states.

The fold produces only facts and never authority: registration bindings,
act-derived state flags and validity windows. Effectiveness evaluation
combines those facts with a trusted evaluation time at query time, per the
contract rule that historical event state and time-dependent eligibility
are distinct questions.

Integrity boundary. Folding reconstructs what the store previously
ACCEPTED. It does not independently authenticate that history and cannot
establish its integrity: a store whose retained bytes were tampered with
after acceptance would fold the tampering. The integrity assurance for
retained history belongs to the P6 anchoring mechanism, which is why P4/P5
retain the detached authorization proofs and application time of every
event: the evidence anchoring requires survives precisely because folding
alone cannot vouch for it.
"""

from __future__ import annotations

import dataclasses

from .artifacts import ArtifactError, decode_artifact
from .registryschemas import (
    ACT_SCHEMAS,
    EVENT_SCHEMA,
    registry_artifact_registry,
)
from .store import validate_time_ms


@dataclasses.dataclass(frozen=True)
class RegistrationFacts:
    """The immutable content of one accepted registration, plus its
    sequence position and event type. Binding facts are history: revoked,
    retired and expired registrations remain resolvable forever within
    retention."""

    identity: str
    trust_domain: str
    external_reference: str | None
    identity_class: str
    role: str
    signature_profile: str
    ed25519_public_key: bytes
    mldsa87_public_key: bytes | None
    custody_claim: str
    key_version: int
    valid_from_ms: int
    valid_until_ms: int
    predecessor: str
    predecessor_relationship: str
    position: int
    event_type: str
    retired: bool  # set by a later rotation event carrying retires_predecessor


@dataclasses.dataclass(frozen=True)
class ActFacts:
    act: str
    identity: str
    key_version: int | None
    position: int


@dataclasses.dataclass(frozen=True)
class TrustFold:
    """The folded state of the authoritative sequence at a position."""

    position: int
    domain: str | None  # the store's single trust domain, pinned by its first event
    registrations: dict  # (identity, key_version) -> RegistrationFacts
    identity_revoked: dict  # identity -> position of revocation act
    identity_suspended: dict  # identity -> position of the act currently suspending it
    binding_revoked: dict  # (identity, key_version) -> position of revocation act

    def registration(self, identity: str, key_version: int) -> RegistrationFacts | None:
        return self.registrations.get((identity, key_version))

    def latest_version(self, identity: str) -> int | None:
        versions = [kv for (ident, kv) in self.registrations if ident == identity]
        return max(versions) if versions else None


def fold_events(events) -> TrustFold:
    """Fold the authoritative event sequence into trust facts. Malformed
    event bytes cannot occur in an accepted sequence (application validates
    strictly), but the fold validates again rather than trusting: folding
    is the reconstruction of record and must never propagate corruption."""
    registrations: dict = {}
    identity_revoked: dict = {}
    suspension_acts: dict = {}  # identity -> (suspending position) or removed on reinstatement
    binding_revoked: dict = {}
    retired_positions: dict = {}
    domain: str | None = None
    reg_schemas = registry_artifact_registry()

    for event in events:
        try:
            schema, fields = decode_artifact(event.event_bytes, reg_schemas)
        except ArtifactError as exc:  # pragma: no cover - corruption of accepted history
            raise ArtifactError("authoritative history contains undecodable event: corruption") from exc
        if domain is None:
            domain = fields["trust_domain"]

        if schema == EVENT_SCHEMA:
            _, reg_fields = decode_artifact(fields["registration"], reg_schemas)
            key = (reg_fields["identity"], reg_fields["key_version"])
            registrations[key] = RegistrationFacts(
                identity=reg_fields["identity"],
                trust_domain=reg_fields["trust_domain"],
                external_reference=reg_fields["external_reference"],
                identity_class=reg_fields["identity_class"],
                role=reg_fields["role"],
                signature_profile=reg_fields["signature_profile"],
                ed25519_public_key=bytes(reg_fields["ed25519_public_key"]),
                mldsa87_public_key=(
                    bytes(reg_fields["mldsa87_public_key"]) if reg_fields["mldsa87_public_key"] is not None else None
                ),
                custody_claim=reg_fields["custody_claim"],
                key_version=reg_fields["key_version"],
                valid_from_ms=reg_fields["valid_from_ms"],
                valid_until_ms=reg_fields["valid_until_ms"],
                predecessor=reg_fields["predecessor"],
                predecessor_relationship=reg_fields["predecessor_relationship"],
                position=event.position,
                event_type=fields["event_type"],
                retired=False,
            )
            if fields["event_type"] in ("rotation", "replacement") and fields["retires_predecessor"]:
                pred_kv = reg_fields["key_version"] - 1
                pred_key = (reg_fields["identity"], pred_kv)
                if pred_key in registrations:
                    registrations[pred_key] = dataclasses.replace(registrations[pred_key], retired=True)
                    retired_positions[pred_key] = event.position
        elif schema in ACT_SCHEMAS:
            act = fields["act"]
            target = fields["identity"]
            kv = fields["key_version"]
            if act == "key-revocation":
                binding_revoked[(target, kv)] = event.position
            elif act == "identity-suspension":
                suspension_acts[target] = event.position
            elif act == "reinstatement":
                suspension_acts.pop(target, None)
            elif act == "identity-revocation":
                identity_revoked[target] = event.position
                suspension_acts.pop(target, None)

    return TrustFold(
        position=events[-1].position if events else 0,
        domain=domain,
        registrations=registrations,
        identity_revoked=identity_revoked,
        identity_suspended=dict(suspension_acts),
        binding_revoked=binding_revoked,
    )


# Effectiveness outcomes. The four act-driven states per the contract plus
# the two temporal refusals and rotation retirement, each machine-readable.
# Retired is registration-event-driven rather than act-driven: a rotation
# with retires_predecessor retires atomically at application, and retired
# bindings never regain effectiveness because the sequence only moves
# forward.
def effectiveness(fold: TrustFold, identity: str, key_version: int, eval_time_ms: int) -> str:
    """The effectiveness of one key binding at a trusted evaluation time,
    deterministic precedence exactly as the contract fixes: revoked
    dominates suspended dominates temporal ineligibility dominates active.
    This is a pure function of fold plus time: the same inputs always
    produce the same answer in both languages.

    The evaluation time is validated here, inside the shared function, so
    every consumer inherits the strict rules: historical queries through
    effectiveness_at, transactional evaluation through
    evaluate_in_transaction, and in-transaction authorization checks all
    reject booleans, non-integers, fractions, negative values and times
    beyond the exact-integer range, rather than comparing garbage against
    validity windows and producing a confident wrong answer."""
    validate_time_ms(eval_time_ms)
    reg = fold.registration(identity, key_version)
    if reg is None:
        return "unregistered"
    if identity in fold.identity_revoked:
        return "revoked"
    if (identity, key_version) in fold.binding_revoked:
        return "revoked"
    if identity in fold.identity_suspended:
        return "suspended"
    if reg.retired:
        return "retired"
    if eval_time_ms < reg.valid_from_ms:
        return "not_yet_valid"
    if eval_time_ms >= reg.valid_until_ms:
        return "expired"
    return "active"
