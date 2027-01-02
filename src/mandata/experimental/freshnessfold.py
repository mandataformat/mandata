"""Reconstruction of freshness registry state from the committed sequence.

The fold is the only read path with authority: consumers and the service
both reconstruct from the event history the store exports, never from
process-local caches. State distinctions the fold establishes:

- registrations: intake-recorded identity-content bindings, no effect
- consumptions: the single-use acts, positioned in history
- conflicts: authenticated conflicting content under one identity, with
  the matrix disposition determined by whether consumption preceded the
  conflict record in history
- marks: monotonic high-water signals per scope
- challenges: minting facts and consumption state per challenge identity

History inconsistency fails loudly, exactly as the lifecycle fold does:
a sequence violating the registry's own invariants is corruption or
tampering, and silently reconstructing around it would convert tampering
into authoritative-looking state.
"""

from __future__ import annotations

import dataclasses

from .artifacts import ArtifactError, decode_artifact
from .freshnessschemas import FRESHNESS_EVENT_SCHEMA, RECORDS

FRESHNESS_REGISTRY = {("freshness-event", 1): FRESHNESS_EVENT_SCHEMA}


class FreshnessFoldError(ValueError):
    """History inconsistency detected during reconstruction."""


@dataclasses.dataclass(frozen=True)
class RegistrationFacts:
    content_binding: bytes
    context_binding: str | None
    position: int


@dataclasses.dataclass(frozen=True)
class ConsumptionFacts:
    content_binding: bytes
    context_binding: str
    position: int


@dataclasses.dataclass(frozen=True)
class ConflictFacts:
    conflicting_content_binding: bytes
    position: int
    consumption_preceded: bool


@dataclasses.dataclass(frozen=True)
class ChallengeFacts:
    verifier_identity: str
    purpose: str
    opening_ms: int
    closing_ms: int
    content_binding: bytes
    minted_position: int
    consumed_position: int | None
    consumed_context_binding: str | None


@dataclasses.dataclass(frozen=True)
class EvidenceFacts:
    content_binding: bytes
    opening_ms: int
    closing_ms: int
    position: int


@dataclasses.dataclass(frozen=True)
class FreshnessState:
    """The reconstructed registry, deeply immutable by construction."""

    registrations: object  # mapping artifact identity -> RegistrationFacts
    consumptions: object  # mapping artifact identity -> ConsumptionFacts
    conflicts: object  # mapping artifact identity -> ConflictFacts
    marks: object  # mapping mark scope -> int high-water signal
    challenges: object  # mapping challenge identity -> ChallengeFacts
    evidence: object  # mapping evidence identity -> EvidenceFacts

    def consumption_blocked(self, artifact_identity: str) -> bool:
        """The conflict matrix's blocking rule: once an authenticated
        conflict is recorded, no further authority commits under the
        identity, whatever the timing row was."""
        return artifact_identity in self.conflicts


def fold_freshness_events(events) -> FreshnessState:
    """Reconstruct registry state from applied events. Events of other
    domains interleave freely in the shared sequence and are skipped:
    admission is a substrate function, never an ownership transfer."""
    registrations: dict = {}
    consumptions: dict = {}
    conflicts: dict = {}
    marks: dict = {}
    challenges: dict = {}
    evidence: dict = {}
    for applied in events:
        if applied.kind != "freshness-event":
            continue
        try:
            _schema, ev = decode_artifact(applied.event_bytes, FRESHNESS_REGISTRY)
        except ArtifactError as exc:
            raise FreshnessFoldError(f"freshness event at position {applied.position} does not decode: {exc}") from exc
        record = ev["record"]
        if record not in RECORDS:
            raise FreshnessFoldError(f"unknown freshness record {record!r} at position {applied.position}")
        pos = applied.position

        if record == "artifact-registered":
            identity = ev["artifact_identity"]
            if identity in registrations:
                prior = registrations[identity]
                if prior.content_binding != ev["content_binding"]:
                    raise FreshnessFoldError(
                        f"conflicting registration under {identity!r} without a conflict record at position {pos}"
                    )
                raise FreshnessFoldError(f"duplicate registration act under {identity!r} at position {pos}")
            registrations[identity] = RegistrationFacts(ev["content_binding"], ev["context_binding"], pos)

        elif record == "consumption-registered":
            identity = ev["artifact_identity"]
            if identity not in registrations:
                raise FreshnessFoldError(f"consumption without intake registration under {identity!r} at position {pos}")
            if identity in consumptions:
                raise FreshnessFoldError(f"second consumption under {identity!r} at position {pos}: conservation violated in history")
            if registrations[identity].content_binding != ev["content_binding"]:
                raise FreshnessFoldError(f"consumption content deviates from registration under {identity!r} at position {pos}")
            consumptions[identity] = ConsumptionFacts(ev["content_binding"], ev["context_binding"], pos)

        elif record == "conflict-recorded":
            identity = ev["artifact_identity"]
            if identity in conflicts:
                raise FreshnessFoldError(f"second conflict record under {identity!r} at position {pos}")
            conflicts[identity] = ConflictFacts(
                ev["conflicting_content_binding"], pos, consumption_preceded=identity in consumptions
            )

        elif record == "challenge-minted":
            challenge = ev["challenge_identity"]
            if challenge in challenges:
                raise FreshnessFoldError(f"second minting of challenge {challenge!r} at position {pos}")
            challenges[challenge] = ChallengeFacts(
                verifier_identity=ev["verifier_identity"],
                purpose=ev["purpose"],
                opening_ms=ev["opening_ms"],
                closing_ms=ev["closing_ms"],
                content_binding=ev["content_binding"],
                minted_position=pos,
                consumed_position=None,
                consumed_context_binding=None,
            )

        elif record == "challenge-consumed":
            challenge = ev["challenge_identity"]
            if challenge not in challenges:
                raise FreshnessFoldError(f"consumption of never-minted challenge {challenge!r} at position {pos}")
            facts = challenges[challenge]
            if facts.consumed_position is not None:
                raise FreshnessFoldError(f"second consumption of challenge {challenge!r} at position {pos}: conservation violated in history")
            challenges[challenge] = dataclasses.replace(facts, consumed_position=pos, consumed_context_binding=ev["context_binding"])

        elif record == "evidence-admitted":
            identity = ev["artifact_identity"]
            if identity in evidence:
                raise FreshnessFoldError(f"second admission act under evidence identity {identity!r} at position {pos}")
            evidence[identity] = EvidenceFacts(ev["content_binding"], ev["opening_ms"], ev["closing_ms"], pos)

        elif record == "mark-advanced":
            scope = ev["mark_scope"]
            signal = ev["ordering_signal"]
            if scope in marks and signal <= marks[scope]:
                raise FreshnessFoldError(
                    f"non-advancing mark in history for scope {scope!r} at position {pos}: rewind violated in history"
                )
            marks[scope] = signal

    from types import MappingProxyType

    return FreshnessState(
        registrations=MappingProxyType(dict(registrations)),
        consumptions=MappingProxyType(dict(consumptions)),
        conflicts=MappingProxyType(dict(conflicts)),
        marks=MappingProxyType(dict(marks)),
        challenges=MappingProxyType(dict(challenges)),
        evidence=MappingProxyType(dict(evidence)),
    )
