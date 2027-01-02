"""P8 freshness and replay protection (EXPERIMENTAL).

The canonical artifact-validity machinery of the approved contract: one
window arithmetic, one post-dating rule, the two-phase consumption
registry, the conflict matrix, challenge lifecycle and monotonic mark
semantics, all composed against the authoritative store so detection,
registration and effect commit in one serialized act.

Ownership precision, restated from the contract so no reading of this
module can inflate it: this module owns temporal validity arithmetic and
uniqueness semantics. It does not own artifact authentication (the
injected verifier composition does), does not own the permissibility of
any transition a monotonic artifact proposes (the injected permissibility
composition does), and never reads a clock itself: every operation
consumes the caller's trusted time explicitly, evaluated inside the
serialized boundary it commits against.

Time arithmetic is confined to the exact-integer range both languages
share, and window arithmetic near the range boundary fails closed at
construction rather than overflowing at evaluation: addition is performed
only after bounding both operands, so overflow is impossible by
construction in Python and TypeScript alike.
"""

from __future__ import annotations

import dataclasses
import hashlib
import secrets

from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .freshnessfold import FRESHNESS_REGISTRY, fold_freshness_events
from .freshnessschemas import CHALLENGE_ARTIFACT_SCHEMA, FRESHNESS_EVENT_SCHEMA, RECORDS
from .store import MAX_TIME_MS, validate_time_ms

CHALLENGE_NONCE_BYTES = 32  # 256 bits, twice the contract's 128-bit entropy floor


class FreshnessError(ValueError):
    """Contract violations at the freshness boundary: malformed input,
    invalid construction. Fail-closed refusals, never silent correction."""


def _validate_int_ms(value, name: str) -> None:
    """The strict integer validation every millisecond field shares,
    identical in shape to the store's time discipline: booleans are not
    integers, floats are not integers, and the representable range is the
    exact-integer range both languages enforce identically."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise FreshnessError(f"{name} must be an integer millisecond value")
    if value < 0 or value > MAX_TIME_MS:
        raise FreshnessError(f"{name} outside the representable integer millisecond range")


def validate_window(opening_ms: int, closing_ms: int) -> None:
    """The canonical window shape: integer-millisecond instants with the
    opening strictly before the closing. Reversed or equal endpoints are
    malformed input, rejected at intake rather than evaluated."""
    _validate_int_ms(opening_ms, "window opening")
    _validate_int_ms(closing_ms, "window closing")
    if opening_ms >= closing_ms:
        raise FreshnessError("validity windows require opening strictly before closing: reversed or equal endpoints are malformed")


def evaluate_window(opening_ms: int, closing_ms: int, now_ms: int) -> str:
    """The canonical window evaluation: opening inclusive, closing
    exclusive, valid exactly when opening <= now < closing. The trinary
    outcome keeps the before-opening and expired positions distinct,
    because temporal refusal before opening is temporary while expiry is
    permanent, and confusing them is the permanence defect the contract
    prohibits. Total over every validated input."""
    validate_window(opening_ms, closing_ms)
    validate_time_ms(now_ms)
    if now_ms < opening_ms:
        return "before"
    if now_ms >= closing_ms:
        return "expired"
    return "inside"


def evaluate_issuance(claimed_issuance_ms: int, now_ms: int) -> str:
    """The post-dating rule: an artifact claiming issuance after the
    trusted time at the boundary takes no effect at that boundary. The
    outcome is temporal, never permanent: the artifact is not void, it
    simply cannot act before trusted time reaches its own claim."""
    _validate_int_ms(claimed_issuance_ms, "claimed issuance")
    validate_time_ms(now_ms)
    return "post-dated" if claimed_issuance_ms > now_ms else "consistent"


def strictly_exceeds(candidate_signal: int, recorded_signal: int) -> bool:
    """The monotonic ordering comparison. Strictly exceeding means
    strictly: equality is not advancement, because a replayed signal at
    exactly the high-water mark must never count as new."""
    if isinstance(candidate_signal, bool) or not isinstance(candidate_signal, int):
        raise FreshnessError("ordering signals must be integers")
    if isinstance(recorded_signal, bool) or not isinstance(recorded_signal, int):
        raise FreshnessError("ordering signals must be integers")
    return candidate_signal > recorded_signal


@dataclasses.dataclass(frozen=True)
class FreshnessOutcome:
    """The machine-readable outcome of every freshness act. disposition
    distinguishes what happened exactly:

    effect-committed   the act committed its registration or record
    redelivery         a byte-identical re-presentation of a completed
                       operation; the recorded outcome stands, nothing
                       mutated, nothing is incident evidence
    effectless         a stale monotonic signal; no mutation, by design
    temporal-refusal   before opening, expired or post-dated; stateless,
                       never permanent unless time is
    conflict-refused   an authenticated conflict: the evidence committed,
                       no authority effect committed
    refused            every other refusal; no mutation
    """

    committed: bool
    event_id: str
    disposition: str
    refusal: str | None
    position: int


@dataclasses.dataclass(frozen=True)
class EvidenceAdmission:
    """The three independent determinations of evidence intake, reported
    separately because conflating any two is the inversion the contract
    prohibits. authentic is the verifier composition's judgment; admitted
    is whether the evidence record holds the artifact, unconditional for
    authentic evidence whatever its temporal position; eligible is
    whether the evidence is inside its freshness window at the evaluation
    instant, the only determination expiry governs. Eligibility is always
    present-tense: on byte-identical re-presentation the admission is
    recorded history while eligibility is evaluated fresh, because no
    recorded acceptance ever confers temporal eligibility."""

    authentic: bool
    admitted: bool
    eligible: bool
    outcome: FreshnessOutcome


class FreshnessService:
    """The freshness and replay registry over one authoritative store.

    Construction binds trusted configuration once: the trust domain, the
    artifact authentication composition. A service without an artifact
    verifier refuses every mutation, because registry state is
    authority-relevant and unauthenticated presentations must never
    influence it, exactly the fail-closed posture the lifecycle machine
    takes for authority-granting transitions."""

    def __init__(self, store, *, trust_domain: str, artifact_verifier=None) -> None:
        for method in ("transact", "events_to", "head_position"):
            if not callable(getattr(store, method, None)):
                raise FreshnessError(f"the freshness registry requires an authoritative store providing {method}")
        if not trust_domain or not isinstance(trust_domain, str):
            raise FreshnessError("the trust domain is required")
        if artifact_verifier is not None and not callable(artifact_verifier):
            raise FreshnessError("the artifact verifier must be callable when supplied")
        self._store = store
        self._domain = trust_domain
        self._verifier = artifact_verifier

    # --- internals -------------------------------------------------------

    def reconstruct(self):
        """The current registry state, folded from the authoritative
        history. Read-only convenience: every admission decision
        re-evaluates inside the serialization, so a stale read can lose a
        race but never win one."""
        return fold_freshness_events(self._store.events_to())

    def _verify_artifact(self, artifact_bytes: bytes, proofs) -> str | None:
        if self._verifier is None:
            return "no artifact verification is configured: registry mutations fail closed"
        try:
            verdict = self._verifier(artifact_bytes, proofs or {})
        except Exception as exc:  # noqa: BLE001 - verifier failure is unavailability, never acceptance
            return f"artifact verification unavailable: {type(exc).__name__}"
        if verdict is True:
            return None
        if isinstance(verdict, str):
            return verdict
        return "artifact verification refused the presentation"

    def _base_fields(self, record: str, event_id: str) -> dict:
        if record not in RECORDS:
            raise FreshnessError(f"unknown freshness record {record!r}")
        if not event_id or not isinstance(event_id, str):
            raise FreshnessError("events require a non-empty unique identity")
        return {
            "trust_domain": self._domain,
            "record": record,
            "event_id": event_id,
            "artifact_identity": None,
            "content_binding": None,
            "context_binding": None,
            "conflicting_content_binding": None,
            "challenge_identity": None,
            "verifier_identity": None,
            "purpose": None,
            "opening_ms": None,
            "closing_ms": None,
            "mark_scope": None,
            "ordering_signal": None,
            "detail": None,
            "expected_position": self._store.head_position(),
        }

    def _commit(self, fields: dict, proofs, now_ms: int, authorize) -> tuple:
        """The single commit path every freshness act shares: canonical
        encoding, position binding and atomic application, with the
        refusal vocabulary captured from inside the serialization because
        the failure shape is security-relevant evidence."""
        validate_time_ms(now_ms)
        event_bytes = encode_artifact(FRESHNESS_EVENT_SCHEMA, fields)
        captured: list = []

        def capturing_authorize(snapshot):
            refusal = authorize(snapshot)
            if refusal is not None:
                captured.append(refusal)
            return refusal

        result = self._store.transact(
            expected_position=fields["expected_position"],
            event_id=fields["event_id"],
            event_bytes=event_bytes,
            kind="freshness-event",
            now_ms=now_ms,
            authorize=capturing_authorize,
            proofs=proofs,
        )
        refusal = captured[0] if captured else (None if result.committed else result.reason)
        return result, refusal

    @staticmethod
    def _content_binding(artifact_bytes: bytes) -> bytes:
        return hashlib.sha256(artifact_bytes).digest()

    def _validate_presentation(self, artifact_identity, artifact_bytes, context_binding, now_ms) -> bytes:
        if not isinstance(artifact_identity, str) or not artifact_identity:
            raise FreshnessError("artifact identity must be a non-empty string")
        if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
            raise FreshnessError("the artifact must be non-empty bytes")
        if context_binding is not None and (not isinstance(context_binding, str) or not context_binding):
            raise FreshnessError("the context binding, when present, must be a non-empty string")
        validate_time_ms(now_ms)
        return self._content_binding(artifact_bytes)

    # --- the generic two-phase consumption registry ----------------------

    def register_artifact(self, *, event_id: str, artifact_identity: str, artifact_bytes: bytes, now_ms: int, context_binding=None, proofs=None) -> FreshnessOutcome:
        """Intake registration: record the identity-content binding without
        effect. Byte-identical re-registration is redelivery and returns
        the recorded facts. Authenticated conflicting content converts the
        act into conflict evidence: the conflict record commits atomically
        and no authority effect exists. Unauthenticated presentations
        influence nothing."""
        binding = self._validate_presentation(artifact_identity, artifact_bytes, context_binding, now_ms)
        auth_refusal = self._verify_artifact(artifact_bytes, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())

        state = self.reconstruct()
        prior = state.registrations.get(artifact_identity)
        if prior is not None:
            if prior.content_binding == binding and prior.context_binding == context_binding:
                return FreshnessOutcome(False, event_id, "redelivery", None, prior.position)
            if prior.content_binding == binding:
                return FreshnessOutcome(
                    False, event_id, "refused",
                    "byte-identical artifact re-registered in a different context: transplant attempts fail on binding, never on uniqueness",
                    self._store.head_position(),
                )
            return self._record_conflict(
                event_id=event_id, artifact_identity=artifact_identity, artifact_bytes=artifact_bytes,
                conflicting_binding=binding, now_ms=now_ms, proofs=proofs,
                detail="authenticated conflicting content presented at intake before consumption",
            )

        fields = self._base_fields("artifact-registered", event_id)
        fields.update(artifact_identity=artifact_identity, content_binding=binding, context_binding=context_binding)

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            existing = state.registrations.get(artifact_identity)
            if existing is not None:
                if existing.content_binding == binding and existing.context_binding == context_binding:
                    return "redelivery-race"
                return "conflict-race"
            if artifact_identity in state.conflicts:
                return "the identity is conflict-blocked: registration under a poisoned identity is refusal, never revival"
            return None

        result, refusal = self._commit(fields, proofs, now_ms, authorize)
        return self._interpret(result, refusal, event_id, artifact_identity, binding, context_binding)

    def consume_artifact(self, *, event_id: str, artifact_identity: str, artifact_bytes: bytes, context_binding: str, now_ms: int, proofs=None) -> FreshnessOutcome:
        """The single-use consumption act. Consumption requires prior
        intake registration with matching content, a matching context and
        no conflict disposition, and it commits at most once ever. The
        redelivery, transplant and conflict dispositions follow the
        matrix exactly."""
        if not isinstance(context_binding, str) or not context_binding:
            raise FreshnessError("consumption requires a non-empty context binding")
        binding = self._validate_presentation(artifact_identity, artifact_bytes, context_binding, now_ms)
        auth_refusal = self._verify_artifact(artifact_bytes, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())

        state = self.reconstruct()
        consumed = state.consumptions.get(artifact_identity)
        if consumed is not None:
            if consumed.content_binding == binding and consumed.context_binding == context_binding:
                return FreshnessOutcome(False, event_id, "redelivery", None, consumed.position)
            if consumed.content_binding == binding:
                return FreshnessOutcome(
                    False, event_id, "refused",
                    "byte-identical artifact presented in a different context: transplant attempts fail on binding, never on uniqueness",
                    self._store.head_position(),
                )
            return self._record_conflict(
                event_id=event_id, artifact_identity=artifact_identity, artifact_bytes=artifact_bytes,
                conflicting_binding=binding, now_ms=now_ms, proofs=proofs,
                detail="authenticated conflicting content presented after consumption completed",
            )
        prior = state.registrations.get(artifact_identity)
        if prior is not None and prior.content_binding != binding:
            return self._record_conflict(
                event_id=event_id, artifact_identity=artifact_identity, artifact_bytes=artifact_bytes,
                conflicting_binding=binding, now_ms=now_ms, proofs=proofs,
                detail="authenticated conflicting content presented at consumption before any effect",
            )

        fields = self._base_fields("consumption-registered", event_id)
        fields.update(artifact_identity=artifact_identity, content_binding=binding, context_binding=context_binding)

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            registration = state.registrations.get(artifact_identity)
            if registration is None:
                return "consumption without intake registration: the registry is two-phase and intake establishes the binding"
            if registration.content_binding != binding:
                return "conflict-race"
            if artifact_identity in state.conflicts:
                return "the identity is conflict-blocked: consumption under a poisoned identity never commits"
            existing = state.consumptions.get(artifact_identity)
            if existing is not None:
                if existing.content_binding == binding and existing.context_binding == context_binding:
                    return "redelivery-race"
                return "second consumption under one identity: conservation refuses at the serialized boundary"
            if registration.context_binding is not None and registration.context_binding != context_binding:
                return "consumption context does not match the registration binding: transplant attempts fail on binding"
            return None

        result, refusal = self._commit(fields, proofs, now_ms, authorize)
        return self._interpret(result, refusal, event_id, artifact_identity, binding, context_binding)

    def _record_conflict(self, *, event_id, artifact_identity, artifact_bytes, conflicting_binding, now_ms, proofs, detail) -> FreshnessOutcome:
        """The conflict evidence act. The conflicting presentation being
        authenticated is what brings us here at all, so the evidence
        commits with the same proofs the presentation carried. The matrix
        disposition, before or after consumption, is a fact of history the
        fold determines, never a claim the act asserts."""
        fields = self._base_fields("conflict-recorded", event_id)
        fields.update(
            artifact_identity=artifact_identity,
            content_binding=None,
            conflicting_content_binding=conflicting_binding,
            detail=detail,
        )

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            if artifact_identity in state.conflicts:
                return "redelivery-race"
            # The established binding the conflict deviates from lives in
            # whichever table the identity's class registers into: intake
            # registrations for consumption-class artifacts, the evidence
            # record for attestations. One of them must hold a differing
            # binding or there is no conflict to record.
            established = state.registrations.get(artifact_identity)
            established_binding = established.content_binding if established is not None else None
            evidence_facts = state.evidence.get(artifact_identity)
            if established_binding is None and evidence_facts is not None:
                established_binding = evidence_facts.content_binding
            if established_binding is None or established_binding == conflicting_binding:
                return "conflict preconditions absent inside serialization"
            return None

        result, refusal = self._commit(fields, proofs, now_ms, authorize)
        if result.committed:
            return FreshnessOutcome(
                False, event_id, "conflict-refused",
                "authenticated conflicting content under one identity: the conflict is recorded, no authority effect commits, and the completed history is preserved exactly",
                result.position,
            )
        if refusal == "redelivery-race":
            return FreshnessOutcome(False, event_id, "refused", "the identity is already conflict-blocked", result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "conflict evidence refused", result.position)

    def _interpret(self, result, refusal, event_id, artifact_identity, binding, context_binding) -> FreshnessOutcome:
        """The race-resolution interpretation. The serialized evaluation
        is authoritative; where it reports a race-shaped refusal the
        service re-reads the committed truth and answers honestly: a
        losing racer whose byte-identical twin won is a retrier and
        receives the redelivery disposition, never a penalty."""
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position)
        if refusal in ("redelivery-race", "idempotent_redelivery"):
            state = self.reconstruct()
            for table in (state.consumptions, state.registrations):
                facts = table.get(artifact_identity)
                if facts is not None and facts.content_binding == binding:
                    if table is state.consumptions or facts.context_binding == context_binding:
                        return FreshnessOutcome(False, event_id, "redelivery", None, facts.position)
            return FreshnessOutcome(False, event_id, "redelivery", None, result.position)
        if refusal == "conflict-race":
            return FreshnessOutcome(
                False, event_id, "refused",
                "conflicting content committed under this identity during evaluation: the registry state is authoritative",
                result.position,
            )
        return FreshnessOutcome(False, event_id, "refused", refusal or "refused", result.position)

    # --- evidence admission ------------------------------------------------

    def admit_evidence(self, *, event_id: str, evidence_identity: str, evidence_bytes: bytes, opening_ms: int, closing_ms: int, now_ms: int, proofs=None) -> EvidenceAdmission:
        """The evidence admission act, attestation intake as the contract
        separates it. Three determinations, independent by construction:
        authenticity is the verifier composition's; retention is
        unconditional for authentic evidence, inside its window or
        outside it, because expiry never erases established facts;
        eligibility is window evaluation at the serialized instant, the
        single thing expiry governs. Inauthentic evidence is rejected
        entirely: neither admitted nor eligible, and nothing is recorded.
        Admission grants nothing: the record is evidence, never
        authority, and what the owning settlement and lifecycle layers do
        with admitted history is theirs, including the protective
        consequences the contract reserves to them."""
        binding = self._validate_presentation(evidence_identity, evidence_bytes, None, now_ms)
        validate_window(opening_ms, closing_ms)
        position = evaluate_window(opening_ms, closing_ms, now_ms)
        eligible = position == "inside"

        auth_refusal = self._verify_artifact(evidence_bytes, proofs)
        if auth_refusal is not None:
            return EvidenceAdmission(
                False, False, False,
                FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position()),
            )

        state = self.reconstruct()
        prior = state.evidence.get(evidence_identity)
        if prior is not None:
            if prior.content_binding == binding:
                # Redelivery of recorded evidence: the admission is
                # historical fact, nothing mutates, and eligibility is
                # evaluated present-tense because class W artifacts have
                # no redelivery semantics over temporal eligibility.
                return EvidenceAdmission(
                    True, True, eligible,
                    FreshnessOutcome(False, event_id, "redelivery", None, prior.position),
                )
            conflict = self._record_conflict(
                event_id=event_id, artifact_identity=evidence_identity, artifact_bytes=evidence_bytes,
                conflicting_binding=binding, now_ms=now_ms, proofs=proofs,
                detail="authenticated conflicting content presented as evidence under one identity",
            )
            return EvidenceAdmission(True, False, False, conflict)

        fields = self._base_fields("evidence-admitted", event_id)
        fields.update(
            artifact_identity=evidence_identity,
            content_binding=binding,
            opening_ms=opening_ms,
            closing_ms=closing_ms,
        )

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            existing = state.evidence.get(evidence_identity)
            if existing is not None:
                if existing.content_binding == binding:
                    return "redelivery-race"
                return "conflict-race"
            return None

        result, refusal = self._commit(fields, proofs, now_ms, authorize)
        if result.committed:
            return EvidenceAdmission(
                True, True, eligible,
                FreshnessOutcome(True, event_id, "effect-committed", None, result.position),
            )
        if refusal in ("redelivery-race", "idempotent_redelivery"):
            state = self.reconstruct()
            facts = state.evidence.get(evidence_identity)
            position = facts.position if facts is not None else result.position
            return EvidenceAdmission(
                True, True, eligible,
                FreshnessOutcome(False, event_id, "redelivery", None, position),
            )
        return EvidenceAdmission(
            True, False, False,
            FreshnessOutcome(False, event_id, "refused", refusal or "evidence admission refused", result.position),
        )

    # --- challenges --------------------------------------------------------

    def mint_challenge(self, *, event_id: str, verifier_identity: str, purpose: str, valid_for_ms: int, now_ms: int, randomness=None) -> tuple:
        """Verifier-minted challenge generation. The nonce is 256 bits of
        randomness from the injected source, defaulting to the host
        cryptographic source; conformance tooling injects seeded
        generation, and the confinement of that tooling to tests is a
        construction rule, never a runtime branch. Returns the outcome
        and, on success, the canonical artifact bytes."""
        if not isinstance(verifier_identity, str) or not verifier_identity:
            raise FreshnessError("the verifier identity is required")
        if not isinstance(purpose, str) or not purpose:
            raise FreshnessError("the purpose binding is required")
        _validate_int_ms(valid_for_ms, "challenge validity span")
        validate_time_ms(now_ms)
        closing = now_ms + valid_for_ms
        if closing > MAX_TIME_MS:
            raise FreshnessError("the challenge window overflows the representable range: narrow the span or the instant")
        validate_window(now_ms, closing)
        source = randomness if randomness is not None else secrets.token_bytes
        if not callable(source):
            raise FreshnessError("the randomness source must be callable")
        nonce = source(CHALLENGE_NONCE_BYTES)
        if not isinstance(nonce, bytes) or len(nonce) != CHALLENGE_NONCE_BYTES:
            raise FreshnessError(f"the randomness source must return exactly {CHALLENGE_NONCE_BYTES} bytes")
        challenge_identity = "ch_" + nonce.hex()
        artifact = {
            "challenge_identity": challenge_identity,
            "verifier_identity": verifier_identity,
            "purpose": purpose,
            "opening_ms": now_ms,
            "closing_ms": closing,
            "nonce": nonce,
        }
        artifact_bytes = encode_artifact(CHALLENGE_ARTIFACT_SCHEMA, artifact)
        fields = self._base_fields("challenge-minted", event_id)
        fields.update(
            challenge_identity=challenge_identity,
            verifier_identity=verifier_identity,
            purpose=purpose,
            opening_ms=now_ms,
            closing_ms=closing,
            content_binding=self._content_binding(artifact_bytes),
        )

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            if challenge_identity in state.challenges:
                return "challenge identity collision: remint with fresh randomness"
            return None

        result, refusal = self._commit(fields, None, now_ms, authorize)
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position), artifact_bytes
        return FreshnessOutcome(False, event_id, "refused", refusal or "minting refused", result.position), None

    def consume_challenge(self, *, event_id: str, challenge_bytes: bytes, expected_verifier: str, expected_purpose: str, context_binding: str, now_ms: int) -> FreshnessOutcome:
        """Challenge consumption: the single-use act one presentation
        proof gets. Verifier and purpose bindings are evaluated against
        the caller's trusted expectation, never the artifact's own claim
        alone; the window evaluates at the serialized instant; consumption
        registers atomically so one challenge powers at most one accepted
        presentation ever."""
        if not isinstance(challenge_bytes, bytes) or not challenge_bytes:
            raise FreshnessError("the challenge artifact must be non-empty bytes")
        validate_time_ms(now_ms)
        if not isinstance(context_binding, str) or not context_binding:
            raise FreshnessError("challenge consumption requires a non-empty context binding")
        try:
            _schema, artifact = decode_artifact(challenge_bytes, {("challenge-artifact", 1): CHALLENGE_ARTIFACT_SCHEMA})
        except ArtifactError as exc:
            raise FreshnessError(f"the challenge artifact does not decode strictly: {exc}") from exc
        validate_window(artifact["opening_ms"], artifact["closing_ms"])
        if artifact["challenge_identity"] != "ch_" + artifact["nonce"].hex():
            return FreshnessOutcome(False, event_id, "refused", "the challenge identity does not match its nonce: the self-certifying binding rejects before state evaluation", self._store.head_position())
        challenge_identity = artifact["challenge_identity"]
        binding = self._content_binding(challenge_bytes)

        state = self.reconstruct()
        facts = state.challenges.get(challenge_identity)
        if facts is not None and facts.consumed_position is not None:
            # Redelivery semantics attach to the completed operation and
            # precede window evaluation exactly: the recorded outcome is
            # historical fact and a retrier learns it whether or not the
            # window has since closed, within it, at its exact closing
            # instant or after. No new effect ever results either way.
            if facts.content_binding == binding and facts.consumed_context_binding == context_binding:
                return FreshnessOutcome(False, event_id, "redelivery", None, facts.consumed_position)
            if facts.content_binding == binding:
                return FreshnessOutcome(
                    False, event_id, "refused",
                    "byte-identical challenge re-presented in a different context: transplant attempts fail on binding",
                    self._store.head_position(),
                )

        position = evaluate_window(artifact["opening_ms"], artifact["closing_ms"], now_ms)
        if position == "before":
            return FreshnessOutcome(False, event_id, "temporal-refusal", "the challenge has not reached its opening instant: a temporary stateless refusal that invalidates nothing", self._store.head_position())
        if position == "expired":
            return FreshnessOutcome(False, event_id, "temporal-refusal", "the challenge is expired: an expired challenge verifies nothing", self._store.head_position())

        fields = self._base_fields("challenge-consumed", event_id)
        fields.update(
            challenge_identity=challenge_identity,
            context_binding=context_binding,
            content_binding=binding,
        )

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            facts = state.challenges.get(challenge_identity)
            if facts is None:
                return "the challenge was never minted in this registry: presenter-supplied pre-formed challenges verify nothing"
            if facts.content_binding != binding:
                return "the challenge content deviates from the minting record"
            if facts.verifier_identity != expected_verifier:
                return "the challenge is bound to a different verifier: a challenge outside its verifier binding verifies nothing"
            if facts.purpose != expected_purpose:
                return "the challenge is bound to a different purpose"
            if facts.consumed_position is not None:
                return "redelivery-race" if facts.content_binding == binding else "challenge already consumed"
            return None

        result, refusal = self._commit(fields, None, now_ms, authorize)
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position)
        if refusal in ("redelivery-race", "idempotent_redelivery"):
            return FreshnessOutcome(False, event_id, "redelivery", None, result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "challenge consumption refused", result.position)

    # --- monotonic marks ---------------------------------------------------

    def advance_mark(self, *, event_id: str, mark_scope: str, ordering_signal: int, artifact_bytes: bytes, now_ms: int, permissibility, proofs=None) -> FreshnessOutcome:
        """The monotonic high-water advance, guarded end to end. The
        permissibility composition is the owning layer's transition
        authority, mandatory and evaluated inside the serialization:
        ordering establishes which signal is newer, never whether the
        transition is permissible, and a newer signal can never override
        what the owning layer refuses. A signal not strictly exceeding
        the mark is effectless, not an error."""
        if not isinstance(mark_scope, str) or not mark_scope:
            raise FreshnessError("the mark scope is required")
        if isinstance(ordering_signal, bool) or not isinstance(ordering_signal, int) or ordering_signal < 0 or ordering_signal > MAX_TIME_MS:
            raise FreshnessError("the ordering signal must be an integer within the representable range")
        if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
            raise FreshnessError("the driving artifact must be non-empty bytes")
        if not callable(permissibility):
            raise FreshnessError("the permissibility composition is mandatory: ordering never grants transition authority by itself")
        validate_time_ms(now_ms)
        auth_refusal = self._verify_artifact(artifact_bytes, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())

        state = self.reconstruct()
        current = state.marks.get(mark_scope)
        if current is not None and not strictly_exceeds(ordering_signal, current):
            return FreshnessOutcome(False, event_id, "effectless", None, self._store.head_position())

        binding = self._content_binding(artifact_bytes)
        fields = self._base_fields("mark-advanced", event_id)
        fields.update(mark_scope=mark_scope, ordering_signal=ordering_signal, content_binding=binding)

        def authorize(snapshot):
            state = fold_freshness_events(snapshot)
            refusal = permissibility(mark_scope, ordering_signal, artifact_bytes, now_ms)
            if refusal is not None:
                return f"the owning layer refuses the transition: ordering never overrides permissibility ({refusal})" if isinstance(refusal, str) else "the owning layer refuses the transition: ordering never overrides permissibility"
            recorded = state.marks.get(mark_scope)
            if recorded is not None and not strictly_exceeds(ordering_signal, recorded):
                return "stale-race"
            return None

        result, refusal = self._commit(fields, proofs, now_ms, authorize)
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position)
        if refusal in ("stale-race", "idempotent_redelivery"):
            return FreshnessOutcome(False, event_id, "effectless", None, result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "mark advance refused", result.position)
