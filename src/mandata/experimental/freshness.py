"""P8 freshness and replay protection (EXPERIMENTAL).

The canonical artifact-validity machinery of the approved contract: one
window arithmetic, one post-dating rule, the two-phase consumption
registry, the conflict matrix, challenge lifecycle and monotonic mark
semantics, composed against the authoritative store so detection,
registration and effect commit in one serialized act.

The corrections of the first code review are structural, restated here so
no reading of this module can lose them:

Trusted time is composition, never caller input. Construction binds a
trusted clock, and the store samples it inside the serialized boundary:
the timestamp governing evaluation is mechanically the timestamp of the
authority-granting act, because the same sample, taken under the store
lock, drives authorization, continuity checking and the recorded
application time. No operation accepts a time parameter at all.

Freshness facts are extracted, never asserted. Every artifact operation
takes an extraction composition the service itself invokes on the exact
presented bytes, returning a typed ArtifactFacts object the service
validates strictly. Metadata used in freshness decisions is a pure
function of authenticated content, never independently supplied claims.

Authentication is digest-based so history stays verifiable. The verifier
composition authenticates the artifact's content digest, which is what
the registry records; reconstruction can therefore re-verify the
authentication evidence of every externally-driven act from retained
history, and unavailable or invalid evidence fails closed.

Owning-layer effects conserve with freshness facts. Consumption and mark
advancement accept an optional OwningEffect: the freshness event and the
effect event commit in one atomic group transaction evaluated once inside
the serialization, so neither a registration nor a permissibility check
can independently establish authority.

Time arithmetic is confined to the exact-integer range both languages
share, and window arithmetic near the range boundary fails closed at
construction rather than overflowing at evaluation.
"""

from __future__ import annotations

import dataclasses
import hashlib
import secrets

from .artifacts import ArtifactError, decode_artifact, encode_artifact
from .freshnessfold import fold_freshness_events
from .freshnessschemas import CHALLENGE_ARTIFACT_SCHEMA, FRESHNESS_EVENT_SCHEMA, RECORDS
from .store import MAX_TIME_MS, validate_time_ms

CHALLENGE_NONCE_BYTES = 32  # 256 bits, twice the contract's 128-bit entropy floor

# Records driven by externally-presented artifacts, whose authentication
# evidence verified reconstruction re-verifies. Challenge minting and
# consumption are internal acts of the verifier itself and carry no
# external artifact authentication.
EXTERNAL_RECORDS = (
    "artifact-registered",
    "consumption-registered",
    "conflict-recorded",
    "mark-advanced",
    "evidence-admitted",
)


class FreshnessError(ValueError):
    """Contract violations at the freshness boundary: malformed input,
    invalid construction. Fail-closed refusals, never silent correction."""


class AuthenticationHistoryError(ValueError):
    """Verified reconstruction found authentication evidence missing or
    invalid in retained history. Fails closed: the state is not
    authoritative-looking, it is evidence of tampering or corruption."""


def _validate_int_ms(value, name: str) -> None:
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
    exclusive, valid exactly when opening <= now < closing. Total over
    every validated input."""
    validate_window(opening_ms, closing_ms)
    validate_time_ms(now_ms)
    if now_ms < opening_ms:
        return "before"
    if now_ms >= closing_ms:
        return "expired"
    return "inside"


def evaluate_issuance(claimed_issuance_ms: int, now_ms: int) -> str:
    """The post-dating rule: an artifact claiming issuance after the
    trusted time at the boundary takes no effect at that boundary."""
    _validate_int_ms(claimed_issuance_ms, "claimed issuance")
    validate_time_ms(now_ms)
    return "post-dated" if claimed_issuance_ms > now_ms else "consistent"


def strictly_exceeds(candidate_signal: int, recorded_signal: int) -> bool:
    """The monotonic ordering comparison. Strictly exceeding means
    strictly: equality is not advancement."""
    if isinstance(candidate_signal, bool) or not isinstance(candidate_signal, int):
        raise FreshnessError("ordering signals must be integers")
    if isinstance(recorded_signal, bool) or not isinstance(recorded_signal, int):
        raise FreshnessError("ordering signals must be integers")
    return candidate_signal > recorded_signal


@dataclasses.dataclass(frozen=True)
class ArtifactFacts:
    """The typed extraction product: every freshness fact P8 uses about an
    artifact, derived by the owning layer's extraction composition from the
    exact presented bytes and validated strictly at this boundary. Fields
    inapplicable to the artifact's class are None; class consistency is
    enforced per operation. The binding this type carries is the review's
    requirement: metadata enters freshness decisions only as a pure
    function of the authenticated content, never as independent assertion."""

    artifact_identity: str
    context_binding: str | None = None
    opening_ms: int | None = None
    closing_ms: int | None = None
    mark_scope: str | None = None
    ordering_signal: int | None = None
    # The extraction composition's confidentiality decision: the exact
    # bytes history may retain for independent fact recovery, or None for
    # confidential artifacts whose content belongs in P3 custody. Only the
    # exact presented bytes are meaningful retention, because the binding
    # validation is digest equality; anything less is not retention, it is
    # noise, and the service validates accordingly.
    retained_content: bytes | None = None


@dataclasses.dataclass(frozen=True)
class OwningEffect:
    """The owning layer's share of an atomic composition: the transition
    event and its validation, committed in the same group transaction as
    the freshness act. authorize receives the event snapshot and the
    boundary time exactly as the freshness evaluation does, and any
    refusal aborts the whole group: neither half exists without the other."""

    event_id: str
    event_bytes: bytes
    kind: str
    authorize: object  # callable(snapshot, now_ms) -> str | None
    proofs: dict | None = None


@dataclasses.dataclass(frozen=True)
class FreshnessOutcome:
    """The machine-readable outcome of every freshness act."""

    committed: bool
    event_id: str
    disposition: str
    refusal: str | None
    position: int


@dataclasses.dataclass(frozen=True)
class EvidenceAdmission:
    """The three independent determinations of evidence intake, reported
    separately because conflating any two is the inversion the contract
    prohibits. Eligibility is always present-tense: on byte-identical
    re-presentation the admission is recorded history while eligibility
    is evaluated fresh."""

    authentic: bool
    admitted: bool
    eligible: bool
    outcome: FreshnessOutcome


def validate_facts(facts, *, require_window: bool = False, require_mark: bool = False) -> ArtifactFacts:
    """The strict validation of extracted facts at the trust boundary.
    The extraction composition must return the typed object; every field
    used in freshness decisions is checked for type and range here,
    never trusted because a caller vouches for it."""
    if not isinstance(facts, ArtifactFacts):
        raise FreshnessError("the extraction composition must return the typed ArtifactFacts object")
    if not isinstance(facts.artifact_identity, str) or not facts.artifact_identity:
        raise FreshnessError("extracted artifact identity must be a non-empty string")
    if facts.context_binding is not None and (not isinstance(facts.context_binding, str) or not facts.context_binding):
        raise FreshnessError("extracted context binding, when present, must be a non-empty string")
    has_window = facts.opening_ms is not None or facts.closing_ms is not None
    if has_window:
        if facts.opening_ms is None or facts.closing_ms is None:
            raise FreshnessError("extracted windows require both endpoints")
        validate_window(facts.opening_ms, facts.closing_ms)
    if require_window and not has_window:
        raise FreshnessError("this artifact class requires extracted validity window facts")
    has_mark = facts.mark_scope is not None or facts.ordering_signal is not None
    if has_mark:
        if facts.mark_scope is None or facts.ordering_signal is None:
            raise FreshnessError("extracted ordering facts require both scope and signal")
        if not isinstance(facts.mark_scope, str) or not facts.mark_scope:
            raise FreshnessError("extracted mark scope must be a non-empty string")
        if isinstance(facts.ordering_signal, bool) or not isinstance(facts.ordering_signal, int):
            raise FreshnessError("extracted ordering signal must be an integer")
        if facts.ordering_signal < 0 or facts.ordering_signal > MAX_TIME_MS:
            raise FreshnessError("extracted ordering signal outside the representable range")
    if require_mark and not has_mark:
        raise FreshnessError("this artifact class requires extracted ordering facts")
    if facts.retained_content is not None and not isinstance(facts.retained_content, bytes):
        raise FreshnessError("extracted retained content must be bytes or absent")
    return facts


class FreshnessService:
    """The freshness and replay registry over one authoritative store.

    Construction binds trusted configuration once: the trust domain, the
    digest-based artifact authentication composition, and the trusted
    clock the store samples inside serialization. A service without an
    artifact verifier refuses every mutation; a service without a clock
    does not exist, because evaluation time is not a caller's claim."""

    def __init__(self, store, *, trust_domain: str, artifact_verifier=None, trusted_clock=None) -> None:
        for method in ("transact_group", "events_to", "head_position"):
            if not callable(getattr(store, method, None)):
                raise FreshnessError(f"the freshness registry requires an authoritative store providing {method}")
        if not trust_domain or not isinstance(trust_domain, str):
            raise FreshnessError("the trust domain is required")
        if artifact_verifier is not None and not callable(artifact_verifier):
            raise FreshnessError("the artifact verifier must be callable when supplied")
        if not callable(trusted_clock):
            raise FreshnessError(
                "the trusted clock is mandatory construction configuration: freshness evaluation "
                "never consumes caller-supplied time"
            )
        self._store = store
        self._domain = trust_domain
        self._verifier = artifact_verifier
        self._clock = trusted_clock

    # --- internals -------------------------------------------------------

    def reconstruct(self):
        """The current registry state, folded from the authoritative
        history with structural and temporal invariant validation.
        Read-only convenience: every admission decision re-evaluates
        inside the serialization."""
        return fold_freshness_events(self._store.events_to())

    def reconstruct_verified(self):
        """Reconstruction with authentication continuity: the fold's
        structural and temporal invariants plus re-verification of the
        authentication evidence of every externally-driven act in
        retained history. The digest-based composition contract is what
        makes this possible: proofs authenticate content digests, digests
        are what history records, so every act's authorization remains
        verifiable within retention. Missing proof evidence, verifier
        failure or refusal fails closed with AuthenticationHistoryError:
        history that cannot re-verify is not authoritative state."""
        events = self._store.events_to()
        state = fold_freshness_events(events)
        if self._verifier is None:
            raise AuthenticationHistoryError(
                "no artifact verification is configured: authenticated reconstruction is impossible, failing closed"
            )
        from .artifacts import decode_artifact as _decode
        from .freshnessfold import FRESHNESS_REGISTRY
        for applied in events:
            if applied.kind != "freshness-event":
                continue
            _schema, ev = _decode(applied.event_bytes, FRESHNESS_REGISTRY)
            record = ev["record"]
            if record not in EXTERNAL_RECORDS:
                continue
            binding = ev["content_binding"] if record != "conflict-recorded" else ev["conflicting_content_binding"]
            proofs = dict(applied.proofs)
            if not proofs or all(proof is None for proof in proofs.values()):
                raise AuthenticationHistoryError(
                    f"authentication evidence unavailable for {record} at position {applied.position}: "
                    "retained history cannot re-verify, failing closed"
                )
            try:
                verdict = self._verifier(binding, proofs)
            except Exception as exc:
                raise AuthenticationHistoryError(
                    f"authentication verification unavailable at position {applied.position}: {type(exc).__name__}"
                ) from exc
            if verdict is not True:
                detail = verdict if isinstance(verdict, str) else "verification refused"
                raise AuthenticationHistoryError(
                    f"authentication evidence invalid for {record} at position {applied.position}: {detail}"
                )
        return state

    def _verify_digest(self, binding: bytes, proofs) -> str | None:
        """The digest-based authentication composition. The verifier
        receives the content digest the registry records, never the
        artifact bytes: authentication covers exactly what history
        retains, which is what makes verified reconstruction possible.
        Detached proof evidence is mandatory for externally-driven acts:
        a registry mutation without retained authentication evidence is
        history that can never re-verify, and the write path refuses it
        rather than leaving the reconstruction boundary to discover the
        unavailability later."""
        if self._verifier is None:
            return "no artifact verification is configured: registry mutations fail closed"
        if not proofs or all(proof is None for proof in proofs.values()):
            return "detached authentication evidence is required: registry mutations without retained proofs can never re-verify"
        try:
            verdict = self._verifier(binding, proofs or {})
        except Exception as exc:  # noqa: BLE001 - verifier failure is unavailability, never acceptance
            return f"artifact verification unavailable: {type(exc).__name__}"
        if verdict is True:
            return None
        if isinstance(verdict, str):
            return verdict
        return "artifact verification refused the presentation"

    def _fold_verified(self, events):
        """The reconstruction authority-bearing decisions consume: the
        structural and temporal fold plus re-verification of the
        authentication evidence of every externally-driven act in the
        snapshot, inside the same serialization the decision commits
        through. Diagnostic structural reconstruction exists for
        inspection, but no authority-bearing evaluation may consume
        state whose proofs it has not re-verified, because trusting
        unverified history would make retention decorative."""
        state = fold_freshness_events(events)
        from .artifacts import decode_artifact as _decode
        from .freshnessfold import FRESHNESS_REGISTRY
        for applied in events:
            if applied.kind != "freshness-event":
                continue
            _schema, ev = _decode(applied.event_bytes, FRESHNESS_REGISTRY)
            record = ev["record"]
            if record not in EXTERNAL_RECORDS:
                continue
            if self._verifier is None:
                raise AuthenticationHistoryError(
                    "no artifact verification is configured but externally-authenticated acts exist in history: "
                    "authority-bearing evaluation fails closed"
                )
            binding = ev["content_binding"] if record != "conflict-recorded" else ev["conflicting_content_binding"]
            retained = ev["artifact_bytes"]
            if binding is None:
                raise AuthenticationHistoryError(
                    f"externally-driven act without a content commitment at position {applied.position}: failing closed"
                )
            if retained is not None and hashlib.sha256(bytes(retained)).digest() != bytes(binding):
                raise AuthenticationHistoryError(
                    f"retained content inconsistent with the recorded commitment at position {applied.position}: "
                    "the facts of history are not independently recoverable, failing closed"
                )
            # Absent retention is the confidential-artifact shape, never
            # evidence of tampering: content lives in P3 custody there,
            # and authentication continuity still holds because the proof
            # covers the content digest either way.
            proofs = dict(applied.proofs)
            if not proofs or all(proof is None for proof in proofs.values()):
                raise AuthenticationHistoryError(
                    f"authentication evidence unavailable for {record} at position {applied.position}: failing closed"
                )
            try:
                verdict = self._verifier(bytes(binding), proofs)
            except Exception as exc:
                raise AuthenticationHistoryError(
                    f"authentication verification unavailable at position {applied.position}: {type(exc).__name__}"
                ) from exc
            if verdict is not True:
                detail = verdict if isinstance(verdict, str) else "verification refused"
                raise AuthenticationHistoryError(
                    f"authentication evidence invalid for {record} at position {applied.position}: {detail}"
                )
        return state

    @staticmethod
    def _require_effect(effect, operation: str):
        """Authority-bearing operations require the owning-layer effect
        composition: a consumption or advancement without its transition
        is a freshness registration pretending to authority, which is the
        exact separation the contract prohibits. Standalone registry
        maintenance exists through the explicit maintenance operations,
        which are structurally incapable of carrying effects."""
        if effect is None or not isinstance(effect, OwningEffect) or not callable(effect.authorize):
            raise FreshnessError(
                f"{operation} is authority-bearing and requires the owning effect composition: "
                "use the explicit maintenance operation for standalone registry repair"
            )
        return effect

    def _extract(self, artifact_bytes: bytes, extract_facts, *, require_window=False, require_mark=False) -> tuple:
        """The typed extraction boundary. The service itself invokes the
        composition on the exact presented bytes: freshness metadata is a
        pure function of authenticated content by construction, never an
        independently supplied claim. Extraction failure is malformed
        input, rejected before any state evaluation."""
        if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
            raise FreshnessError("the artifact must be non-empty bytes")
        if not callable(extract_facts):
            raise FreshnessError("the extraction composition is mandatory: freshness facts are extracted, never asserted")
        try:
            facts = extract_facts(artifact_bytes)
        except FreshnessError:
            raise
        except Exception as exc:
            raise FreshnessError(f"the extraction composition failed: {type(exc).__name__}") from exc
        validate_facts(facts, require_window=require_window, require_mark=require_mark)
        if facts.retained_content is not None and facts.retained_content != artifact_bytes:
            raise FreshnessError(
                "retained content must be the exact presented bytes or absent: partial retention "
                "breaks the digest binding that makes history independently verifiable"
            )
        return facts, hashlib.sha256(artifact_bytes).digest()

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
            "artifact_bytes": None,
            "paired_effect_binding": None,
            "expected_position": self._store.head_position(),
        }

    def _commit(self, fields: dict, proofs, authorize, effect: OwningEffect | None = None) -> tuple:
        """The single commit path every freshness act shares: canonical
        encoding, group composition and atomic application. Time does not
        appear here at all by design: the store samples the trusted clock
        inside the serialization and hands the boundary time to the
        authorization evaluation. When an owning effect rides the group,
        the joint evaluation refuses or commits both halves together."""
        if effect is not None:
            # The durable content-bound group identity: the freshness
            # event names its owning-layer effect by the digest of the
            # effect's exact bytes. The effect artifact is fixed before
            # this event is encoded, so the association is one-directional
            # and acyclic by construction, and reconstruction verifies it
            # against retained history rather than trusting arrangement.
            fields["paired_effect_binding"] = hashlib.sha256(effect.event_bytes).digest()
        event_bytes = encode_artifact(FRESHNESS_EVENT_SCHEMA, fields)
        captured: list = []

        def capturing_authorize(snapshot, now_ms):
            refusal = authorize(snapshot, now_ms)
            if refusal is None and effect is not None:
                try:
                    refusal = effect.authorize(snapshot, now_ms)
                except Exception as exc:  # noqa: BLE001 - effect evaluation failure refuses the group
                    refusal = f"owning-layer evaluation unavailable: {type(exc).__name__}"
            if refusal is not None:
                captured.append(refusal)
            return refusal

        items = [{"event_id": fields["event_id"], "event_bytes": event_bytes, "kind": "freshness-event", "proofs": proofs}]
        if effect is not None:
            if not isinstance(effect, OwningEffect):
                raise FreshnessError("the owning effect must be the typed composition object")
            if not callable(effect.authorize):
                raise FreshnessError("the owning effect requires its validation composition")
            items.append({
                "event_id": effect.event_id,
                "event_bytes": effect.event_bytes,
                "kind": effect.kind,
                "proofs": effect.proofs,
            })

        result = self._store.transact_group(
            expected_position=fields["expected_position"],
            items=tuple(items),
            time_source=self._clock,
            authorize=capturing_authorize,
        )
        refusal = captured[0] if captured else (None if result.committed else result.reason)
        return result, refusal

    @staticmethod
    def _content_binding(artifact_bytes: bytes) -> bytes:
        return hashlib.sha256(artifact_bytes).digest()

    # --- the generic two-phase consumption registry ----------------------

    def register_artifact(self, *, event_id: str, artifact_bytes: bytes, extract_facts, proofs=None, effect: OwningEffect | None = None) -> FreshnessOutcome:
        """Intake registration: record the identity-content binding without
        effect. Byte-identical re-registration is redelivery. Authenticated
        conflicting content converts the act into conflict evidence.
        Unauthenticated presentations influence nothing."""
        facts, binding = self._extract(artifact_bytes, extract_facts)
        auth_refusal = self._verify_digest(binding, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())
        artifact_identity = facts.artifact_identity
        context_binding = facts.context_binding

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
                event_id=event_id, artifact_identity=artifact_identity,
                conflicting_binding=binding, proofs=proofs,
                detail="authenticated conflicting content presented at intake before consumption",
                artifact_bytes=facts.retained_content,
            )

        fields = self._base_fields("artifact-registered", event_id)
        fields.update(artifact_identity=artifact_identity, content_binding=binding, context_binding=context_binding, artifact_bytes=facts.retained_content)

        def authorize(snapshot, now_ms):
            state = fold_freshness_events(snapshot)
            existing = state.registrations.get(artifact_identity)
            if existing is not None:
                if existing.content_binding == binding and existing.context_binding == context_binding:
                    return "redelivery-race"
                return "conflict-race"
            if artifact_identity in state.conflicts:
                return "the identity is conflict-blocked: registration under a poisoned identity is refusal, never revival"
            return None

        result, refusal = self._commit(fields, proofs, authorize, effect=effect)
        return self._interpret(result, refusal, event_id, artifact_identity, binding, context_binding)

    def consume_artifact(self, *, event_id: str, artifact_bytes: bytes, extract_facts, context_binding: str, proofs=None, effect: OwningEffect | None = None) -> FreshnessOutcome:
        """The single-use consumption act. Consumption requires prior
        intake registration with matching content, a matching context and
        no conflict disposition, and it commits at most once ever. The
        context binding is presentation metadata, the claim being checked
        against the authenticated record; where the artifact itself
        carries a context binding in its content, the extracted binding
        and the presentation claim must agree or the presentation is a
        transplant attempt against the artifact's own content."""
        facts, binding = self._extract(artifact_bytes, extract_facts)
        self._require_effect(effect, "consumption")
        if not isinstance(context_binding, str) or not context_binding:
            raise FreshnessError("consumption requires a non-empty context binding")
        if facts.context_binding is not None and facts.context_binding != context_binding:
            return FreshnessOutcome(
                False, event_id, "refused",
                "the presentation context deviates from the context binding inside the artifact's own content: transplant attempts fail on binding",
                self._store.head_position(),
            )
        auth_refusal = self._verify_digest(binding, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())
        artifact_identity = facts.artifact_identity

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
                event_id=event_id, artifact_identity=artifact_identity,
                conflicting_binding=binding, proofs=proofs,
                detail="authenticated conflicting content presented after consumption completed",
                artifact_bytes=facts.retained_content,
            )
        prior = state.registrations.get(artifact_identity)
        if prior is not None and prior.content_binding != binding:
            return self._record_conflict(
                event_id=event_id, artifact_identity=artifact_identity,
                conflicting_binding=binding, proofs=proofs,
                detail="authenticated conflicting content presented at consumption before any effect",
                artifact_bytes=facts.retained_content,
            )

        fields = self._base_fields("consumption-registered", event_id)
        fields.update(artifact_identity=artifact_identity, content_binding=binding, context_binding=context_binding, artifact_bytes=facts.retained_content)

        def authorize(snapshot, now_ms):
            state = self._fold_verified(snapshot)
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

        result, refusal = self._commit(fields, proofs, authorize, effect=effect)
        return self._interpret(result, refusal, event_id, artifact_identity, binding, context_binding)

    def _record_conflict(self, *, event_id, artifact_identity, conflicting_binding, proofs, detail, artifact_bytes=None) -> FreshnessOutcome:
        """The conflict evidence act. The conflicting presentation being
        authenticated is what brings us here at all, so the evidence
        commits with the same proofs the presentation carried."""
        fields = self._base_fields("conflict-recorded", event_id)
        fields.update(
            artifact_identity=artifact_identity,
            content_binding=None,
            conflicting_content_binding=conflicting_binding,
            detail=detail,
            artifact_bytes=artifact_bytes,
        )

        def authorize(snapshot, now_ms):
            state = fold_freshness_events(snapshot)
            if artifact_identity in state.conflicts:
                return "redelivery-race"
            # The established binding the conflict deviates from lives in
            # whichever table the identity's class registers into.
            established = state.registrations.get(artifact_identity)
            established_binding = established.content_binding if established is not None else None
            evidence_facts = state.evidence.get(artifact_identity)
            if established_binding is None and evidence_facts is not None:
                established_binding = evidence_facts.content_binding
            if established_binding is None or established_binding == conflicting_binding:
                return "conflict preconditions absent inside serialization"
            return None

        result, refusal = self._commit(fields, proofs, authorize)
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
        """The race-resolution interpretation: a losing racer whose
        byte-identical twin won is a retrier and receives the redelivery
        disposition, never a penalty."""
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position)
        if refusal in ("redelivery-race", "idempotent_redelivery", "group_redelivery"):
            state = self.reconstruct()
            for table in (state.consumptions, state.registrations):
                facts = table.get(artifact_identity)
                if facts is not None and facts.content_binding == binding and (table is state.consumptions or facts.context_binding == context_binding):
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

    def admit_evidence(self, *, event_id: str, evidence_bytes: bytes, extract_facts, proofs=None) -> EvidenceAdmission:
        """The evidence admission act: three independent determinations.
        Authenticity is the verifier composition's; retention is
        unconditional for authentic evidence whatever its temporal
        position; eligibility is window evaluation at the boundary
        instant, the single thing expiry governs. The window enters
        through the extraction boundary as a pure function of the
        authenticated content, never as caller assertion."""
        facts, binding = self._extract(evidence_bytes, extract_facts, require_window=True)
        evidence_identity = facts.artifact_identity

        auth_refusal = self._verify_digest(binding, proofs)
        if auth_refusal is not None:
            return EvidenceAdmission(
                False, False, False,
                FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position()),
            )

        # Every evaluation, including byte-identical re-presentation, goes
        # through the serialized boundary: redelivery mutates nothing but
        # the eligibility it reports is evaluated at the boundary instant
        # inside serialization exactly as a fresh admission is, because
        # informational and authority-granting eligibility share one
        # temporal discipline and a clock read outside the boundary is
        # the TOCTOU gap on time the contract prohibits.
        state = self.reconstruct()
        prior = state.evidence.get(evidence_identity)
        if prior is not None and prior.content_binding != binding:
            conflict = self._record_conflict(
                event_id=event_id, artifact_identity=evidence_identity,
                conflicting_binding=binding, proofs=proofs,
                detail="authenticated conflicting content presented as evidence under one identity",
                artifact_bytes=evidence_bytes,
            )
            return EvidenceAdmission(True, False, False, conflict)

        fields = self._base_fields("evidence-admitted", event_id)
        fields.update(
            artifact_identity=evidence_identity,
            content_binding=binding,
            opening_ms=facts.opening_ms,
            closing_ms=facts.closing_ms,
            artifact_bytes=facts.retained_content,
        )

        captured_eligibility: list = []

        def authorize(snapshot, now_ms):
            captured_eligibility.clear()
            captured_eligibility.append(evaluate_window(facts.opening_ms, facts.closing_ms, now_ms) == "inside")
            state = fold_freshness_events(snapshot)
            existing = state.evidence.get(evidence_identity)
            if existing is not None:
                if existing.content_binding == binding:
                    return "redelivery-race"
                return "conflict-race"
            return None

        result, refusal = self._commit(fields, proofs, authorize)
        if result.committed:
            return EvidenceAdmission(
                True, True, captured_eligibility[0] if captured_eligibility else False,
                FreshnessOutcome(True, event_id, "effect-committed", None, result.position),
            )
        if refusal in ("redelivery-race", "idempotent_redelivery", "group_redelivery"):
            # The recorded admission is historical fact; the eligibility
            # was evaluated at the boundary instant inside serialization
            # during this very presentation, never outside it.
            state = self.reconstruct()
            facts_now = state.evidence.get(evidence_identity)
            if facts_now is not None:
                eligible = captured_eligibility[0] if captured_eligibility else evaluate_window(facts_now.opening_ms, facts_now.closing_ms, self._clock()) == "inside"
                return EvidenceAdmission(
                    True, True, eligible,
                    FreshnessOutcome(False, event_id, "redelivery", None, facts_now.position),
                )
        return EvidenceAdmission(
            True, False, False,
            FreshnessOutcome(False, event_id, "refused", refusal or "evidence admission refused", result.position),
        )

    # --- challenges --------------------------------------------------------

    def mint_challenge(self, *, event_id: str, verifier_identity: str, purpose: str, valid_for_ms: int) -> tuple:
        """Verifier-minted challenge generation. The nonce is 256 bits
        from the host cryptographic source, never parameterizable in this
        interface: deterministic generation is confined to the
        underscore-private conformance module exactly as P3 confines
        deterministic factors."""
        return self._mint_challenge_impl(
            event_id=event_id, verifier_identity=verifier_identity, purpose=purpose,
            valid_for_ms=valid_for_ms, randomness=secrets.token_bytes,
        )

    def _mint_challenge_impl(self, *, event_id: str, verifier_identity: str, purpose: str, valid_for_ms: int, randomness) -> tuple:
        """The shared minting path; the only difference between the public
        and conformance entry points is who chooses the nonce, exactly the
        P3 separation. The window opens at the boundary time the store
        samples, which the construction captures from inside the commit."""
        if not isinstance(verifier_identity, str) or not verifier_identity:
            raise FreshnessError("the verifier identity is required")
        if not isinstance(purpose, str) or not purpose:
            raise FreshnessError("the purpose binding is required")
        _validate_int_ms(valid_for_ms, "challenge validity span")
        if not callable(randomness):
            raise FreshnessError("the randomness source must be callable")
        nonce = randomness(CHALLENGE_NONCE_BYTES)
        if not isinstance(nonce, bytes) or len(nonce) != CHALLENGE_NONCE_BYTES:
            raise FreshnessError(f"the randomness source must return exactly {CHALLENGE_NONCE_BYTES} bytes")
        challenge_identity = "ch_" + nonce.hex()

        # The minting window opens at the boundary time: the sample the
        # store takes inside serialization. Because the artifact bytes
        # must exist before the commit, the window is constructed in two
        # passes: the opening is the clock's current reading as a
        # construction-time approximation, and the commit re-validates at
        # the boundary that trusted time has not regressed past it. The
        # closing is fixed arithmetic over the opening, never re-decided.
        opening = self._clock()
        validate_time_ms(opening)
        closing = opening + valid_for_ms
        if closing > MAX_TIME_MS:
            raise FreshnessError("the challenge window overflows the representable range: narrow the span or the instant")
        validate_window(opening, closing)
        artifact = {
            "challenge_identity": challenge_identity,
            "verifier_identity": verifier_identity,
            "purpose": purpose,
            "opening_ms": opening,
            "closing_ms": closing,
            "nonce": nonce,
        }
        artifact_bytes = encode_artifact(CHALLENGE_ARTIFACT_SCHEMA, artifact)
        fields = self._base_fields("challenge-minted", event_id)
        fields.update(
            challenge_identity=challenge_identity,
            verifier_identity=verifier_identity,
            purpose=purpose,
            opening_ms=opening,
            closing_ms=closing,
            content_binding=self._content_binding(artifact_bytes),
        )

        def authorize(snapshot, now_ms):
            if now_ms < opening:
                return "trusted time at the boundary precedes the minting construction reading: clock regression inside the act fails closed"
            state = fold_freshness_events(snapshot)
            if challenge_identity in state.challenges:
                return "challenge identity collision: remint with fresh randomness"
            return None

        result, refusal = self._commit(fields, None, authorize)
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position), artifact_bytes
        return FreshnessOutcome(False, event_id, "refused", refusal or "minting refused", result.position), None

    def consume_challenge(self, *, event_id: str, challenge_bytes: bytes, expected_verifier: str, expected_purpose: str, context_binding: str, effect: OwningEffect | None = None) -> FreshnessOutcome:
        """Challenge consumption: the single-use act one presentation
        proof gets, evaluated at the boundary time inside serialization.
        The presentation-proof verification the challenge powers is the
        archetypal owning effect: supply it as the effect composition and
        the consumption and verification conserve in one atomic act."""
        if not isinstance(challenge_bytes, bytes) or not challenge_bytes:
            raise FreshnessError("the challenge artifact must be non-empty bytes")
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
            if facts.content_binding == binding and facts.consumed_context_binding == context_binding:
                return FreshnessOutcome(False, event_id, "redelivery", None, facts.consumed_position)
            if facts.content_binding == binding:
                return FreshnessOutcome(
                    False, event_id, "refused",
                    "byte-identical challenge re-presented in a different context: transplant attempts fail on binding",
                    self._store.head_position(),
                )

        fields = self._base_fields("challenge-consumed", event_id)
        fields.update(
            challenge_identity=challenge_identity,
            context_binding=context_binding,
            content_binding=binding,
        )

        def authorize(snapshot, now_ms):
            # The window evaluates HERE, at the boundary time inside
            # serialization: the instant that decides is the instant of
            # the authority act itself, never a time read before entry.
            position = evaluate_window(artifact["opening_ms"], artifact["closing_ms"], now_ms)
            if position == "before":
                return "temporal-before-opening"
            if position == "expired":
                return "temporal-expired"
            state = self._fold_verified(snapshot)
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

        result, refusal = self._commit(fields, None, authorize, effect=effect)
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position)
        if refusal in ("redelivery-race", "idempotent_redelivery"):
            return FreshnessOutcome(False, event_id, "redelivery", None, result.position)
        if refusal == "temporal-before-opening":
            return FreshnessOutcome(False, event_id, "temporal-refusal", "the challenge has not reached its opening instant: a temporary stateless refusal that invalidates nothing", result.position)
        if refusal == "temporal-expired":
            return FreshnessOutcome(False, event_id, "temporal-refusal", "the challenge is expired: an expired challenge verifies nothing", result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "challenge consumption refused", result.position)

    # --- standalone registry maintenance ------------------------------------

    def maintain_consumption(self, *, event_id: str, artifact_bytes: bytes, extract_facts, context_binding: str, proofs=None) -> FreshnessOutcome:
        """Standalone registry maintenance: record conservation state for
        an effect already conserved outside this registry, explicitly and
        structurally non-authorizing. There is no effect parameter at
        all, the record type is distinct in history, and the outcome
        disposition announces what this is: maintenance, never authority.
        The act remains authenticated, two-phase and conflict-aware:
        repair cannot smuggle in what presentation could not."""
        facts, binding = self._extract(artifact_bytes, extract_facts)
        if not isinstance(context_binding, str) or not context_binding:
            raise FreshnessError("maintenance consumption requires a non-empty context binding")
        auth_refusal = self._verify_digest(binding, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())
        artifact_identity = facts.artifact_identity

        fields = self._base_fields("consumption-maintained", event_id)
        fields.update(artifact_identity=artifact_identity, content_binding=binding, context_binding=context_binding, artifact_bytes=facts.retained_content)

        def authorize(snapshot, now_ms):
            state = fold_freshness_events(snapshot)
            registration = state.registrations.get(artifact_identity)
            if registration is None:
                return "maintenance without intake registration: the registry is two-phase even in repair"
            if registration.content_binding != binding:
                return "conflict-race"
            if artifact_identity in state.conflicts:
                return "the identity is conflict-blocked: maintenance never revives poisoned state"
            existing = state.consumptions.get(artifact_identity)
            if existing is not None:
                return "redelivery-race" if existing.content_binding == binding else "conservation violated: consumption state already exists"
            return None

        result, refusal = self._commit(fields, proofs, authorize)
        if result.committed:
            return FreshnessOutcome(True, event_id, "maintenance-committed", None, result.position)
        if refusal in ("redelivery-race", "idempotent_redelivery", "group_redelivery"):
            return FreshnessOutcome(False, event_id, "redelivery", None, result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "maintenance refused", result.position)

    def maintain_mark(self, *, event_id: str, artifact_bytes: bytes, extract_facts, proofs=None) -> FreshnessOutcome:
        """Standalone mark maintenance: record high-water state without
        transition authority. No permissibility composition exists here
        because no transition is being authorized; the record type is
        distinct in history and the outcome announces maintenance."""
        facts, binding = self._extract(artifact_bytes, extract_facts, require_mark=True)
        auth_refusal = self._verify_digest(binding, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())
        mark_scope = facts.mark_scope
        ordering_signal = facts.ordering_signal

        state = self.reconstruct()
        current = state.marks.get(mark_scope)
        current_signal = current.signal if current is not None else None
        if current_signal is not None and not strictly_exceeds(ordering_signal, current_signal):
            return FreshnessOutcome(False, event_id, "effectless", None, self._store.head_position())

        fields = self._base_fields("mark-maintained", event_id)
        fields.update(mark_scope=mark_scope, ordering_signal=ordering_signal, content_binding=binding, artifact_bytes=facts.retained_content)

        def authorize(snapshot, now_ms):
            state = fold_freshness_events(snapshot)
            recorded = state.marks.get(mark_scope)
            if recorded is not None and not strictly_exceeds(ordering_signal, recorded.signal):
                return "stale-race"
            return None

        result, refusal = self._commit(fields, proofs, authorize)
        if result.committed:
            return FreshnessOutcome(True, event_id, "maintenance-committed", None, result.position)
        if refusal in ("stale-race", "idempotent_redelivery", "group_redelivery"):
            return FreshnessOutcome(False, event_id, "effectless", None, result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "maintenance refused", result.position)

    # --- monotonic marks ---------------------------------------------------

    def advance_mark(self, *, event_id: str, artifact_bytes: bytes, extract_facts, permissibility, proofs=None, effect: OwningEffect | None = None) -> FreshnessOutcome:
        """The monotonic high-water advance, guarded end to end. Ordering
        facts enter through the extraction boundary as pure functions of
        the authenticated content. The permissibility composition is the
        owning layer's transition authority, mandatory and evaluated
        inside the serialization at the boundary time. When the owning
        layer's transition rides as the effect composition, the mark and
        the transition commit in one atomic act: conservation across the
        registry and the transition, never two separate transactions."""
        facts, binding = self._extract(artifact_bytes, extract_facts, require_mark=True)
        self._require_effect(effect, "monotonic advancement")
        if not callable(permissibility):
            raise FreshnessError("the permissibility composition is mandatory: ordering never grants transition authority by itself")
        auth_refusal = self._verify_digest(binding, proofs)
        if auth_refusal is not None:
            return FreshnessOutcome(False, event_id, "refused", f"unauthenticated presentation: {auth_refusal}", self._store.head_position())
        mark_scope = facts.mark_scope
        ordering_signal = facts.ordering_signal

        state = self.reconstruct()
        current = state.marks.get(mark_scope)
        if current is not None and not strictly_exceeds(ordering_signal, current.signal):
            return FreshnessOutcome(False, event_id, "effectless", None, self._store.head_position())

        fields = self._base_fields("mark-advanced", event_id)
        fields.update(mark_scope=mark_scope, ordering_signal=ordering_signal, content_binding=binding, artifact_bytes=facts.retained_content)

        def authorize(snapshot, now_ms):
            state = self._fold_verified(snapshot)
            try:
                refusal = permissibility(mark_scope, ordering_signal, artifact_bytes, now_ms)
            except Exception as exc:  # noqa: BLE001 - permissibility failure refuses closed
                return f"the owning layer's permissibility evaluation is unavailable: {type(exc).__name__}"
            if refusal is not None:
                return f"the owning layer refuses the transition: ordering never overrides permissibility ({refusal})" if isinstance(refusal, str) else "the owning layer refuses the transition: ordering never overrides permissibility"
            recorded = state.marks.get(mark_scope)
            if recorded is not None and not strictly_exceeds(ordering_signal, recorded.signal):
                return "stale-race"
            return None

        result, refusal = self._commit(fields, proofs, authorize, effect=effect)
        if result.committed:
            return FreshnessOutcome(True, event_id, "effect-committed", None, result.position)
        if refusal in ("stale-race", "idempotent_redelivery"):
            return FreshnessOutcome(False, event_id, "effectless", None, result.position)
        return FreshnessOutcome(False, event_id, "refused", refusal or "mark advance refused", result.position)
