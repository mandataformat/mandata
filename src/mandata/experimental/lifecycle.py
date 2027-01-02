"""P7 lifecycle state machinery: the transition service (EXPERIMENTAL).

The approved contract (spec/drafts/mmf-p7-lifecycle-contract.md, revision 3)
implemented as one component with one transition table. The architecture is
the trust layer's own discipline extended to instructions:

- Every transition is exactly one canonical lifecycle-event artifact,
  committed through the authoritative store's transact() with its evidence
  inside the same atomic act. A transition without its evidence cannot
  exist in durable state because they are one object.
- Every precondition evaluates inside the store's serialization against
  the authoritative snapshot, never against caller-side reads. The compare
  in compare-and-claim is the expected_position binding; the claim is the
  atomic commit.
- State reconstruction is the fold, so recovery IS reconstruction: a fresh
  service over the same store reconstructs everything, assumes nothing,
  and inconsistency in committed history fails loudly in the fold rather
  than silently healing.

The four conserved dimensions are independent in the state model because
their failure shapes are independent: approval artifacts consume atomically
with the authorization they grant and never restore; execution entitlement
reserves exclusively against one attempt at a time and consumes only on
confirmed execution; dispatch state binds one claimant per attempt;
settlement observations accumulate append-only and nothing is ever
un-observed, not even for cancelled or expired lineages.

Authority authentication is consumed, never owned. Authority-granting
transitions require detached proofs the injected authority verifier accepts;
the service knows THAT verification must pass, never how the deployment
composes P2/P4 to achieve it. Operational transitions the agent may
initiate are proof-free by design, and they confer no authority.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac

from .artifacts import encode_artifact
from .lifecyclefold import LifecycleState, fold_lifecycle_events
from .lifecycleschemas import (
    APPROVAL_ARTIFACT_SCHEMA,
    LIFECYCLE_EVENT_SCHEMA,
    OBSERVATION_OUTCOMES,
    TRANSITIONS,
    VERSION_COMMITMENT_PROFILE,
    VERSION_COMMITMENT_PURPOSE,
    VERSION_COMMITMENT_SLOT,
    VOID_CAUSES,
)
from .store import AuthoritativeStore, validate_time_ms


class LifecycleError(ValueError):
    """Lifecycle contract violations: malformed input, wrong types,
    impossible construction. Programming errors, not decision outcomes."""


@dataclasses.dataclass(frozen=True)
class TransitionOutcome:
    """The result of one transition attempt. Accepted means the event
    committed; refusal carries the machine's reason in plain vocabulary.
    Position conflict means a racing transition linearized first: the
    correct response is re-evaluation against the new state, never retry
    of the identical bytes, because the preconditions may no longer hold."""

    accepted: bool
    event_id: str
    refusal: str | None
    position: int


class FactorCustody:
    """The reference custody boundary for version-commitment blinding
    factors. Custody is deployment infrastructure: the contract's
    confidentiality guarantee holds exactly as far as the custody boundary
    holds, and this reference implementation demonstrates the interface,
    not production-grade key management. Factors enter custody at version
    recording and never leave it except for in-boundary recomputation;
    no event, log or public representation carries them.

    The durability distinction is explicit because the guarantees differ
    absolutely. Durable custody binds a persistence backend: material
    survives process restart, and the ordering contract below is
    meaningful. Ephemeral custody is memory-only reference custody: its
    availability guarantees die with the process, nothing it holds is
    recoverable after restart, and no composition may present enforcement
    under ephemeral custody as durable recovery capability. Ephemeral
    custody exists for single-process demonstration and conformance
    generation, and the durability property says which kind is in use so
    the distinction is inspectable rather than assumed.

    The persistence integration enforces the custody architecture's
    ordering contract: confidential material is persisted before or
    atomically with the authority transition that depends on it, never
    after, because the reverse order produces a committed version whose
    opening material may not exist. When a persistence backend is bound,
    retain() writes through it FIRST and only then into memory: a failed
    persistence write raises before anything becomes authoritative, so no
    version-recording transition depending on the material can advance.
    On construction the persisted material loads back, which is what makes
    restart recovery of verification capability demonstrable rather than
    assumed."""

    def __init__(self, persistence=None) -> None:
        if persistence is not None:
            for method in ("persist", "load_all"):
                if not callable(getattr(persistence, method, None)):
                    raise LifecycleError(f"custody persistence must provide {method}")
        self._persistence = persistence
        self._factors: dict[bytes, object] = {}
        if persistence is not None:
            for commitment, opening in persistence.load_all():
                self._factors[commitment] = opening

    def retain(self, commitment: bytes, opening) -> None:
        if not isinstance(commitment, bytes) or len(commitment) != 32:
            raise LifecycleError("custody keys are 32-byte commitment digests")
        if self._persistence is not None:
            # Durable write BEFORE the in-memory retention, and always
            # before the dependent transition commits: the ordering is the
            # contract, and a backend failure propagates before any
            # authority-bearing state advances.
            self._persistence.persist(commitment, opening)
        self._factors[commitment] = opening

    def opening_for(self, commitment: bytes):
        return self._factors.get(commitment)

    def verify_content(self, commitment: bytes, content_bytes: bytes) -> bool:
        """In-boundary verification: does this content correspond to this
        version commitment. Recomputation inside the custody boundary,
        never exposure of the factor outside it. The comparison is
        constant-time because a commitment mismatch is not a secret but
        the timing oracle discipline costs nothing here."""
        opening = self._factors.get(commitment)
        if opening is None:
            return False
        from .commitments import recompute_commitment

        recomputed = recompute_commitment(
            opening.purpose,
            opening.slot,
            opening.context,
            content_bytes,
            opening.factor,
            expected_profile=opening.profile,
        )
        return hmac.compare_digest(recomputed, commitment)

    @property
    def durability(self) -> str:
        """Which custody class this boundary is: "durable" with a
        persistence backend bound, "ephemeral" without. The distinction is
        part of the custody posture the architecture requires deployments
        to state, and reporting surfaces carry it so ephemeral enforcement
        is never presented as durable recovery."""
        return "durable" if self._persistence is not None else "ephemeral"

    def opening_consistent(self, commitment: bytes) -> bool:
        """The dispatch-enforcement query: is mandatory opening material
        for this commitment both present AND consistent, where consistent
        means the retained material recomputes exactly the commitment it
        is held under. Presence without consistency is corruption or
        tampering, not availability, and the distinction matters because
        a custody boundary answering present-but-wrong would authorize
        dispatch against content that cannot be shown."""
        opening = self._factors.get(commitment)
        if opening is None:
            return False
        from .commitments import recompute_commitment

        recomputed = recompute_commitment(
            opening.purpose,
            opening.slot,
            opening.context,
            opening.content,
            opening.factor,
            expected_profile=opening.profile,
        )
        return hmac.compare_digest(recomputed, commitment)


class SqliteFactorPersistence:
    """Reference durable persistence backend for custody material, SQLite
    backed under the same write-ahead discipline as the authoritative
    store. This is deployment-secret infrastructure in composition: the
    factors and preimages it holds are exactly the material the custody
    architecture's store-key partitioning posture governs, and this
    reference implementation demonstrates the persistence ordering, not
    production key management. Every write is its own committed
    transaction, so process death between the write and the dependent
    lifecycle commit still leaves the material durable, which is the
    ordering contract's point."""

    def __init__(self, path: str) -> None:
        import sqlite3

        self._conn = sqlite3.connect(path)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS custody ("
            "commitment BLOB PRIMARY KEY, purpose TEXT NOT NULL, slot TEXT NOT NULL, "
            "profile TEXT NOT NULL, context BLOB NOT NULL, content BLOB NOT NULL, factor BLOB NOT NULL)"
        )
        self._conn.commit()

    def persist(self, commitment: bytes, opening) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO custody VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    commitment,
                    opening.purpose,
                    opening.slot,
                    opening.profile,
                    opening.context,
                    opening.content,
                    opening.factor,
                ),
            )

    def load_all(self):
        from .commitments import CommitmentOpening

        rows = self._conn.execute("SELECT commitment, purpose, slot, profile, context, content, factor FROM custody").fetchall()
        return [
            (
                bytes(row[0]),
                CommitmentOpening(
                    commitment=bytes(row[0]),
                    purpose=row[1],
                    slot=row[2],
                    profile=row[3],
                    context=bytes(row[4]),
                    content=bytes(row[5]),
                    factor=bytes(row[6]),
                ),
            )
            for row in rows
        ]

    def close(self) -> None:
        self._conn.close()


def version_commitment_context(domain: str, lineage: str, version_number: int) -> bytes:
    """The canonical context artifact binding a version commitment to its
    lineage and position, structured under the P3 discipline: typed fields,
    strict decoding, transplantation impossible because the binding
    dimensions are inside the hashed preimage."""
    if not domain or not lineage or version_number < 1:
        raise LifecycleError("version commitment context requires domain, lineage and positive position")
    from .commitments import VERSION_CONTEXT_SCHEMA, encode_context

    return encode_context(
        VERSION_CONTEXT_SCHEMA,
        {"trust_domain": domain, "lineage": lineage, "version_number": version_number},
    )


class LifecycleService:
    """The lifecycle state machine over one authoritative store.

    Construction binds the trusted configuration once: the trust domain,
    the authority verification composition, timing policy. Substituting
    different trust configuration requires constructing a different
    service, which is the deployment's trust decision, not a caller's."""

    def __init__(
        self,
        store: AuthoritativeStore,
        custody: FactorCustody,
        *,
        trust_domain: str,
        authority_verifier=None,
        halt_ttl_ms: int = 3_600_000,
        authorization_ttl_ms: int = 600_000,
        present_tense=None,
        reconciliation_verifier=None,
    ) -> None:
        # The store contract, not the storage technology, is the security
        # boundary: any backing providing transact/events_to/head_position
        # with the contract's semantics is admissible, which is exactly how
        # the multi-process SQLite backing composes. Structural typing keeps
        # the requirement honest: the interface is the requirement, never
        # the class name.
        for method in ("transact", "events_to", "head_position"):
            if not callable(getattr(store, method, None)):
                raise LifecycleError(f"the lifecycle machine requires an authoritative store providing {method}")
        if not isinstance(custody, FactorCustody):
            raise LifecycleError("the lifecycle machine requires a factor custody boundary")
        if not trust_domain or not isinstance(trust_domain, str):
            raise LifecycleError("the trust domain is required")
        if authority_verifier is not None and not callable(authority_verifier):
            raise LifecycleError("the authority verifier must be callable when supplied")
        for name, value in (("halt_ttl_ms", halt_ttl_ms), ("authorization_ttl_ms", authorization_ttl_ms)):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise LifecycleError(f"{name} must be a positive integer millisecond value")
        if present_tense is not None:
            for method in ("mandate_validity", "revocation_effectiveness", "anchoring_assurance"):
                if not callable(getattr(present_tense, method, None)):
                    raise LifecycleError(f"the present-tense composition must provide {method}")
        if reconciliation_verifier is not None and not callable(reconciliation_verifier):
            raise LifecycleError("the reconciliation verifier must be callable when supplied")
        self._present_tense = present_tense
        self._reconciliation_verifier = reconciliation_verifier
        self._store = store
        self._custody = custody
        self._domain = trust_domain
        self._verifier = authority_verifier
        self._halt_ttl_ms = halt_ttl_ms
        self._authorization_ttl_ms = authorization_ttl_ms

    # --- internals ---------------------------------------------------------

    def _store_events(self):
        # Read-only snapshot through the store's own export discipline.
        # Position reads and folds outside transact are construction
        # conveniences only: every precondition re-evaluates inside the
        # serialization, so a stale read can lose a race but never win one.
        return self._store.events_to()

    def _verify_authority(self, event_bytes: bytes, proofs: dict | None) -> str | None:
        """Authority-granting transitions require the injected verifier's
        acceptance. No verifier configured means no authority-granting
        transition can ever pass, which fails closed exactly as it should:
        a deployment that cannot authenticate its customers cannot grant
        authority."""
        if self._verifier is None:
            return "no authority verification is configured: authority-granting transitions fail closed"
        try:
            verdict = self._verifier(event_bytes, proofs or {})
        except Exception as exc:  # noqa: BLE001 - verifier failure is unavailability, never acceptance
            return f"authority verification unavailable: {type(exc).__name__}"
        if verdict is True:
            return None
        if isinstance(verdict, str):
            return verdict
        return "authority verification refused the act"

    def _resolve_proofs(self, fields: dict, proofs: dict | None, sign) -> dict | None:
        """Authority authentication is the customer's act performed outside
        this machine. Deployments either present finished proofs or supply
        the signing channel: a callable receiving the exact canonical event
        bytes and returning the detached proofs, which is precisely what an
        integration shipping bytes to a customer device does. The machine
        never signs anything itself; the channel is the deployment's
        authority boundary, and verification inside acceptance is what
        counts either way."""
        if proofs is not None and sign is not None:
            raise LifecycleError("present proofs or a signing channel, never both")
        if sign is not None:
            if not callable(sign):
                raise LifecycleError("the signing channel must be callable")
            produced = sign(encode_artifact(LIFECYCLE_EVENT_SCHEMA, fields))
            if produced is not None and not isinstance(produced, dict):
                raise LifecycleError("the signing channel must return a proofs mapping or None")
            return produced
        return proofs

    def _commit(self, fields: dict, proofs: dict | None, now_ms: int, authorize) -> TransitionOutcome:
        """The single commit path every transition shares: canonical encoding,
        position binding and atomic application through the store contract.
        The store's result is machine-readable; the plain-vocabulary refusal
        is captured from the authorization evaluation itself, because the
        failure shape is security-relevant evidence and callers must never
        be left guessing which check failed."""
        event_bytes = encode_artifact(LIFECYCLE_EVENT_SCHEMA, fields)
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
            kind="lifecycle-event",
            now_ms=now_ms,
            authorize=capturing_authorize,
            proofs=proofs,
        )
        if result.committed:
            return TransitionOutcome(True, fields["event_id"], None, result.position)
        refusal = captured[0] if captured else result.reason
        return TransitionOutcome(False, fields["event_id"], refusal, result.position)

    def _base_fields(self, transition: str, event_id: str, now_ms: int) -> dict:
        """The complete field skeleton with explicit absence everywhere.
        Transitions fill exactly their own fields; everything else remains
        verifiably absent rather than ambiguously missing."""
        if transition not in TRANSITIONS:
            raise LifecycleError(f"unknown transition {transition!r}")
        if not event_id or not isinstance(event_id, str):
            raise LifecycleError("events require a non-empty unique identity")
        head = self._store.head_position()
        return {
            "trust_domain": self._domain,
            "transition": transition,
            "event_id": event_id,
            "principal_identity": None,
            "origination_authority": None,
            "instruction_identifier": None,
            "original_content_commitment": None,
            "recurrence_authorization": None,
            "entitlement_identity": None,
            "lineage": None,
            "version": None,
            "predecessor_version": None,
            "version_number": None,
            "version_content_commitment": None,
            "occurrence_identity": None,
            "recurring": None,
            "transaction": None,
            "approval_identity": None,
            "approval_binding_version": None,
            "approval_valid_until_ms": None,
            "approval_occurrence_binding": None,
            "authorization_identity": None,
            "claimant": None,
            "cause": None,
            "detail": None,
            "observation_outcome": None,
            "observation_evidence_commitment": None,
            "reconciliation_evidence_commitment": None,
            "consuming_authorization": None,
            "origination_mode": None,
            "expected_position": head,
            "boundary_time_ms": now_ms,
        }

    # --- origination, registration, proposal --------------------------------

    def register_origination(
        self,
        *,
        event_id: str,
        principal_identity: str,
        origination_authority: str,
        instruction_identifier: str,
        original_content_commitment: bytes,
        recurrence_authorization: bool,
        entitlement_identity: str,
        authenticated: bool,
        proofs: dict | None,
        now_ms: int,
        sign=None,
    ) -> TransitionOutcome:
        """Act two of the contract's origination discipline. The key is the
        triple; the value is content commitment, recurrence authorization
        and entitlement identity. Identical re-registration is idempotent;
        conflicting registration refuses without modifying anything. The
        mode is recorded in the event itself, because authenticated and
        legacy assurance must remain distinguishable everywhere."""
        for name, value in (
            ("principal_identity", principal_identity),
            ("origination_authority", origination_authority),
            ("instruction_identifier", instruction_identifier),
            ("entitlement_identity", entitlement_identity),
        ):
            if not value or not isinstance(value, str):
                raise LifecycleError(f"{name} is required")
        if not isinstance(original_content_commitment, bytes) or len(original_content_commitment) != 32:
            raise LifecycleError("the original content commitment must be a 32-byte digest")
        if not isinstance(recurrence_authorization, bool):
            raise LifecycleError("recurrence authorization is a boolean")
        if not isinstance(authenticated, bool):
            raise LifecycleError("the origination mode declaration is a boolean")
        validate_time_ms(now_ms)
        mode = "authenticated" if authenticated else "legacy"
        fields = self._base_fields("origination-registration", event_id, now_ms)
        fields.update(
            principal_identity=principal_identity,
            origination_authority=origination_authority,
            instruction_identifier=instruction_identifier,
            original_content_commitment=original_content_commitment,
            recurrence_authorization=recurrence_authorization,
            entitlement_identity=entitlement_identity,
            origination_mode=mode,
        )
        key = (principal_identity, origination_authority, instruction_identifier)
        proofs = self._resolve_proofs(fields, proofs, sign)

        def authorize(snapshot) -> str | None:
            auth_refusal = self._verify_authority(encode_artifact(LIFECYCLE_EVENT_SCHEMA, fields), proofs)
            if authenticated and auth_refusal is not None:
                return auth_refusal
            state = fold_lifecycle_events(snapshot)
            existing = state.registrations.get(key)
            if existing is not None:
                identical = (
                    existing.original_content_commitment == original_content_commitment
                    and existing.recurrence_authorization == recurrence_authorization
                    and existing.entitlement_identity == entitlement_identity
                    and existing.origination_mode == mode
                )
                if identical:
                    return None  # idempotent re-registration: no new entitlement
                return (
                    "conflicting registration: this key already carries a different value; "
                    "refused without modifying the existing registration or any derived authority"
                )
            return None

        return self._commit(fields, proofs, now_ms, authorize)


    def _consume_present_tense(self, state, lineage_id, version, transaction, now_ms) -> str | None:
        """The section 4.7 composition, consumed inside the serialization at
        every authority-granting boundary that requires it. P7 implements
        none of the underlying verifications: mandate validity belongs to
        the enforcement layer, revocation and suspension state to P5,
        anchoring assurance to P6. What P7 owns is the coordination, and
        the coordination is fail-closed in both directions the contract
        names: the determinations are actively consumed at the decision
        boundary rather than assumed to have happened elsewhere, and any
        input that is absent, erroneous or negative refuses the boundary."""
        pt = self._present_tense
        if pt is None:
            return (
                "present-tense authority composition is not configured: mandate validity, "
                "revocation effectiveness and anchoring assurance are consumed determinations, "
                "never assumptions, and the boundary fails closed without them"
            )
        for name in ("mandate_validity", "revocation_effectiveness", "anchoring_assurance"):
            fn = getattr(pt, name, None)
            if not callable(fn):
                return f"the present-tense input {name} is unavailable: the boundary fails closed"
            try:
                verdict = fn(
                    state=state,
                    lineage=lineage_id,
                    version=version,
                    transaction=transaction,
                    now_ms=now_ms,
                )
            except Exception:  # noqa: BLE001 - provider failure is unavailability, and the boundary fails closed
                return f"the present-tense input {name} errored during evaluation: the boundary fails closed"
            if verdict is not True:
                detail = verdict if isinstance(verdict, str) else "the determination is negative or unavailable"
                return f"present-tense input {name}: {detail}"
        return None

    def _present_tense_state(self, lin, now_ms: int) -> str:
        """Expiry is a time fact, not a storage fact. A halted lineage whose
        clarification window has lapsed under trusted boundary time IS
        expired for every executability question, whether or not any expire
        event has been recorded; the recorded event is evidence of a
        determination, never the determinant. Terminal states are terminal."""
        if lin.state in ("cancelled", "expired", "executed"):
            return lin.state
        if lin.state == "halted" and now_ms > lin.state_entered_at_ms + self._halt_ttl_ms:
            return "expired"
        return lin.state

    def _executability_refusal(self, state: LifecycleState, lineage_id: str, version: bytes, now_ms: int) -> str | None:
        """The boundary re-verification of the contract's section 4.3, shared
        by authorization and claim. All three checks, every time, against
        the authoritative snapshot: the version is the current eligible
        head, the lineage is in no execution-blocking state under trusted
        time, and no incompatible entitlement consumption exists."""
        lin = state.lineages.get(lineage_id)
        if lin is None:
            return "unknown lineage"
        if lin.head_version != version:
            return "the referenced version is not the current eligible head of its lineage"
        present = self._present_tense_state(lin, now_ms)
        if present != "active":
            return f"the lineage is in execution-blocking state {present}"
        return None

    # --- operational transitions ---------------------------------------------

    def propose(
        self,
        *,
        event_id: str,
        lineage: str | None,
        content_commitment: bytes,
        detail: str,
        now_ms: int,
    ) -> TransitionOutcome:
        """Act one of the origination discipline: the agent's operational
        proposal. Confers nothing, allocates nothing, requires no authority
        proof because it grants none. The proposal is evidence of what the
        agent claims to have understood, nothing more."""
        if not isinstance(content_commitment, bytes) or len(content_commitment) != 32:
            raise LifecycleError("the proposed content commitment must be a 32-byte digest")
        validate_time_ms(now_ms)
        fields = self._base_fields("proposal", event_id, now_ms)
        fields.update(lineage=lineage, version_content_commitment=content_commitment, detail=detail)

        def authorize(snapshot) -> str | None:
            return None

        return self._commit(fields, None, now_ms, authorize)

    def register_lineage(
        self,
        *,
        event_id: str,
        lineage: str,
        principal_identity: str,
        origination_authority: str,
        instruction_identifier: str,
        recurring: bool,
        proofs: dict | None,
        now_ms: int,
    ) -> TransitionOutcome:
        """Bind a lineage to its authenticated origination registration.
        Execution entitlement derives from the registration, never from
        the identifier: an unregistered lineage carries no authority, and
        legacy registrations produce legacy-mode lineages whose assurance
        remains visibly distinct everywhere."""
        if not lineage or not isinstance(lineage, str):
            raise LifecycleError("the lineage identity is required")
        validate_time_ms(now_ms)
        fields = self._base_fields("lineage-registration", event_id, now_ms)
        key = (principal_identity, origination_authority, instruction_identifier)

        def authorize(snapshot) -> str | None:
            state = fold_lifecycle_events(snapshot)
            if lineage in state.lineages:
                return "duplicate lineage registration"
            registration = state.registrations.get(key)
            if registration is None:
                return "no origination registration exists for this key: unregistered lineages carry no authority"
            if registration.entitlement_identity != lineage:
                return "the lineage identity does not match the registration's entitlement identity"
            return None

        # The mode and recurrence derive from the authoritative registration
        # at application time; the event records what the fold reconstructs.
        state = fold_lifecycle_events(self._store_events())
        registration = state.registrations.get(key)
        mode = registration.origination_mode if registration else "legacy"
        rec = registration.recurrence_authorization if registration else recurring
        fields.update(lineage=lineage, origination_mode=mode, recurring=rec)
        return self._commit(fields, proofs, now_ms, authorize)

    # --- authority-granting transitions ---------------------------------------

    def correct(
        self,
        *,
        event_id: str,
        lineage: str,
        content_bytes: bytes,
        proofs: dict | None,
        now_ms: int,
        sign=None,
    ) -> TransitionOutcome:
        """Clarification and correction are one machinery: new immutable
        version recorded, predecessor retired, transaction-layer effects,
        all in the same atomic act. The version identifier is the blinded
        commitment digest; the factor enters custody inside the boundary
        and never the event. The agent has no path here: authority proof
        verification is mandatory inside the serialization."""
        if not lineage or not isinstance(lineage, str):
            raise LifecycleError("the lineage identity is required")
        if not isinstance(content_bytes, bytes) or not content_bytes:
            raise LifecycleError("corrected content must be non-empty canonical bytes")
        validate_time_ms(now_ms)

        # Compute the version commitment optimistically for event
        # construction. Acceptance inside the serialization is what counts;
        # a lost race leaves this commitment uncommitted and harmless,
        # because custody entries without committed versions bind nothing.
        state = fold_lifecycle_events(self._store_events())
        lin = state.lineages.get(lineage)
        if lin is None:
            raise LifecycleError("cannot correct an unknown lineage")
        from .commitments import create_commitment

        next_number = lin.head_version_number + 1
        opening = create_commitment(
            VERSION_COMMITMENT_PROFILE,
            VERSION_COMMITMENT_PURPOSE,
            VERSION_COMMITMENT_SLOT,
            version_commitment_context(self._domain, lineage, next_number),
            content_bytes,
        )
        version_digest = opening.commitment
        predecessor = lin.head_version

        fields = self._base_fields("version-recording", event_id, now_ms)
        fields.update(
            lineage=lineage,
            version=version_digest,
            predecessor_version=predecessor,
            version_number=next_number,
            version_content_commitment=version_digest,
        )

        proofs = self._resolve_proofs(fields, proofs, sign)

        def authorize(snapshot) -> str | None:
            auth_refusal = self._verify_authority(encode_artifact(LIFECYCLE_EVENT_SCHEMA, fields), proofs)
            if auth_refusal is not None:
                return auth_refusal
            auth_state = fold_lifecycle_events(snapshot)
            auth_lin = auth_state.lineages.get(lineage)
            if auth_lin is None:
                return "unknown lineage"
            present = self._present_tense_state(auth_lin, now_ms)
            if present in ("cancelled", "expired", "executed"):
                return f"terminal lineage state {present} admits no correction"
            if auth_lin.head_version != predecessor:
                return "the predecessor this correction references is no longer the head: a concurrent correction linearized first"
            if auth_lin.head_version_number + 1 != next_number:
                return "version number discontinuity"
            return None

        # The custody architecture's ordering contract, enforced: confidential
        # material persists BEFORE the authority transition that depends on
        # it, never after. retain() writes through the persistence backend
        # first and raises on failure, so a failed confidential-store write
        # refuses the correction here with nothing committed and no
        # authority-bearing state advanced. The reverse order would produce
        # a committed version whose opening material may not exist, which is
        # exactly the arrangement the ordering contract forbids. A factor
        # retained for a version whose commit then loses a race binds
        # nothing, because no committed artifact references it: persistence
        # first is mandatory precisely because that direction is benign.
        self._custody.retain(version_digest, opening)
        return self._commit(fields, proofs, now_ms, authorize)

    def halt(self, *, event_id: str, lineage: str, detail: str, now_ms: int) -> TransitionOutcome:
        """The halt transition is gate-internal operational machinery: the
        trigger logic deciding when to fire is outside this primitive, but
        the state exists regardless. The lineage halt and any transaction
        entering pending-clarification are one atomic act at the enforcement
        layer above; here the lineage transition is the atomic unit."""
        if not lineage:
            raise LifecycleError("the lineage identity is required")
        validate_time_ms(now_ms)
        fields = self._base_fields("halt", event_id, now_ms)
        fields.update(lineage=lineage, detail=detail)

        def authorize(snapshot) -> str | None:
            state = fold_lifecycle_events(snapshot)
            lin = state.lineages.get(lineage)
            if lin is None:
                return "unknown lineage"
            present = self._present_tense_state(lin, now_ms)
            if present in ("cancelled", "expired", "executed"):
                return f"terminal lineage state {present} admits no halt"
            return None

        return self._commit(fields, None, now_ms, authorize)

    def cancel(self, *, event_id: str, lineage: str, proofs: dict | None, now_ms: int, sign=None) -> TransitionOutcome:
        """Cancellation is terminal for the lineage under every transaction
        identity and any actor. Every outstanding execution opportunity is
        treated by its actual state in the same atomic act: unclaimed
        authorizations invalidate, claimed-unresolved attempts block until
        reconciliation. Nothing revives a cancelled lineage."""
        if not lineage:
            raise LifecycleError("the lineage identity is required")
        validate_time_ms(now_ms)
        fields = self._base_fields("cancel", event_id, now_ms)
        fields.update(lineage=lineage)
        proofs = self._resolve_proofs(fields, proofs, sign)

        def authorize(snapshot) -> str | None:
            auth_refusal = self._verify_authority(encode_artifact(LIFECYCLE_EVENT_SCHEMA, fields), proofs)
            if auth_refusal is not None:
                return auth_refusal
            state = fold_lifecycle_events(snapshot)
            lin = state.lineages.get(lineage)
            if lin is None:
                return "unknown lineage"
            if lin.state == "cancelled":
                return None  # idempotent: cancellation of the cancelled is the same fact
            if lin.state in ("expired", "executed"):
                return f"lineage state {lin.state} is already terminal"
            return None

        return self._commit(fields, proofs, now_ms, authorize)

    def expire(self, *, event_id: str, lineage: str, now_ms: int) -> TransitionOutcome:
        """Record the expiry determination as durable evidence. The
        determination itself happens at every boundary through present-tense
        time evaluation; this transition makes the first determination
        evident. Recording refuses when trusted time shows no lapse: an
        expire event that postdates its own justification is fabrication."""
        if not lineage:
            raise LifecycleError("the lineage identity is required")
        validate_time_ms(now_ms)
        fields = self._base_fields("expire", event_id, now_ms)
        fields.update(lineage=lineage)

        def authorize(snapshot) -> str | None:
            state = fold_lifecycle_events(snapshot)
            lin = state.lineages.get(lineage)
            if lin is None:
                return "unknown lineage"
            if lin.state in ("cancelled", "expired", "executed"):
                return f"lineage state {lin.state} is already terminal"
            if self._present_tense_state(lin, now_ms) != "expired":
                return "trusted time shows no lapse: expiry is a time fact and cannot be recorded into existence"
            return None

        return self._commit(fields, None, now_ms, authorize)

    # --- approval intake and the entitlement transitions ----------------------

    def intake_approval(
        self,
        *,
        event_id: str,
        approval_bytes: bytes,
        proofs: dict | None,
        now_ms: int,
        sign=None,
    ) -> TransitionOutcome:
        """Record a verified approval artifact as fact. P7 consumes artifact
        structure, signature validity and version binding; it does not own
        approval authentication, which is the confirmation layer's. The
        artifact must bind an existing active head version: approval of a
        version that does not exist, or is already retired, is malformed
        input refused before it can authorize anything."""
        if not isinstance(approval_bytes, bytes) or not approval_bytes:
            raise LifecycleError("the approval artifact must be non-empty bytes")
        validate_time_ms(now_ms)
        from .artifacts import ArtifactError, decode_artifact

        try:
            _schema, artifact = decode_artifact(approval_bytes, {("approval-artifact", 1): APPROVAL_ARTIFACT_SCHEMA})
        except ArtifactError as exc:
            raise LifecycleError(f"the approval artifact does not decode strictly: {exc}") from exc

        approval_id = artifact["approval_identity"]
        version_binding = artifact["version_binding"]
        occurrence_binding = artifact["occurrence_binding"]
        if occurrence_binding is not None and not occurrence_binding:
            raise LifecycleError("an occurrence binding, when present, must be a non-empty identity")
        fields = self._base_fields("approval-intake", event_id, now_ms)
        fields.update(
            approval_identity=approval_id,
            approval_binding_version=version_binding,
            approval_valid_until_ms=artifact["valid_until_ms"],
            approval_occurrence_binding=occurrence_binding,
            detail=artifact["approving_authority"],
        )

        if sign is not None:
            if not callable(sign):
                raise LifecycleError("the signing channel must be callable")
            proofs = sign(approval_bytes)

        def authorize(snapshot) -> str | None:
            auth_refusal = self._verify_authority(approval_bytes, proofs)
            if auth_refusal is not None:
                return auth_refusal
            state = fold_lifecycle_events(snapshot)
            if approval_id in state.approvals:
                return "duplicate approval identity"
            target = state.versions.get(version_binding)
            if target is None:
                return "the approval binds a version that does not exist"
            if target.retired:
                return "the approval binds a retired version: supersession invalidates approval exactly as it invalidates the instruction"
            lin = state.lineages.get(target.lineage)
            if lin is None or lin.head_version != version_binding:
                return "the approval binds a version that is not the current head of its lineage"
            if artifact["valid_until_ms"] <= now_ms:
                return "the approval is already expired at intake"
            # The occurrence-binding discipline of section 4.1, validated at
            # intake so malformed artifacts never enter the evidence chain:
            # recurring instructions require per-execution approvals binding
            # the occurrence identity, because the binding is the independent
            # establishment of the occurrence; one-shot lineages have no
            # occurrences, and an occurrence-bound approval for one is
            # malformed input, never a tolerated extra field.
            if lin.recurring and occurrence_binding is None:
                return (
                    "approvals for recurring instructions must bind the occurrence identity: "
                    "an occurrence identifier alone is never sufficient authority, and an "
                    "unbound approval establishes nothing"
                )
            if not lin.recurring and occurrence_binding is not None:
                return "occurrence bindings are meaningless for a one-shot lineage"
            return None

        return self._commit(fields, proofs, now_ms, authorize)

    def authorize(
        self,
        *,
        event_id: str,
        transaction: str,
        lineage: str,
        version: bytes,
        approval_identity: str | None,
        authorization_identity: str,
        now_ms: int,
        occurrence_identity: str | None = None,
    ) -> TransitionOutcome:
        """The authorization transition: approval consumption and entitlement
        reservation in one atomic act. Consumption is final under every
        outcome including rollback, voiding or failure of what it authorizes.
        Where policy exempts the attempt from approval (approval_identity
        None), no consumption occurs and none is claimed; the exemption
        decision itself belongs to the enforcement layer above, and this
        machine records exactly what it was asked to record."""
        for name, value in (("transaction", transaction), ("lineage", lineage), ("authorization_identity", authorization_identity)):
            if not value or not isinstance(value, str):
                raise LifecycleError(f"{name} is required")
        if not isinstance(version, bytes) or len(version) != 32:
            raise LifecycleError("the version reference must be a 32-byte commitment digest")
        validate_time_ms(now_ms)
        fields = self._base_fields("authorization", event_id, now_ms)
        fields.update(
            transaction=transaction,
            lineage=lineage,
            version=version,
            approval_identity=approval_identity,
            authorization_identity=authorization_identity,
            consuming_authorization=authorization_identity if approval_identity else None,
            occurrence_identity=occurrence_identity,
        )

        def authorize(snapshot) -> str | None:
            state = fold_lifecycle_events(snapshot)
            if transaction in state.attempts:
                return "this transaction identity already carries lifecycle state"
            refusal = self._executability_refusal(state, lineage, version, now_ms)
            if refusal is not None:
                return refusal
            approval = None
            if approval_identity is not None:
                approval = state.approvals.get(approval_identity)
                if approval is None:
                    return "the approval does not exist"
                if approval.consumed:
                    return (
                        "the approval is already consumed: consumption is final under every "
                        "outcome and a consumed approval never authorizes again"
                    )
                if approval.version_binding != version:
                    return "the approval binds a different version: approval transplant across versions refuses"
                if now_ms >= approval.valid_until_ms:
                    # Validity is boundary-dependent, and this boundary is
                    # authorization: the approval must be valid here exactly
                    # as at intake and at claim, per section 4.7. An approval
                    # valid at intake is not thereby valid forever. The
                    # comparison is the MMF exclusive-expiry rule shared
                    # across every validity window in the format: valid
                    # strictly before valid_until_ms, expired at the exact
                    # instant and after, exactly as intake evaluates it.
                    return "the approval's validity window has lapsed at the authorization boundary"
            lin = state.lineages[lineage]
            if lin.recurring:
                if not occurrence_identity:
                    return (
                        "recurring instructions conserve per authenticated occurrence: "
                        "the occurrence identity is required and missing"
                    )
                # The occurrence identifier alone is never sufficient
                # authority. The independently established occurrence is the
                # one an occurrence-bound approval establishes: execution of
                # a recurring instruction requires a valid, unconsumed
                # approval binding exactly this occurrence.
                if approval is None:
                    return (
                        "recurring execution requires an occurrence-bound approval: "
                        "the occurrence identifier alone carries no authority"
                    )
                if approval.occurrence_binding != occurrence_identity:
                    return (
                        "the approval does not bind this occurrence: one occurrence's approval "
                        "cannot be spent on another or skipped across occurrences"
                    )
                from .lifecyclefold import occurrence_state

                occ_state, _holder = occurrence_state(lin, occurrence_identity)
                if occ_state != "free":
                    return (
                        f"the occurrence entitlement is {occ_state}: one recurring authorization "
                        "cannot be spent twice on the same occurrence"
                    )
            elif occurrence_identity is not None:
                return "occurrence identity is meaningless for a one-shot lineage"
            elif lin.entitlement != "free":
                return (
                    f"the lineage entitlement is {lin.entitlement}: no simultaneous exercisable "
                    "entitlement can exist for a one-shot lineage"
                )
            # Every local precondition passed. Now the section 4.7
            # composition: mandate validity, revocation effectiveness and
            # anchoring assurance, actively consumed at this serialized
            # boundary, fail-closed, never assumed to have happened
            # elsewhere.
            return self._consume_present_tense(state, lineage, version, transaction, now_ms)

        return self._commit(fields, None, now_ms, authorize)

    def claim(
        self,
        *,
        event_id: str,
        transaction: str,
        claimant: str,
        now_ms: int,
    ) -> TransitionOutcome:
        """The claim transition: exclusive dispatch rights after full boundary
        re-verification. The approval requirement inverts here exactly as
        the contract's revision 3 states: the approval powering this
        authorization must have been validly consumed FOR THIS authorization,
        and the claim verifies the consumption binding, never the approval's
        availability. A recorded authorization is a historical fact, not a
        continuing permission: executability is evaluated against current
        lineage state at this boundary, independently of how the decision
        is presented."""
        if not transaction or not claimant:
            raise LifecycleError("transaction and claimant are required")
        validate_time_ms(now_ms)
        fields = self._base_fields("claim", event_id, now_ms)
        fields.update(transaction=transaction, claimant=claimant)

        # Resolve lineage and version optimistically for the event; every
        # precondition re-evaluates inside the serialization.
        state = fold_lifecycle_events(self._store_events())
        att = state.attempts.get(transaction)
        if att is not None:
            fields.update(lineage=att.lineage, version=att.version)

        def authorize(snapshot) -> str | None:
            auth_state = fold_lifecycle_events(snapshot)
            attempt = auth_state.attempts.get(transaction)
            if attempt is None:
                return "unknown transaction"
            if attempt.state != "authorized":
                return f"the attempt is in state {attempt.state}, not authorized: one live claimant per attempt, and dispatch authority cannot be duplicated"
            refusal = self._executability_refusal(auth_state, attempt.lineage, attempt.version, now_ms)
            if refusal is not None:
                return refusal
            if now_ms > attempt.authorized_at_ms + self._authorization_ttl_ms:
                return "the authorization's validity window has lapsed under trusted time"
            if attempt.consumed_approval is not None:
                approval = auth_state.approvals.get(attempt.consumed_approval)
                if approval is None or not approval.consumed or approval.consuming_authorization != attempt.authorization_identity:
                    return (
                        "the consumption binding is broken: the approval powering this authorization "
                        "was not validly consumed for this specific authorization"
                    )
                if now_ms >= approval.valid_until_ms:
                    # The same exclusive-expiry rule as intake and
                    # authorization: one validity convention across every
                    # boundary, because divergent instants are exactly the
                    # ambiguity a strict format exists to eliminate.
                    return "the approval's own validity window has lapsed"
            lin = auth_state.lineages[attempt.lineage]
            if lin.recurring:
                held = any(entry[2] == transaction and entry[1] == "reserved" for entry in lin.occurrences)
                if not held:
                    return "the occurrence entitlement is not reserved against this attempt"
            elif lin.entitlement != "reserved" or lin.entitlement_holder != transaction:
                return "the entitlement is not reserved against this attempt"
            # The custody architecture's dispatch rule is enforced here
            # because this is the boundary it names: claim is where dispatch
            # rights are acquired, and before dispatch, unavailable mandatory
            # opening material blocks dispatch, because authorizing execution
            # against unrecoverable evidence manufactures exactly the
            # unaccountable execution the architecture exists to prevent.
            # Presence is not enough: the material must recompute the very
            # commitment this attempt executes against, because
            # present-but-wrong material is corruption, not availability.
            # After dispatch the temporal table inverts, which is why this
            # check exists only here: loss after dispatch is an
            # accountability limitation and never invalidates what executed.
            if self._custody.opening_for(attempt.version) is None:
                return (
                    "mandatory custody material unavailable before dispatch: the version this "
                    "attempt executes against has no opening material inside the custody boundary, "
                    "and dispatch against unrecoverable evidence refuses"
                )
            if not self._custody.opening_consistent(attempt.version):
                return (
                    "custody material inconsistent with the committed version: the retained "
                    "opening material does not recompute the commitment this attempt executes "
                    "against, and dispatch against corruption refuses"
                )
            # The claim precondition of section 4.4 is explicit: the boundary
            # re-verification passes in full INCLUDING the present-tense
            # inputs of section 4.7. Consumption here is as fail-closed as
            # at authorization.
            return self._consume_present_tense(auth_state, attempt.lineage, attempt.version, transaction, now_ms)

        return self._commit(fields, None, now_ms, authorize)

    def void(
        self,
        *,
        event_id: str,
        transaction: str,
        cause: str,
        now_ms: int,
    ) -> TransitionOutcome:
        """The unclaimed void. Reservation released according to the cause,
        approval never restored: consumption was the customer's act and the
        world does not give it back. Supersession preserves the lineage's
        entitlement for the successor's eligible fresh evaluation;
        cancellation and expiry terminate it with the lineage."""
        if cause not in VOID_CAUSES:
            raise LifecycleError(f"void cause must be one of the closed vocabulary, got {cause!r}")
        validate_time_ms(now_ms)
        fields = self._base_fields("void", event_id, now_ms)
        fields.update(transaction=transaction, cause=cause)
        state = fold_lifecycle_events(self._store_events())
        att = state.attempts.get(transaction)
        if att is not None:
            fields.update(lineage=att.lineage, version=att.version)

        def authorize(snapshot) -> str | None:
            auth_state = fold_lifecycle_events(snapshot)
            attempt = auth_state.attempts.get(transaction)
            if attempt is None:
                return "unknown transaction"
            if attempt.state != "authorized":
                return (
                    f"the attempt is in state {attempt.state}: void applies to authorized-unclaimed "
                    "attempts only, and a claimed attempt is the uncertainty machinery's concern"
                )
            if attempt.claimant is not None:
                return "the attempt has been claimed"
            lin = auth_state.lineages[attempt.lineage]
            if cause == "cancellation" and lin.state != "cancelled":
                return "a cancellation void requires the cancelled lineage state"
            if cause == "expiry" and self._present_tense_state(lin, now_ms) != "expired" and lin.state != "expired":
                return "an expiry void requires lapsed time under trusted evaluation"
            return None

        return self._commit(fields, None, now_ms, authorize)

    # --- settlement observations and consequences ------------------------------

    def record_observation(
        self,
        *,
        event_id: str,
        transaction: str,
        outcome: str,
        evidence_commitment: bytes | None,
        now_ms: int,
    ) -> TransitionOutcome:
        """Append one authenticated settlement observation. Authentication of
        the underlying evidence belongs to the attestation layer; this
        machine records observations with their provenance, append-only,
        for every lineage state including cancelled and expired, because
        lifecycle termination is never evidence cleanup and the financial
        history of a terminated lineage remains fully available for
        reconciliation."""
        if outcome not in OBSERVATION_OUTCOMES:
            raise LifecycleError(f"observation outcome must be one of the closed taxonomy, got {outcome!r}")
        if evidence_commitment is not None and (not isinstance(evidence_commitment, bytes) or len(evidence_commitment) != 32):
            raise LifecycleError("the evidence commitment must be a 32-byte digest when present")
        validate_time_ms(now_ms)
        fields = self._base_fields("settlement-observation", event_id, now_ms)
        state = fold_lifecycle_events(self._store_events())
        att = state.attempts.get(transaction)
        if att is not None:
            fields.update(lineage=att.lineage, version=att.version)
        fields.update(transaction=transaction, observation_outcome=outcome, observation_evidence_commitment=evidence_commitment)

        def authorize(snapshot) -> str | None:
            auth_state = fold_lifecycle_events(snapshot)
            if transaction not in auth_state.attempts:
                return "observations attach to known transaction attempts"
            return None

        return self._commit(fields, None, now_ms, authorize)

    def apply_execution(self, *, event_id: str, transaction: str, reconciliation_evidence: bytes, now_ms: int) -> TransitionOutcome:
        """Confirmed execution: the entitlement consumes permanently, for the
        lineage or the occurrence. Consumption survives every restart and
        no recovery path resurrects it. Partial execution conserves as
        execution per the contract's taxonomy: an incorrect payment is
        still potentially an executed payment, and the discrepancy is a
        reconciliation matter, never a fresh-execution basis. The act is a
        reconciliation consequence per section 4.5: verified, transaction-bound
        reconciliation evidence is a mandatory prerequisite, consumed inside
        the serialization, and the transition fails closed without it."""
        return self._consequence("execution-consequence", event_id, transaction, reconciliation_evidence, now_ms)

    def apply_non_execution(self, *, event_id: str, transaction: str, reconciliation_evidence: bytes, now_ms: int) -> TransitionOutcome:
        """Confirmed non-execution: the entitlement releases for fresh
        evaluation under current authority and policy. The approval never
        restores: what the customer approved was consumed when it granted
        authority, and the release creates an evaluation opportunity, not
        a reuse channel. Verified reconciliation evidence is as mandatory
        here as for execution: an unverified release is an entitlement-
        restoration channel wearing reconciliation vocabulary."""
        return self._consequence("non-execution-consequence", event_id, transaction, reconciliation_evidence, now_ms)

    def apply_reversal(self, *, event_id: str, transaction: str, reconciliation_evidence: bytes, now_ms: int) -> TransitionOutcome:
        """Reversal or refund evidence: a new append-only observation input
        to reconciliation, never an eraser and never entitlement
        restoration. Historical consumption is preserved absolutely.
        Authentication is still mandatory: fabricated reversal evidence is
        exactly the T12 attack surface."""
        return self._consequence("reversal-observation", event_id, transaction, reconciliation_evidence, now_ms)

    def _consequence(self, transition: str, event_id: str, transaction: str, reconciliation_evidence: bytes, now_ms: int) -> TransitionOutcome:
        if not isinstance(reconciliation_evidence, bytes) or not reconciliation_evidence:
            raise LifecycleError(
                "verified reconciliation evidence is a mandatory prerequisite for settlement-driven "
                "entitlement changes: the consequence path consumes the attestation layer's "
                "authenticated determinations and implements none of their cryptography"
            )
        validate_time_ms(now_ms)
        fields = self._base_fields(transition, event_id, now_ms)
        state = fold_lifecycle_events(self._store_events())
        att = state.attempts.get(transaction)
        occurrence = None
        if att is not None:
            lin = state.lineages.get(att.lineage)
            if lin is not None and lin.recurring:
                for entry in lin.occurrences:
                    if entry[2] == transaction:
                        occurrence = entry[0]
                        break
            fields.update(lineage=att.lineage, version=att.version, occurrence_identity=occurrence)
        fields.update(
            transaction=transaction,
            # The consequence record binds the exact evidence it consumed:
            # reconstruction can prove which authenticated reconciliation
            # powered which entitlement transition, and a consequence whose
            # evidence commitment matches nothing presented is evidence of
            # fabrication in itself.
            reconciliation_evidence_commitment=hashlib.sha256(reconciliation_evidence).digest(),
        )

        outcome_kind = {
            "execution-consequence": "execution",
            "non-execution-consequence": "non-execution",
            "reversal-observation": "reversal",
        }[transition]

        def authorize(snapshot) -> str | None:
            auth_state = fold_lifecycle_events(snapshot)
            attempt = auth_state.attempts.get(transaction)
            if attempt is None:
                return "unknown transaction"
            # Verified, transaction-bound reconciliation is the mandatory
            # prerequisite, consumed inside this serialization before any
            # entitlement effect is even evaluated. The verifier is the
            # attestation layer's composition: P7 performs none of its
            # cryptography and fails closed when the determination is
            # absent, erroneous or negative. Uncertainty, missing evidence
            # and conflicting observations preserve execution blocking
            # because no honest verifier can establish an outcome from them,
            # and without verification nothing here moves.
            verifier = self._reconciliation_verifier
            if verifier is None:
                return (
                    "reconciliation verification is not configured: settlement-driven entitlement "
                    "changes fail closed, and uncertainty never resolves toward execution authority"
                )
            try:
                verdict = verifier(
                    transaction=transaction,
                    outcome=outcome_kind,
                    evidence=reconciliation_evidence,
                    state=auth_state,
                )
            except Exception:  # noqa: BLE001 - verifier failure is unavailability, and blocking is preserved
                return "reconciliation verification errored: execution blocking is preserved"
            if verdict is not True:
                detail = verdict if isinstance(verdict, str) else "the reconciliation evidence does not verify"
                return f"reconciliation not established: {detail}"
            if transition in ("execution-consequence", "non-execution-consequence"):
                if attempt.state != "claimed":
                    return (
                        f"the attempt is in state {attempt.state}: consequences resolve "
                        "claimed-unresolved attempts, and an unclaimed attempt has nothing to reconcile"
                    )
                lin = auth_state.lineages[attempt.lineage]
                if lin.state in ("cancelled", "expired"):
                    # Termination ends execution eligibility, never
                    # reconciliation accounting. An attempt claimed before
                    # termination remains awaiting reconciliation, and its
                    # verified resolution is admissible here: it completes
                    # the dispatch and financial record while the terminal
                    # lifecycle state and terminated entitlement persist
                    # untouched. Nothing about this revives eligibility.
                    if transaction not in lin.awaiting_reconciliation:
                        return "the attempt is not awaiting reconciliation on this terminated lineage"
                elif lin.recurring:
                    held = any(entry[2] == transaction and entry[1] == "blocked" for entry in lin.occurrences)
                    if not held:
                        return "the occurrence entitlement is not blocked against this attempt"
                elif lin.entitlement != "blocked" or lin.entitlement_holder != transaction:
                    return "the entitlement is not blocked against this attempt"
            else:
                if attempt.state != "resolved":
                    return "reversal evidence attaches to resolved attempts"
            return None

        return self._commit(fields, None, now_ms, authorize)

    # --- queries ----------------------------------------------------------------

    def lineage_state(self, lineage: str) -> dict | None:
        """Read-only folded facts for one lineage, with the origination mode
        always exposed: authenticated and legacy assurance never blend, and
        no interface may present one as the other."""
        state = fold_lifecycle_events(self._store_events())
        lin = state.lineages.get(lineage)
        if lin is None:
            return None
        return {
            "state": lin.state,
            "origination_mode": lin.origination_mode,
            "recurring": lin.recurring,
            "entitlement": lin.entitlement,
            "entitlement_holder": lin.entitlement_holder,
            "head_version_number": lin.head_version_number,
            "awaiting_reconciliation": lin.awaiting_reconciliation,
        }

    def evaluate_executability(self, transaction: str, now_ms: int) -> dict:
        """The boundary evaluation a deployment's confirm() and claim()
        consume: present-tense executability against current lineage state.
        Returns the refusal in plain vocabulary or None, never a boolean
        that hides which check failed, because the failure shape is itself
        security-relevant evidence."""
        validate_time_ms(now_ms)
        state = fold_lifecycle_events(self._store_events())
        attempt = state.attempts.get(transaction)
        if attempt is None:
            return {"executable": False, "refusal": "unknown transaction"}
        refusal = self._executability_refusal(state, attempt.lineage, attempt.version, now_ms)
        if refusal is None and now_ms > attempt.authorized_at_ms + self._authorization_ttl_ms:
            refusal = "the authorization's validity window has lapsed"
        return {"executable": refusal is None, "refusal": refusal}

    def custody_consistency_report(self) -> dict:
        """Recovery consistency between committed versions and mandatory
        custody material, per the custody architecture: every committed
        version-recording must have its opening material inside the custody
        boundary, because a committed version without recoverable material
        is exactly the arrangement the persistence ordering exists to
        prevent. Returns the committed count, the missing digests and the
        custody durability class; a deployment verifying recovery treats
        any missing entry as a custody-consistency failure, detected rather
        than assumed away.

        The report is a diagnostic surface, not the enforcement: enforcement
        is the claim boundary refusing dispatch when mandatory material is
        unavailable or inconsistent. The durability class is part of the
        report because the consistency verdict means different things under
        each class: under durable custody a clean report evidences recovery
        capability across restart; under ephemeral custody it evidences
        presence within this process lifetime only, and presenting the
        latter as the former is exactly the overstatement the custody
        architecture forbids."""
        state = fold_lifecycle_events(self._store_events())
        missing = [
            version.hex()
            for version in sorted(state.versions)
            if self._custody.opening_for(version) is None
        ]
        inconsistent = [
            version.hex()
            for version in sorted(state.versions)
            if self._custody.opening_for(version) is not None and not self._custody.opening_consistent(version)
        ]
        return {
            "committed_versions": len(state.versions),
            "missing_custody": missing,
            "inconsistent_custody": inconsistent,
            "consistent": not missing and not inconsistent,
            "custody_durability": self._custody.durability,
        }

    def verify_version_content(self, version: bytes, content_bytes: bytes) -> bool:
        """In-boundary verification of version content against its commitment.
        The custody boundary recomputes; nothing outside it can, which is
        exactly the confidentiality property the contract requires."""
        if not isinstance(version, bytes) or len(version) != 32:
            raise LifecycleError("the version reference must be a 32-byte commitment digest")
        return self._custody.verify_content(version, content_bytes)
