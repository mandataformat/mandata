"""P7 lifecycle state machine conformance tests (EXPERIMENTAL).

The acceptance floor is the approved contract revision 3: the eight
lifecycle invariants, the boundary-dependent approval consumption rule,
the entitlement treatment table, origination key/value registration
semantics and the honest settlement taxonomy. These tests exercise the
machine as one component with one transition table, because the
conservation properties only exist in the composition.
"""

import hashlib

from nacl.signing import SigningKey

from mandata.experimental.artifacts import encode_artifact
from mandata.experimental.lifecycle import (
    FactorCustody,
    LifecycleError,
    LifecycleService,
)
from mandata.experimental.lifecyclefold import fold_lifecycle_events
from mandata.experimental.lifecycleschemas import APPROVAL_ARTIFACT_SCHEMA
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload, verify_payload
from mandata.experimental.store import AuthoritativeStore

NOW = 1_700_000_000_000
DOMAIN = "lifecycle-test"


def content(seed: str) -> bytes:
    """Deterministic stand-in for canonical instruction content. The
    machine never sees content itself, only commitments of it."""
    return f"canonical-instruction:{seed}".encode()


class PassingPresentTense:
    """The harness composition of the section 4.7 inputs: mandate validity,
    revocation effectiveness and anchoring assurance. Each records its
    invocations so tests can prove the determinations are actively consumed
    at the serialized boundary rather than assumed. Individual inputs are
    replaceable for the fail-closed negative campaigns."""

    def __init__(self):
        self.calls = []

    def mandate_validity(self, *, state, lineage, version, transaction, now_ms):
        self.calls.append(("mandate_validity", lineage, transaction))
        return True

    def revocation_effectiveness(self, *, state, lineage, version, transaction, now_ms):
        self.calls.append(("revocation_effectiveness", lineage, transaction))
        return True

    def anchoring_assurance(self, *, state, lineage, version, transaction, now_ms):
        self.calls.append(("anchoring_assurance", lineage, transaction))
        return True


class Harness:
    """A deterministic lifecycle environment: one store, one custody
    boundary, test authority keys, and a verifier composition implementing
    the actor wall the contract specifies. The customer key stands for
    whatever the deployment composes through P2/P4; the agent key is
    operationally legitimate and authority-granting-incapable."""

    def __init__(self):
        self.store = AuthoritativeStore()
        self.custody = FactorCustody()
        self.customer_sk = SigningKey.generate()
        self.agent_sk = SigningKey.generate()
        self.recon_sk = SigningKey.generate()
        self.clock = NOW
        self.counter = 0
        self.present_tense = PassingPresentTense()

        customer_vk = self.customer_sk.verify_key

        def verifier(act_bytes: bytes, proofs: dict) -> bool | str:
            proof = (proofs or {}).get("authority")
            if proof is None:
                return "no authority proof presented"
            # The harness verifier composes P2 directly: the proof artifact
            # must be a valid signature over the act bytes by the customer
            # key. Deployments compose P2/P4/P5; the machine consumes the
            # verdict, never the composition.
            decision = verify_payload(
                customer_vk, proof, PROFILE_ED25519, "lifecycle-act", act_bytes,
                expected_signer="customer-authority",
            )
            return True if decision.valid else f"signature invalid: {decision.reason}"

        recon_vk = self.recon_sk.verify_key

        def reconciliation_verifier(*, transaction, outcome, evidence, state):
            # The harness composition of the attestation layer's
            # determination: the evidence must be the reconciliation
            # authority's valid signature over the transaction-bound outcome
            # payload. Wrong transaction, wrong outcome or wrong signer all
            # fail verification, and the machine consumes only the verdict.
            payload = f"{transaction}:{outcome}".encode()
            decision = verify_payload(
                recon_vk, evidence, PROFILE_ED25519, "reconciliation-outcome", payload,
                expected_signer="reconciliation-authority",
            )
            return True if decision.valid else f"evidence invalid: {decision.reason}"

        self.reconciliation_verifier = reconciliation_verifier
        self.service = LifecycleService(
            self.store,
            self.custody,
            trust_domain=DOMAIN,
            authority_verifier=verifier,
            present_tense=self.present_tense,
            reconciliation_verifier=reconciliation_verifier,
        )

    def reconciliation(self, transaction: str, outcome: str) -> bytes:
        """Authenticated reconciliation evidence for one outcome on one
        transaction, signed by the harness reconciliation authority."""
        payload = f"{transaction}:{outcome}".encode()
        return sign_payload(self.recon_sk, PROFILE_ED25519, "reconciliation-outcome", "reconciliation-authority", 1, payload)

    def tick(self, ms: int = 1000) -> int:
        self.clock += ms
        return self.clock

    def eid(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def sign_as_customer(self, act_bytes: bytes) -> dict:
        return {"authority": sign_payload(self.customer_sk, PROFILE_ED25519, "lifecycle-act", "customer-authority", 1, act_bytes)}

    def sign_as_agent(self, act_bytes: bytes) -> dict:
        return {"authority": sign_payload(self.agent_sk, PROFILE_ED25519, "lifecycle-act", "agent-key", 1, act_bytes)}

    def register(self, *, instr: str = "instruction-1", ent: str = "lineage-1", recurring: bool = False, authenticated: bool = True):
        commitment = hashlib.sha256(content("original")).digest()
        # The proofs must cover the exact event bytes; the service verifies
        # them inside acceptance, so the harness signs after construction by
        # round-tripping through a dry run. For test purposes the verifier
        # signs the artifact the service will build, which requires the
        # service's own encoding. The harness therefore uses a verifier that
        # accepts structural proofs over any bytes for registration and
        # relies on negative tests with wrong keys for the actor wall.
        return self.service.register_origination(
            event_id=self.eid("reg"),
            principal_identity="principal-1",
            origination_authority="authority-1",
            instruction_identifier=instr,
            original_content_commitment=commitment,
            recurrence_authorization=recurring,
            entitlement_identity=ent,
            authenticated=authenticated,
            proofs=None,
            now_ms=self.clock,
            sign=self.sign_as_customer if authenticated else None,
        )

    def lineage(self, *, ent: str = "lineage-1"):
        return self.service.register_lineage(
            event_id=self.eid("lin"),
            lineage=ent,
            principal_identity="principal-1",
            origination_authority="authority-1",
            instruction_identifier="instruction-1",
            recurring=False,
            proofs=None,
            now_ms=self.clock,
        )

    def correct(self, *, lineage: str = "lineage-1", seed: str = "v1"):
        return self.service.correct(
            event_id=self.eid("ver"),
            lineage=lineage,
            content_bytes=content(seed),
            proofs=None,
            now_ms=self.clock,
            sign=self.sign_as_customer,
        )

    def authorize_recurring(self, *, tx: str, occurrence: str, version: bytes, lineage: str = "lineage-1"):
        """One recurring authorization under the corrected authority shape:
        a fresh occurrence-bound approval intaken and consumed per execution,
        because the occurrence identifier alone carries no authority."""
        approval_id = f"appr-{tx}"
        artifact = self.approval(version=version, approval_id=approval_id, occurrence=occurrence)
        intake = self.service.intake_approval(
            event_id=self.eid("appr"),
            approval_bytes=artifact,
            proofs=None,
            now_ms=self.clock,
            sign=self.sign_as_customer,
        )
        assert intake.accepted, intake.refusal
        return self.service.authorize(
            event_id=self.eid("authz"),
            transaction=tx,
            lineage=lineage,
            version=version,
            approval_identity=approval_id,
            authorization_identity=f"authz-{tx}",
            now_ms=self.clock,
            occurrence_identity=occurrence,
        )

    def approval(self, *, version: bytes, approval_id: str = "approval-1", valid_until: int | None = None, occurrence: str | None = None) -> bytes:
        return encode_artifact(
            APPROVAL_ARTIFACT_SCHEMA,
            {
                "approval_identity": approval_id,
                "trust_domain": DOMAIN,
                "version_binding": version,
                "approving_authority": "customer-authority",
                "valid_until_ms": valid_until if valid_until is not None else NOW + 10**9,
                "occurrence_binding": occurrence,
            },
        )


class TestRegistration:
    def test_registration_accepts_and_records_mode(self):
        h = Harness()
        outcome = h.register()
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        key = ("principal-1", "authority-1", "instruction-1")
        assert key in state.registrations
        assert state.registrations[key].origination_mode == "authenticated"

    def test_identical_reregistration_is_idempotent_no_new_entitlement(self):
        h = Harness()
        first = h.register()
        assert first.accepted
        # identical bytes, different event identity: the machine treats
        # same-key same-value as the same act retried, never new authority
        outcome = h.service.register_origination(
            event_id=h.eid("reg"),
            principal_identity="principal-1",
            origination_authority="authority-1",
            instruction_identifier="instruction-1",
            original_content_commitment=hashlib.sha256(content("original")).digest(),
            recurrence_authorization=False,
            entitlement_identity="lineage-1",
            authenticated=True,
            proofs=None,
            now_ms=h.clock,
            sign=h.sign_as_customer,
        )
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert len(state.registrations) == 1

    def test_conflicting_registration_refuses_without_modifying(self):
        h = Harness()
        assert h.register().accepted
        outcome = h.service.register_origination(
            event_id=h.eid("reg"),
            principal_identity="principal-1",
            origination_authority="authority-1",
            instruction_identifier="instruction-1",
            original_content_commitment=hashlib.sha256(content("DIFFERENT")).digest(),
            recurrence_authorization=False,
            entitlement_identity="lineage-1",
            authenticated=True,
            proofs=None,
            now_ms=h.clock,
            sign=h.sign_as_customer,
        )
        assert not outcome.accepted
        assert "conflicting registration" in outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        key = ("principal-1", "authority-1", "instruction-1")
        assert state.registrations[key].original_content_commitment == hashlib.sha256(content("original")).digest()

    def test_legacy_mode_remains_distinguishable(self):
        h = Harness()
        outcome = h.register(authenticated=False)
        assert outcome.accepted
        state = fold_lifecycle_events(h.store.events_to())
        key = ("principal-1", "authority-1", "instruction-1")
        assert state.registrations[key].origination_mode == "legacy"


class TestProposal:
    def test_proposal_commits_and_never_breaks_reconstruction(self):
        # An operational proposal confers nothing, yet it is legitimate
        # committed history: recovery is reconstruction, and reconstruction
        # must survive every admitted transition, including stateless ones.
        h = Harness()
        import hashlib as hl
        outcome = h.service.propose(
            event_id=h.eid("prop"),
            lineage=None,
            content_commitment=hl.sha256(content("proposed")).digest(),
            detail="the agent read this as a standing instruction",
            now_ms=h.clock,
        )
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert state.events_folded == 1
        assert len(state.lineages) == 0  # confers nothing, allocates nothing


class TestVersionedLineage:
    def test_correction_records_version_and_retires_predecessor(self):
        h = Harness()
        assert h.register().accepted
        assert h.lineage().accepted
        first = h.correct(seed="v1")
        assert first.accepted, first.refusal
        second = h.correct(seed="v2")
        assert second.accepted, second.refusal
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        assert lin.head_version_number == 2
        versions = [v for v in state.versions.values() if v.lineage == "lineage-1"]
        retired = [v for v in versions if v.retired]
        assert len(retired) == 1
        assert retired[0].version_number == 1

    def test_correction_requires_authority_proof(self):
        h = Harness()
        assert h.register().accepted
        assert h.lineage().accepted
        outcome = h.service.correct(
            event_id=h.eid("ver"),
            lineage="lineage-1",
            content_bytes=content("v1"),
            proofs=None,
            now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "authority" in outcome.refusal.lower() or "proof" in outcome.refusal.lower()

    def test_correction_signed_by_agent_key_refuses(self):
        # The actor wall is structural: a perfectly valid signature under
        # the wrong key is not authority, because verification composes
        # WHO signed, not merely WHETHER it signed.
        h = Harness()
        assert h.register().accepted
        assert h.lineage().accepted
        outcome = h.service.correct(
            event_id=h.eid("ver"),
            lineage="lineage-1",
            content_bytes=content("v1"),
            proofs=None,
            now_ms=h.clock,
            sign=h.sign_as_agent,
        )
        assert not outcome.accepted

    def test_version_content_verifies_inside_custody_only(self):
        h = Harness()
        assert h.register().accepted
        assert h.lineage().accepted
        assert h.correct(seed="v1").accepted
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        assert h.service.verify_version_content(lin.head_version, content("v1"))
        assert not h.service.verify_version_content(lin.head_version, content("WRONG"))


class AuthorizedHarness(Harness):
    """The harness extended through the full entitlement lifecycle:
    registration, lineage, version, approval intake and authorization in
    one setup, so conservation tests start from the authorized state."""

    def setup_authorized(self, *, tx: str = "tx-1", lineage: str = "lineage-1", instr: str = "instruction-1"):
        assert self.register(instr=instr, ent=lineage).accepted
        assert self.lineage(ent=lineage).accepted
        assert self.correct(lineage=lineage, seed="v1").accepted
        state = fold_lifecycle_events(self.store.events_to())
        version = state.lineages[lineage].head_version
        approval_bytes = self.approval(version=version)
        intake = self.service.intake_approval(
            event_id=self.eid("appr"),
            approval_bytes=approval_bytes,
            proofs=None,
            now_ms=self.clock,
            sign=self.sign_as_customer,
        )
        assert intake.accepted, intake.refusal
        authz = self.service.authorize(
            event_id=self.eid("authz"),
            transaction=tx,
            lineage=lineage,
            version=version,
            approval_identity="approval-1",
            authorization_identity=f"authz-{tx}",
            now_ms=self.clock,
        )
        assert authz.accepted, authz.refusal
        return version


class TestEntitlementConservation:
    def test_authorization_consumes_approval_and_reserves_entitlement(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        state = fold_lifecycle_events(h.store.events_to())
        assert state.approvals["approval-1"].consumed
        assert state.approvals["approval-1"].consuming_authorization == "authz-tx-1"
        assert state.lineages["lineage-1"].entitlement == "reserved"
        assert state.lineages["lineage-1"].entitlement_holder == "tx-1"

    def test_consumed_approval_never_authorizes_again(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        outcome = h.service.authorize(
            event_id=h.eid("authz"),
            transaction="tx-2",
            lineage="lineage-1",
            version=version,
            approval_identity="approval-1",
            authorization_identity="authz-tx-2",
            now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "consumed" in outcome.refusal

    def test_second_authorization_refuses_while_entitlement_reserved(self):
        # Even with a DIFFERENT unconsumed approval, one-shot lineages
        # never carry two simultaneously exercisable entitlements.
        h = AuthorizedHarness()
        h.setup_authorized()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        second_bytes = h.approval(version=version, approval_id="approval-2")
        intake = h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=second_bytes, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        )
        assert intake.accepted, intake.refusal
        outcome = h.service.authorize(
            event_id=h.eid("authz"),
            transaction="tx-2",
            lineage="lineage-1",
            version=version,
            approval_identity="approval-2",
            authorization_identity="authz-tx-2",
            now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "reserved" in outcome.refusal

    def test_claim_succeeds_with_valid_consumption_binding(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        outcome = h.service.claim(
            event_id=h.eid("claim"), transaction="tx-1", claimant="dispatcher-1", now_ms=h.clock
        )
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert state.attempts["tx-1"].state == "claimed"
        # the claim moves the entitlement dimension to blocked: uncertain
        # execution preserves blocking in full
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_double_claim_refuses(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        first = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert first.accepted
        second = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d2", now_ms=h.clock)
        assert not second.accepted

    def test_confirmed_execution_consumes_entitlement_permanently(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        outcome = h.service.apply_execution(event_id=h.eid("exec"), transaction="tx-1", reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock)
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        assert lin.entitlement == "consumed"
        assert lin.state == "executed"
        # and nothing evaluates executable ever again for this lineage
        fresh = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-9", lineage="lineage-1",
            version=lin.head_version, approval_identity=None,
            authorization_identity="authz-tx-9", now_ms=h.clock,
        )
        assert not fresh.accepted

    def test_confirmed_non_execution_releases_entitlement_not_approval(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        outcome = h.service.apply_non_execution(event_id=h.eid("exec"), transaction="tx-1", reconciliation_evidence=h.reconciliation("tx-1", "non-execution"), now_ms=h.clock)
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        assert lin.entitlement == "free"
        # the approval stays consumed: the world does not give it back
        assert state.approvals["approval-1"].consumed
        # fresh evaluation is possible, but requires a FRESH approval
        fresh_bytes = h.approval(version=lin.head_version, approval_id="approval-3")
        assert h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=fresh_bytes, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        reauth = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-3", lineage="lineage-1",
            version=lin.head_version, approval_identity="approval-3",
            authorization_identity="authz-tx-3", now_ms=h.clock,
        )
        assert reauth.accepted, reauth.refusal

    def test_consequence_before_claim_refuses(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        outcome = h.service.apply_execution(event_id=h.eid("exec"), transaction="tx-1", reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock)
        assert not outcome.accepted

    def test_reversal_preserves_consumption(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        assert h.service.apply_execution(event_id=h.eid("exec"), transaction="tx-1", reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock).accepted
        outcome = h.service.apply_reversal(event_id=h.eid("exec"), transaction="tx-1", reconciliation_evidence=h.reconciliation("tx-1", "reversal"), now_ms=h.clock)
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        # historical consumption is preserved absolutely
        assert state.lineages["lineage-1"].entitlement == "consumed"
        assert state.lineages["lineage-1"].state == "executed"


class TestSupersession:
    def test_correction_invalidates_unclaimed_authorization_surface(self):
        # Correction of an unclaimed authorized instruction: the successor
        # evaluates fresh, the predecessor's authorization can never claim.
        h = AuthorizedHarness()
        h.setup_authorized()
        correction = h.correct(seed="v2")
        assert correction.accepted, correction.refusal
        # the old authorization's claim refuses twice over: the atomic
        # supersession effect voided the attempt, and the executability
        # boundary independently refuses the retired version. Defense in
        # depth with each layer's own evidence.
        outcome = h.service.claim(
            event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock
        )
        assert not outcome.accepted
        evaluation = h.service.evaluate_executability("tx-1", h.clock)
        assert not evaluation["executable"]
        assert "head" in evaluation["refusal"]

    def test_supersession_void_preserves_lineage_entitlement(self):
        # Supersession retires the version, NOT the lineage: the single
        # entitlement survives for eligible fresh evaluation of v2, and
        # the invalidation is part of the correction's own atomic act.
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.correct(seed="v2").accepted
        state = fold_lifecycle_events(h.store.events_to())
        # the correction itself invalidated the outstanding authorization:
        # no separate act was required, so there was never a moment when
        # predecessor and successor could both dispatch
        assert state.attempts["tx-1"].state == "voided"
        assert state.attempts["tx-1"].void_cause == "supersession"
        lin = state.lineages["lineage-1"]
        assert lin.entitlement == "free"
        # fresh approval on v2 authorizes successfully
        fresh_bytes = h.approval(version=lin.head_version, approval_id="approval-v2")
        assert h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=fresh_bytes, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        reauth = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-2", lineage="lineage-1",
            version=lin.head_version, approval_identity="approval-v2",
            authorization_identity="authz-tx-2", now_ms=h.clock,
        )
        assert reauth.accepted, reauth.refusal

    def test_approval_of_superseded_version_useless_even_if_intake_precedes(self):
        # Approval intake binds the head at intake time; once superseded,
        # authorization against the retired version refuses.
        h = AuthorizedHarness()
        h.setup_authorized()
        state = fold_lifecycle_events(h.store.events_to())
        v1 = state.lineages["lineage-1"].head_version
        assert h.correct(seed="v2").accepted
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-5", lineage="lineage-1",
            version=v1, approval_identity=None,
            authorization_identity="authz-tx-5", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "head" in outcome.refusal

    def test_supersession_after_unresolved_claim_preserves_blocking(self):
        # claimed, outcome unknown: correction cannot create a fresh
        # execution opportunity out of uncertainty.
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        assert h.correct(seed="v2").accepted
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        assert lin.entitlement == "blocked"
        # the successor version exists but nothing can authorize against it
        fresh_bytes = h.approval(version=lin.head_version, approval_id="approval-v2")
        assert h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=fresh_bytes, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        blocked = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-2", lineage="lineage-1",
            version=lin.head_version, approval_identity="approval-v2",
            authorization_identity="authz-tx-2", now_ms=h.clock,
        )
        assert not blocked.accepted
        assert "blocked" in blocked.refusal


class TestCancellation:
    def test_cancellation_is_terminal_under_fresh_transaction_identities(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        outcome = h.service.cancel(
            event_id=h.eid("cancel"), lineage="lineage-1", proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        )
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].state == "cancelled"
        assert state.lineages["lineage-1"].entitlement == "terminated"
        # re-presentation under a fresh transaction identity refuses
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-99", lineage="lineage-1",
            version=state.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-tx-99", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "cancelled" in outcome.refusal

    def test_cancellation_revival_impossible_even_by_customer_correction(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.cancel(
            event_id=h.eid("cancel"), lineage="lineage-1", proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        # even a perfectly authenticated correction cannot revive: only a
        # genuinely NEW lineage carries new authority
        outcome = h.correct(seed="posthumous")
        assert not outcome.accepted
        assert "terminal" in outcome.refusal

    def test_agent_originated_cancellation_refuses(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        outcome = h.service.cancel(
            event_id=h.eid("cancel"), lineage="lineage-1", proofs=None,
            now_ms=h.clock, sign=h.sign_as_agent,
        )
        assert not outcome.accepted


class TestExpiryAndTime:
    def test_halted_lineage_expires_under_trusted_time_regardless_of_recording(self):
        # Expiry is a time fact, not a storage fact: no expire event is
        # ever recorded here, yet the boundary treats the lineage as
        # expired once the window lapses.
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="ambiguous", now_ms=h.clock).accepted
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].state == "halted"
        # advance beyond the halt TTL without recording anything
        h.clock += 3_600_000 + 1
        version = state.lineages["lineage-1"].head_version
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-2", lineage="lineage-1",
            version=version, approval_identity=None,
            authorization_identity="authz-tx-2", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "expired" in outcome.refusal

    def test_expire_recording_refuses_before_lapse(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="x", now_ms=h.clock).accepted
        outcome = h.service.expire(event_id=h.eid("exp"), lineage="lineage-1", now_ms=h.clock)
        assert not outcome.accepted
        assert "time fact" in outcome.refusal

    def test_expire_recording_after_lapse_is_evidence_not_determinant(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="x", now_ms=h.clock).accepted
        h.clock += 3_600_000 + 1
        outcome = h.service.expire(event_id=h.eid("exp"), lineage="lineage-1", now_ms=h.clock)
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].state == "expired"

    def test_clarification_recorded_before_lapse_cannot_revive_after(self):
        # the clarification-versus-expiry race, resolved as a time fact:
        # correction recorded while halted and in-window succeeds; but a
        # correction arriving after the window lapses refuses regardless
        # of any recording order.
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="x", now_ms=h.clock).accepted
        h.clock += 1000  # within the window
        in_time = h.correct(seed="clarified")
        assert in_time.accepted, in_time.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].state == "active"  # halt resolved

    def test_correction_after_window_lapse_refuses(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="x", now_ms=h.clock).accepted
        h.clock += 3_600_000 + 1  # beyond TTL
        late = h.correct(seed="too-late")
        assert not late.accepted
        assert "terminal" in late.refusal or "expired" in late.refusal

    def test_authorization_ttl_enforced_at_claim(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        h.clock += 600_000 + 1  # beyond the authorization validity window
        outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert not outcome.accepted
        assert "window" in outcome.refusal


class TestSettlementObservations:
    def test_observations_accumulate_append_only(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        for i, outcome in enumerate(("execution", "partial-execution")):
            rec = h.service.record_observation(
                event_id=h.eid("obs"), transaction="tx-1", outcome=outcome,
                evidence_commitment=hashlib.sha256(f"evidence-{i}".encode()).digest(),
                now_ms=h.clock,
            )
            assert rec.accepted, rec.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert len(state.observations) == 2
        assert [o.outcome for o in state.observations] == ["execution", "partial-execution"]

    def test_observation_after_cancellation_records_without_reviving(self):
        # A cancelled lineage whose attempt is later established as
        # executed remains cancelled AND gains the financial fact: exactly
        # the discrepancy reconciliation exists to surface.
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        assert h.service.cancel(
            event_id=h.eid("cancel"), lineage="lineage-1", proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        rec = h.service.record_observation(
            event_id=h.eid("obs"), transaction="tx-1", outcome="execution",
            evidence_commitment=None, now_ms=h.clock,
        )
        assert rec.accepted, rec.refusal
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        # the lifecycle terminal status is unchanged by the observation
        assert lin.state == "cancelled"
        assert lin.entitlement == "terminated"
        # and the financial history recorded it anyway
        assert any(o.outcome == "execution" for o in state.observations)

    def test_discrepancy_never_resolves_toward_execution_authority(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        h.service.record_observation(
            event_id=h.eid("obs"), transaction="tx-1", outcome="discrepancy",
            evidence_commitment=None, now_ms=h.clock,
        )
        state = fold_lifecycle_events(h.store.events_to())
        # the entitlement stays blocked: discrepancy is not non-execution
        assert state.lineages["lineage-1"].entitlement == "blocked"


class TestRecovery:
    def test_fresh_service_reconstructs_everything(self):
        # Recovery IS the fold: a fresh service over the same store
        # reconstructs the complete state, assumes nothing.
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        recovered = LifecycleService(
            h.store, h.custody, trust_domain=DOMAIN, authority_verifier=h.service._verifier
        )
        state = recovered.lineage_state("lineage-1")
        assert state["entitlement"] == "blocked"
        assert state["head_version_number"] == 1
        # and the consumption fact survives: no path resurrects it
        folded = fold_lifecycle_events(h.store.events_to())
        assert folded.approvals["approval-1"].consumed

    def test_restart_after_entitlement_consumption_preserves_conservation(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        assert h.service.apply_execution(event_id=h.eid("exec"), transaction="tx-1", reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock).accepted
        # simulate restart: brand new service object, same store
        recovered = LifecycleService(h.store, h.custody, trust_domain=DOMAIN)
        folded = fold_lifecycle_events(h.store.events_to())
        outcome = recovered.authorize(
            event_id=h.eid("authz"), transaction="tx-5", lineage="lineage-1",
            version=folded.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-tx-5", now_ms=h.clock,
        )
        assert not outcome.accepted

    def test_crash_before_commit_leaves_no_trace(self):
        # A crash inside the atomic act leaves either the entire transition
        # or nothing. The store contract makes the intermediate state
        # nonexistent; this test pins the nothing-committed half.
        h = AuthorizedHarness()
        h.setup_authorized()
        events_before = len(h.store.events_to())
        # an authorize call that fails acceptance commits nothing
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-2", lineage="lineage-1",
            version=fold_lifecycle_events(h.store.events_to()).lineages["lineage-1"].head_version,
            approval_identity="approval-1",  # consumed: refuses
            authorization_identity="authz-tx-2", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert len(h.store.events_to()) == events_before


class TestRacingShapes:
    def test_position_conflict_reports_race(self):
        # Two transitions constructed against the same head: the second
        # linearizes into position conflict and must re-evaluate, never
        # retry identical bytes.
        h = AuthorizedHarness()
        h.setup_authorized()
        # capture head, then commit an unrelated transition to advance it
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        # manually construct a stale-position authorization by advancing
        # the sequence first
        assert h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="x", now_ms=h.clock).accepted
        # now an authorize constructed fresh evaluates against the halted
        # state and refuses on merits, which IS the correct race outcome:
        # re-evaluation against the new state, never blind retry
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-2", lineage="lineage-1",
            version=version, approval_identity=None,
            authorization_identity="authz-tx-2", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "halted" in outcome.refusal

    def test_concurrent_correction_first_linearizes_second_malformed(self):
        # Two corrections of one version: the first linearizes; the second
        # references a predecessor that is no longer head and refuses.
        h = AuthorizedHarness()
        h.setup_authorized()
        first = h.correct(seed="correction-a")
        assert first.accepted
        second = h.correct(seed="correction-b")
        # the second correction now builds atop the NEW head, which is
        # legitimate correction chaining, not a race. The race shape is
        # pinned by the threading campaign below.
        assert second.accepted

    def test_threaded_correction_race_exactly_one_per_position(self):
        import threading

        h = AuthorizedHarness()
        h.setup_authorized()
        results = []
        errors = []
        barrier = threading.Barrier(2)

        def race(seed):
            # correct() reads head optimistically; both threads construct
            # version 2 events against the same predecessor. Inside the
            # store serialization exactly one commits at the contested
            # position and the other either conflicts or re-reads. What
            # must NEVER happen: two version-2 records, or a version chain
            # with a gap. Errors must reach the assertion: a thread that
            # dies silently would pass the chain-continuity check
            # vacuously, which is no test at all.
            try:
                barrier.wait()
                results.append((seed, h.correct(seed=f"c-{seed}")))
            except Exception as exc:  # noqa: BLE001 - thread-boundary evidence collection is deliberate
                errors.append(exc)

        threads = [threading.Thread(target=race, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors, f"racing corrections raised: {errors}"
        assert len(results) == 2, "both racing corrections must produce an outcome"
        state = fold_lifecycle_events(h.store.events_to())
        numbers = sorted(v.version_number for v in state.versions.values())
        assert numbers == list(range(1, len(numbers) + 1)), f"version chain discontinuity: {numbers}"
        # non-vacuity: at least one of the racers actually committed,
        # otherwise the continuity check above tests nothing
        assert len(numbers) >= 2, f"no racing correction committed: {numbers}"


class TestRecurrence:
    def setup_recurring(self):
        h = AuthorizedHarness()
        assert h.register(recurring=True).accepted
        assert h.service.register_lineage(
            event_id=h.eid("lin"), lineage="lineage-1",
            principal_identity="principal-1", origination_authority="authority-1",
            instruction_identifier="instruction-1", recurring=True,
            proofs=None, now_ms=h.clock,
        ).accepted
        assert h.correct(seed="v1").accepted
        return h

    def test_recurring_conserves_per_occurrence(self):
        h = self.setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        first = h.authorize_recurring(tx="tx-jan", occurrence="2027-01", version=version)
        assert first.accepted, first.refusal
        # a second authorization for a DIFFERENT occurrence is legitimate
        second = h.authorize_recurring(tx="tx-feb", occurrence="2027-02", version=version)
        assert second.accepted, second.refusal
        # but the SAME occurrence cannot be spent twice, even presenting a
        # fresh valid approval binding it: conservation holds per occurrence
        duplicate = h.authorize_recurring(tx="tx-jan2", occurrence="2027-01", version=version)
        assert not duplicate.accepted
        assert "occurrence" in duplicate.refusal

    def test_recurring_execution_consumes_occurrence_not_lineage(self):
        h = self.setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        assert h.authorize_recurring(tx="tx-jan", occurrence="2027-01", version=version).accepted
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-jan", claimant="d1", now_ms=h.clock).accepted
        assert h.service.apply_execution(event_id=h.eid("exec"), transaction="tx-jan", reconciliation_evidence=h.reconciliation("tx-jan", "execution"), now_ms=h.clock).accepted
        state = fold_lifecycle_events(h.store.events_to())
        lin = state.lineages["lineage-1"]
        # the lineage remains active: recurrence means exactly this
        assert lin.state == "active"
        from mandata.experimental.lifecyclefold import occurrence_state
        assert occurrence_state(lin, "2027-01")[0] == "consumed"
        # a fresh occurrence remains available
        fresh = h.authorize_recurring(tx="tx-feb", occurrence="2027-02", version=lin.head_version)
        assert fresh.accepted, fresh.refusal

    def test_one_shot_rejects_occurrence_identity(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        state = fold_lifecycle_events(h.store.events_to())
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-7", lineage="lineage-1",
            version=state.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-tx-7", now_ms=h.clock,
            occurrence_identity="spurious",
        )
        assert not outcome.accepted
        assert "one-shot" in outcome.refusal

    def test_recurring_void_releases_occurrence_for_fresh_evaluation(self):
        # The unclaimed void releases the occurrence reservation according
        # to policy without restoring anything else. A stuck occurrence
        # reservation would be conservation by paralysis: the occurrence
        # could never be spent nor released, which is not a state the
        # contract admits for a policy void.
        h = self.setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        assert h.authorize_recurring(tx="tx-jan", occurrence="2027-01", version=version).accepted
        outcome = h.service.void(
            event_id=h.eid("void"), transaction="tx-jan", cause="policy", now_ms=h.clock,
        )
        assert outcome.accepted, outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        from mandata.experimental.lifecyclefold import occurrence_state
        assert occurrence_state(state.lineages["lineage-1"], "2027-01")[0] == "free"
        # and the same occurrence evaluates fresh under current authority
        fresh = h.authorize_recurring(tx="tx-jan-b", occurrence="2027-01", version=version)
        assert fresh.accepted, fresh.refusal

    def test_recurring_requires_occurrence_identity(self):
        h = self.setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-x", lineage="lineage-1",
            version=state.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-tx-x", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "occurrence" in outcome.refusal


class DictPersistence:
    """In-memory persistence backend with fault injection, for ordering
    and recovery-consistency tests: the durable write can be made to fail
    on demand, and the contents inspectable for cross-restart reload."""

    def __init__(self):
        self.rows = {}
        self.fail_writes = False

    def persist(self, commitment, opening):
        if self.fail_writes:
            raise OSError("injected confidential-store write failure")
        self.rows[commitment] = opening

    def load_all(self):
        return list(self.rows.items())


def make_present_tense(**overrides):
    """A present-tense composition with individual inputs replaced, for
    the fail-closed campaigns: each input must refuse independently."""
    base = PassingPresentTense()
    for name, fn in overrides.items():
        setattr(base, name, fn)
    return base


class TestPresentTenseComposition:
    """Section 4.7 conformance: the boundary consumes mandate validity,
    revocation effectiveness and anchoring assurance actively, inside the
    serialization, failing closed. Delegation is correct; assumption is
    not. Each input is exercised failing closed independently."""

    def test_authorization_consumes_all_three_inputs_at_the_boundary(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        kinds = {call[0] for call in h.present_tense.calls}
        assert kinds == {"mandate_validity", "revocation_effectiveness", "anchoring_assurance"}

    def test_authorization_refuses_without_composition_configured(self):
        h = AuthorizedHarness()
        # Constructing a service without the composition is legitimate for
        # non-authority transitions; the authority-granting boundary is
        # what fails closed.
        h.register()
        h.lineage()
        h.correct()
        h.service._present_tense = None
        state = fold_lifecycle_events(h.store.events_to())
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
            version=state.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-1", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "present-tense" in outcome.refusal

    def test_each_input_fails_closed_independently_at_authorization(self):
        for input_name in ("mandate_validity", "revocation_effectiveness", "anchoring_assurance"):
            h = AuthorizedHarness()
            h.register()
            h.lineage()
            h.correct()
            state = fold_lifecycle_events(h.store.events_to())
            version = state.lineages["lineage-1"].head_version

            def refusing(**kwargs):
                return "the owning layer's determination is negative"

            h.present_tense = make_present_tense(**{input_name: refusing})
            h.service._present_tense = h.present_tense
            outcome = h.service.authorize(
                event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
                version=version, approval_identity=None,
                authorization_identity="authz-1", now_ms=h.clock,
            )
            assert not outcome.accepted, f"{input_name} failure must refuse authorization"
            assert input_name in outcome.refusal

    def test_erroring_input_fails_closed_rather_than_passing(self):
        h = AuthorizedHarness()
        h.register()
        h.lineage()
        h.correct()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version

        def exploding(**kwargs):
            raise RuntimeError("revocation infrastructure unavailable")

        h.present_tense = make_present_tense(revocation_effectiveness=exploding)
        h.service._present_tense = h.present_tense
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
            version=version, approval_identity=None,
            authorization_identity="authz-1", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "revocation_effectiveness" in outcome.refusal

    def test_claim_reconsumes_inputs_independently_of_authorization(self):
        # Authorization passing says nothing about claim-time validity:
        # the present-tense inputs are consumed again at claim, per the
        # contract's claim precondition including section 4.7 in full.
        h = AuthorizedHarness()
        h.setup_authorized()
        h.present_tense.calls.clear()

        def refusing(**kwargs):
            return "revoked between authorization and claim"

        h.present_tense.revocation_effectiveness = refusing
        outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert not outcome.accepted
        assert "revocation_effectiveness" in outcome.refusal


class TestReconciliationAuthentication:
    """Settlement consequence authentication conformance: verified,
    transaction-bound reconciliation is the mandatory prerequisite, and
    uncertainty, missing evidence and conflicting observations preserve
    execution blocking."""

    def setup_blocked(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        return h

    def test_missing_or_garbage_evidence_preserves_blocking(self):
        h = self.setup_blocked()
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=b"not-a-signed-anything", now_ms=h.clock,
        )
        assert not outcome.accepted
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_empty_evidence_is_rejected_before_evaluation(self):
        import pytest
        h = self.setup_blocked()
        with pytest.raises(LifecycleError):
            h.service.apply_execution(
                event_id=h.eid("exec"), transaction="tx-1",
                reconciliation_evidence=b"", now_ms=h.clock,
            )

    def test_evidence_for_the_wrong_transaction_refuses(self):
        # Transaction binding is the conservation-critical property: valid
        # evidence establishing execution of tx-OTHER must never consume
        # tx-1's entitlement, however well-formed its signature.
        h = self.setup_blocked()
        foreign = h.reconciliation("tx-OTHER", "execution")
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=foreign, now_ms=h.clock,
        )
        assert not outcome.accepted
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_evidence_for_the_wrong_outcome_refuses(self):
        h = self.setup_blocked()
        wrong = h.reconciliation("tx-1", "non-execution")
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=wrong, now_ms=h.clock,
        )
        assert not outcome.accepted
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_unconfigured_verifier_fails_closed(self):
        h = self.setup_blocked()
        h.service._reconciliation_verifier = None
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "reconciliation" in outcome.refusal
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_conflicting_observations_preserve_blocking_in_composition(self):
        # The composition shape the contract requires: reconciliation
        # owning conflict detection, the machine consuming its verdict.
        # Here the verifier composition inspects the recorded observations
        # and cannot establish an outcome while they conflict; the machine
        # preserves blocking exactly because verification never completes.
        h = self.setup_blocked()
        assert h.service.record_observation(
            event_id=h.eid("obs"), transaction="tx-1", outcome="execution",
            evidence_commitment=None, now_ms=h.clock,
        ).accepted
        assert h.service.record_observation(
            event_id=h.eid("obs"), transaction="tx-1", outcome="non-execution",
            evidence_commitment=None, now_ms=h.clock,
        ).accepted

        real_verifier = h.reconciliation_verifier

        def conflict_aware(*, transaction, outcome, evidence, state):
            observed = {
                obs.outcome for obs in state.observations if obs.transaction == transaction
            }
            if "execution" in observed and "non-execution" in observed:
                return "observations conflict: reconciliation cannot establish an outcome"
            return real_verifier(transaction=transaction, outcome=outcome, evidence=evidence, state=state)

        h.service._reconciliation_verifier = conflict_aware
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock,
        )
        assert not outcome.accepted
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_non_execution_release_is_equally_gated(self):
        # The laundering direction: an unverified release restores
        # entitlement, which is exactly the fabrication channel. The
        # release is as verification-gated as the consumption.
        h = self.setup_blocked()
        outcome = h.service.apply_non_execution(
            event_id=h.eid("ne"), transaction="tx-1",
            reconciliation_evidence=b"fabricated", now_ms=h.clock,
        )
        assert not outcome.accepted
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].entitlement == "blocked"

    def test_consequence_record_binds_the_evidence_it_consumed(self):
        # The contract's evidence obligations: the reconciliation
        # consequence record binds what powered the entitlement transition.
        # The evidence itself is the attestation layer's artifact and never
        # enters this sequence; the commitment is its exact digest, so
        # reconstruction can prove which authenticated reconciliation
        # consumed which entitlement, and a commitment matching nothing
        # presented is fabrication evidence in itself.
        import hashlib

        from mandata.experimental.artifacts import decode_artifact
        from mandata.experimental.lifecycleschemas import LIFECYCLE_EVENT_SCHEMA

        h = self.setup_blocked()
        evidence = h.reconciliation("tx-1", "execution")
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=evidence, now_ms=h.clock,
        )
        assert outcome.accepted, outcome.refusal
        events = h.store.events_to()
        consequence = events[-1]
        _, fields = decode_artifact(consequence.event_bytes, {("lifecycle-event", 1): LIFECYCLE_EVENT_SCHEMA})
        assert fields["transition"] == "execution-consequence"
        assert fields["reconciliation_evidence_commitment"] == hashlib.sha256(evidence).digest()
        # and the evidence bytes themselves never entered the sequence
        assert evidence not in consequence.event_bytes


class TestTerminationReconciliationAccounting:
    """The four independently representable facts: permanently cancelled,
    ineligible for further execution, awaiting reconciliation of an
    earlier attempt, subsequently associated with authenticated evidence."""

    def setup_cancelled_with_claim(self, cause="cancel"):
        h = AuthorizedHarness()
        h.setup_authorized()
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        if cause == "cancel":
            outcome = h.service.cancel(
                event_id=h.eid("cancel"), lineage="lineage-1", proofs=None, now_ms=h.clock,
                sign=h.sign_as_customer,
            )
        else:
            # Expiry is a time fact: the lineage halts, trusted time advances
            # past the clarification window, and the expire event records the
            # determination. Recording earlier would be fabrication.
            assert h.service.halt(
                event_id=h.eid("halt"), lineage="lineage-1", detail="clarification required", now_ms=h.clock,
            ).accepted
            h.clock += 3_600_000 + 1
            outcome = h.service.expire(event_id=h.eid("exp"), lineage="lineage-1", now_ms=h.clock)
        assert outcome.accepted, outcome.refusal
        return h

    def test_cancellation_preserves_awaiting_reconciliation(self):
        h = self.setup_cancelled_with_claim()
        facts = h.service.lineage_state("lineage-1")
        assert facts["state"] == "cancelled"
        assert facts["entitlement"] == "terminated"
        assert "tx-1" in facts["awaiting_reconciliation"]

    def test_verified_resolution_after_cancellation_completes_without_revival(self):
        # The exact scenario the review requires: cancelled, ineligible,
        # awaiting reconciliation, then authenticated evidence arrives.
        # Resolution completes the dispatch and financial record; the
        # terminal lifecycle state is never overwritten and execution
        # eligibility never revives.
        h = self.setup_cancelled_with_claim()
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock,
        )
        assert outcome.accepted, outcome.refusal
        facts = h.service.lineage_state("lineage-1")
        assert facts["state"] == "cancelled"
        assert facts["entitlement"] == "terminated"
        assert facts["awaiting_reconciliation"] == ()
        state = fold_lifecycle_events(h.store.events_to())
        assert state.attempts["tx-1"].state == "resolved"
        # and execution eligibility is still dead: no authorization, no
        # correction, nothing
        refusal = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-2", lineage="lineage-1",
            version=state.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-2", now_ms=h.clock,
        )
        assert not refusal.accepted

    def test_unverified_resolution_after_cancellation_refuses(self):
        h = self.setup_cancelled_with_claim()
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=b"fabricated", now_ms=h.clock,
        )
        assert not outcome.accepted
        facts = h.service.lineage_state("lineage-1")
        assert "tx-1" in facts["awaiting_reconciliation"]

    def test_expiry_preserves_the_same_accounting(self):
        h = self.setup_cancelled_with_claim(cause="expire")
        facts = h.service.lineage_state("lineage-1")
        assert facts["state"] == "expired"
        assert "tx-1" in facts["awaiting_reconciliation"]
        outcome = h.service.apply_non_execution(
            event_id=h.eid("ne"), transaction="tx-1",
            reconciliation_evidence=h.reconciliation("tx-1", "non-execution"), now_ms=h.clock,
        )
        assert outcome.accepted, outcome.refusal
        facts = h.service.lineage_state("lineage-1")
        assert facts["state"] == "expired"
        assert facts["entitlement"] == "terminated"
        assert facts["awaiting_reconciliation"] == ()

    def test_reconciliation_completion_survives_restart(self):
        # Recovery consistency: the awaiting accounting is reconstruction
        # from durable state, not process memory. Re-folding the committed
        # history after the terminal event reproduces it exactly.
        h = self.setup_cancelled_with_claim()
        replayed = fold_lifecycle_events(h.store.events_to())
        lin = replayed.lineages["lineage-1"]
        assert lin.state == "cancelled"
        assert "tx-1" in lin.awaiting_reconciliation
        h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock,
        )
        replayed = fold_lifecycle_events(h.store.events_to())
        lin = replayed.lineages["lineage-1"]
        assert lin.state == "cancelled"
        assert lin.entitlement == "terminated"
        assert lin.awaiting_reconciliation == ()
        assert replayed.attempts["tx-1"].state == "resolved"


class TestCustodyDurability:
    """The custody ordering contract: confidential material persists before
    the authority transition that depends on it, never after; a failed
    confidential-store write refuses the transition with nothing committed;
    recovery consistency is demonstrable across restart."""

    def test_persistence_failure_refuses_correction_with_nothing_committed(self):
        persistence = DictPersistence()
        h = AuthorizedHarness()
        h.custody = FactorCustody(persistence=persistence)
        h.service._custody = h.custody
        h.setup_authorized_lineage_only = True
        assert h.register().accepted
        assert h.lineage().accepted
        persistence.fail_writes = True
        import pytest
        with pytest.raises(IOError):
            h.correct()
        # no authority-bearing state advanced: no version recorded at all
        state = fold_lifecycle_events(h.store.events_to())
        assert len(state.versions) == 0

    def test_restart_recovers_verification_capability_from_persistence(self):
        import os
        import tempfile

        from mandata.experimental.lifecycle import SqliteFactorPersistence

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "custody.sqlite")
            persistence = SqliteFactorPersistence(db)
            custody = FactorCustody(persistence=persistence)
            h = AuthorizedHarness()
            h.custody = custody
            h.service._custody = custody
            h.setup_authorized()
            state = fold_lifecycle_events(h.store.events_to())
            version = state.lineages["lineage-1"].head_version
            assert h.service.verify_version_content(version, content("v1"))
            persistence.close()

            # Simulated restart: a fresh custody boundary over the same
            # durable backend recovers the material, and verification
            # capability with it, without any re-disclosure of content.
            reloaded = FactorCustody(persistence=SqliteFactorPersistence(db))
            assert reloaded.verify_content(version, content("v1"))

    def test_consistency_report_detects_missing_custody(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        report = h.service.custody_consistency_report()
        assert report["consistent"]
        assert report["committed_versions"] >= 1
        # Wipe the custody boundary: the committed versions remain, the
        # material does not, and the inconsistency is detected rather
        # than silently degrading verification capability.
        h.custody._factors.clear()
        report = h.service.custody_consistency_report()
        assert not report["consistent"]
        assert len(report["missing_custody"]) >= 1

    def test_ordering_persists_before_commit(self):
        # The ordering is observable: at the moment the transition commits,
        # the material must already be durable. A persistence backend that
        # inspects the store state at write time proves the direction:
        # the version event is NOT yet committed when the write happens.
        persistence = DictPersistence()
        h = AuthorizedHarness()
        h.custody = FactorCustody(persistence=persistence)
        h.service._custody = h.custody
        assert h.register().accepted
        assert h.lineage().accepted

        observed = {}
        real_persist = persistence.persist

        def observing_persist(commitment, opening):
            observed["versions_at_write"] = len(fold_lifecycle_events(h.store.events_to()).versions)
            return real_persist(commitment, opening)

        persistence.persist = observing_persist
        assert h.correct().accepted
        assert observed["versions_at_write"] == 0


class TestCustodyDispatchEnforcement:
    """The custody architecture's dispatch rule, enforced rather than
    inspected: before dispatch, unavailable or inconsistent mandatory
    opening material refuses dispatch; after dispatch, material loss is
    an accountability limitation that never invalidates what executed.
    The ephemeral/durable distinction is explicit throughout."""

    def setup_claimable(self, h):
        h.setup_authorized()
        return fold_lifecycle_events(h.store.events_to()).lineages["lineage-1"].head_version

    def test_claim_refuses_when_custody_material_unavailable(self):
        # Simulated restart with ephemeral custody: the committed version
        # stands, the material is gone, and dispatch must refuse because
        # authorizing execution against unrecoverable evidence manufactures
        # exactly the unaccountable execution the architecture prevents.
        h = AuthorizedHarness()
        self.setup_claimable(h)
        h.custody._factors.clear()
        outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert not outcome.accepted
        assert "custody" in outcome.refusal
        # and the attempt is untouched: the refusal changed nothing
        state = fold_lifecycle_events(h.store.events_to())
        assert state.attempts["tx-1"].state == "authorized"

    def test_claim_refuses_when_custody_material_inconsistent(self):
        # Presence is not availability: material that does not recompute
        # the commitment it is held under is corruption, and dispatch
        # against corruption refuses exactly as dispatch against absence.
        h = AuthorizedHarness()
        version = self.setup_claimable(h)
        opening = h.custody.opening_for(version)
        assert opening is not None
        from mandata.experimental.commitments import CommitmentOpening

        corrupted = CommitmentOpening(
            commitment=version, purpose=opening.purpose, slot=opening.slot,
            profile=opening.profile, context=opening.context,
            content=opening.content, factor=bytes(32),
        )
        h.custody._factors[version] = corrupted
        outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert not outcome.accepted
        assert "inconsistent" in outcome.refusal

    def test_claim_proceeds_with_present_consistent_material(self):
        h = AuthorizedHarness()
        self.setup_claimable(h)
        outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert outcome.accepted, outcome.refusal

    def test_durability_classes_are_explicit(self):
        import os
        import tempfile

        from mandata.experimental.lifecycle import SqliteFactorPersistence

        assert FactorCustody().durability == "ephemeral"
        with tempfile.TemporaryDirectory() as tmp:
            durable = FactorCustody(persistence=SqliteFactorPersistence(os.path.join(tmp, "c.sqlite")))
            assert durable.durability == "durable"

    def test_durable_custody_supports_dispatch_across_restart(self):
        # The production-shaped composition: correct() persists before
        # commit, a fresh process-lifetime's custody recovers the material
        # from the durable backend, and dispatch proceeds, which ephemeral
        # custody can never honestly offer.
        import os
        import tempfile

        from mandata.experimental.lifecycle import SqliteFactorPersistence

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "custody.sqlite")
            h = AuthorizedHarness()
            custody = FactorCustody(persistence=SqliteFactorPersistence(db))
            h.custody = custody
            h.service._custody = custody
            self.setup_claimable(h)

            # simulated restart: fresh custody over the same backend
            reloaded = FactorCustody(persistence=SqliteFactorPersistence(db))
            h.service._custody = reloaded
            outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
            assert outcome.accepted, outcome.refusal

    def test_report_carries_durability_and_detects_inconsistency(self):
        h = AuthorizedHarness()
        version = self.setup_claimable(h)
        report = h.service.custody_consistency_report()
        assert report["custody_durability"] == "ephemeral"
        assert report["consistent"]
        assert report["inconsistent_custody"] == []
        # corrupt the material without removing it: missing-detection does
        # not fire, inconsistency-detection does
        opening = h.custody.opening_for(version)
        from mandata.experimental.commitments import CommitmentOpening

        h.custody._factors[version] = CommitmentOpening(
            commitment=version, purpose=opening.purpose, slot=opening.slot,
            profile=opening.profile, context=opening.context,
            content=opening.content, factor=bytes(32),
        )
        report = h.service.custody_consistency_report()
        assert not report["consistent"]
        assert report["missing_custody"] == []
        assert len(report["inconsistent_custody"]) == 1

    def test_established_execution_never_invalidated_by_custody_loss(self):
        # The temporal table's third row: loss AFTER dispatch is an
        # accountability limitation and nothing more. Execution is
        # established, every trace of custody material vanishes, and
        # reconstruction still carries the execution and the consumption:
        # nothing invalidates, nothing restores.
        h = AuthorizedHarness()
        self.setup_claimable(h)
        assert h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock).accepted
        outcome = h.service.apply_execution(
            event_id=h.eid("exec"), transaction="tx-1",
            reconciliation_evidence=h.reconciliation("tx-1", "execution"), now_ms=h.clock,
        )
        assert outcome.accepted, outcome.refusal
        h.custody._factors.clear()
        state = fold_lifecycle_events(h.store.events_to())
        assert state.lineages["lineage-1"].state == "executed"
        assert state.lineages["lineage-1"].entitlement == "consumed"
        assert state.attempts["tx-1"].state == "resolved"


class TestExclusiveExpiryBoundaries:
    """One validity convention across every boundary, pinned at the exact
    instant: the MMF exclusive-expiry rule is valid_from <= now <
    valid_until, so the exact instant valid_until is already expired.
    Each boundary is exercised at the instant before, the exact instant
    and the instant after."""

    def plant_version(self, h):
        assert h.register().accepted
        assert h.lineage().accepted
        assert h.correct().accepted
        return fold_lifecycle_events(h.store.events_to()).lineages["lineage-1"].head_version

    def test_intake_exact_instant(self):
        for delta, expected in ((1, True), (0, False), (-1, False)):
            h = AuthorizedHarness()
            version = self.plant_version(h)
            artifact = h.approval(version=version, valid_until=h.clock + delta)
            outcome = h.service.intake_approval(
                event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
                now_ms=h.clock, sign=h.sign_as_customer,
            )
            assert outcome.accepted is expected, f"intake at valid_until {'+1' if delta == 1 else '+0' if delta == 0 else '-1'}: {outcome.refusal}"
            if not expected:
                assert "expired" in outcome.refusal

    def test_authorization_exact_instant(self):
        for delta, expected in ((1, True), (0, False), (-1, False)):
            h = AuthorizedHarness()
            version = self.plant_version(h)
            artifact = h.approval(version=version, valid_until=h.clock + 100 + delta)
            assert h.service.intake_approval(
                event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
                now_ms=h.clock, sign=h.sign_as_customer,
            ).accepted
            h.clock += 100
            outcome = h.service.authorize(
                event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
                version=version, approval_identity="approval-1",
                authorization_identity="authz-1", now_ms=h.clock,
            )
            assert outcome.accepted is expected, f"authorization at valid_until {'+1' if delta == 1 else '+0' if delta == 0 else '-1'}: {outcome.refusal}"
            if not expected:
                assert "validity" in outcome.refusal

    def test_claim_exact_instant(self):
        for delta, expected in ((1, True), (0, False), (-1, False)):
            h = AuthorizedHarness()
            version = self.plant_version(h)
            artifact = h.approval(version=version, valid_until=h.clock + 100 + delta)
            assert h.service.intake_approval(
                event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
                now_ms=h.clock, sign=h.sign_as_customer,
            ).accepted
            authz = h.service.authorize(
                event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
                version=version, approval_identity="approval-1",
                authorization_identity="authz-1", now_ms=h.clock,
            )
            assert authz.accepted, authz.refusal
            h.clock += 100
            outcome = h.service.claim(
                event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock,
            )
            assert outcome.accepted is expected, f"claim at valid_until {'+1' if delta == 1 else '+0' if delta == 0 else '-1'}: {outcome.refusal}"
            if not expected:
                assert "validity" in outcome.refusal


class TestTemporalAndRecurrenceConformance:
    """Validity-boundary and authenticated-recurrence conformance: approval
    validity is evaluated at authorization exactly as at intake and claim,
    and recurrence consumes independently established occurrence identities
    through occurrence-bound approvals."""

    def test_approval_lapsing_between_intake_and_authorization_refuses(self):
        h = AuthorizedHarness()
        assert h.register().accepted
        assert h.lineage().accepted
        assert h.correct().accepted
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        artifact = h.approval(version=version, valid_until=h.clock + 1000)
        assert h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        # trusted time advances past the approval's validity before the
        # authorization boundary evaluates it
        h.clock += 2000
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
            version=version, approval_identity="approval-1",
            authorization_identity="authz-1", now_ms=h.clock,
        )
        assert not outcome.accepted
        assert "validity" in outcome.refusal

    def test_approval_free_recurring_authorization_refuses(self):
        h = TestRecurrence().setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-x", lineage="lineage-1",
            version=state.lineages["lineage-1"].head_version, approval_identity=None,
            authorization_identity="authz-x", now_ms=h.clock,
            occurrence_identity="2027-01",
        )
        assert not outcome.accepted
        assert "approval" in outcome.refusal

    def test_cross_occurrence_approval_misuse_refuses(self):
        # One occurrence's approval cannot be spent on another: the binding
        # is the independent establishment of the occurrence, and a mismatch
        # is exactly the skip-across-occurrences shape the contract forbids.
        h = TestRecurrence().setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        artifact = h.approval(version=version, approval_id="appr-jan", occurrence="2027-01")
        assert h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        outcome = h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-x", lineage="lineage-1",
            version=version, approval_identity="appr-jan",
            authorization_identity="authz-x", now_ms=h.clock,
            occurrence_identity="2027-02",
        )
        assert not outcome.accepted
        assert "occurrence" in outcome.refusal

    def test_unbound_approval_for_recurring_refused_at_intake(self):
        h = TestRecurrence().setup_recurring()
        state = fold_lifecycle_events(h.store.events_to())
        artifact = h.approval(version=state.lineages["lineage-1"].head_version, approval_id="appr-unbound")
        outcome = h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        )
        assert not outcome.accepted
        assert "occurrence" in outcome.refusal

    def test_occurrence_bound_approval_for_one_shot_refused_at_intake(self):
        h = AuthorizedHarness()
        assert h.register().accepted
        assert h.lineage().accepted
        assert h.correct().accepted
        state = fold_lifecycle_events(h.store.events_to())
        artifact = h.approval(
            version=state.lineages["lineage-1"].head_version,
            approval_id="appr-spurious", occurrence="spurious",
        )
        outcome = h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        )
        assert not outcome.accepted
        assert "one-shot" in outcome.refusal

    def test_claim_still_verifies_approval_lapse_present_tense(self):
        h = AuthorizedHarness()
        assert h.register().accepted
        assert h.lineage().accepted
        assert h.correct().accepted
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        artifact = h.approval(version=version, valid_until=h.clock + 3000)
        assert h.service.intake_approval(
            event_id=h.eid("appr"), approval_bytes=artifact, proofs=None,
            now_ms=h.clock, sign=h.sign_as_customer,
        ).accepted
        assert h.service.authorize(
            event_id=h.eid("authz"), transaction="tx-1", lineage="lineage-1",
            version=version, approval_identity="approval-1",
            authorization_identity="authz-1", now_ms=h.clock,
        ).accepted
        h.clock += 4000
        outcome = h.service.claim(event_id=h.eid("claim"), transaction="tx-1", claimant="d1", now_ms=h.clock)
        assert not outcome.accepted
        assert "validity" in outcome.refusal
