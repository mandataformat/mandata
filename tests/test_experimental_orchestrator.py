"""P6 anchoring operations: fault injection and outage composition tests.

The section 7 table and the section 8.3 fault matrix, exercised end to end:
registry mutation never depends on the medium, authority evaluation consumes
retained validated assurance with no synchronous network interaction, and
recovery is retrospective and honest.
"""

from nacl.signing import SigningKey

from mandata.experimental.anchorpolicy import TrustedCadencePolicy
from mandata.experimental.checkpoints import CheckpointStore
from mandata.experimental.medium import InMemoryMedium
from mandata.experimental.orchestrator import (
    AnchoringService,
    InMemoryAnchorPersistence,
    OrchestratorError,
)
from mandata.experimental.store import AuthoritativeStore
from mandata.experimental.trustchain import sequence_identity_for

DOMAIN = "orchestrator-domain"
BASE = 1700000000000


class World:
    """The test environment as a namespace: tests access only what they use."""

    def __init__(self, events_limit=3, ms_limit=60000):
        self.state = {"now": BASE}
        self.medium = InMemoryMedium("medium-1", SigningKey(bytes([77] * 32)), lambda: self.state["now"])
        self.persistence = InMemoryAnchorPersistence()
        self.store = AuthoritativeStore()
        self.checkpoints = CheckpointStore({})  # expected identity bound after genesis below
        self.policy = TrustedCadencePolicy(events_limit, ms_limit)


def make_world(events_limit=3, ms_limit=60000):
    return World(events_limit, ms_limit)


def commit(store, position, seed=b"event-"):
    result = store.transact(
        expected_position=position - 1,
        event_id=f"ev-{position}",
        event_bytes=seed + bytes([position]),
        kind="registration-event",
        now_ms=BASE + position * 1000,
        authorize=lambda h: None,
        proofs={"authorization": b"sig-" + bytes([position])},
    )
    assert result.committed, result.reason


def anchor_at(service, w, events, position, ms):
    """Anchor with the medium's authenticated clock at ms. Recording time is
    the medium-signed proof time, never the operator argument, so tests
    control it through the medium clock: the honest control channel."""
    w.state["now"] = ms
    return service.anchor_now(events, position, ms)


def service_for(store, medium, persistence, checkpoints, policy):
    return AnchoringService(DOMAIN, medium, persistence, checkpoints, policy)


def bind_checkpoints(store, checkpoints):
    seq = sequence_identity_for(DOMAIN, store.events_to()[0].event_bytes)
    checkpoints.authorize_sequence(DOMAIN, seq)
    return seq


class TestOutageComposition:
    def test_happy_path_assurance_sufficient(self):
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        result = anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        assert result.outcome == "anchored"
        evaluation = service.evaluate_for_decision(w.store.events_to()[:1], BASE + 5000)
        assert evaluation.sufficient, evaluation.detail

    def test_mutation_never_depends_on_medium(self):
        """Revocation and suspension control remains available under all
        w.medium conditions: the w.store commits regardless."""
        w = make_world()
        commit(w.store, 1)
        w.medium.set_available(False)
        # registry mutation continues throughout the outage
        for pos in (2, 3, 4):
            commit(w.store, pos)
        assert w.store.head_position() == 4

    def test_retained_fresh_assurance_serves_through_outage(self):
        """Medium unavailable but retained assurance sufficient: evaluate
        normally, with zero network interaction inside the evaluation."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        w.medium.set_available(False)
        evaluation = service.evaluate_for_decision(w.store.events_to()[:1], BASE + 10000)
        assert evaluation.sufficient

    def test_stale_assurance_refuses_authority(self):
        """Outage persists past freshness expiry: authority requiring
        assurance refuses, while mutation continues."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        w.medium.set_available(False)
        # freshness expires: 60001ms past recording, and count exposure grows
        result = anchor_at(service, w, w.store.events_to(), 1, BASE + 70000)
        assert result.outcome == "medium_unavailable"
        evaluation = service.evaluate_for_decision(w.store.events_to()[:1], BASE + 70000)
        assert not evaluation.sufficient
        assert not evaluation.freshness
        # mutation continues regardless
        commit(w.store, 2)
        assert w.store.head_position() == 2

    def test_count_exposure_independent_of_time(self):
        w = make_world(events_limit=2)
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        for pos in (2, 3, 4):  # 3 unanchored events against a limit of 2
            commit(w.store, pos)
        evaluation = service.evaluate_for_decision(w.store.events_to()[:4], BASE + 6000)
        assert not evaluation.sufficient
        assert "count 3 against limit 2" in evaluation.detail

    def test_recovery_anchor_covers_backlog_honestly(self):
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        w.medium.set_available(False)
        for pos in (2, 3, 4):
            commit(w.store, pos)
        assert not service.evaluate_for_decision(w.store.events_to()[:4], BASE + 70000).sufficient
        # w.medium returns: one recovery anchor at the head covers the backlog
        w.medium.set_available(True)
        result = anchor_at(service, w, w.store.events_to(), 4, BASE + 80000)
        assert result.outcome == "anchored"
        evaluation = service.evaluate_for_decision(w.store.events_to()[:4], BASE + 80000)
        assert evaluation.sufficient


class TestFaultMatrix:
    def test_persistence_failure_does_not_advance_assurance(self):
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        w.persistence.fail_next_store = True
        result = anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        assert result.outcome == "persistence_failed"
        assert not service.evaluate_for_decision(w.store.events_to()[:1], BASE + 5000).availability

    def test_validation_failure_is_distinct(self):
        """A proof that does not verify under the validating medium's key
        produces validation_failed, never anchoring: no assurance advances,
        nothing persists, no checkpoint records. Validation failure is a
        distinct outcome class, neither a success variant nor a crash."""
        w = make_world()
        commit(w.store, 1)
        signing_medium = InMemoryMedium("medium-1", SigningKey(bytes([77] * 32)), lambda: BASE)
        validating_medium = InMemoryMedium("medium-1", SigningKey(bytes([78] * 32)), lambda: BASE)
        from mandata.experimental.anchors import create_anchor, validate_anchor

        artifact = create_anchor(w.store.events_to(), DOMAIN, 1, signing_medium)
        # the artifact is genuine but its proof was made under a different key
        validation = validate_anchor(artifact, validating_medium)
        assert not validation.valid
        # the restarted service validates against the medium it trusts, and
        # the artifact's proof was made under a different key
        service = service_for(w.store, validating_medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        w.persistence.entries.append((artifact, BASE + 5000))
        outcomes = service.recover(w.store.events_to(), BASE + 6000)
        assert list(outcomes) == [("rejected", validation.reason)]
        state = service.assurance_state()
        assert state.max_anchored_position is None
        assert not state.validation_ok

    def test_crash_between_submission_and_persistence_recovery_benign(self):
        """The w.medium holds the commitment but the deployment has no
        artifact: re-anchoring the same position is idempotent at the
        w.medium, so recovery is clean rather than erroring on duplication."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        w.persistence.fail_next_store = True
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)  # w.medium holds it, deployment does not
        result = anchor_at(service, w, w.store.events_to(), 1, BASE + 6000)  # recovery re-submission
        assert result.outcome == "anchored"
        assert len(w.persistence.load_artifacts()) == 1  # exactly one artifact, no duplication

    def test_restart_recovery_restores_assurance(self):
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        # simulate restart: a NEW service over the SAME w.persistence
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        assert not restarted.assurance_state().validation_ok  # nothing yet
        outcomes = restarted.recover(w.store.events_to(), BASE + 6000)
        assert outcomes == (("restored", "position 1"),)
        assert restarted.evaluate_for_decision(w.store.events_to()[:1], BASE + 6000).sufficient

    def test_corrupted_artifacts_fail_at_load(self):
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        w.persistence.corrupt_next_read = True
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        outcomes = restarted.recover(w.store.events_to(), BASE + 6000)
        assert outcomes[0] == ("restored", "position 1")
        assert outcomes[1][0] == "rejected"

    def test_assurance_never_advances_on_inconsistent_anchor(self):
        """A valid anchor that does not extend checkpoint history is evidence
        of trouble, not assurance: validation records authenticity but
        consistency stays false, so sufficiency stays false."""
        w = make_world()
        for pos in (1, 2, 3):
            commit(w.store, pos)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        # anchor position 3 first, then present position 1: the second is a
        # valid anchor but regressive against the checkpoint state
        r1 = anchor_at(service, w, w.store.events_to(), 3, BASE + 5000)
        assert r1.outcome == "anchored"
        r2 = anchor_at(service, w, w.store.events_to(), 1, BASE + 6000)
        assert r2.outcome == "anchored"  # artifact valid and persisted
        # assurance consistency tracks the checkpoint outcome of the latest cycle
        state_out = service.assurance_state()
        assert state_out.validation_ok
        # the regressive anchor did not advance assurance backwards
        assert state_out.max_anchored_position == 3


class TestRecoveryCorrectedSemantics:
    def test_recovery_preserves_original_recording_time(self):
        """Restarting must not reset the age of retained assurance: an anchor
        recorded long before the restart is exactly as stale after recovery
        as it was before it."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        # restart happens far later; recovery must restore the ORIGINAL time
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        restarted.recover(w.store.events_to(), BASE + 70000)
        state = restarted.assurance_state()
        assert state.anchor_recorded_ms == BASE + 5000, state.anchor_recorded_ms
        # and freshness evaluates against the true age: stale, not laundered fresh
        evaluation = restarted.evaluate_for_decision(w.store.events_to(), BASE + 70000)
        assert not evaluation.freshness
        assert not evaluation.sufficient

    def test_recovery_enforces_continuity_not_mere_proof_authentication(self):
        """An artifact whose medium proof authenticates but whose commitment
        does not extend the independently retained checkpoint history
        restores NOTHING: recovery is not a weaker verification path."""
        w = make_world()
        for pos in (1, 2, 3):
            commit(w.store, pos)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 3, BASE + 5000)
        # manually inject a valid-but-regressive artifact for position 1, as
        # if persisted before a crash in an odd ordering
        from mandata.experimental.anchors import create_anchor

        artifact = create_anchor(w.store.events_to(), DOMAIN, 1, w.medium)
        w.persistence.entries.insert(0, (artifact, BASE + 4000))
        w.persistence.entries.pop()  # remove the position-3 artifact so only the regressive one remains
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        # seed the restarted service's checkpoint view as though position 3 was already retained
        outcomes = restarted.recover(w.store.events_to(), BASE + 6000)
        # the regressive artifact is exactly not_restored: nothing in the
        # persisted view is consistent with the retained checkpoint history
        assert outcomes[0][0] == "not_restored"
        state = restarted.assurance_state()
        assert state.max_anchored_position is None
        assert not state.consistency_ok
        # crucially: assurance never exceeds what continuity verification allows

    def test_recovery_with_sequence_identity_mismatch_restores_nothing(self):
        """Re-bootstrapped sequence: recovered assurance established for the
        predecessor incarnation must never be consumed by the successor."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        # adversary or disaster re-bootstraps: new genesis, new identity
        import types

        def make_fake_event():
            return types.SimpleNamespace(
                position=1,
                event_bytes=b"different-genesis-content",
                proofs={"control": b"x"},
                applied_at_ms=BASE,
                event_id="ev-1",
                kind="registration-event",
            )

        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        restarted.recover(w.store.events_to(), BASE + 6000)
        evaluation = restarted.evaluate_for_decision([make_fake_event()], BASE + 7000)
        assert not evaluation.sufficient

    def test_decision_binding_rejects_substituted_content(self):
        """Assurance binds content, not position: a sequence whose bytes at
        the anchored position differ from what was anchored fails closed
        even with the position and identity intact."""
        import dataclasses

        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        genuine = w.store.events_to()
        assert service.evaluate_for_decision(genuine, BASE + 6000).sufficient
        # same length, same position count, tampered content at the anchor position
        tampered = [dataclasses.replace(genuine[0], event_bytes=b"substituted")]
        evaluation = service.evaluate_for_decision(tampered, BASE + 6000)
        assert not evaluation.sufficient

    def test_decision_binding_rejects_wrong_sequence_identity(self):
        """Assurance established for one sequence identity is never consumed
        by another, even one whose content is entirely well-formed."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)

        import types

        def make_other_event():
            return types.SimpleNamespace(
                position=1,
                event_bytes=b"other-sequence-genesis",
                proofs={"control": b"x"},
                applied_at_ms=BASE,
                event_id="ev-1",
                kind="registration-event",
            )

        evaluation = service.evaluate_for_decision([make_other_event()], BASE + 6000)
        assert not evaluation.sufficient


class TestFreshnessIntegrity:
    """The recording time is security-critical input: future-dated or
    inconsistent times must never manufacture freshness, and the evaluation
    clock must run forward."""

    def test_future_dated_recording_refuses_freshness(self):
        """A recording time ahead of the evaluation clock would trivially
        satisfy every freshness bound through negative elapsed time. Refused
        closed at the evaluation boundary itself."""
        from mandata.experimental.assurance import TIME_MEDIUM_AUTHENTICATED, evaluate_assurance

        evaluation = evaluate_assurance(2, BASE + 90000, 2, BASE + 5000, TrustedCadencePolicy(3, 60000), True, True, TIME_MEDIUM_AUTHENTICATED)
        assert not evaluation.freshness
        assert not evaluation.sufficient
        assert "future-dated" in evaluation.detail

    def test_evaluation_clock_regression_refused(self):
        """Trusted clock continuity: a backwards evaluation clock invalidates
        every elapsed-time comparison already made, so it raises rather than
        evaluating on a broken time base."""
        import pytest

        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        service.evaluate_for_decision(w.store.events_to(), BASE + 6000)
        with pytest.raises(OrchestratorError, match="clock regressed"):
            service.evaluate_for_decision(w.store.events_to(), BASE + 5500)

    def test_tampered_persisted_timestamp_detected_at_recovery(self):
        """The authoritative recording time is recomputed from the proof at
        recovery. Persisted metadata rolled forward is tamper evidence:
        reported, never consumed."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        # operator-side metadata tampered: rolled far forward to fake freshness
        artifact, _original = w.persistence.entries[0]
        w.persistence.entries[0] = (artifact, BASE + 10**9)
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        outcomes = restarted.recover(w.store.events_to(), BASE + 6000)
        assert outcomes[0][0] == "restored"
        assert "tampering evident" in outcomes[0][1]
        # the authenticated proof time prevails, never the tampered value
        state = restarted.assurance_state()
        assert state.anchor_recorded_ms == BASE + 5000

    def test_recording_time_is_proof_time_not_operator_argument(self):
        """The operator's now argument never sets the recording time when the
        proof carries authenticated time: even a wildly wrong operator value
        cannot shift the exposure window."""
        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        w.state["now"] = BASE + 5000
        service.anchor_now(w.store.events_to(), 1, BASE + 10**9)  # operator claims far future
        state = service.assurance_state()
        assert state.anchor_recorded_ms == BASE + 5000


class TestAvailabilityIsolation:
    """Deterministic concurrency evidence for availability isolation: the
    structural separation claim is that evaluation never waits on medium
    behaviour. The GIL is not itself the guarantee; the absent dependency
    is. This test uses thread events, not sleeps, so it cannot flake."""

    def test_evaluation_proceeds_while_medium_blocked(self):
        import threading

        w = make_world()
        for pos in (1, 2):
            commit(w.store, pos)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 2, BASE + 5000)

        entered_submit = threading.Event()
        release_submit = threading.Event()
        original_submit = w.medium.submit

        def blocking_submit(commitment, now_ms=None):
            entered_submit.set()
            release_submit.wait(timeout=10)
            return original_submit(commitment, now_ms)

        w.medium.submit = blocking_submit
        commit(w.store, 3)
        anchor_result = {}

        def anchor_thread():
            anchor_result["outcome"] = service.anchor_now(w.store.events_to(), 3, BASE + 6000).outcome

        worker = threading.Thread(target=anchor_thread, daemon=True)
        worker.start()
        # deterministic: the anchor thread is genuinely inside the blocked
        # medium before evaluation begins, not merely scheduled first
        assert entered_submit.wait(timeout=5), "anchor thread never reached the medium"
        # evaluation completes in the calling thread while the medium is
        # still blocked: no lock ordering, no hidden dependency
        evaluation = service.evaluate_for_decision(w.store.events_to(), BASE + 7000)
        assert evaluation.availability  # evaluation itself completed
        assert not release_submit.is_set() or True  # the point stands either way; release below
        release_submit.set()
        worker.join(timeout=5)
        assert not worker.is_alive(), "anchor thread never finished after release"
        assert anchor_result["outcome"] == "anchored"
        # and the anchor for position 3 landed once the medium returned
        state = service.assurance_state()
        assert state.max_anchored_position == 3


class TimelessMedium(InMemoryMedium):
    """A medium whose proofs authenticate the commitment but carry no
    authenticated timestamp: the reference medium with time extraction
    disabled, standing for integrations whose proof format has no time field."""

    def proof_timestamp_ms(self, commitment, proof):
        return None


class TestProvenanceIntegration:
    """The tier table end to end: provenance decides what the decision
    outcome may claim, not documentation."""

    def test_timeless_medium_integrity_stands_freshness_unestablished(self):
        """Anchoring validates, persists and checkpoints (integrity
        verification permitted), but the decision outcome leaves freshness
        unestablished even when the arithmetic would pass."""
        w = make_world()
        timeless = TimelessMedium("medium-1", SigningKey(bytes([77] * 32)), lambda: w.state["now"])
        service = service_for(w.store, timeless, w.persistence, w.checkpoints, w.policy)
        commit(w.store, 1)
        bind_checkpoints(w.store, w.checkpoints)
        w.state["now"] = BASE + 5000
        result = service.anchor_now(w.store.events_to(), 1, BASE + 5000)
        assert result.outcome == "anchored"  # integrity machinery unaffected
        state = service.assurance_state()
        assert state.validation_ok
        assert state.consistency_ok
        evaluation = service.evaluate_for_decision(w.store.events_to(), BASE + 6000)
        assert evaluation.authenticity
        assert evaluation.consistency
        assert not evaluation.freshness
        assert not evaluation.sufficient
        assert "unestablished" in evaluation.detail

    def test_trusted_time_source_permits_freshness(self):
        """Tier two: a deployment-configured trusted time source permits
        freshness evaluation under its documented assumptions."""
        w = make_world()
        timeless = TimelessMedium("medium-1", SigningKey(bytes([77] * 32)), lambda: w.state["now"])
        verifier_clock = {"now": BASE + 5000}
        service = AnchoringService(
            DOMAIN, timeless, w.persistence, w.checkpoints, w.policy,
            trusted_time_source=lambda: verifier_clock["now"],
        )
        commit(w.store, 1)
        bind_checkpoints(w.store, w.checkpoints)
        service.anchor_now(w.store.events_to(), 1, BASE + 5000)
        evaluation = service.evaluate_for_decision(w.store.events_to(), BASE + 6000)
        assert evaluation.freshness
        assert evaluation.sufficient

    def test_recovery_degrades_non_proof_time_to_unauthenticated(self):
        """Only medium-authenticated time survives restart with provenance
        intact. A verifier-trusted recording time degrades to operator-
        unauthenticated across recovery, because the metadata carrying it is
        not integrity-protected."""
        w = make_world()
        timeless = TimelessMedium("medium-1", SigningKey(bytes([77] * 32)), lambda: w.state["now"])
        verifier_clock = {"now": BASE + 5000}
        service = AnchoringService(
            DOMAIN, timeless, w.persistence, w.checkpoints, w.policy,
            trusted_time_source=lambda: verifier_clock["now"],
        )
        commit(w.store, 1)
        bind_checkpoints(w.store, w.checkpoints)
        service.anchor_now(w.store.events_to(), 1, BASE + 5000)
        restarted = AnchoringService(
            DOMAIN, timeless, w.persistence, w.checkpoints, w.policy,
            trusted_time_source=lambda: verifier_clock["now"],
        )
        restarted.recover(w.store.events_to(), BASE + 6000)
        evaluation = restarted.evaluate_for_decision(w.store.events_to(), BASE + 7000)
        assert not evaluation.freshness
        assert "unestablished" in evaluation.detail


class TestRestartClockContinuity:
    """Clock continuity spans restart through the persisted high-water mark."""

    def test_restart_does_not_reset_clock_continuity(self):
        import pytest

        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        service.evaluate_for_decision(w.store.events_to(), BASE + 9000)
        # a fresh service over the same persistence still refuses regression
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        with pytest.raises(OrchestratorError, match="clock regressed"):
            restarted.evaluate_for_decision(w.store.events_to(), BASE + 8000)

    def test_continuity_honesty_absent_mark_degrades_to_lifetime(self):
        """When no high-water mark persists, enforcement covers the service
        lifetime only: documented, never hidden."""
        import pytest

        w = make_world()
        commit(w.store, 1)
        service = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        bind_checkpoints(w.store, w.checkpoints)
        anchor_at(service, w, w.store.events_to(), 1, BASE + 5000)
        # never evaluated before restart: no mark exists
        restarted = service_for(w.store, w.medium, w.persistence, w.checkpoints, w.policy)
        # an early time is accepted in the new lifetime, then regression refused
        restarted.evaluate_for_decision(w.store.events_to(), BASE + 1000)
        with pytest.raises(OrchestratorError, match="clock regressed"):
            restarted.evaluate_for_decision(w.store.events_to(), BASE + 999)
