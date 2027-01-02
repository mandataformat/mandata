"""Conformance coverage for P8 freshness and replay protection."""

import hashlib

import pytest

from mandata.experimental.artifacts import decode_artifact, encode_artifact
from mandata.experimental.freshness import (
    CHALLENGE_NONCE_BYTES,
    FreshnessError,
    FreshnessService,
    evaluate_issuance,
    evaluate_window,
    strictly_exceeds,
    validate_window,
)
from mandata.experimental.freshnessfold import fold_freshness_events
from mandata.experimental.freshnessschemas import CHALLENGE_ARTIFACT_SCHEMA
from mandata.experimental.sqlitestore import SqliteAuthoritativeStore
from mandata.experimental.store import MAX_TIME_MS, AuthoritativeStore

DOMAIN = "test-domain"


def accepting_verifier(artifact_bytes, proofs):
    return True


def refusing_verifier(artifact_bytes, proofs):
    return "test refusal"


def make_service(store=None, verifier=accepting_verifier):
    store = store or AuthoritativeStore()
    return FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=verifier), store


def binding(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class TestCanonicalWindowArithmetic:
    """The exact instant and its neighbors, the malformed shapes and the
    representation discipline, pinned per the contract's conformance floor."""

    def test_valid_strictly_before_closing(self):
        assert evaluate_window(1000, 2000, 1999) == "inside"

    def test_expired_at_exact_closing(self):
        assert evaluate_window(1000, 2000, 2000) == "expired"

    def test_expired_after_closing(self):
        assert evaluate_window(1000, 2000, 2001) == "expired"

    def test_opening_instant_inclusive(self):
        assert evaluate_window(1000, 2000, 1000) == "inside"

    def test_before_opening(self):
        assert evaluate_window(1000, 2000, 999) == "before"

    def test_reversed_endpoints_malformed(self):
        with pytest.raises(FreshnessError):
            validate_window(2000, 1000)

    def test_equal_endpoints_malformed(self):
        with pytest.raises(FreshnessError):
            validate_window(1000, 1000)

    @pytest.mark.parametrize("bad", [True, False, 1.5, float("nan"), "1000", None])
    def test_invalid_representations_rejected(self, bad):
        with pytest.raises(FreshnessError):
            validate_window(bad, 2000)

    def test_range_boundary_representable(self):
        assert evaluate_window(MAX_TIME_MS - 1, MAX_TIME_MS, MAX_TIME_MS - 1) == "inside"
        assert evaluate_window(MAX_TIME_MS - 1, MAX_TIME_MS, MAX_TIME_MS) == "expired"

    def test_out_of_range_rejected(self):
        with pytest.raises(FreshnessError):
            validate_window(0, MAX_TIME_MS + 1)

    def test_negative_rejected(self):
        with pytest.raises(FreshnessError):
            validate_window(-1, 1000)


class TestPostDating:
    def test_claimed_future_issuance_post_dated(self):
        assert evaluate_issuance(1500, 1000) == "post-dated"

    def test_issuance_at_now_consistent(self):
        assert evaluate_issuance(1000, 1000) == "consistent"

    def test_issuance_before_now_consistent(self):
        assert evaluate_issuance(999, 1000) == "consistent"

    def test_post_dating_is_temporal_not_permanent(self):
        # The same artifact, evaluated later when trusted time reaches the
        # claim: consistent. Nothing about the artifact changed; time did.
        assert evaluate_issuance(1500, 1499) == "post-dated"
        assert evaluate_issuance(1500, 1500) == "consistent"


class TestOrderingComparison:
    def test_strictly_exceeds(self):
        assert strictly_exceeds(6, 5) is True
        assert strictly_exceeds(5, 5) is False
        assert strictly_exceeds(4, 5) is False


class TestTwoPhaseRegistry:
    def test_registration_commits_without_effect(self):
        svc, _ = make_service()
        out = svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000)
        assert out.committed and out.disposition == "effect-committed"
        state = svc.reconstruct()
        assert "a1" in state.registrations and "a1" not in state.consumptions

    def test_consumption_requires_registration(self):
        svc, _ = make_service()
        out = svc.consume_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", context_binding="x", now_ms=1000)
        assert not out.committed and out.disposition == "refused"
        assert "two-phase" in out.refusal

    def test_consumption_commits_once(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000)
        out = svc.consume_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", context_binding="x", now_ms=1001)
        assert out.committed

    def test_redelivery_returns_recorded_outcome_without_mutation(self):
        svc, store = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000)
        svc.consume_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", context_binding="x", now_ms=1001)
        head_before = store.head_position()
        out = svc.consume_artifact(event_id="e3", artifact_identity="a1", artifact_bytes=b"c", context_binding="x", now_ms=1002)
        assert out.disposition == "redelivery" and not out.committed
        assert store.head_position() == head_before  # no mutation at all

    def test_byte_identical_reregistration_is_redelivery(self):
        svc, store = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000, context_binding="x")
        head_before = store.head_position()
        out = svc.register_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", now_ms=1001, context_binding="x")
        assert out.disposition == "redelivery"
        assert store.head_position() == head_before

    def test_transplant_cross_context_refused_at_registration(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000, context_binding="x")
        out = svc.register_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", now_ms=1001, context_binding="y")
        assert out.disposition == "refused" and "transplant" in out.refusal

    def test_transplant_cross_context_refused_at_consumption(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000, context_binding="x")
        out = svc.consume_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", context_binding="y", now_ms=1001)
        assert out.disposition == "refused" and "transplant" in out.refusal

    def test_consumption_context_must_match_registration(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000, context_binding="x")
        out = svc.consume_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", context_binding="y", now_ms=1001)
        assert not out.committed

    def test_unauthenticated_presentation_influences_nothing(self):
        svc, store = make_service(verifier=refusing_verifier)
        out = svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000)
        assert out.disposition == "refused" and "unauthenticated" in out.refusal
        assert store.head_position() == 0  # no poisoning, no registration, nothing

    def test_no_verifier_fails_closed(self):
        store = AuthoritativeStore()
        svc = FreshnessService(store, trust_domain=DOMAIN)
        out = svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000)
        assert out.disposition == "refused"
        assert store.head_position() == 0


class TestConflictMatrix:
    """Every row of the approved contract's conflict matrix."""

    def test_authenticated_conflict_before_consumption_blocks_neither_effect(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"content-A", now_ms=1000)
        out = svc.register_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"content-B", now_ms=1001)
        assert out.disposition == "conflict-refused" and not out.committed
        state = svc.reconstruct()
        assert "a1" in state.conflicts
        assert not state.conflicts["a1"].consumption_preceded
        # Neither artifact can now produce effect.
        blocked = svc.consume_artifact(event_id="e3", artifact_identity="a1", artifact_bytes=b"content-A", context_binding="x", now_ms=1002)
        assert not blocked.committed and "conflict-blocked" in blocked.refusal

    def test_authenticated_conflict_after_consumption_preserves_original_effect(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"content-A", now_ms=1000)
        svc.consume_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"content-A", context_binding="x", now_ms=1001)
        consumption_position = svc.reconstruct().consumptions["a1"].position
        out = svc.consume_artifact(event_id="e3", artifact_identity="a1", artifact_bytes=b"content-B", context_binding="x", now_ms=1002)
        assert out.disposition == "conflict-refused"
        state = svc.reconstruct()
        # The completed effect is preserved exactly as recorded.
        assert state.consumptions["a1"].position == consumption_position
        assert state.consumptions["a1"].content_binding == binding(b"content-A")
        assert state.conflicts["a1"].consumption_preceded
        # Further authority under the identity is blocked permanently.
        assert state.consumption_blocked("a1")

    def test_unauthenticated_conflict_presentation_poisons_nothing(self):
        store = AuthoritativeStore()
        calls = []

        def selective_verifier(artifact_bytes, proofs):
            # Authenticate content-A only; content-B is unauthenticated noise.
            if artifact_bytes == b"content-A":
                return True
            calls.append(artifact_bytes)
            return "bad signature"

        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=selective_verifier)
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"content-A", now_ms=1000)
        out = svc.register_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"content-B", now_ms=1001)
        assert out.disposition == "refused" and "unauthenticated" in out.refusal
        state = svc.reconstruct()
        assert "a1" not in state.conflicts  # no poisoning
        # The legitimate artifact still consumes cleanly.
        ok = svc.consume_artifact(event_id="e3", artifact_identity="a1", artifact_bytes=b"content-A", context_binding="x", now_ms=1002)
        assert ok.committed

    def test_conflict_disposition_survives_restart(self, tmp_path):
        path = str(tmp_path / "store.db")
        store = SqliteAuthoritativeStore(path)
        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=accepting_verifier)
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"content-A", now_ms=1000)
        svc.register_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"content-B", now_ms=1001)
        store.close()
        store2 = SqliteAuthoritativeStore(path)
        state = fold_freshness_events(store2.events_to())
        assert "a1" in state.conflicts
        svc2 = FreshnessService(store2, trust_domain=DOMAIN, artifact_verifier=accepting_verifier)
        out = svc2.consume_artifact(event_id="e3", artifact_identity="a1", artifact_bytes=b"content-A", context_binding="x", now_ms=1002)
        assert not out.committed
        store2.close()


class TestChallengeLifecycle:
    def mint_and_service(self, now_ms=10_000, valid_for_ms=5000):
        svc, store = make_service()
        seeded = iter([b"\x42" * CHALLENGE_NONCE_BYTES])
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="verifier-1", purpose="presentation",
            valid_for_ms=valid_for_ms, now_ms=now_ms, randomness=lambda n: next(seeded),
        )
        assert out.committed
        return svc, artifact_bytes, now_ms, valid_for_ms

    def test_mint_produces_canonical_artifact(self):
        _, artifact_bytes, now_ms, valid_for_ms = self.mint_and_service()
        _schema, artifact = decode_artifact(artifact_bytes, {("challenge-artifact", 1): CHALLENGE_ARTIFACT_SCHEMA})
        assert artifact["opening_ms"] == now_ms
        assert artifact["closing_ms"] == now_ms + valid_for_ms
        assert artifact["challenge_identity"] == "ch_" + artifact["nonce"].hex()
        assert len(artifact["nonce"]) == CHALLENGE_NONCE_BYTES

    def test_single_use_conservation(self):
        svc, artifact_bytes, now_ms, _ = self.mint_and_service()
        first = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + 100,
        )
        assert first.committed
        second = svc.consume_challenge(
            event_id="c2", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + 101,
        )
        assert second.disposition == "redelivery" and not second.committed

    def test_expired_at_exact_closing_verifies_nothing(self):
        svc, artifact_bytes, now_ms, valid_for_ms = self.mint_and_service()
        out = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + valid_for_ms,
        )
        assert out.disposition == "temporal-refusal" and "expired" in out.refusal

    def test_valid_at_instant_before_closing(self):
        svc, artifact_bytes, now_ms, valid_for_ms = self.mint_and_service()
        out = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + valid_for_ms - 1,
        )
        assert out.committed

    def test_never_minted_verifies_nothing(self):
        svc, artifact_bytes, now_ms, _ = self.mint_and_service()
        svc2, _ = make_service()  # a registry that never minted it
        out = svc2.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + 100,
        )
        assert out.disposition == "refused" and "never minted" in out.refusal

    def test_wrong_verifier_binding_verifies_nothing(self):
        svc, artifact_bytes, now_ms, _ = self.mint_and_service()
        out = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-2",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + 100,
        )
        assert out.disposition == "refused" and "verifier" in out.refusal

    def test_wrong_purpose_verifies_nothing(self):
        svc, artifact_bytes, now_ms, _ = self.mint_and_service()
        out = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="other-purpose", context_binding="proof-1", now_ms=now_ms + 100,
        )
        assert out.disposition == "refused" and "purpose" in out.refusal

    def test_nonce_identity_mismatch_rejected_before_state(self):
        svc, artifact_bytes, now_ms, _ = self.mint_and_service()
        _schema, artifact = decode_artifact(artifact_bytes, {("challenge-artifact", 1): CHALLENGE_ARTIFACT_SCHEMA})
        forged = dict(artifact)
        forged["nonce"] = b"\x99" * CHALLENGE_NONCE_BYTES  # content changed, identity claim unchanged
        forged_bytes = encode_artifact(CHALLENGE_ARTIFACT_SCHEMA, forged)
        out = svc.consume_challenge(
            event_id="c1", challenge_bytes=forged_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=now_ms + 100,
        )
        assert out.disposition == "refused" and "nonce" in out.refusal

    def test_consumption_state_survives_restart(self, tmp_path):
        path = str(tmp_path / "store.db")
        store = SqliteAuthoritativeStore(path)
        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=accepting_verifier)
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="verifier-1", purpose="presentation", valid_for_ms=5000, now_ms=10_000,
        )
        assert out.committed
        svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=10_100,
        )
        store.close()
        store2 = SqliteAuthoritativeStore(path)
        svc2 = FreshnessService(store2, trust_domain=DOMAIN, artifact_verifier=accepting_verifier)
        again = svc2.consume_challenge(
            event_id="c2", challenge_bytes=artifact_bytes, expected_verifier="verifier-1",
            expected_purpose="presentation", context_binding="proof-1", now_ms=10_200,
        )
        assert again.disposition == "redelivery" and not again.committed
        store2.close()


class TestMonotonicMarks:
    def test_advance_commits_and_persists(self):
        svc, _ = make_service()
        out = svc.advance_mark(
            event_id="m1", mark_scope="revalidation:mandate-1", ordering_signal=100,
            artifact_bytes=b"signal-artifact", now_ms=1000, permissibility=lambda *a: None,
        )
        assert out.committed
        assert svc.reconstruct().marks["revalidation:mandate-1"] == 100

    def test_stale_signal_effectless_no_mutation(self):
        svc, store = make_service()
        svc.advance_mark(event_id="m1", mark_scope="s", ordering_signal=100, artifact_bytes=b"a", now_ms=1000, permissibility=lambda *a: None)
        head_before = store.head_position()
        out = svc.advance_mark(event_id="m2", mark_scope="s", ordering_signal=50, artifact_bytes=b"b", now_ms=1001, permissibility=lambda *a: None)
        assert out.disposition == "effectless" and not out.committed
        assert store.head_position() == head_before
        assert svc.reconstruct().marks["s"] == 100  # never rewound

    def test_exactly_at_mark_effectless(self):
        svc, _ = make_service()
        svc.advance_mark(event_id="m1", mark_scope="s", ordering_signal=100, artifact_bytes=b"a", now_ms=1000, permissibility=lambda *a: None)
        out = svc.advance_mark(event_id="m2", mark_scope="s", ordering_signal=100, artifact_bytes=b"b", now_ms=1001, permissibility=lambda *a: None)
        assert out.disposition == "effectless"  # strictly exceeding means strictly

    def test_permissibility_refusal_despite_greater_signal(self):
        """The monotonic subordination pin: ordering never overrides what
        the owning layer holds impermissible, however new the signal."""
        svc, store = make_service()

        def refusing_permissibility(scope, signal, artifact, now):
            return "the transition is irreversible in this state"

        out = svc.advance_mark(
            event_id="m1", mark_scope="revocation-final", ordering_signal=999,
            artifact_bytes=b"reinstatement-attempt", now_ms=1000, permissibility=refusing_permissibility,
        )
        assert not out.committed and "ordering never overrides" in out.refusal
        assert store.head_position() == 0
        assert "revocation-final" not in svc.reconstruct().marks

    def test_mark_survives_restart(self, tmp_path):
        path = str(tmp_path / "store.db")
        store = SqliteAuthoritativeStore(path)
        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=accepting_verifier)
        svc.advance_mark(event_id="m1", mark_scope="s", ordering_signal=100, artifact_bytes=b"a", now_ms=1000, permissibility=lambda *a: None)
        store.close()
        store2 = SqliteAuthoritativeStore(path)
        assert fold_freshness_events(store2.events_to()).marks["s"] == 100
        store2.close()

    def test_unauthenticated_signal_influences_nothing(self):
        svc, store = make_service(verifier=refusing_verifier)
        out = svc.advance_mark(event_id="m1", mark_scope="s", ordering_signal=100, artifact_bytes=b"a", now_ms=1000, permissibility=lambda *a: None)
        assert out.disposition == "refused"
        assert store.head_position() == 0


class TestRetentionGuarantees:
    def test_no_pruning_interface_exists(self):
        svc, store = make_service()
        for obj in (svc, store):
            for name in dir(obj):
                assert "prune" not in name.lower() and "delete" not in name.lower() and "remove" not in name.lower(), (
                    f"removal interface {name} must never exist on the freshness surface"
                )

    def test_evidence_permanence_across_operations(self):
        svc, store = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1000)
        svc.consume_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=b"c", context_binding="x", now_ms=1001)
        head = store.head_position()
        # Nothing in the surface offers any way to shrink history.
        assert len(store.events_to()) == head == 2


class TestTimeDiscipline:
    def test_clock_regression_fails_closed(self):
        svc, _ = make_service()
        svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=2000)
        out = svc.register_artifact(event_id="e2", artifact_identity="a2", artifact_bytes=b"c", now_ms=1000)
        assert not out.committed  # rollback against recorded observation

    def test_malformed_times_rejected(self):
        svc, _ = make_service()
        with pytest.raises(Exception):
            svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=b"c", now_ms=1.5)


class TestTemporalDistinctions:
    """The second design review's four distinctions, pinned explicitly."""

    def test_temporal_refusal_is_not_permanent(self):
        svc, store = make_service()
        seeded = iter([b"\x42" * CHALLENGE_NONCE_BYTES])
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=5000, now_ms=10_000,
            randomness=lambda n: next(seeded),
        )
        assert out.committed
        # Presented before its opening instant: temporary refusal.
        early = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof", now_ms=9999,
        )
        assert early.disposition == "temporal-refusal" and "opening" in early.refusal
        # Byte-identically re-presented inside its window: fresh evaluation,
        # accepted on its merits. The refusal registered nothing.
        later = svc.consume_challenge(
            event_id="c2", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof", now_ms=10_100,
        )
        assert later.committed

    def test_redelivery_returns_outcome_at_exact_closing_and_after_expiry(self):
        svc, _ = make_service()
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=5000, now_ms=10_000,
        )
        svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof", now_ms=10_100,
        )
        for moment in (15_000, 15_001, 999_000):
            again = svc.consume_challenge(
                event_id=f"c-again-{moment}", challenge_bytes=artifact_bytes, expected_verifier="v",
                expected_purpose="p", context_binding="proof", now_ms=moment,
            )
            assert again.disposition == "redelivery", f"recorded outcome must return at {moment}"

    def test_consumed_challenge_cross_context_is_transplant(self):
        svc, _ = make_service()
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=5000, now_ms=10_000,
        )
        svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof-1", now_ms=10_100,
        )
        out = svc.consume_challenge(
            event_id="c2", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof-2", now_ms=10_101,
        )
        assert out.disposition == "refused" and "transplant" in out.refusal

    def test_expired_never_consumed_is_temporal_refusal_not_redelivery(self):
        svc, _ = make_service()
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=5000, now_ms=10_000,
        )
        out = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof", now_ms=16_000,
        )
        assert out.disposition == "temporal-refusal"

    def test_zero_effect_conservation(self):
        """At-most-once means possibly zero: an artifact expiring unused
        strands nothing, owes nothing, manufactures nothing."""
        svc, _ = make_service()
        out, artifact_bytes = svc.mint_challenge(
            event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=100, now_ms=10_000,
        )
        # Never presented. Time passes beyond the window. Nothing happens.
        state = svc.reconstruct()
        facts = state.challenges[artifact_bytes and state.challenges and list(state.challenges)[0]]
        assert facts.consumed_position is None
        # Late presentation: refused, still no effect, still nothing owed.
        late = svc.consume_challenge(
            event_id="c1", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof", now_ms=11_000,
        )
        assert late.disposition == "temporal-refusal" and not late.committed
class TestEvidenceAdmission:
    """The attestation-intake separation of section 4.5 and its
    conformance requirements: three independent determinations, both
    inversion directions pinned as distinct failures."""

    def test_authentic_inside_window_admitted_and_eligible(self):
        svc, _ = make_service()
        out = svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"settlement-observation",
            opening_ms=1000, closing_ms=2000, now_ms=1500,
        )
        assert out.authentic and out.admitted and out.eligible
        assert out.outcome.committed
        assert "ev-1" in svc.reconstruct().evidence

    def test_authentic_expired_admitted_but_never_eligible(self):
        """The core Finding-1 pin: expiry suppresses authority-granting
        influence and never history. The record commits; eligibility is
        false; nothing about admission depends on temporal position."""
        svc, _ = make_service()
        out = svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"late-settlement-observation",
            opening_ms=1000, closing_ms=2000, now_ms=5000,
        )
        assert out.authentic and out.admitted
        assert not out.eligible
        assert out.outcome.committed
        facts = svc.reconstruct().evidence["ev-1"]
        assert facts.opening_ms == 1000 and facts.closing_ms == 2000

    def test_suppression_of_authentic_stale_evidence_is_the_inversion(self):
        """An implementation refusing admission on freshness grounds
        conceals exactly the discrepancies the evidence layer exists to
        expose: this test fails if admission is ever freshness-conditional."""
        svc, _ = make_service()
        for moment in (2000, 2001, 999_000_000):
            out = svc.admit_evidence(
                event_id=f"e-{moment}", evidence_identity=f"ev-{moment}",
                evidence_bytes=f"evidence-{moment}".encode(),
                opening_ms=1000, closing_ms=2000, now_ms=moment,
            )
            assert out.admitted, f"authentic evidence suppressed at {moment}: the concealment inversion"
        assert len(svc.reconstruct().evidence) == 3

    def test_inauthentic_rejected_entirely(self):
        svc, store = make_service(verifier=refusing_verifier)
        out = svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"forged",
            opening_ms=1000, closing_ms=2000, now_ms=1500,
        )
        assert not out.authentic and not out.admitted and not out.eligible
        assert store.head_position() == 0
        assert not svc.reconstruct().evidence

    def test_admission_grants_nothing(self):
        """The second inversion: admission is record-keeping, never
        authority. The evidence surface exposes no authority-granting
        interpretation of admission: the outcome carries determinations,
        and nothing in the registry converts them into an effect."""
        svc, _ = make_service()
        out = svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"evidence",
            opening_ms=1000, closing_ms=2000, now_ms=1500,
        )
        assert out.admitted and out.eligible
        # the record is evidence state, disjoint from every authority
        # state the registry keeps: no consumption, no mark, no challenge
        state = svc.reconstruct()
        assert not state.consumptions and not state.marks and not state.challenges

    def test_redelivery_present_tense_eligibility(self):
        """Byte-identical re-presentation after the window: admission is
        historical fact, eligibility is evaluated fresh and is false,
        because no recorded acceptance ever confers temporal eligibility."""
        svc, store = make_service()
        svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"evidence",
            opening_ms=1000, closing_ms=2000, now_ms=1500,
        )
        head_before = store.head_position()
        again = svc.admit_evidence(
            event_id="e2", evidence_identity="ev-1", evidence_bytes=b"evidence",
            opening_ms=1000, closing_ms=2000, now_ms=5000,
        )
        assert again.outcome.disposition == "redelivery"
        assert again.admitted
        assert not again.eligible
        assert store.head_position() == head_before

    def test_redelivery_inside_window_reports_present_tense_true(self):
        svc, _ = make_service()
        svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"evidence",
            opening_ms=1000, closing_ms=2000, now_ms=1100,
        )
        again = svc.admit_evidence(
            event_id="e2", evidence_identity="ev-1", evidence_bytes=b"evidence",
            opening_ms=1000, closing_ms=2000, now_ms=1900,
        )
        assert again.outcome.disposition == "redelivery"
        assert again.eligible

    def test_conflicting_evidence_content_follows_the_matrix(self):
        svc, _ = make_service()
        svc.admit_evidence(
            event_id="e1", evidence_identity="ev-1", evidence_bytes=b"content-A",
            opening_ms=1000, closing_ms=2000, now_ms=1500,
        )
        conflict = svc.admit_evidence(
            event_id="e2", evidence_identity="ev-1", evidence_bytes=b"content-B",
            opening_ms=1000, closing_ms=2000, now_ms=1501,
        )
        assert conflict.outcome.disposition == "conflict-refused"
        assert not conflict.admitted
        assert "ev-1" in svc.reconstruct().conflicts

    def test_evidence_record_survives_restart(self):
        import tempfile
        from mandata.experimental.sqlitestore import SqliteAuthoritativeStore
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/store.db"
            store = SqliteAuthoritativeStore(path)
            svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=accepting_verifier)
            svc.admit_evidence(
                event_id="e1", evidence_identity="ev-1", evidence_bytes=b"evidence",
                opening_ms=1000, closing_ms=2000, now_ms=1500,
            )
            store.close()
            store2 = SqliteAuthoritativeStore(path)
            state = fold_freshness_events(store2.events_to())
            assert "ev-1" in state.evidence
            assert state.evidence["ev-1"].closing_ms == 2000
            store2.close()


class TestC2IndependentLayers:
    """The C2 resolution demonstrated: freshness state is independent per
    layer, so refreshing any one layer changes nothing in the others,
    while the window semantics they share is exactly one arithmetic."""

    def test_advancing_one_scope_changes_nothing_in_others(self):
        svc, store = make_service()
        svc.advance_mark(event_id="m1", mark_scope="credential-revalidation", ordering_signal=100, artifact_bytes=b"sig-1", now_ms=1000, permissibility=lambda *a: None)
        svc.advance_mark(event_id="m2", mark_scope="dispatch-revalidation", ordering_signal=50, artifact_bytes=b"sig-2", now_ms=1001, permissibility=lambda *a: None)
        before = dict(svc.reconstruct().marks)
        head_before = store.head_position()
        svc.advance_mark(event_id="m3", mark_scope="credential-revalidation", ordering_signal=200, artifact_bytes=b"sig-3", now_ms=1002, permissibility=lambda *a: None)
        after = svc.reconstruct().marks
        assert after["credential-revalidation"] == 200
        assert after["dispatch-revalidation"] == 50 == before["dispatch-revalidation"]
        # and unrelated freshness facts are untouched: no registration,
        # consumption, challenge or evidence state materialized
        state = svc.reconstruct()
        assert not state.registrations and not state.consumptions and not state.challenges and not state.evidence

    def test_one_window_arithmetic_shared_everywhere(self):
        """There is exactly one window evaluation in the implementation,
        and every artifact class consumes it: the divergent reading the
        C2 race would exploit does not exist."""
        import inspect
        from mandata.experimental import freshness as freshness_module
        source = inspect.getsource(freshness_module)
        # window arithmetic exists exactly once and every evaluation
        # routes through it
        assert source.count("def evaluate_window") == 1
        assert "def evaluate_opening" not in source and "def evaluate_closing" not in source


class TestConstructionAudits:
    """Construction-level pins the contract requires: properties that
    hold by the shape of the implementation rather than by test inputs."""

    def test_no_tolerance_parameter_exists(self):
        """No clock tolerance participates in any authority-path
        evaluation, pinned by construction audit: the module surface
        carries no tolerance or skew parameter anywhere."""
        import inspect
        from mandata.experimental import freshness as freshness_module
        source = inspect.getsource(freshness_module).lower()
        for forbidden in ("tolerance", "skew", "leeway", "grace_period", "clock_slack"):
            assert forbidden not in source, f"forbidden tolerance machinery present: {forbidden}"
        for name in ("validate_window", "evaluate_window", "evaluate_issuance", "strictly_exceeds"):
            signature = inspect.signature(getattr(freshness_module, name))
            for parameter in signature.parameters.values():
                assert "tolerance" not in parameter.name and "skew" not in parameter.name

    def test_default_minting_uses_host_cryptographic_randomness(self):
        """Seeded generation is confined to conformance tooling: the
        production-shaped minting path consumes the host cryptographic
        source by construction, and two mintings diverge."""
        svc, _ = make_service()
        _, first = svc.mint_challenge(event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=5000, now_ms=10_000)
        _, second = svc.mint_challenge(event_id="m2", verifier_identity="v", purpose="p", valid_for_ms=5000, now_ms=10_001)
        assert first != second, "independent mintings must never collide: host randomness is the default"
        import inspect
        from mandata.experimental import freshness as freshness_module
        assert "secrets.token_bytes" in inspect.getsource(freshness_module)

    def test_evaluation_time_is_the_committed_time(self):
        """One trusted-time input governs each act: evaluation and
        application cannot diverge because there is nothing to diverge
        from. The committed record carries exactly the evaluation time."""
        svc, store = make_service()
        svc.mint_challenge(event_id="m1", verifier_identity="v", purpose="p", valid_for_ms=1000, now_ms=10_000)
        artifact = minted_artifact(svc, "m1") if False else None
        # consume at the final valid instant: acceptance at closing - 1
        out, artifact_bytes = None, None
        svc2, _ = make_service()
        mint, artifact_bytes = svc2.mint_challenge(event_id="x1", verifier_identity="v", purpose="p", valid_for_ms=1000, now_ms=10_000)
        accepted = svc2.consume_challenge(
            event_id="x2", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof", now_ms=10_999,
        )
        assert accepted.committed
        applied = svc2._store.events_to()[-1]
        assert applied.applied_at_ms == 10_999
        # and at the exact closing instant the identical construction refuses
        refused = svc2.consume_challenge(
            event_id="x3", challenge_bytes=artifact_bytes, expected_verifier="v",
            expected_purpose="p", context_binding="proof-2", now_ms=11_000,
        )
        assert not refused.committed


class TestP2Composition:
    """Cross-artifact composition with domain separation: replay of one
    artifact type's bytes against another type's verification is refused
    at the P2 layer, while P8 independently owns temporal and uniqueness
    discipline. Neither layer does the other's job."""

    def test_cross_purpose_replay_refused_at_domain_separation(self):
        from nacl.signing import SigningKey
        from mandata.experimental.signatures import PROFILE_ED25519, sign_payload, verify_payload
        sk = SigningKey(b"\x0b" * 32)
        artifact = b"cross-type-replay-target"
        # a proof minted for the lifecycle purpose
        foreign_proof = sign_payload(sk, PROFILE_ED25519, "lifecycle-act", "test-authority", 1, artifact)

        def freshness_verifier(artifact_bytes, proofs):
            proof = (proofs or {}).get("authority")
            if proof is None:
                return "no proof"
            decision = verify_payload(
                sk.verify_key, proof, PROFILE_ED25519, "freshness-artifact", artifact_bytes,
                expected_signer="test-authority",
            )
            return True if decision.valid else f"signature invalid: {decision.reason}"

        svc, store = make_service(verifier=freshness_verifier)
        out = svc.register_artifact(
            event_id="e1", artifact_identity="a1", artifact_bytes=artifact,
            now_ms=1000, proofs={"authority": foreign_proof},
        )
        # P2 refuses the purpose confusion before P8 state is touched
        assert out.disposition == "refused"
        assert "unauthenticated" in out.refusal
        assert store.head_position() == 0
        assert not svc.reconstruct().registrations

    def test_p8_uniqueness_independent_of_p2_authentication(self):
        """The composition direction: a properly authenticated artifact
        passes P2 and is then subject to P8's own discipline, so the two
        defenses compose rather than overlap."""
        from nacl.signing import SigningKey
        from mandata.experimental.signatures import PROFILE_ED25519, sign_payload, verify_payload
        sk = SigningKey(b"\x0c" * 32)

        def verifier(artifact_bytes, proofs):
            proof = (proofs or {}).get("authority")
            if proof is None:
                return "no proof"
            decision = verify_payload(
                sk.verify_key, proof, PROFILE_ED25519, "freshness-artifact", artifact_bytes,
                expected_signer="test-authority",
            )
            return True if decision.valid else f"signature invalid: {decision.reason}"

        svc, _ = make_service(verifier=verifier)
        artifact = b"properly-authenticated"
        proofs = {"authority": sign_payload(sk, PROFILE_ED25519, "freshness-artifact", "test-authority", 1, artifact)}
        first = svc.register_artifact(event_id="e1", artifact_identity="a1", artifact_bytes=artifact, now_ms=1000, proofs=proofs)
        assert first.committed
        second = svc.register_artifact(event_id="e2", artifact_identity="a1", artifact_bytes=artifact, now_ms=1001, proofs=proofs)
        # authentic, so P2 passes it; P8's own uniqueness discipline
        # resolves the re-presentation to redelivery
        assert second.disposition == "redelivery"
