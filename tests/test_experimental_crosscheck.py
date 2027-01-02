"""P6 cross-check comparison and checkpoint tests (EXPERIMENTAL)."""

import pytest

from mandata.experimental.checkpoints import CheckpointError, CheckpointStore
from mandata.experimental.crosscheck import (
    CONSISTENT,
    DIVERGENT,
    INCOMPARABLE,
    INSUFFICIENT,
    REGRESSIVE,
    Commitment,
    CrossCheckError,
    compare_commitments,
)
from mandata.experimental.store import AuthoritativeStore
from mandata.experimental.trustchain import chain_head, sequence_identity_for

DOMAIN = "crosscheck-domain"


def make_events(n=4, seed=b"event-"):
    store = AuthoritativeStore()
    base = 1700000000000
    for i in range(1, n + 1):
        store.transact(
            expected_position=i - 1,
            event_id=f"ev-{i}",
            event_bytes=seed + bytes([i]),
            kind="registration-event",
            now_ms=base + i * 1000,
            authorize=lambda h: None,
            proofs={"authorization": b"sig-" + bytes([i])},
        )
    return store.events_to()


def commitment_for(events, position, domain=DOMAIN, seq=None, version=1):
    return Commitment(
        trust_domain=domain,
        sequence_identity=seq or sequence_identity_for(domain, events[0].event_bytes),
        chain_format_version=version,
        position=position,
        chain_head=chain_head(events[:position], domain),
    )


class TestComparisonOutcomes:
    def test_trivial_equality_consistent(self):
        events = make_events()
        c = commitment_for(events, 2)
        assert compare_commitments(c, c).outcome == CONSISTENT

    def test_same_position_different_heads_divergent(self):
        events = make_events()
        other = make_events(seed=b"other-")
        c1 = commitment_for(events, 2)
        c2 = commitment_for(other, 2, seq=c1.sequence_identity)
        result = compare_commitments(c1, c2)
        assert result.outcome == DIVERGENT

    def test_extension_verified_consistent(self):
        events = make_events()
        c2 = commitment_for(events, 2)
        c4 = commitment_for(events, 4)
        result = compare_commitments(c2, c4, events)
        assert result.outcome == CONSISTENT

    def test_extension_needs_content(self):
        events = make_events()
        c2 = commitment_for(events, 2)
        c4 = commitment_for(events, 4)
        assert compare_commitments(c2, c4).outcome == INSUFFICIENT
        assert compare_commitments(c2, c4, events[:3]).outcome == INSUFFICIENT

    def test_short_content_never_divergent(self):
        """Acceptance clarification 2: short or unavailable sequences produce
        insufficient_evidence at the comparison boundary, never divergent."""
        events = make_events()
        c2 = commitment_for(events, 2)
        c4 = commitment_for(events, 4)
        result = compare_commitments(c2, c4, events[:1])
        assert result.outcome == INSUFFICIENT
        assert result.outcome != DIVERGENT

    def test_substituted_history_divergent(self):
        events = make_events()
        substituted = make_events(seed=b"forge-")
        c2 = commitment_for(events, 2)
        # attacker presents a fabricated longer sequence that recomputes to
        # some head they committed at position 4
        forged_c4 = commitment_for(substituted, 4, seq=c2.sequence_identity)
        result = compare_commitments(c2, forged_c4, substituted)
        assert result.outcome == DIVERGENT

    def test_content_not_matching_later_commitment_is_insufficient(self):
        events = make_events()
        other = make_events(seed=b"other-")
        c2 = commitment_for(events, 2)
        c4 = commitment_for(events, 4)
        # supplying content that does not recompute to the later head at all:
        # no evidence either way, certainly not divergence
        result = compare_commitments(c2, c4, other)
        assert result.outcome == INSUFFICIENT

    def test_regressive_outcome(self):
        events = make_events()
        c2 = commitment_for(events, 2)
        c4 = commitment_for(events, 4)
        assert compare_commitments(c4, c2).outcome == REGRESSIVE

    def test_incomparable_domains_identities_versions(self):
        events = make_events()
        c2 = commitment_for(events, 2)
        foreign = commitment_for(events, 2, domain="other-domain")
        assert compare_commitments(c2, foreign).outcome == INCOMPARABLE
        wrong_seq = commitment_for(events, 2, seq=bytes(32))
        assert compare_commitments(c2, wrong_seq).outcome == INCOMPARABLE
        wrong_version = commitment_for(events, 2, version=2)
        assert compare_commitments(c2, wrong_version).outcome == INCOMPARABLE

    def test_malformed_commitments_refuse(self):
        events = make_events()
        with pytest.raises(CrossCheckError):
            Commitment("", bytes(32), 1, 1, bytes(32))
        with pytest.raises(CrossCheckError):
            Commitment(DOMAIN, b"short", 1, 1, bytes(32))
        with pytest.raises(CrossCheckError):
            Commitment(DOMAIN, bytes(32), 1, 0, bytes(32))
        with pytest.raises(CrossCheckError):
            Commitment(DOMAIN, bytes(32), 1, 1, b"short")
        with pytest.raises(CrossCheckError):
            compare_commitments("not-a-commitment", commitment_for(events, 1))


class TestCheckpointStore:
    def setup_method(self):
        self.events = make_events()
        self.seq = sequence_identity_for(DOMAIN, self.events[0].event_bytes)
        self.store = CheckpointStore({DOMAIN: self.seq})

    def record(self, position, events=None, prov="test-medium"):
        c = commitment_for(self.events, position)
        return self.store.record(c, prov, 1700000000000 + position, events or self.events)

    def test_first_checkpoint_recorded(self):
        outcome = self.record(2)
        assert outcome.outcome == CONSISTENT
        assert outcome.accepted
        assert self.store.max_position(self.seq) == 2

    def test_monotonic_advancement_with_extension(self):
        self.record(2)
        outcome = self.record(4)
        assert outcome.outcome == CONSISTENT
        assert self.store.max_position(self.seq) == 4

    def test_advancement_requires_extension_evidence(self):
        self.record(2)
        c4 = commitment_for(self.events, 4)
        outcome = self.store.record(c4, "test-medium", 1700000000004, None)
        assert outcome.outcome == INSUFFICIENT
        assert not outcome.accepted
        assert self.store.max_position(self.seq) == 2

    def test_regression_never_accepted_as_current(self):
        self.record(4)
        outcome = self.record(2)
        assert outcome.outcome == REGRESSIVE
        assert not outcome.accepted
        assert self.store.max_position(self.seq) == 4
        # but the evidence is retained, non-destructively
        assert len(self.store.retained(self.seq)) == 2

    def test_divergence_preserved_as_evidence(self):
        self.record(2)
        forged = make_events(seed=b"forge-")
        c2f = commitment_for(forged, 2, seq=self.seq)
        outcome = self.store.record(c2f, "suspicious-source", 1700000000002, forged)
        assert outcome.outcome == DIVERGENT
        assert not outcome.accepted
        assert len(self.store.retained(self.seq)) == 2

    def test_unexpected_sequence_refuses_silent_continuity(self):
        rebooted = make_events(seed=b"reboot-")
        new_seq = sequence_identity_for(DOMAIN, rebooted[0].event_bytes)
        c = commitment_for(rebooted, 1, seq=new_seq)
        outcome = self.store.record(c, "test-medium", 1700000000001, rebooted)
        assert outcome.outcome == "unexpected_sequence"
        assert not outcome.accepted
        # accrue predecessor checkpoints before the re-bootstrap
        self.record(2)
        assert self.store.max_position(self.seq) == 2
        # explicitly authorized, the new sequence accrues its own history
        self.store.authorize_sequence(DOMAIN, new_seq)
        outcome2 = self.store.record(c, "test-medium", 1700000000001, rebooted)
        assert outcome2.outcome == CONSISTENT
        # the predecessor sequence is frozen history: its retained evidence
        # remains queryable intact, but it accepts no new commitments,
        # because a dead sequence that still grows is a fork in progress
        assert self.store.max_position(self.seq) == 2
        assert len(self.store.retained(self.seq)) == 1
        assert self.store.max_position(new_seq) == 1
        stale = self.store.record(commitment_for(self.events, 2), "test-medium", 1700000000002, self.events)
        assert stale.outcome == "unexpected_sequence"

    def test_absent_reference_is_absent_not_consistent(self):
        foreign_seq = sequence_identity_for("never-seen", b"genesis-bytes")
        assert self.store.max_position(foreign_seq) == 0
        assert self.store.retained(foreign_seq) == ()

    def test_configuration_copied_at_construction(self):
        config = {DOMAIN: self.seq}
        store = CheckpointStore(config)
        config[DOMAIN] = bytes(32)  # caller mutation after binding
        c = commitment_for(self.events, 1)
        outcome = store.record(c, "p", 1700000000001, self.events)
        assert outcome.outcome == CONSISTENT

    def test_strict_inputs(self):
        with pytest.raises(CheckpointError):
            CheckpointStore({"": self.seq})
        with pytest.raises(CheckpointError):
            CheckpointStore({DOMAIN: b"short"})
        c = commitment_for(self.events, 1)
        with pytest.raises(CheckpointError):
            self.store.record(c, "", 1700000000001, self.events)
        with pytest.raises(CheckpointError):
            self.store.record(c, "p", -1, self.events)
        with pytest.raises(CheckpointError):
            self.store.record("not-a-commitment", "p", 1700000000001, self.events)
