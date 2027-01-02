"""P6 anchor/observation artifact and medium tests (EXPERIMENTAL)."""

import pytest
from nacl.signing import SigningKey

from mandata.experimental.anchors import (
    AnchorError,
    build_anchor_artifact,
    create_anchor,
    decode_anchor,
    decode_anchor_context,
    decode_observation,
    encode_anchor_context,
    encode_observation,
    validate_anchor,
)
from mandata.experimental.medium import InMemoryMedium, MediumUnavailable
from mandata.experimental.store import AuthoritativeStore
from mandata.experimental.trustchain import chain_head, sequence_identity_for

DOMAIN = "anchor-test-domain"


def make_medium(now=1700000000000):
    state = {"now": now}
    medium = InMemoryMedium("test-medium-1", SigningKey(bytes(range(32))), lambda: state["now"])
    return medium, state


def make_events(n=3):
    store = AuthoritativeStore()
    base = 1700000000000
    for i in range(1, n + 1):
        store.transact(
            expected_position=i - 1,
            event_id=f"ev-{i}",
            event_bytes=b"event-" + bytes([i]),
            kind="registration-event",
            now_ms=base + i * 1000,
            authorize=lambda h: None,
            proofs={"authorization": b"sig-" + bytes([i])},
        )
    return store.events_to()


class TestAnchorContext:
    def test_context_round_trip(self):
        events = make_events()
        seq = sequence_identity_for(DOMAIN, events[0].event_bytes)
        head = chain_head(events, DOMAIN)
        ctx = encode_anchor_context(DOMAIN, seq, 3, head)
        values = decode_anchor_context(ctx)
        assert values["trust_domain"] == DOMAIN
        assert values["sequence_identity"] == seq
        assert values["position"] == 3
        assert values["chain_head"] == head
        assert values["chain_format_version"] == 1

    def test_context_validation_strict(self):
        with pytest.raises(AnchorError):
            encode_anchor_context("", bytes(32), 1, bytes(32))
        with pytest.raises(AnchorError):
            encode_anchor_context(DOMAIN, b"short", 1, bytes(32))
        with pytest.raises(AnchorError):
            encode_anchor_context(DOMAIN, bytes(32), 0, bytes(32))
        with pytest.raises(AnchorError):
            encode_anchor_context(DOMAIN, bytes(32), 1, b"short")

    def test_malformed_context_refuses(self):
        with pytest.raises(AnchorError):
            decode_anchor_context(b"not-canonical")
        with pytest.raises(AnchorError):
            decode_anchor_context(b"")


class TestAnchorArtifacts:
    def test_create_and_validate_anchor(self):
        events = make_events()
        medium, _ = make_medium()
        artifact = create_anchor(events, DOMAIN, 3, medium)
        result = validate_anchor(artifact, medium)
        assert result.valid, result.reason
        assert result.anchor.context["position"] == 3
        assert result.anchor.context["chain_head"] == chain_head(events, DOMAIN)

    def test_wrong_medium_identity_refuses(self):
        events = make_events()
        medium, _ = make_medium()
        other = InMemoryMedium("test-medium-2", SigningKey(bytes(range(32, 64))), lambda: 1700000000000)
        artifact = create_anchor(events, DOMAIN, 2, medium)
        result = validate_anchor(artifact, other)
        assert not result.valid
        assert result.reason == "medium_identity_mismatch"

    def test_tampered_proof_refuses(self):
        events = make_events()
        medium, _ = make_medium()
        artifact = create_anchor(events, DOMAIN, 2, medium)
        decoded = decode_anchor(artifact)
        tampered = build_anchor_artifact(decoded.context_bytes, decoded.medium_identity, b"forged-proof")
        result = validate_anchor(tampered, medium)
        assert not result.valid
        assert result.reason == "medium_proof_invalid"

    def test_proof_for_different_commitment_invalid(self):
        events = make_events()
        medium, _ = make_medium()
        a2 = create_anchor(events, DOMAIN, 2, medium)
        a3 = create_anchor(events, DOMAIN, 3, medium)
        d2, d3 = decode_anchor(a2), decode_anchor(a3)
        # proof of the position-3 anchor presented against the position-2 context
        swapped = build_anchor_artifact(d2.context_bytes, d2.medium_identity, d3.medium_proof)
        result = validate_anchor(swapped, medium)
        assert not result.valid

    def test_medium_unavailable_raises_not_invalid(self):
        events = make_events()
        medium, _ = make_medium()
        medium.set_available(False)
        with pytest.raises(MediumUnavailable):
            create_anchor(events, DOMAIN, 2, medium)

    def test_idempotent_resubmission(self):
        medium, _ = make_medium()
        commitment = b"some-commitment-bytes"
        p1 = medium.submit(commitment)
        p2 = medium.submit(commitment)
        assert p1 == p2

    def test_malformed_artifacts_refuse_validation_not_crash(self):
        medium, _ = make_medium()
        result = validate_anchor(b"garbage", medium)
        assert not result.valid
        assert result.reason.startswith("malformed")


class TestObservations:
    def test_observation_round_trip(self):
        events = make_events()
        seq = sequence_identity_for(DOMAIN, events[0].event_bytes)
        head = chain_head(events, DOMAIN)
        obs = encode_observation(DOMAIN, seq, 3, head, 1700000005000, "consumer-1", "deployment-tls")
        values = decode_observation(obs)
        assert values["observer"] == "consumer-1"
        assert values["chain_head"] == head
        assert values["authentication"] == "deployment-tls"

    def test_observation_requires_complete_binding(self):
        events = make_events()
        seq = sequence_identity_for(DOMAIN, events[0].event_bytes)
        head = chain_head(events, DOMAIN)
        for bad_kwargs in (
            {"observer": ""},
            {"authentication": ""},
            {"observed_at_ms": -1},
            {"observed_at_ms": True},
        ):
            kwargs = {
                "trust_domain": DOMAIN,
                "sequence_identity": seq,
                "position": 3,
                "chain_head_bytes": head,
                "observed_at_ms": 1700000005000,
                "observer": "consumer-1",
                "authentication": "deployment-tls",
            }
            kwargs.update(bad_kwargs)
            with pytest.raises(AnchorError):
                encode_observation(**kwargs)
