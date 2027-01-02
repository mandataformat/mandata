"""P6 trust-sequence chain construction tests (EXPERIMENTAL).

Pins the canonical chain contract: deterministic byte-exact construction,
totality (dense positions or failure), sequence identity derivation and
separation, proof-order independence, and the extension check. Cross-language
byte-identity is pinned by the vector suite in the scenario tests; these
tests pin the security semantics.
"""

import hashlib

import pytest

from mandata.experimental.store import AuthoritativeStore
from mandata.experimental.trustchain import (
    CHAIN_FORMAT_VERSION,
    GENESIS_PREDECESSOR,
    ChainError,
    chain_head,
    compute_link_hash,
    encode_proofs,
    sequence_identity_for,
    verify_extension,
)

DOMAIN = "chain-test-domain"


def commit_event(store, position, event_bytes, proofs, now_ms, event_id=None):
    """Commit a raw event through the store's single mutation path with a
    trivially accepting authorization, so tests exercise exactly the real
    retention shapes the chain consumes."""
    eid = event_id or hashlib.sha256(event_bytes).hexdigest()
    result = store.transact(
        expected_position=position - 1,
        event_id=eid,
        event_bytes=event_bytes,
        kind="registration-event",
        now_ms=now_ms,
        authorize=lambda history: None,
        proofs=proofs,
    )
    assert result.committed, result.reason
    return result


def make_store_with_events(n=3, domain=DOMAIN):
    store = AuthoritativeStore()
    base = 1700000000000
    for i in range(1, n + 1):
        commit_event(
            store,
            i,
            b"event-bytes-" + bytes([i]) + b"-" + domain.encode(),
            {"authorization": b"sig-auth-" + bytes([i]), "control": b"sig-control-" + bytes([i])},
            base + i * 1000,
        )
    return store


class TestChainConstruction:
    def test_chain_head_deterministic(self):
        store = make_store_with_events()
        events = store.events_to()
        h1 = chain_head(events, DOMAIN)
        h2 = chain_head(events, DOMAIN)
        assert h1 == h2
        assert isinstance(h1, bytes) and len(h1) == 32

    def test_chain_head_depends_on_every_retained_input(self):
        store = make_store_with_events()
        events = list(store.events_to())
        base = chain_head(events, DOMAIN)
        # Any mutation of any committed input must change the head. Build
        # variants through fresh stores rather than mutating frozen objects.
        for tamper in ("event_bytes", "proofs", "applied_at_ms"):
            store2 = AuthoritativeStore()
            for i, ev in enumerate(events, start=1):
                eb = ev.event_bytes if tamper != "event_bytes" or i != 2 else ev.event_bytes + b"x"
                pr = ev.proofs if tamper != "proofs" or i != 2 else {"authorization": b"forged"}
                at = ev.applied_at_ms if tamper != "applied_at_ms" or i != 2 else ev.applied_at_ms + 1
                commit_event(store2, i, eb, pr, at, event_id=ev.event_id)
            assert chain_head(store2.events_to(), DOMAIN) != base, tamper

    def test_proof_order_does_not_affect_encoding(self):
        a = encode_proofs({"authorization": b"1", "control": b"2"})
        b = encode_proofs({"control": b"2", "authorization": b"1"})
        assert a == b

    def test_proof_null_encodes_distinctly_from_absence_and_bytes(self):
        with_null = encode_proofs({"control": None})
        empty = encode_proofs({})
        with_bytes = encode_proofs({"control": b""})
        assert len({with_null, empty, with_bytes}) == 3

    def test_genesis_predecessor_is_empty_fixed_value(self):
        assert GENESIS_PREDECESSOR == bytes(32)
        assert CHAIN_FORMAT_VERSION == 1


class TestTotality:
    def test_non_dense_positions_refuse(self):
        import dataclasses

        store = make_store_with_events()
        events = list(store.events_to())
        # The honest non-dense case: position 2 missing, position 3 present.
        gapped = [dataclasses.replace(events[0], position=1), dataclasses.replace(events[2], position=3)]
        with pytest.raises(ChainError, match="dense"):
            chain_head(gapped, DOMAIN)
        # Duplicated positions are equally non-dense.
        duplicated = [events[0], dataclasses.replace(events[0], position=1), dataclasses.replace(events[1], position=2)]
        with pytest.raises(ChainError, match="dense"):
            chain_head(duplicated, DOMAIN)

    def test_empty_sequence_has_no_head(self):
        with pytest.raises(ChainError, match="empty"):
            chain_head([], DOMAIN)

    def test_malformed_inputs_refuse(self):
        store = make_store_with_events(1)
        ev = store.events_to()[0]
        with pytest.raises(ChainError):
            compute_link_hash(DOMAIN, b"short", 1, ev.event_bytes, {}, ev.applied_at_ms, GENESIS_PREDECESSOR)
        with pytest.raises(ChainError):
            compute_link_hash(DOMAIN, bytes(32), 0, ev.event_bytes, {}, ev.applied_at_ms, GENESIS_PREDECESSOR)
        with pytest.raises(ChainError):
            compute_link_hash(DOMAIN, bytes(32), True, ev.event_bytes, {}, ev.applied_at_ms, GENESIS_PREDECESSOR)
        with pytest.raises(ChainError):
            compute_link_hash(DOMAIN, bytes(32), 1, b"", {}, ev.applied_at_ms, GENESIS_PREDECESSOR)
        with pytest.raises(ChainError):
            compute_link_hash(DOMAIN, bytes(32), 1, ev.event_bytes, {}, -1, GENESIS_PREDECESSOR)
        with pytest.raises(ChainError):
            compute_link_hash("", bytes(32), 1, ev.event_bytes, {}, ev.applied_at_ms, GENESIS_PREDECESSOR)

    def test_non_bytes_proof_refuses(self):
        with pytest.raises(ChainError):
            encode_proofs({"control": "not-bytes"})
        with pytest.raises(ChainError):
            encode_proofs({"": b"x"})


class TestSequenceIdentity:
    def test_identity_derivation_is_deterministic_and_content_bound(self):
        store = make_store_with_events(2)
        first = store.events_to()[0].event_bytes
        id1 = sequence_identity_for(DOMAIN, first)
        id2 = sequence_identity_for(DOMAIN, first)
        assert id1 == id2 and len(id1) == 32

    def test_identical_genesis_replay_derives_the_same_identity(self):
        """Acceptance clarification: an identical genesis replay must NOT
        establish a new sequence identity. Deterministic derivation makes
        replay produce the SAME identity, so the replayed sequence remains
        bound to the original's checkpoint continuity requirements and
        cannot masquerade as a fresh instantiation. Legitimate re-bootstrap
        requires a distinct, independently authorized genesis."""
        first = make_store_with_events(1).events_to()[0].event_bytes
        replayed = bytes(first)  # byte-identical replay
        assert sequence_identity_for(DOMAIN, first) == sequence_identity_for(DOMAIN, replayed)

    def test_rebootstrap_produces_different_identity(self):
        first = make_store_with_events(1).events_to()[0].event_bytes
        other = first + b"-different-genesis"
        assert sequence_identity_for(DOMAIN, first) != sequence_identity_for(DOMAIN, other)

    def test_domain_binds_identity(self):
        first = make_store_with_events(1).events_to()[0].event_bytes
        assert sequence_identity_for(DOMAIN, first) != sequence_identity_for("other-domain", first)

    def test_supplied_identity_must_match_derivation(self):
        store = make_store_with_events(2)
        events = store.events_to()
        correct = sequence_identity_for(DOMAIN, events[0].event_bytes)
        assert chain_head(events, DOMAIN, correct) == chain_head(events, DOMAIN)
        with pytest.raises(ChainError, match="identity"):
            chain_head(events, DOMAIN, bytes(32))


class TestExtensionVerification:
    def test_extension_verified_over_growth(self):
        store = make_store_with_events(4)
        events = store.events_to()
        h2 = chain_head(events[:2], DOMAIN)
        assert verify_extension(events, DOMAIN, 2, h2) is True

    def test_extension_fails_for_divergent_history(self):
        store = make_store_with_events(4)
        events = store.events_to()
        wrong = bytes(32)
        assert verify_extension(events, DOMAIN, 2, wrong) is False

    def test_short_sequence_is_undecidable_not_consistent(self):
        store = make_store_with_events(4)
        events = store.events_to()
        h2 = chain_head(events[:2], DOMAIN)
        assert verify_extension(events[:1], DOMAIN, 2, h2) is False

    def test_malformed_extension_inputs_raise(self):
        store = make_store_with_events(2)
        events = store.events_to()
        with pytest.raises(ChainError):
            verify_extension(events, DOMAIN, 0, bytes(32))
        with pytest.raises(ChainError):
            verify_extension(events, DOMAIN, 1, b"short")
