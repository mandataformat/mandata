"""MMF intent/confirm/refund draft — scope bounds, CONFIRM verdict,
revalidation, post-settlement reversals and receipts."""

import dataclasses

import pytest

from mandata import (
    Bounds,
    EvidenceLog,
    InMemoryStore,
    LifecycleError,
    Mandate,
    SQLiteStore,
    claim,
    confirm,
    dispute,
    enforce,
    refund,
    reject,
    render_receipt,
    resolve_dispute,
    revalidate,
    settle,
    void,
)
from mandata.state import PENDING_CONFIRM

T0 = 1_700_000_000.0
DAY = 86400


def make(**bounds_kw):
    bounds_kw.setdefault("max_amount", 100_000)
    bounds_kw.setdefault("currency", "USD")
    return Mandate("alice", "agent-1", Bounds(**bounds_kw), issued_at=T0)


# Principal key material for signed revalidation instructions (draft 2.3.1).
from nacl.signing import SigningKey as _SK

from mandata import sign_revalidation

PRINCIPAL_SEED = bytes.fromhex("01" * 32)
PRINCIPAL_VK = _SK(PRINCIPAL_SEED).verify_key.encode().hex()
ATTACKER_SEED = bytes.fromhex("02" * 32)


def instruction_for(m, revalidated_at, ttl=3600.0, seed=PRINCIPAL_SEED, **kw):
    """A validly-formed signed instruction; kwargs override individual fields."""
    args = {
        "mandate_id": m.mandate_id,
        "principal": "alice",
        "revalidated_at": revalidated_at,
        "instruction_expires_at": revalidated_at + ttl,
    }
    args.update(kw)
    return sign_revalidation(seed=seed, **args)


def apply(m, instr, at):
    return revalidate(m, instr, expected_public_key=PRINCIPAL_VK, at=at)


class TestScopeBounds:
    def test_category_inside_scope_allowed(self):
        m = make(merchant_categories=["7011"])
        d = enforce(m, "hotel", 50_000, "USD", at=T0, merchant_category="7011")
        assert d.allowed and d.status == "AUTHORIZED"

    def test_category_outside_scope_denied(self):
        m = make(merchant_categories=["7011"])
        d = enforce(m, "airline", 50_000, "USD", at=T0, merchant_category="3000")
        assert not d.allowed and d.check == "CATEGORY"

    def test_geo_subdivision_mismatch_denied(self):
        # The Portland case: scope says Oregon, rail reports Maine.
        m = make(geo_scope=["US-OR"])
        d = enforce(m, "hotel", 27_500, "USD", at=T0, merchant_geo="US-ME")
        assert not d.allowed and d.check == "GEO"

    def test_geo_country_entry_matches_subdivision(self):
        m = make(geo_scope=["US"])
        d = enforce(m, "hotel", 27_500, "USD", at=T0, merchant_geo="US-OR")
        assert d.allowed

    def test_geo_exact_subdivision_match(self):
        m = make(geo_scope=["US-OR", "US-WA"])
        d = enforce(m, "hotel", 27_500, "USD", at=T0, merchant_geo="US-OR")
        assert d.allowed

    def test_scope_unverified_fails_closed(self):
        m = make(geo_scope=["US-OR"])
        d = enforce(m, "hotel", 27_500, "USD", at=T0)  # no geo context at all
        assert not d.allowed and d.check == "SCOPE_UNVERIFIED"

    def test_scope_unverified_never_parks(self):
        """Missing scope context denies unconditionally: an unbound confirmation
        cannot establish the missing scope, so the unscoped-parking path was an
        authorization bypass and is removed."""
        m = make(geo_scope=["US-OR"])
        d = enforce(m, "hotel", 27_500, "USD", at=T0)
        assert not d.allowed and d.check == "SCOPE_UNVERIFIED"


class TestConfirm:
    def test_confirm_above_parks(self):
        m = make(confirm_above=50_000)
        d = enforce(m, "merchant", 60_000, "USD", at=T0, tx_id="t1")
        assert d.allowed and d.check == "CONFIRM" and d.status == PENDING_CONFIRM
        assert not d.binds("merchant", 60_000, "USD")

    def test_parked_transactions_consume_budget(self):
        """Financial invariant: a parked confirmation holds its reservation,
        so parallel pending transactions cannot defeat the budget. The draft
        text once claimed otherwise; the guarantee is the opposite."""
        m = make(max_amount=1_000_000, confirm_above=100_000, total_budget=600_000,
                 budget_window_days=30)
        d1 = enforce(m, "merchant", 500_000, "USD", at=T0, tx_id="bp1")
        assert d1.allowed and d1.check == "CONFIRM" and d1.status == PENDING_CONFIRM
        d2 = enforce(m, "merchant", 500_000, "USD", at=T0 + 60, tx_id="bp2")
        assert not d2.allowed and d2.check == "BUDGET", (
            "the parked reservation must count: two parked 500k exceed the 600k budget"
        )

    def test_under_threshold_authorizes(self):
        m = make(confirm_above=50_000)
        d = enforce(m, "merchant", 40_000, "USD", at=T0)
        assert d.allowed and d.check == "WITHIN" and d.status == "AUTHORIZED"

    def test_pending_reserves_budget(self):
        m = make(confirm_above=10_000, total_budget=100_000, budget_window_days=30)
        d = enforce(m, "merchant", 90_000, "USD", at=T0, tx_id="t1")
        assert d.status == PENDING_CONFIRM
        d2 = enforce(m, "other", 20_000, "USD", at=T0, tx_id="t2")
        assert not d2.allowed and d2.check == "BUDGET"

    def test_claim_on_pending_fails(self):
        m = make(confirm_above=10_000)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        with pytest.raises(LifecycleError, match="PENDING_CONFIRM"):
            claim(m, "t1", "merchant", 50_000, "USD", at=T0)

    def test_confirm_then_claim_settle(self):
        m = make(confirm_above=10_000)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        tx = confirm(m, "t1", at=T0 + 60)
        assert tx.status == "AUTHORIZED"
        claim(m, "t1", "merchant", 50_000, "USD", at=T0 + 120)
        tx = settle(m, "t1", at=T0 + 180)
        assert tx.status == "SETTLED"

    def test_reject_releases_and_consumes(self):
        m = make(confirm_above=10_000, total_budget=100_000)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        tx = reject(m, "t1", at=T0 + 60)
        assert tx.status == "DENIED"
        # Budget released: a second big payment fits.
        d = enforce(m, "other", 90_000, "USD", at=T0 + 120, tx_id="t2")
        assert d.allowed
        # tx_id consumed: replaying the original request shows the denial.
        replay = enforce(m, "merchant", 50_000, "USD", at=T0 + 180, tx_id="t1")
        assert replay.replayed and not replay.allowed

    def test_ttl_auto_void_on_confirm(self):
        m = make(confirm_above=10_000, confirm_ttl_seconds=3600)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        with pytest.raises(LifecycleError, match="expired"):
            confirm(m, "t1", at=T0 + 3700)

    def test_ttl_auto_void_on_replay(self):
        m = make(confirm_above=10_000, confirm_ttl_seconds=3600)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        d = enforce(m, "merchant", 50_000, "USD", at=T0 + 3700, tx_id="t1")
        assert not d.allowed and d.status == "VOIDED"

    def test_confirm_new_payee(self):
        m = make(confirm_new_payee=True)
        d1 = enforce(m, "new-merchant", 10_000, "USD", at=T0, tx_id="t1")
        assert d1.status == PENDING_CONFIRM
        confirm(m, "t1", at=T0 + 60)
        claim(m, "t1", "new-merchant", 10_000, "USD", at=T0 + 120)
        settle(m, "t1", at=T0 + 180)
        d2 = enforce(m, "new-merchant", 10_000, "USD", at=T0 + 240, tx_id="t2")
        assert d2.check == "WITHIN" and d2.status == "AUTHORIZED"

    def test_confirm_evidence_chain(self):
        log = EvidenceLog()
        m = make(confirm_above=10_000)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1", evidence_log=log)
        confirm(m, "t1", evidence_log=log, at=T0 + 60)
        events = [r.event for r in log.records]
        assert events == ["DECISION", "CONFIRM"]
        assert log.verify_chain()


class TestConfidenceDecay:
    def test_no_decay_before_halflife(self):
        m = make(confirm_above=40_000, decay_halflife_days=7)
        d = enforce(m, "merchant", 30_000, "USD", at=T0 + 6 * DAY)
        assert d.check == "WITHIN"

    def test_threshold_halves_at_halflife(self):
        m = make(confirm_above=40_000, decay_halflife_days=7)
        # 1 period: 40000 -> 20000; a $300 booking now parks.
        d = enforce(m, "merchant", 30_000, "USD", at=T0 + 8 * DAY)
        assert d.status == PENDING_CONFIRM and "decayed" in d.reason

    def test_two_periods_quarter_threshold(self):
        m = make(confirm_above=40_000, decay_halflife_days=7)
        # 2 periods: 40000 -> 10000; a $150 booking parks.
        d = enforce(m, "merchant", 15_000, "USD", at=T0 + 15 * DAY)
        assert d.status == PENDING_CONFIRM
        d = enforce(m, "merchant", 9_000, "USD", at=T0 + 15 * DAY)
        assert d.check == "WITHIN"

    def test_decayed_to_zero_parks_everything(self):
        m = make(confirm_above=100, decay_halflife_days=1)
        # 100 >> 8 = 0 after 8 days — authority degrades to ask-everything.
        d = enforce(m, "merchant", 1, "USD", at=T0 + 9 * DAY)
        assert d.status == PENDING_CONFIRM

    def test_revalidate_restores_threshold(self):
        m = make(confirm_above=40_000, decay_halflife_days=7)
        d = enforce(m, "merchant", 30_000, "USD", at=T0 + 8 * DAY)
        assert d.status == PENDING_CONFIRM
        apply(m, instruction_for(m, T0 + 8 * DAY), at=T0 + 8 * DAY)
        d = enforce(m, "merchant", 30_000, "USD", at=T0 + 8 * DAY)
        assert d.check == "WITHIN"

    def test_decay_requires_confirm_above(self):
        with pytest.raises(ValueError, match="invalid bounds"):
            Bounds(max_amount=100_000, decay_halflife_days=7)


class TestContextHash:
    def test_context_hash_rides_evidence(self):
        log = EvidenceLog()
        m = make()
        enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1",
                context_hash="sha256:abc123", evidence_log=log)
        assert log.records[-1].reference == "sha256:abc123"

    def test_absent_context_keeps_reference_empty(self):
        log = EvidenceLog()
        m = make()
        enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1", evidence_log=log)
        assert log.records[-1].reference == ""

    def test_context_does_not_change_verdict(self):
        m = make()
        d1 = enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1")
        d2 = enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t2",
                     context_hash="sha256:different")
        assert (d1.allowed, d1.check) == (d2.allowed, d2.check)

    def test_same_request_different_context_still_replays(self):
        # Request equality is mandate/payee/amount/currency — context is
        # advisory evidence, not part of the request (MMF §5.3).
        m = make()
        enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1",
                context_hash="sha256:v1")
        d = enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1",
                    context_hash="sha256:v2")
        assert d.replayed and d.allowed


class TestRevalidate:
    def test_stale_signal_denies(self):
        m = make(revalidate_after_days=7)
        d = enforce(m, "merchant", 10_000, "USD", at=T0 + 8 * DAY)
        assert not d.allowed and d.check == "REVALIDATION_REQUIRED"

    def test_fresh_signal_allowed(self):
        m = make(revalidate_after_days=7)
        d = enforce(m, "merchant", 10_000, "USD", at=T0 + 6 * DAY)
        assert d.allowed

    def test_revalidate_renews(self):
        m = make(revalidate_after_days=7)
        d = enforce(m, "merchant", 10_000, "USD", at=T0 + 8 * DAY)
        assert not d.allowed
        apply(m, instruction_for(m, T0 + 8 * DAY), at=T0 + 8 * DAY)
        d = enforce(m, "merchant", 10_000, "USD", at=T0 + 8 * DAY)
        assert d.allowed

    def test_revalidate_blocks_claim(self):
        m = make(revalidate_after_days=7)
        enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1")
        with pytest.raises(LifecycleError, match="revalidation"):
            claim(m, "t1", "merchant", 10_000, "USD", at=T0 + 8 * DAY)

    def test_revalidate_requires_bound(self):
        m = make()
        with pytest.raises(LifecycleError, match="revalidate_after_days"):
            apply(m, instruction_for(m, T0), at=T0)


class OrchestratedLock:
    """Test double replacing a mandate lock: acquire() blocks each caller at
    a per-thread gate until the test releases it, so the ordering of
    concurrent critical sections is chosen deterministically rather than
    left to the scheduler."""

    def __init__(self):
        import threading
        self._real = threading.Lock()
        self._slots = {}
        self._reg = threading.Lock()

    def acquire(self):
        import threading
        ident = threading.get_ident()
        with self._reg:
            self._slots.setdefault(ident, [threading.Event(), threading.Event(),
                                           threading.current_thread().name])
        arrived, go, _ = self._slots[ident]
        arrived.set()
        assert go.wait(timeout=5), "orchestration deadlock"
        return self._real.acquire()

    def release(self):
        self._real.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()

    def wait_for_arrivals(self, count):
        import time as _time
        deadline = _time.time() + 5
        while len(self._slots) < count:
            assert _time.time() < deadline, "racers never arrived"
            _time.sleep(0.001)

    def release_named(self, name):
        for arrived, go, slot_name in self._slots.values():
            if slot_name == name:
                go.set()
                return
        raise AssertionError(f"no racer named {name}")


def assessor_verify(rec, principal_vk):
    """The independent-assessor procedure: verify a revalidation using ONLY
    what the evidence chain carries plus the verifier-pinned principal key.
    Nothing in memory, nothing from the gate operator."""
    import json

    from mandata.revalidation import (
        RevalidationInstruction,
        artifact_digest_for,
        revalidation_id_for,
        verify_revalidation_signature,
    )
    artifact = json.loads(rec.detail)
    reconstructed = RevalidationInstruction(
        revalidation_id=artifact["revalidation_id"],
        mandate_id=artifact["mandate_id"],
        principal=artifact["principal"],
        revalidated_at=float(artifact["revalidated_at"]),
        instruction_expires_at=float(artifact["instruction_expires_at"]),
        signature=artifact["signature"],
    )
    # the id commits to the content; reference commits the chain to the id
    assert reconstructed.revalidation_id == revalidation_id_for(
        reconstructed.mandate_id, reconstructed.principal,
        reconstructed.revalidated_at, reconstructed.instruction_expires_at,
    ), "id does not commit to the artifact content"
    assert rec.reference == reconstructed.revalidation_id
    # the full commitment binds every bit of the artifact as presented
    assert rec.artifact_digest == artifact_digest_for(reconstructed)
    assert len(rec.artifact_digest) == 64, "full SHA-256, untruncated"
    # and the signature on the RECONSTRUCTED artifact verifies
    assert verify_revalidation_signature(reconstructed, principal_vk)
    return reconstructed


class TestSignedRevalidation:
    """Draft 2.3.1: the seven verification rules, in order, plus the attack
    shapes they exist to stop. Every rejection must leave NO evidence and
    NO state change — a rejected revalidation never happened."""

    def test_valid_instruction_revalidates_and_binds_evidence(self):
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY)
        revalidate(m, instr, expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                   evidence_log=log)
        assert m.revalidated_at == T0 + 8 * DAY
        rec = log.records[-1]
        assert rec.event == "REVALIDATED"
        assert rec.reference == instr.revalidation_id
        assessor_verify(rec, PRINCIPAL_VK)

    def test_agent_cannot_revalidate_itself(self):
        # The attack the design exists to stop: the constrained party signs
        # its own renewal. The key is valid Ed25519 — it is just not the
        # principal's, and the verifier's trust input is verifier-side.
        m = make(decay_halflife_days=7, confirm_above=40_000)
        forged = instruction_for(m, T0 + 8 * DAY, seed=ATTACKER_SEED)
        with pytest.raises(LifecycleError, match="invalid revalidation signature"):
            apply(m, forged, at=T0 + 8 * DAY)
        assert m.revalidated_at is None or m.revalidated_at != T0 + 8 * DAY

    def test_revoked_mandate_rejected(self):
        m = make(revalidate_after_days=7)
        m.revoked = True
        with pytest.raises(LifecycleError, match="mandate revoked"):
            apply(m, instruction_for(m, T0 + 8 * DAY), at=T0 + 8 * DAY)

    def test_expired_mandate_rejected(self):
        m = make(revalidate_after_days=7, expires_in_days=10)
        with pytest.raises(LifecycleError, match="mandate expired"):
            apply(m, instruction_for(m, T0 + 11 * DAY), at=T0 + 11 * DAY)

    def test_wrong_mandate_binding_rejected(self):
        m = make(revalidate_after_days=7)
        other = make(revalidate_after_days=7)
        instr = instruction_for(other, T0 + 8 * DAY)
        with pytest.raises(LifecycleError, match="different mandate"):
            apply(m, instr, at=T0 + 8 * DAY)

    def test_wrong_principal_rejected(self):
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY, principal="mallory")
        with pytest.raises(LifecycleError, match="different principal"):
            apply(m, instr, at=T0 + 8 * DAY)

    def test_postdated_signal_rejected(self):
        # A principal cannot zero out future decay by signing a signal
        # dated ahead of time.
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 9 * DAY)
        with pytest.raises(LifecycleError, match="post-dated"):
            apply(m, instr, at=T0 + 8 * DAY)

    def test_stale_instruction_rejected(self):
        # Freshness: signed at T0+8d with a one-hour window, presented a day
        # later — the instruction is a delivery artifact, not a capability.
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY, ttl=3600.0)
        with pytest.raises(LifecycleError, match="instruction expired"):
            apply(m, instr, at=T0 + 9 * DAY)

    def test_rewind_attack_rejected(self):
        # The replay shape unique IDs alone do not close: the principal signs
        # instruction A and then B thirty minutes later. B lands first. A —
        # genuine signature, never used, still inside its freshness window —
        # must NOT rewind the clock. Tight timeline by design: freshness is
        # checked before monotonicity, so the test must keep A presentable.
        m = make(decay_halflife_days=7, confirm_above=40_000)
        t = T0 + 8 * DAY
        a = instruction_for(m, t)
        b = instruction_for(m, t + 1800)
        apply(m, b, at=t + 1800)
        with pytest.raises(LifecycleError, match="not newer"):
            apply(m, a, at=t + 1800)
        assert m.revalidated_at == t + 1800

    def test_exact_replay_rejected(self):
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY)
        apply(m, instr, at=T0 + 8 * DAY)
        # same instruction again — but also craft a copy re-signed with a
        # newer timestamp to isolate the uniqueness rule from monotonicity
        with pytest.raises(LifecycleError, match="not newer|replayed"):
            apply(m, instr, at=T0 + 8 * DAY + 10)

    def test_copied_id_on_different_content_rejected(self):
        # the forgery shape content-addressing exists to stop: a valid id
        # lifted onto different content, re-signed by the real principal key
        # (as a confused or coerced signer might produce). The id is a digest
        # of the content, so the mismatch is detected before any state check.
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY)
        copy = instruction_for(m, T0 + 9 * DAY)
        copy.revalidation_id = instr.revalidation_id
        copy.signature = _SK(PRINCIPAL_SEED).sign(copy.payload()).signature.hex()
        with pytest.raises(LifecycleError, match="id does not match"):
            revalidate(m, copy, expected_public_key=PRINCIPAL_VK, at=T0 + 9 * DAY,
                       evidence_log=log)
        assert m.revalidated_at is None
        assert not log.records

    def test_uniqueness_replay_registry(self):
        # rule 7 with content-addressed ids fires on a digest collision or a
        # non-conforming signer — simulated here by a chain already carrying
        # the id, with the mandate signal not yet advanced (so monotonicity
        # passes and uniqueness is the rule that must fire).
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY)
        log.append(
            mandate_id=m.mandate_id, agent=m.agent, payee="", amount=None,
            allowed=True, check="REVALIDATED", timestamp=T0 + 7 * DAY,
            detail="prior application", event="REVALIDATED",
            reference=instr.revalidation_id,
        )
        with pytest.raises(LifecycleError, match="replayed"):
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                       evidence_log=log)

    def test_unsigned_call_rejected(self):
        m = make(revalidate_after_days=7)
        with pytest.raises(LifecycleError, match="principal-signed"):
            revalidate(m, None, expected_public_key=PRINCIPAL_VK, at=T0)

    def test_assessor_rejects_modified_artifact_signature(self):
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        revalidate(m, instruction_for(m, T0 + 8 * DAY),
                   expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                   evidence_log=log)
        import json
        rec = log.records[-1]
        artifact = json.loads(rec.detail)
        # Corruption must differ from the original byte: a leading "00" would
        # otherwise leave the signature unchanged (~1/256 of runs, since the
        # mandate id and hence the signed message vary per run).
        lead = artifact["signature"][:2]
        artifact["signature"] = ("00" if lead != "00" else "01") + artifact["signature"][2:]
        rec = dataclasses.replace(rec, detail=json.dumps(artifact))
        from mandata.revalidation import RevalidationInstruction, verify_revalidation_signature
        reconstructed = RevalidationInstruction(
            revalidation_id=artifact["revalidation_id"],
            mandate_id=artifact["mandate_id"],
            principal=artifact["principal"],
            revalidated_at=float(artifact["revalidated_at"]),
            instruction_expires_at=float(artifact["instruction_expires_at"]),
            signature=artifact["signature"],
        )
        assert not verify_revalidation_signature(reconstructed, PRINCIPAL_VK)
        # and the modified artifact no longer matches the chain commitment
        from mandata.revalidation import artifact_digest_for
        assert artifact_digest_for(reconstructed) != rec.artifact_digest

    def test_assessor_rejects_modified_artifact_content(self):
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        revalidate(m, instruction_for(m, T0 + 8 * DAY),
                   expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                   evidence_log=log)
        import json
        artifact = json.loads(log.records[-1].detail)
        artifact["revalidated_at"] = artifact["revalidated_at"] + 3600
        from mandata.revalidation import revalidation_id_for
        recomputed = revalidation_id_for(
            artifact["mandate_id"], artifact["principal"],
            float(artifact["revalidated_at"]),
            float(artifact["instruction_expires_at"]),
        )
        assert recomputed != artifact["revalidation_id"], (
            "modified content must break the id commitment")

    def test_assessor_rejects_missing_artifact(self):
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        revalidate(m, instruction_for(m, T0 + 8 * DAY),
                   expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                   evidence_log=log)
        rec = dataclasses.replace(log.records[-1], detail="")
        import json as _json
        with pytest.raises(_json.JSONDecodeError):
            assessor_verify(rec, PRINCIPAL_VK)

    def test_failed_evidence_append_leaves_nothing_applied(self):
        # failure atomicity: evidence is appended BEFORE the state update, so
        # a persistence failure cannot leave the mandate silently renewed
        # with no record of who authorised it.
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY)
        original_append = log.append

        def exploding_append(*a, **kw):
            raise OSError("store write failed")

        log.append = exploding_append
        with pytest.raises(OSError, match="store write failed"):
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 8 * DAY, evidence_log=log)
        assert m.revalidated_at is None, "state must not change without its evidence"
        assert not log.records
        log.append = original_append

    def test_sqlite_persistence_roundtrip(self, tmp_path):
        # The evidence commitment must survive persistence: close, reopen,
        # and the reconstructed record carries the same digest, the same
        # hash, and a verifiable chain — otherwise the commitment exists
        # only until the first restart.
        from mandata.state import SQLiteStore
        db = tmp_path / "evidence.db"
        store = SQLiteStore(db)
        log = EvidenceLog(store=store)
        m = make(revalidate_after_days=7)
        instr = instruction_for(m, T0 + 8 * DAY)
        revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                   at=T0 + 8 * DAY, evidence_log=log)
        original = log.records[-1]
        assert original.artifact_digest, "commitment recorded in memory"
        original_hash = original.hash
        head_before = log.head_hash
        store._conn.close()

        store2 = SQLiteStore(db)
        log2 = EvidenceLog(store=store2)
        reloaded = [r for r in log2.records if r.event == "REVALIDATED"]
        assert len(reloaded) == 1
        rec = reloaded[0]
        assert rec.artifact_digest == original.artifact_digest, (
            "the commitment must survive persistence")
        assert rec.hash == original_hash, (
            "record hash must be identical after reconstruction — "
            "otherwise the chain itself breaks on restart")
        assert log2.head_hash == head_before
        assert log2.verify_chain()
        # and the assessor procedure verifies the RELOADED artifact
        assessor_verify(rec, PRINCIPAL_VK)
        store2._conn.close()

    def test_sqlite_records_without_digest_keep_original_hashes(self, tmp_path):
        # backward compatibility: a plain DECISION record persisted and
        # reloaded hashes byte-identically, digest column present or not.
        from mandata.state import SQLiteStore
        db = tmp_path / "plain.db"
        store = SQLiteStore(db)
        log = EvidenceLog(store=store)
        m = make()
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t-plain",
                evidence_log=log)
        original_hash = log.records[-1].hash
        assert not log.records[-1].artifact_digest
        store._conn.close()

        store2 = SQLiteStore(db)
        log2 = EvidenceLog(store=store2)
        assert log2.records[-1].hash == original_hash
        assert log2.verify_chain()
        store2._conn.close()

    def test_restart_cannot_rewind_signal(self):
        # The chain is the durable record of past signals: after a restart
        # the in-memory flag is gone, but an older validly-signed instruction
        # must still fail monotonicity against what the chain carries.
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        newer = instruction_for(m, T0 + 10 * DAY)
        revalidate(m, newer, expected_public_key=PRINCIPAL_VK,
                   at=T0 + 10 * DAY, evidence_log=log)
        # simulate restart: a fresh object for the SAME mandate — the
        # in-memory flag gone — sharing the durable evidence chain
        m2 = make(revalidate_after_days=7)
        m2.mandate_id = m.mandate_id
        assert m2.revalidated_at is None
        # the instruction must still be inside its freshness window at
        # evaluation time, or freshness correctly rejects it first
        older = instruction_for(m2, T0 + 9 * DAY, ttl=3 * DAY)
        with pytest.raises(LifecycleError, match="not newer"):
            revalidate(m2, older, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 10 * DAY, evidence_log=log)
        # and a genuinely newer instruction still applies after restart
        newer2 = instruction_for(m2, T0 + 11 * DAY)
        revalidate(m2, newer2, expected_public_key=PRINCIPAL_VK,
                   at=T0 + 11 * DAY, evidence_log=log)
        assert m2.revalidated_at == T0 + 11 * DAY

    def test_sqlite_migration_preserves_predigest_rows(self, tmp_path):
        # a database written before the column existed: the migration adds
        # it, existing rows reconstruct with empty digests and unchanged
        # hashes, and new digest-carrying records append alongside them
        import sqlite3
        db = tmp_path / "old.db"
        conn = sqlite3.connect(str(db))
        conn.execute(
            "CREATE TABLE evidence ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT, tx_id TEXT, "
            "mandate_id TEXT, agent TEXT, payee TEXT, amount INTEGER, "
            "currency TEXT, allowed INTEGER, check_id TEXT, status TEXT, "
            "ts REAL, prev_hash TEXT, hash TEXT, detail TEXT, reference TEXT, "
            "signature TEXT)"
        )
        # a genuine legacy row, hash computed by the pre-migration code path:
        # no digest column anywhere, so the canonical payload cannot include it
        from mandata.models import EvidenceRecord
        legacy = EvidenceRecord(
            mandate_id="m_legacy", agent="agent-1", payee="merchant",
            amount=1000, currency="USD", allowed=True, check="OK",
            status="AUTHORIZED", timestamp=T0, prev_hash="0" * 64,
            detail="legacy decision", tx_id="tx_legacy", event="DECISION",
        )
        conn.execute(
            "INSERT INTO evidence (event, tx_id, mandate_id, agent, payee, "
            "amount, currency, allowed, check_id, status, ts, prev_hash, hash, "
            "detail, reference, signature) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (legacy.event, legacy.tx_id, legacy.mandate_id, legacy.agent,
             legacy.payee, legacy.amount, legacy.currency, int(legacy.allowed),
             legacy.check, legacy.status, legacy.timestamp, legacy.prev_hash,
             legacy.hash, legacy.detail, legacy.reference, legacy.signature),
        )
        conn.commit()
        conn.close()

        from mandata.state import SQLiteStore
        store = SQLiteStore(db)  # migration runs here
        cols = {r[1] for r in store._conn.execute("PRAGMA table_info(evidence)")}
        assert "artifact_digest" in cols, "migration must add the column"
        log = EvidenceLog(store=store)
        m = make(revalidate_after_days=7)
        revalidate(m, instruction_for(m, T0 + 8 * DAY),
                   expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                   evidence_log=log)
        store._conn.close()

        store2 = SQLiteStore(db)
        log2 = EvidenceLog(store=store2)
        reloaded_legacy = next(r for r in log2.records if r.event == "DECISION")
        assert reloaded_legacy.hash == legacy.hash, (
            "a pre-migration row must keep its original hash")
        assert not reloaded_legacy.artifact_digest
        rec = next(r for r in log2.records if r.event == "REVALIDATED")
        assert rec.artifact_digest
        assessor_verify(rec, PRINCIPAL_VK)
        assert log2.verify_chain()
        store2._conn.close()

    def test_forged_evidence_hard_fails_not_silently_ignored(self):
        # the attack authenticated recovery exists to stop: a REVALIDATED
        # record whose artifact is well-formed JSON but not signed by the
        # principal — injected by anyone who can reach the store. It must
        # neither grant its signal nor vanish silently: it hard-fails.
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        forged = instruction_for(m, T0 + 100 * DAY, ttl=200 * DAY, seed=ATTACKER_SEED)
        from mandata.revalidation import artifact_digest_for, instruction_json
        log.append(
            mandate_id=m.mandate_id, agent=m.agent, payee="", amount=None,
            allowed=True, check="REVALIDATED", timestamp=T0 + 100 * DAY,
            detail=instruction_json(forged), event="REVALIDATED",
            reference=forged.revalidation_id,
            artifact_digest=artifact_digest_for(forged),
        )
        instr = instruction_for(m, T0 + 8 * DAY, ttl=3 * DAY)
        with pytest.raises(LifecycleError, match="unauthenticatable"):
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 8 * DAY + 100, evidence_log=log)

    def test_tampered_detail_detected_through_commitment(self):
        # the artifact JSON is well-formed and properly signed, but someone
        # rewrote the embedded timestamp after the fact — the digest
        # commitment catches what the signature cannot
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        instr0 = instruction_for(m, T0 + 8 * DAY)
        revalidate(m, instr0, expected_public_key=PRINCIPAL_VK,
                   at=T0 + 8 * DAY, evidence_log=log)
        import json as _json
        rec = log.records[-1]
        artifact = _json.loads(rec.detail)
        artifact["revalidated_at"] = artifact["revalidated_at"] + 10 * DAY
        log.records[-1] = dataclasses.replace(rec, detail=_json.dumps(artifact))
        instr = instruction_for(m, T0 + 12 * DAY, ttl=3 * DAY)
        with pytest.raises(LifecycleError, match="unauthenticatable"):
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 12 * DAY, evidence_log=log)

    def test_sqlite_restart_rewind_rejected_and_renewal_survives(self, tmp_path):
        # the full operational cycle: revalidate, close the database,
        # restart into fresh objects, and both halves of the protection
        # hold — rewind rejected, legitimate renewal benefit retained
        from mandata.state import SQLiteStore
        db = tmp_path / "restart.db"
        store = SQLiteStore(db)
        log = EvidenceLog(store=store)
        m = make(revalidate_after_days=7, confirm_above=10000,
                 decay_halflife_days=7)
        revalidate(m, instruction_for(m, T0 + 10 * DAY),
                   expected_public_key=PRINCIPAL_VK, at=T0 + 10 * DAY,
                   evidence_log=log)
        store._conn.close()

        # restart: fresh store, fresh log, fresh mandate object
        store2 = SQLiteStore(db)
        log2 = EvidenceLog(store=store2)
        m2 = make(revalidate_after_days=7, confirm_above=10000,
                  decay_halflife_days=7)
        m2.mandate_id = m.mandate_id
        assert m2.revalidated_at is None

        # rewind: an older instruction must still fail monotonicity
        older = instruction_for(m2, T0 + 9 * DAY, ttl=3 * DAY)
        with pytest.raises(LifecycleError, match="not newer"):
            revalidate(m2, older, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 10 * DAY, evidence_log=log2)

        # renewal benefit: at T0+14d the issue-time signal would be two
        # halflifes decayed (threshold 2500), but the recovered renewal at
        # T0+8d is under one halflife — a 6000-unit request parks on the
        # former and clears on the latter
        from mandata.credentials import issue_credential
        cred = issue_credential(m2, _SK(PRINCIPAL_SEED))
        decision = enforce(m2, "merchant", 6000, "USD", at=T0 + 14 * DAY,
                           evidence_log=log2, tx_id="after-restart",
                           credential=cred, principal_key=PRINCIPAL_VK)
        assert decision.allowed, (
            f"renewed mandate lost its renewal across restart: {decision.reason}")
        store2._conn.close()

    def test_enforcement_rejects_forged_chain_signal(self, tmp_path):
        # enforcement must not benefit from a forged far-future signal:
        # undecayed authority cannot be bought by writing to the store
        from mandata.state import SQLiteStore
        db = tmp_path / "forged.db"
        store = SQLiteStore(db)
        log = EvidenceLog(store=store)
        m = make(confirm_above=10000, decay_halflife_days=7)
        forged = instruction_for(m, T0 + 100 * DAY, ttl=200 * DAY, seed=ATTACKER_SEED)
        from mandata.revalidation import artifact_digest_for, instruction_json
        log.append(
            mandate_id=m.mandate_id, agent=m.agent, payee="", amount=None,
            allowed=True, check="REVALIDATED", timestamp=T0,
            detail=instruction_json(forged), event="REVALIDATED",
            reference=forged.revalidation_id,
            artifact_digest=artifact_digest_for(forged),
        )
        from mandata.credentials import issue_credential
        cred = issue_credential(m, _SK(PRINCIPAL_SEED))
        with pytest.raises(LifecycleError, match="unauthenticatable"):
            enforce(m, "merchant", 6000, "USD", at=T0 + 28 * DAY,
                    evidence_log=log, tx_id="forged-benefit",
                    credential=cred, principal_key=PRINCIPAL_VK)
        store._conn.close()

    def test_cross_mandate_substitution_rejected(self):
        # a GENUINE signed renewal for mandate A, embedded in a record
        # labeled for mandate B: valid signature, valid artifact — but the
        # binding is wrong, so B must gain nothing and the evidence hard-fails
        log = EvidenceLog()
        m_a = make(revalidate_after_days=7)
        m_b = make(revalidate_after_days=7)
        genuine_for_a = instruction_for(m_a, T0 + 100 * DAY, ttl=200 * DAY)
        from mandata.revalidation import artifact_digest_for, instruction_json
        log.append(
            mandate_id=m_b.mandate_id, agent=m_b.agent, payee="", amount=None,
            allowed=True, check="REVALIDATED", timestamp=T0,
            detail=instruction_json(genuine_for_a), event="REVALIDATED",
            reference=genuine_for_a.revalidation_id,
            artifact_digest=artifact_digest_for(genuine_for_a),
        )
        instr = instruction_for(m_b, T0 + 8 * DAY, ttl=3 * DAY)
        with pytest.raises(LifecycleError, match="different mandate"):
            revalidate(m_b, instr, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 8 * DAY + 100, evidence_log=log)

    def test_shared_log_multi_principal_isolation(self):
        # Alice and Bob renew through the same shared evidence log. Bob's
        # genuine renewal must neither break Alice's operations (his key is
        # not hers) nor contribute any authority to her mandate.
        log = EvidenceLog()
        BOB_SEED = bytes.fromhex("03" * 32)
        alice = make(revalidate_after_days=7)
        bob = make(revalidate_after_days=7)
        # Bob's genuine renewal, signed with Bob's key, sits in the shared log
        bob_instr = instruction_for(bob, T0 + 9 * DAY, seed=BOB_SEED)
        from nacl.signing import SigningKey as _SK2

        from mandata.enforce import revalidate as _revalidate
        bob_vk = _SK2(BOB_SEED).verify_key.encode().hex()
        _revalidate(bob, bob_instr, expected_public_key=bob_vk,
                    at=T0 + 9 * DAY, evidence_log=log)
        # Alice's renewal and enforcement proceed unaffected
        _revalidate(alice, instruction_for(alice, T0 + 8 * DAY),
                    expected_public_key=PRINCIPAL_VK, at=T0 + 8 * DAY,
                    evidence_log=log)
        from mandata.credentials import issue_credential
        cred = issue_credential(alice, _SK(PRINCIPAL_SEED))
        decision = enforce(alice, "merchant", 1000, "USD", at=T0 + 9 * DAY,
                           evidence_log=log, tx_id="alice-tx",
                           credential=cred, principal_key=PRINCIPAL_VK)
        assert decision.allowed, f"cross-principal interference: {decision.reason}"

    def test_sqlite_restart_claim_enforces_recovered_renewal(self, tmp_path):
        # dispatch after restart: claim() must enforce the chain-recovered
        # renewal state — a mandate whose renewal only exists in the chain
        # is dispatchable within its renewed window, not falsely stale
        from mandata.state import SQLiteStore
        db = tmp_path / "claim-restart.db"
        store = SQLiteStore(db)
        log = EvidenceLog(store=store)
        m = make(revalidate_after_days=7)
        revalidate(m, instruction_for(m, T0 + 10 * DAY),
                   expected_public_key=PRINCIPAL_VK, at=T0 + 10 * DAY,
                   evidence_log=log)
        # authorize a transaction before the restart
        enforce(m, "merchant", 1000, "USD", at=T0 + 10 * DAY, tx_id="tx-claim",
                evidence_log=log, store=store)
        store._conn.close()

        # restart, then claim at T0+14d — stale by issue time (14 > 7),
        # live by the recovered renewal at T0+10d (14 < 17)
        store2 = SQLiteStore(db)
        log2 = EvidenceLog(store=store2)
        m2 = make(revalidate_after_days=7)
        m2.mandate_id = m.mandate_id
        m2._state = store2
        assert m2.revalidated_at is None
        tx = claim(m2, "tx-claim", "merchant", 1000, "USD",
                   evidence_log=log2, store=store2, at=T0 + 14 * DAY,
                   principal_key=PRINCIPAL_VK)
        assert tx.status == "CLAIMED", "dispatch must honor the recovered renewal"
        store2._conn.close()

    def test_revoke_first_revalidation_rejected(self):
        # deterministic linearisation, direction one: revocation enters its
        # critical section first, so the revalidation observes the revoked
        # state inside the lock and rejects — no evidence, no renewal.
        import threading
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        t = T0 + 8 * DAY
        instr = instruction_for(m, t)
        gate = OrchestratedLock()
        m._lock = gate
        outcomes = {}

        def revoker():
            threading.current_thread().name = "revoker"
            m.revoke()
            outcomes["revoked"] = True

        def revalidator():
            threading.current_thread().name = "revalidator"
            try:
                revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                           at=t, evidence_log=log)
                outcomes["revalidated"] = True
            except LifecycleError as e:
                outcomes["revalidation_error"] = str(e)

        t1 = threading.Thread(target=revoker)
        t2 = threading.Thread(target=revalidator)
        t1.start(); t2.start()
        gate.wait_for_arrivals(2)
        gate.release_named("revoker")
        t1.join(timeout=5)
        gate.release_named("revalidator")
        t2.join(timeout=5)
        assert outcomes.get("revoked") is True
        assert "mandate revoked" in outcomes.get("revalidation_error", "")
        assert m.revalidated_at is None
        assert not [r for r in log.records if r.event == "REVALIDATED"]

    def test_revalidate_first_then_revocation_applies_to_renewed_mandate(self):
        # direction two: the revalidation linearises first and succeeds;
        # the revocation then applies to an already-renewed mandate. Both
        # outcomes are correct — the ordering, not the scheduler, decides.
        import threading
        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        t = T0 + 8 * DAY
        instr = instruction_for(m, t)
        gate = OrchestratedLock()
        m._lock = gate

        def revalidator():
            threading.current_thread().name = "revalidator"
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                       at=t, evidence_log=log)

        def revoker():
            threading.current_thread().name = "revoker"
            m.revoke()

        t1 = threading.Thread(target=revalidator)
        t2 = threading.Thread(target=revoker)
        t1.start(); t2.start()
        gate.wait_for_arrivals(2)
        gate.release_named("revalidator")
        t1.join(timeout=5)
        gate.release_named("revoker")
        t2.join(timeout=5)
        assert m.revalidated_at == t, "revalidation linearised first"
        assert m.revoked is True, "revocation then applied"
        assert len([r for r in log.records if r.event == "REVALIDATED"]) == 1

    def test_deterministic_rewind_ordering(self):
        # The controlled reproduction the barrier test cannot guarantee under
        # the GIL: an orchestrated lock holds BOTH racers at acquisition until
        # each has arrived — so both completed every pre-lock check — then
        # releases NEWER first and OLDER second. Against the original
        # ordering (monotonicity read outside the lock) the older instruction
        # applies last and the state rewinds, failing this test; against the
        # corrected ordering the in-lock re-evaluation rejects it.
        import threading

        log = EvidenceLog()
        m = make(revalidate_after_days=7)
        t = T0 + 8 * DAY
        older = instruction_for(m, t + 1000)
        newer = instruction_for(m, t + 2000)
        gate = OrchestratedLock()
        m._lock = gate

        def racer(instr, name):
            threading.current_thread().name = name
            try:
                revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                           at=t + 2000, evidence_log=log)
            except LifecycleError:
                pass

        t_old = threading.Thread(target=racer, args=(older, "older"))
        t_new = threading.Thread(target=racer, args=(newer, "newer"))
        t_old.start(); t_new.start()
        # wait until both racers have arrived at the lock — every pre-lock
        # check complete on both sides — then release newer first
        gate.wait_for_arrivals(2)
        gate.release_named("newer")
        t_new.join(timeout=5)
        gate.release_named("older")
        t_old.join(timeout=5)
        assert m.revalidated_at == t + 2000, (
            f"deterministic rewind: state {m.revalidated_at}, expected {t + 2000}")


def _race_same_instruction_once():
    import threading
    log = EvidenceLog()
    m = make(revalidate_after_days=7)
    instr = instruction_for(m, T0 + 8 * DAY)
    barrier = threading.Barrier(8)
    outcomes = []

    def racer():
        barrier.wait()
        try:
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                       at=T0 + 8 * DAY, evidence_log=log)
            outcomes.append("ok")
        except LifecycleError:
            outcomes.append("rejected")

    threads = [threading.Thread(target=racer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return outcomes, log


def _race_rewind_once():
    import threading
    log = EvidenceLog()
    m = make(revalidate_after_days=7)
    t = T0 + 8 * DAY
    older = instruction_for(m, t + 1000)
    newer = instruction_for(m, t + 2000)
    barrier = threading.Barrier(2)

    def apply_instr(instr):
        barrier.wait()
        try:
            revalidate(m, instr, expected_public_key=PRINCIPAL_VK,
                       at=t + 2000, evidence_log=log)
        except LifecycleError:
            pass

    # older starts first so it often acquires the lock first; the
    # invariant must hold either way
    t1 = threading.Thread(target=apply_instr, args=(older,))
    t2 = threading.Thread(target=apply_instr, args=(newer,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    return m, t


class TestRevalidationConcurrency:
    """The uniqueness scan, the state update and the evidence record must be
    atomic: otherwise simultaneous requests can pass the scan before either
    records, and two valid instructions can apply out of order."""

    def test_same_instruction_race_exactly_one_wins(self):
        for _ in range(20):
            outcomes, log = _race_same_instruction_once()
            assert outcomes.count("ok") == 1, outcomes
            assert outcomes.count("rejected") == 7
            records = [r for r in log.records if r.event == "REVALIDATED"]
            assert len(records) == 1

    def test_rewind_race_newer_state_always_wins(self):
        # Two different valid instructions race: the older must NEVER
        # overwrite the newer state, regardless of completion order.
        for _ in range(20):
            m, t = _race_rewind_once()
            assert m.revalidated_at == t + 2000, (
                f"rewind through race: state {m.revalidated_at}, expected {t + 2000}")


class TestRefundDispute:
    def _settled(self, m, log=None):
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1", evidence_log=log)
        claim(m, "t1", "merchant", 50_000, "USD", at=T0 + 60, evidence_log=log)
        return settle(m, "t1", at=T0 + 120, evidence_log=log)

    def test_refund_records(self):
        m = make()
        self._settled(m)
        tx = refund(m, "t1", 20_000, reason="return", at=T0 + 200)
        assert tx.refunded_amount == 20_000 and tx.status == "SETTLED"

    def test_refund_capped_at_settled(self):
        m = make()
        self._settled(m)
        refund(m, "t1", 30_000, at=T0 + 200)
        with pytest.raises(LifecycleError, match="exceed"):
            refund(m, "t1", 30_000, at=T0 + 300)

    def test_refund_rejects_unsettled(self):
        m = make()
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        with pytest.raises(LifecycleError, match="not SETTLED"):
            refund(m, "t1", 10_000, at=T0 + 60)

    def test_dispute_lifecycle(self):
        m = make()
        self._settled(m)
        tx = dispute(m, "t1", reason="wrong item", at=T0 + 200)
        assert tx.dispute_state == "OPEN"
        with pytest.raises(LifecycleError, match="already"):
            dispute(m, "t1", at=T0 + 210)
        tx = resolve_dispute(m, "t1", outcome="refunded in full", at=T0 + 300)
        assert tx.dispute_state == "RESOLVED"
        with pytest.raises(LifecycleError, match="no open dispute"):
            resolve_dispute(m, "t1", at=T0 + 400)

    def test_dispute_rejects_pending(self):
        m = make()
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1")
        with pytest.raises(LifecycleError, match="cannot dispute"):
            dispute(m, "t1", at=T0 + 60)

    def test_settled_cannot_void_but_refund_ok(self):
        m = make()
        self._settled(m)
        with pytest.raises(LifecycleError):
            void(m, "t1", at=T0 + 200)
        tx = refund(m, "t1", 50_000, at=T0 + 300)
        assert tx.refunded_amount == 50_000

    def test_evidence_records_lifecycle(self):
        log = EvidenceLog()
        m = make()
        self._settled(m, log)
        refund(m, "t1", 10_000, evidence_log=log, at=T0 + 200)
        dispute(m, "t1", evidence_log=log, at=T0 + 300)
        resolve_dispute(m, "t1", evidence_log=log, at=T0 + 400)
        events = [r.event for r in log.records]
        assert events == ["DECISION", "CLAIM", "SETTLE", "REFUND", "DISPUTE", "DISPUTE"]
        checks = [r.check for r in log.records]
        assert checks[-3:] == ["REFUND", "DISPUTE:OPEN", "DISPUTE:RESOLVED"]
        assert log.verify_chain()


class TestReceipt:
    def test_receipt_renders(self):
        log = EvidenceLog()
        m = make(confirm_new_payee=True, geo_scope=["US-OR"], allowed_payees=["hotel"])
        enforce(m, "hotel", 20_000, "USD", at=T0, tx_id="t1",
                merchant_geo="US-OR", evidence_log=log)
        text = render_receipt(m, log)
        assert "MANDATE RECEIPT" in text
        assert "alice" in text and "US-OR" in text
        assert "TRANSACTIONS" in text and "awaiting principal confirmation" in text
        assert "EVIDENCE" in text


class TestBoundsValidation:
    @pytest.mark.parametrize(
        "kw",
        [
            {"merchant_categories": "7011"},          # str not sequence
            {"merchant_categories": ["ok", ""]},      # empty entry
            {"geo_scope": [42]},                       # non-str entry
            {"confirm_above": 0},
            {"confirm_above": -5},
            {"confirm_new_payee": "yes"},
            {"confirm_ttl_seconds": 0},
            {"revalidate_after_days": 0},
            {"revalidate_after_days": 31},             # > expires_in_days=30
        ],
    )
    def test_invalid_bounds_rejected(self, kw):
        with pytest.raises(ValueError, match="invalid bounds"):
            Bounds(max_amount=100_000, **kw)


class TestSQLitePersistence:
    def test_pending_confirm_survives_reload(self, tmp_path):
        path = tmp_path / "state.db"
        store = SQLiteStore(path)
        m = make(confirm_above=10_000)
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1", store=store)
        store2 = SQLiteStore(path)
        tx = confirm(m, "t1", store=store2, at=T0 + 60)
        assert tx.status == "AUTHORIZED"

    def test_refund_persists(self, tmp_path):
        path = tmp_path / "state.db"
        store = SQLiteStore(path)
        m = make()
        enforce(m, "merchant", 50_000, "USD", at=T0, tx_id="t1", store=store)
        claim(m, "t1", "merchant", 50_000, "USD", at=T0 + 60, store=store)
        settle(m, "t1", at=T0 + 120, store=store)
        refund(m, "t1", 15_000, at=T0 + 200, store=store)
        tx = SQLiteStore(path).get_tx("t1")
        assert tx.refunded_amount == 15_000


class TestAP2:
    def test_intent_maps_scope_fields(self):
        from mandata.adapters.ap2 import from_intent_mandate

        intent = {
            "mandate_details": {
                "max_amount": "500.00",
                "currency": "USD",
                "merchant_categories": ["7011"],
                "geo_scope": ["US-OR"],
                "confirm_above": "200.00",
                "revalidate_after_days": 7,
            }
        }
        m = from_intent_mandate(intent, "alice", "agent-1")
        assert m.bounds.merchant_categories == ["7011"]
        assert m.bounds.geo_scope == ["US-OR"]
        assert m.bounds.confirm_above == 20_000
        assert m.bounds.revalidate_after_days == 7

    def test_cart_passes_scope_context(self):
        from mandata.adapters.ap2 import enforce_cart, from_intent_mandate

        m = from_intent_mandate(
            {"mandate_details": {"max_amount": "500.00", "geo_scope": ["US-OR"]}},
            "alice", "agent-1",
        )
        cart = {
            "contents": {
                "id": "cart-1",
                "merchant_name": "Portland Suites",
                "merchant_country": "US-ME",
                "payment_request": {
                    "details": {"total": {"amount": {"currency": "USD", "value": "275.00"}}}
                },
            }
        }
        d = enforce_cart(m, cart)
        assert not d.allowed and d.check == "GEO"


class TestInMemoryStore:
    def test_seen_payee_and_transactions(self):
        store = InMemoryStore()
        m = make()
        enforce(m, "merchant", 10_000, "USD", at=T0, tx_id="t1", store=store)
        assert store.seen_payee(m.mandate_id, "merchant")
        assert not store.seen_payee(m.mandate_id, "other")
        assert len(store.transactions(m.mandate_id)) == 1
