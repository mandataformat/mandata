"""P6 policy and assurance tests (EXPERIMENTAL)."""

import pytest
from nacl.signing import SigningKey

from mandata.experimental.anchorpolicy import (
    PolicyError,
    TrustedCadencePolicy,
    TrustedWitnessPolicy,
)
from mandata.experimental.assurance import (
    ROW_EXISTENCE,
    ROW_INDEPENDENT,
    ROW_INSUFFICIENT,
    ROW_STRUCTURE,
    TIME_ABSENT,
    TIME_MEDIUM_AUTHENTICATED,
    TIME_OPERATOR_UNAUTHENTICATED,
    TIME_VERIFIER_TRUSTED,
    AssuranceError,
    assess_anchor_assurance,
    encode_witness_material,
    evaluate_assurance,
    evaluate_witnesses,
    parse_witness_material,
    witness_preimage,
)

W1 = SigningKey(bytes([101] * 32))
W2 = SigningKey(bytes([102] * 32))
W3 = SigningKey(bytes([103] * 32))
COMMITMENT = b"the-anchor-context-bytes"


def cosign(key, commitment=COMMITMENT):
    identity = key.verify_key.encode().hex()[:16]
    return identity, bytes(key.sign(witness_preimage(identity, commitment)).signature)


def policy_for(keys, quorum, assumptions=("independent operators",)):
    return TrustedWitnessPolicy(
        {k.verify_key.encode().hex()[:16]: bytes(k.verify_key) for k in keys},
        quorum,
        assumptions,
    )


class TestCadencePolicy:
    def test_construction_validation(self):
        with pytest.raises(PolicyError):
            TrustedCadencePolicy(-1, 1000)
        with pytest.raises(PolicyError):
            TrustedCadencePolicy(5, -1)
        with pytest.raises(PolicyError):
            TrustedCadencePolicy(True, 1000)
        with pytest.raises(PolicyError):
            TrustedCadencePolicy(1.5, 1000)
        with pytest.raises(PolicyError):
            TrustedCadencePolicy(0, 0)
        TrustedCadencePolicy(0, 1000)  # strictest count posture is valid
        TrustedCadencePolicy(5, 0)  # strictest time posture is valid


class TestWitnessPolicy:
    def test_construction_validation(self):
        with pytest.raises(PolicyError):
            TrustedWitnessPolicy({"w": b"short"}, 1, ("a",))
        with pytest.raises(PolicyError):
            TrustedWitnessPolicy({"w": bytes(32)}, 0, ("a",))
        with pytest.raises(PolicyError):
            TrustedWitnessPolicy({"w": bytes(32)}, 2, ("a",))
        with pytest.raises(PolicyError):
            TrustedWitnessPolicy({"w": bytes(32)}, 1, ())
        with pytest.raises(PolicyError):
            TrustedWitnessPolicy({}, 1, ())
        TrustedWitnessPolicy({}, 0, ())  # the honest empty default

    def test_verify_keys_copied(self):
        key = bytearray(bytes(W1.verify_key))
        policy = TrustedWitnessPolicy({"w1": bytes(key)}, 1, ("independent",))
        key[0] ^= 0xFF  # caller mutation after construction
        assert policy.verify_key("w1") == bytes(W1.verify_key)


class TestWitnessMaterial:
    def test_round_trip(self):
        id1, sig1 = cosign(W1)
        id2, sig2 = cosign(W2)
        material = encode_witness_material({id1: sig1, id2: sig2})
        parsed = parse_witness_material(material)
        assert parsed == {id1: sig1, id2: sig2}

    def test_malformed_material_refuses(self):
        with pytest.raises(AssuranceError):
            parse_witness_material(b"garbage")
        id1, sig1 = cosign(W1)
        material = encode_witness_material({id1: sig1})
        with pytest.raises(AssuranceError):
            parse_witness_material(material + b"trailing")

    def test_evaluation_quorum_satisfied(self):
        id1, sig1 = cosign(W1)
        id2, sig2 = cosign(W2)
        policy = policy_for([W1, W2], 2)
        result = evaluate_witnesses(encode_witness_material({id1: sig1, id2: sig2}), COMMITMENT, policy)
        assert result.quorum_satisfied
        assert len(result.valid_trusted) == 2

    def test_evaluation_quorum_failure(self):
        id1, sig1 = cosign(W1)
        policy = policy_for([W1, W2], 2)
        result = evaluate_witnesses(encode_witness_material({id1: sig1}), COMMITMENT, policy)
        assert not result.quorum_satisfied

    def test_untrusted_witness_contributes_nothing(self):
        id3, sig3 = cosign(W3)  # not in policy
        policy = policy_for([W1, W2], 1)
        result = evaluate_witnesses(encode_witness_material({id3: sig3}), COMMITMENT, policy)
        assert not result.quorum_satisfied
        assert result.unknown == (id3,)
        assert result.valid_trusted == ()

    def test_invalid_signature_noted_distinctly(self):
        id1, _sig = cosign(W1)
        policy = policy_for([W1], 1)
        result = evaluate_witnesses(encode_witness_material({id1: b"forged-signature"}), COMMITMENT, policy)
        assert not result.quorum_satisfied
        assert result.invalid_trusted == (id1,)

    def test_cosignature_transplant_refuses(self):
        """A cosignature over a different commitment verifies for nothing:
        the commitment is inside the signed preimage."""
        id1, sig1 = cosign(W1, commitment=b"other-commitment")
        policy = policy_for([W1], 1)
        result = evaluate_witnesses(encode_witness_material({id1: sig1}), COMMITMENT, policy)
        assert not result.quorum_satisfied

    def test_empty_policy_establishes_nothing(self):
        result = evaluate_witnesses(b"anything", COMMITMENT, TrustedWitnessPolicy({}, 0, ()))
        assert not result.quorum_satisfied


class TestAssuranceRows:
    def test_four_rows_demonstrated_independently(self):
        policy = policy_for([W1], 1)
        id1, sig1 = cosign(W1)
        satisfied = evaluate_witnesses(encode_witness_material({id1: sig1}), COMMITMENT, policy)
        insufficient_eval = evaluate_witnesses(None, COMMITMENT, policy)

        row3 = assess_anchor_assurance(True, satisfied, medium_structure_valid=True)
        assert row3.outcome == ROW_INDEPENDENT
        row2 = assess_anchor_assurance(True, insufficient_eval, medium_structure_valid=True)
        assert row2.outcome == ROW_STRUCTURE
        row1 = assess_anchor_assurance(True, insufficient_eval, medium_structure_valid=False)
        assert row1.outcome == ROW_EXISTENCE
        row4 = assess_anchor_assurance(False, satisfied, medium_structure_valid=True)
        assert row4.outcome == ROW_INSUFFICIENT
        # witness-shaped bytes from untrusted witnesses: the fourth row, not the third
        untrusted = evaluate_witnesses(encode_witness_material({id1: sig1}), COMMITMENT, policy_for([W2], 1))
        assert assess_anchor_assurance(True, untrusted).outcome == ROW_EXISTENCE

    def test_independent_requires_existence(self):
        """Witness cosignatures over a commitment the medium never
        authenticated are witnesses to nothing."""
        policy = policy_for([W1], 1)
        id1, sig1 = cosign(W1)
        satisfied = evaluate_witnesses(encode_witness_material({id1: sig1}), COMMITMENT, policy)
        report = assess_anchor_assurance(False, satisfied)
        assert report.outcome == ROW_INSUFFICIENT
        assert not report.independent_consistency


class TestAssuranceEvaluation:
    def evaluate(self, anchored=5, recorded=1700000000000, head=5, now=1700000000000, events_limit=3, ms_limit=60000, valid=True, consistent=True):
        policy = TrustedCadencePolicy(events_limit, ms_limit)
        return evaluate_assurance(anchored, recorded, head, now, policy, valid, consistent, TIME_MEDIUM_AUTHENTICATED)

    def test_all_four_properties_independent(self):
        ok = self.evaluate()
        assert ok.sufficient and ok.availability and ok.freshness and ok.authenticity and ok.consistency
        stale_count = self.evaluate(head=9)  # 4 unanchored against limit 3
        assert not stale_count.freshness and not stale_count.sufficient
        assert stale_count.availability and stale_count.authenticity and stale_count.consistency
        stale_time = self.evaluate(now=1700000000000 + 60001)
        assert not stale_time.freshness and not stale_time.sufficient
        invalid = self.evaluate(valid=False)
        assert not invalid.authenticity and not invalid.sufficient
        inconsistent = self.evaluate(consistent=False)
        assert not inconsistent.consistency and not inconsistent.sufficient

    def test_absent_anchor_is_absent_assurance(self):
        result = evaluate_assurance(None, None, 5, 1700000000000, TrustedCadencePolicy(3, 60000), False, False, TIME_MEDIUM_AUTHENTICATED)
        assert not result.availability and not result.sufficient

    def test_strict_inputs(self):
        with pytest.raises(AssuranceError):
            evaluate_assurance(5, 1700000000000, -1, 1700000000000, TrustedCadencePolicy(3, 60000), True, True, TIME_MEDIUM_AUTHENTICATED)
        with pytest.raises(AssuranceError):
            evaluate_assurance(5, 1700000000000, 5, 1700000000000, "not-a-policy", True, True, TIME_MEDIUM_AUTHENTICATED)

    def test_zero_count_limit_requires_exact_coverage(self):
        policy = TrustedCadencePolicy(0, 60000)
        exact = evaluate_assurance(5, 1700000000000, 5, 1700000000000, policy, True, True, TIME_MEDIUM_AUTHENTICATED)
        assert exact.sufficient
        behind = evaluate_assurance(4, 1700000000000, 5, 1700000000000, policy, True, True, TIME_MEDIUM_AUTHENTICATED)
        assert not behind.freshness and not behind.sufficient


class TestPolicyImmutabilityAndKeySeparation:
    def test_cadence_policy_mechanically_immutable(self):
        from mandata.experimental.anchorpolicy import PolicyError

        policy = TrustedCadencePolicy(3, 60000)
        with pytest.raises(PolicyError, match="immutable"):
            policy._max_unanchored_events = 999
        with pytest.raises(PolicyError, match="immutable"):
            policy.new_field = "injected"
        assert policy.max_unanchored_events == 3

    def test_witness_policy_mechanically_immutable(self):
        from mandata.experimental.anchorpolicy import PolicyError

        key = bytes(SigningKey(bytes([91] * 32)).verify_key)
        policy = TrustedWitnessPolicy({"w1": key}, 1, ["independent operators"])
        with pytest.raises(PolicyError, match="immutable"):
            policy._required_count = 0
        assert policy.required_count == 1

    def test_shared_verify_key_refused_at_construction(self):
        """Two identities over one key are one authority wearing two names:
        construction refuses mechanically rather than miscounting quorum."""
        from mandata.experimental.anchorpolicy import PolicyError

        key = bytes(SigningKey(bytes([92] * 32)).verify_key)
        with pytest.raises(PolicyError, match="one cryptographic authority"):
            TrustedWitnessPolicy({"w1": key, "w2": key}, 2, ["independent"])

    def test_distinct_keys_same_quorum_valid(self):
        key1 = bytes(SigningKey(bytes([93] * 32)).verify_key)
        key2 = bytes(SigningKey(bytes([94] * 32)).verify_key)
        policy = TrustedWitnessPolicy({"w1": key1, "w2": key2}, 2, ["independent operators"])
        assert policy.witness_count == 2
        assert policy.required_count == 2


class TestMechanicalImmutability:
    """The freeze must be mechanism, not convention: writes, deletes and
    interior mutations all refuse after construction."""

    def test_cadence_write_delete_and_new_attributes_refuse(self):
        import pytest

        from mandata.experimental.anchorpolicy import PolicyError

        policy = TrustedCadencePolicy(3, 60000)
        assert not hasattr(policy, "__dict__"), "slots absent: attribute storage still open"
        with pytest.raises(PolicyError):
            policy._max_unanchored_events = 999
        with pytest.raises(PolicyError):
            del policy._max_unanchored_events
        with pytest.raises(PolicyError):
            policy.extra = 1
        assert policy.max_unanchored_events == 3

    def test_witness_mapping_interior_mutation_refuses(self):
        import pytest

        key = bytes(range(32, 64))
        policy = TrustedWitnessPolicy({"w1": key}, 1, ["independent operators"])
        with pytest.raises(TypeError):
            policy._witnesses["w1"] = bytes(32)
        with pytest.raises(PolicyError):
            policy._witnesses = {}
        assert policy.verify_key("w1") == key


BASE = 1700000000000


class TestTimeProvenanceTiers:
    """The contract's tier table, mechanically enforced: an authentic anchor
    does not necessarily establish authenticated freshness."""

    def evaluate(self, provenance, recorded=BASE + 5000, now=BASE + 6000):
        return evaluate_assurance(2, recorded, 2, now, TrustedCadencePolicy(3, 60000), True, True, provenance)

    def test_medium_authenticated_permits_freshness(self):
        evaluation = self.evaluate(TIME_MEDIUM_AUTHENTICATED)
        assert evaluation.freshness
        assert evaluation.sufficient

    def test_verifier_trusted_permits_freshness_under_assumptions(self):
        evaluation = self.evaluate(TIME_VERIFIER_TRUSTED)
        assert evaluation.freshness
        assert evaluation.sufficient

    def test_operator_unauthenticated_leaves_freshness_unestablished(self):
        """Integrity verification stands; freshness is unestablished as a
        matter of evidence even though the arithmetic would pass."""
        evaluation = self.evaluate(TIME_OPERATOR_UNAUTHENTICATED)
        assert evaluation.authenticity  # integrity verification unaffected
        assert evaluation.consistency
        assert not evaluation.freshness
        assert not evaluation.sufficient
        assert "unestablished" in evaluation.detail
        assert "count" not in evaluation.detail  # no borrowed arithmetic vocabulary

    def test_absent_time_leaves_freshness_unestablished(self):
        evaluation = self.evaluate(TIME_ABSENT)
        assert not evaluation.freshness
        assert not evaluation.sufficient
        assert "unestablished" in evaluation.detail

    def test_future_dated_refused_even_with_authentication(self):
        evaluation = evaluate_assurance(
            2, BASE + 90000, 2, BASE + 5000, TrustedCadencePolicy(3, 60000), True, True, TIME_MEDIUM_AUTHENTICATED
        )
        assert not evaluation.freshness
        assert "future-dated" in evaluation.detail

    def test_provenance_is_required_not_defaulted(self):
        """No silent upgrade path: omitting the tier is a programming error,
        and an unknown tier refuses at the boundary."""
        import pytest

        with pytest.raises(TypeError):
            evaluate_assurance(2, BASE, 2, BASE + 1000, TrustedCadencePolicy(3, 60000), True, True)
        with pytest.raises(AssuranceError, match="provenance"):
            evaluate_assurance(2, BASE, 2, BASE + 1000, TrustedCadencePolicy(3, 60000), True, True, "trust-me")
