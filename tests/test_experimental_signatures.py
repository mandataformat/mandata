"""P2 adversarial and conformance tests (EXPERIMENTAL)."""

import json
from pathlib import Path

import pytest

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

    HAS_MLDSA = True
except ImportError:
    MLDSA87PrivateKey = None
    HAS_MLDSA = False

requires_mldsa = pytest.mark.skipif(
    not HAS_MLDSA,
    reason="ML-DSA backend unavailable: the test-pq CI leg installs the pq extra and exercises this path",
)
from nacl.signing import SigningKey

from mandata.experimental import signatures as sig
from mandata.experimental.artifacts import ArtifactError, decode_artifact, encode_artifact
from mandata.experimental.signatures import (
    ARTIFACT_SCHEMA,
    PROFILE_ED25519,
    PROFILE_HYBRID,
    sign_payload,
    verify_payload,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-signatures.json").read_text()
)

ED_SK = SigningKey(bytes(range(32)))
ED_VK = ED_SK.verify_key
def _pq_sk():
    return MLDSA87PrivateKey.from_seed_bytes(bytes(range(32, 64)))


def _pq_pub():
    return _pq_sk().public_key().public_bytes_raw()


def _pq_seed_key():
    return MLDSA87PrivateKey.from_seed_bytes(bytes.fromhex(VECTORS["mldsa_seed_hex"]))

PURPOSE, SIGNER, KV, PAYLOAD = "approval", "authority-7", 3, b"canonical-payload"


def sign(profile=PROFILE_ED25519, payload=PAYLOAD, **over):
    params = {"purpose": PURPOSE, "signer": SIGNER, "key_version": KV}
    params.update(over)
    return sign_payload(
        ED_SK, profile, params["purpose"], params["signer"], params["key_version"], payload,
        pq_signing_key=_pq_sk() if profile == PROFILE_HYBRID else None,
    )


def verify(artifact, profile=PROFILE_ED25519, payload=PAYLOAD, **kw):
    kw.setdefault("pq_verify_key", _pq_pub() if profile == PROFILE_HYBRID else None)
    return verify_payload(ED_VK, artifact, profile, PURPOSE, payload, **kw)


def mutate(artifact, **changes):
    """Decode, alter fields, re-encode: a canonically valid artifact whose
    contents no longer match what was signed."""
    schema, fields = decode_artifact(artifact, sig._REGISTRY)
    assert schema == ARTIFACT_SCHEMA
    fields.update(changes)
    return encode_artifact(ARTIFACT_SCHEMA, fields)


class TestAcceptanceBattery:
    def test_signer_identity_alteration_rejects(self):
        d = verify(mutate(sign(), signer="mallory"))
        assert not d.valid and d.reason == "bad_signature"

    def test_key_version_alteration_rejects(self):
        d = verify(mutate(sign(), key_version=KV + 1))
        assert not d.valid and d.reason == "bad_signature"

    @requires_mldsa
    def test_classical_under_hybrid_policy_rejects(self):
        d = verify_payload(ED_VK, sign(), PROFILE_HYBRID, PURPOSE, PAYLOAD, pq_verify_key=_pq_pub())
        assert not d.valid and d.reason == "profile_mismatch"

    @requires_mldsa
    def test_valid_classical_invalid_pq_rejects(self):
        artifact = sign(PROFILE_HYBRID)
        _schema, fields = decode_artifact(artifact, sig._REGISTRY)
        bad_pq = bytearray(fields["pq_signature"])
        bad_pq[10] ^= 1
        d = verify(encode_artifact(ARTIFACT_SCHEMA, {**fields, "pq_signature": bytes(bad_pq)}), PROFILE_HYBRID)
        assert not d.valid and d.reason == "pq_invalid"

    @requires_mldsa
    def test_invalid_classical_valid_pq_rejects(self):
        artifact = sign(PROFILE_HYBRID)
        _schema, fields = decode_artifact(artifact, sig._REGISTRY)
        bad_ed = bytearray(fields["signature"])
        bad_ed[5] ^= 1
        d = verify(encode_artifact(ARTIFACT_SCHEMA, {**fields, "signature": bytes(bad_ed)}), PROFILE_HYBRID)
        assert not d.valid and d.reason == "bad_signature"

    def test_production_signature_in_experimental_domain_rejects(self):
        # A production-format signature: ed25519 over production canonical
        # bytes, not over the experimental preimage. Embedded in a correctly
        # formed experimental artifact it must fail cryptographically,
        # because the preimage bytes are disjoint from production bytes.
        production_payload = b"MMF-CRED-1|production-canonical-form"
        foreign_sig = ED_SK.sign(production_payload).signature
        artifact = encode_artifact(
            ARTIFACT_SCHEMA,
            {
                "profile": PROFILE_ED25519,
                "purpose": PURPOSE,
                "signer": SIGNER,
                "key_version": KV,
                "payload_hash": __import__("hashlib").sha256(production_payload).digest(),
                "signature": foreign_sig,
                "pq_signature": None,
            },
        )
        d = verify(artifact, payload=production_payload)
        assert not d.valid and d.reason == "bad_signature"

    @requires_mldsa
    def test_missing_pq_backend_fails_closed(self, monkeypatch):
        monkeypatch.setattr(sig, "_HAS_MLDSA", False)
        with pytest.raises(ArtifactError, match="unavailable"):
            sign(PROFILE_HYBRID)

    @requires_mldsa
    def test_missing_pq_verify_key_rejects(self):
        d = verify_payload(ED_VK, sign(PROFILE_HYBRID), PROFILE_HYBRID, PURPOSE, PAYLOAD, pq_verify_key=None)
        assert not d.valid and d.reason == "pq_key_required"

    def test_mutated_payload_rejects(self):
        d = verify(sign(), payload=PAYLOAD + b"x")
        assert not d.valid and d.reason == "payload_mismatch"

    def test_successful_round_trip_returns_authenticated_fields(self):
        d = verify(sign())
        assert d.valid and d.signer == SIGNER and d.key_version == KV

    def test_failed_verification_returns_no_identity(self):
        d = verify(mutate(sign(), signer="mallory"))
        assert d.signer is None and d.key_version is None

    @requires_mldsa
    def test_hybrid_round_trip(self):
        d = verify(sign(PROFILE_HYBRID), PROFILE_HYBRID)
        assert d.valid

    def test_cross_purpose_replay_rejects(self):
        d = verify_payload(ED_VK, sign(), PROFILE_ED25519, "credential", PAYLOAD)
        assert not d.valid and d.reason == "purpose_mismatch"

    @requires_mldsa
    def test_hybrid_under_classical_policy_rejects(self):
        d = verify_payload(ED_VK, sign(PROFILE_HYBRID), PROFILE_ED25519, PURPOSE, PAYLOAD)
        assert not d.valid and d.reason == "profile_mismatch"

    def test_classical_artifact_with_pq_field_rejects(self):
        artifact = encode_artifact(
            ARTIFACT_SCHEMA,
            {
                "profile": PROFILE_ED25519,
                "purpose": PURPOSE,
                "signer": SIGNER,
                "key_version": KV,
                "payload_hash": __import__("hashlib").sha256(PAYLOAD).digest(),
                "signature": ED_SK.sign(b"x").signature,
                "pq_signature": b"\x00" * 100,
            },
        )
        d = verify(artifact)
        assert not d.valid and d.reason == "composition_mismatch"

    @requires_mldsa
    def test_hybrid_artifact_missing_pq_rejects(self):
        artifact = sign(PROFILE_HYBRID)
        _schema, fields = decode_artifact(artifact, sig._REGISTRY)
        d = verify(encode_artifact(ARTIFACT_SCHEMA, {**fields, "pq_signature": None}), PROFILE_HYBRID)
        assert not d.valid and d.reason == "pq_missing"

    def test_unknown_presented_profile_rejects(self):
        artifact = mutate(sign(), profile="ed25519-v2-experimental")
        d = verify(artifact)
        assert not d.valid and d.reason == "profile_unknown"

    def test_unknown_expected_profile_raises(self):
        with pytest.raises(ArtifactError):
            verify_payload(ED_VK, sign(), "nonexistent", PURPOSE, PAYLOAD)

    def test_expected_signer_and_version_strictness(self):
        artifact = sign()
        assert verify(artifact, expected_signer=SIGNER).valid
        assert not verify(artifact, expected_signer="other").valid
        assert verify(artifact, expected_key_version=KV).valid
        assert not verify(artifact, expected_key_version=KV + 1).valid

    def test_wrong_ed25519_key_rejects(self):
        d = verify_payload(SigningKey.generate().verify_key, sign(), PROFILE_ED25519, PURPOSE, PAYLOAD)
        assert not d.valid and d.reason == "bad_signature"

    @requires_mldsa
    def test_wrong_pq_key_rejects(self):
        other = MLDSA87PrivateKey.from_seed_bytes(b"\xff" * 32).public_key().public_bytes_raw()
        d = verify_payload(ED_VK, sign(PROFILE_HYBRID), PROFILE_HYBRID, PURPOSE, PAYLOAD, pq_verify_key=other)
        assert not d.valid and d.reason == "pq_invalid"

    def test_malformed_artifact_raises_strictly(self):
        with pytest.raises(ArtifactError):
            verify_payload(ED_VK, b"\x00garbage", PROFILE_ED25519, PURPOSE, PAYLOAD)

    @requires_mldsa
    def test_composition_exactness_at_signing(self):
        with pytest.raises(ArtifactError, match="forbids"):
            sign_payload(ED_SK, PROFILE_ED25519, PURPOSE, SIGNER, KV, PAYLOAD, pq_signing_key=_pq_sk())
        with pytest.raises(ArtifactError, match="requires"):
            sign_payload(ED_SK, PROFILE_HYBRID, PURPOSE, SIGNER, KV, PAYLOAD, pq_signing_key=None)


class TestConformanceVectors:
    @pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] + "-" + c["profile"] for c in VECTORS["cases"]])
    def test_python_regenerates_byte_exact(self, case):
        if case["profile"] == PROFILE_HYBRID and not HAS_MLDSA:
            pytest.skip("ML-DSA backend unavailable: exercised in the test-pq CI leg")
        ed = SigningKey(bytes.fromhex(VECTORS["ed25519_seed_hex"]))
        pq = _pq_seed_key() if case["profile"] == PROFILE_HYBRID else None
        payload = bytes.fromhex(case["payload_hex"])
        artifact = sign_payload(
            ed, case["profile"], case["purpose"], case["signer"], case["key_version"], payload,
            pq_signing_key=pq if case["profile"] == PROFILE_HYBRID else None,
        )
        if case["profile"] == PROFILE_ED25519:
            assert artifact.hex() == case["artifact_hex"], "deterministic artifact must reproduce byte-exactly"
        # Regardless of hedging, verification of the pinned artifact succeeds.
        vk = ed.verify_key
        pq_pub = pq.public_key().public_bytes_raw() if pq is not None else None
        d = verify_payload(
            vk, bytes.fromhex(case["artifact_hex"]), case["profile"], case["purpose"], payload,
            pq_verify_key=pq_pub if case["profile"] == PROFILE_HYBRID else None,
        )
        assert d.valid, f"pinned python artifact must verify: {d.reason}"

    @pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] + "-" + c["profile"] for c in VECTORS["cases"]])
    def test_typescript_generated_artifacts_verify_in_python(self, case):
        """Reverse direction: artifacts the TypeScript implementation signed
        (hedged ML-DSA included) verify under the Python implementation."""
        if case["profile"] == PROFILE_HYBRID and not HAS_MLDSA:
            pytest.skip("ML-DSA backend unavailable: exercised in the test-pq CI leg")
        ed = SigningKey(bytes.fromhex(VECTORS["ed25519_seed_hex"]))
        pq = _pq_seed_key() if case["profile"] == PROFILE_HYBRID else None
        d = verify_payload(
            ed.verify_key, bytes.fromhex(case["ts_artifact_hex"]), case["profile"], case["purpose"],
            bytes.fromhex(case["payload_hex"]),
            pq_verify_key=(pq.public_key().public_bytes_raw() if pq is not None else None),
        )
        assert d.valid, f"typescript-signed artifact must verify in python: {d.reason}"
        assert d.signer == case["signer"] and d.key_version == case["key_version"]
        if case["profile"] == PROFILE_ED25519:
            assert case["ts_artifact_hex"] == case["artifact_hex"], (
                "deterministic ed25519 artifacts must be byte-identical across languages"
            )


class TestMalformedComponentBattery:
    """The final regression battery: malformed inputs produce controlled
    refusals at exact decision boundaries, never backend exceptions."""

    def _hybrid_vector(self):
        case = next(c for c in VECTORS["cases"] if c["profile"] == PROFILE_HYBRID)
        return case

    def test_missing_backend_during_hybrid_verification_controlled_refusal(self, monkeypatch):
        """Uses a FIXED vector artifact, so this test runs even when the PQ
        extra is absent: in that case the backend genuinely is unavailable
        and the monkeypatch is a no-op."""
        monkeypatch.setattr(sig, "_HAS_MLDSA", False)
        case = self._hybrid_vector()
        d = verify_payload(
            SigningKey(bytes.fromhex(VECTORS["ed25519_seed_hex"])).verify_key,
            bytes.fromhex(case["artifact_hex"]),
            PROFILE_HYBRID,
            case["purpose"],
            bytes.fromhex(case["payload_hex"]),
            pq_verify_key=bytes(2592),
        )
        assert not d.valid and d.reason == "pq_backend_unavailable"

    @pytest.mark.parametrize("length", [0, 1, 63, 65, 128])
    def test_malformed_ed25519_signature_lengths_controlled_refusal(self, length):
        artifact = mutate(sign(), signature=b"\x00" * length)
        d = verify(artifact)
        assert not d.valid and d.reason == "signature_malformed", f"length {length}"

    @requires_mldsa
    @pytest.mark.parametrize("length", [0, 100, 4626, 4628, 5000])
    def test_malformed_pq_signature_lengths_controlled_refusal(self, length):
        artifact = mutate(sign(PROFILE_HYBRID), pq_signature=b"\x00" * length)
        d = verify(artifact, PROFILE_HYBRID)
        assert not d.valid and d.reason == "pq_signature_malformed", f"length {length}"

    @requires_mldsa
    @pytest.mark.parametrize("keylen", [0, 2591, 2593, 1312])
    def test_malformed_pq_verify_key_lengths_controlled_refusal(self, keylen):
        d = verify_payload(
            ED_VK, sign(PROFILE_HYBRID), PROFILE_HYBRID, PURPOSE, PAYLOAD, pq_verify_key=bytes(keylen)
        )
        assert not d.valid and d.reason == "pq_key_malformed", f"key length {keylen}"

    @requires_mldsa
    def test_wrong_pq_algorithm_cannot_sign_hybrid(self):
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA44PrivateKey,
            MLDSA65PrivateKey,
        )

        for cls in (MLDSA44PrivateKey, MLDSA65PrivateKey):
            with pytest.raises(ArtifactError, match="ML-DSA-87"):
                sign_payload(ED_SK, PROFILE_HYBRID, PURPOSE, SIGNER, KV, PAYLOAD, pq_signing_key=cls.generate())

    def test_wrong_classical_key_type_rejected(self):
        with pytest.raises(ArtifactError, match="Ed25519"):
            sign_payload("not-a-key", PROFILE_ED25519, PURPOSE, SIGNER, KV, PAYLOAD)
        artifact = sign()
        with pytest.raises(ArtifactError, match="Ed25519"):
            verify_payload("not-a-key", artifact, PROFILE_ED25519, PURPOSE, PAYLOAD)

    @pytest.mark.parametrize("bad", [1000, [1, 2, 3], "text", bytearray(b"x"), memoryview(b"x")])
    def test_non_binary_verification_payload_rejected_before_conversion(self, bad):
        with pytest.raises(TypeError):
            verify_payload(ED_VK, sign(), PROFILE_ED25519, PURPOSE, bad)

    def test_oversized_payload_rejected_before_processing(self):
        oversized = bytes(sig.MAX_PAYLOAD_BYTES + 1)
        with pytest.raises(ArtifactError, match="size bound"):
            verify_payload(ED_VK, sign(), PROFILE_ED25519, PURPOSE, oversized)
        with pytest.raises(ArtifactError, match="size bound"):
            sign_payload(ED_SK, PROFILE_ED25519, PURPOSE, SIGNER, KV, oversized)

    def test_bytes_1000_is_not_a_payload(self):
        """bytes(1000) is a thousand zero bytes: representation confusion of
        exactly the class P1 eliminated. The integer must reject before any
        conversion happens."""
        with pytest.raises(TypeError):
            verify_payload(ED_VK, sign(), PROFILE_ED25519, PURPOSE, 1000)

    @pytest.mark.parametrize(
        "purpose,signer,kv",
        [("", SIGNER, KV), (PURPOSE, "", KV), (PURPOSE, SIGNER, 0), (PURPOSE, SIGNER, -1), (PURPOSE, SIGNER, True)],
    )
    def test_invalid_identity_metadata_rejected_at_signing(self, purpose, signer, kv):
        with pytest.raises(ArtifactError):
            sign_payload(ED_SK, PROFILE_ED25519, purpose, signer, kv, PAYLOAD)

    @pytest.mark.parametrize("changes", [{"signer": ""}, {"key_version": 0}, {"key_version": -5}])
    def test_invalid_identity_metadata_rejected_at_verification(self, changes):
        artifact = mutate(sign(), **changes)
        with pytest.raises(ArtifactError):
            verify_payload(ED_VK, artifact, PROFILE_ED25519, PURPOSE, PAYLOAD)

    def test_payload_captured_once_consistently(self):
        """The same captured representation feeds hashing and the preimage:
        a payload that verifies must be the exact bytes signed, pinned end
        to end by the valid round trip."""
        d = verify(sign())
        assert d.valid
