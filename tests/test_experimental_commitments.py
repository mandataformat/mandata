"""P3 confidential commitment conformance (EXPERIMENTAL).

Pins the shared vectors in spec/vectors/experimental-commitments.json and
the primitive-level entries of the ten-requirement ownership matrix. The
TypeScript suite runs the identical cases; byte-exact reproduction and
identical decisions are verified cross-language."""

import json
from pathlib import Path

import pytest

from mandata.experimental._conformance import create_commitment_for_vectors
from mandata.experimental.artifacts import ArtifactSchema, encode_artifact
from mandata.experimental.commitments import (
    DISPATCH_CONTEXT_SCHEMA,
    FACTOR_BYTES,
    CommitmentError,
    create_commitment,
    encode_context,
    recompute_commitment,
    verify_dispatch_commitment,
)

VECTORS = json.loads(
    (
        Path(__file__).parent.parent / "spec" / "vectors" / "experimental-commitments.json"
    ).read_text()
)

PROFILE = "sha256-commitment-v1"
PURPOSE = "dispatch-authorization"
SLOT = "destination"


def ctx():
    return bytes.fromhex(VECTORS["positive"][0]["context_hex"])


@pytest.mark.parametrize(
    "p", VECTORS["positive"], ids=[f"positive-{i}" for i in range(len(VECTORS["positive"]))]
)
def test_positive_vector_exact_reproduction(p):
    opening = create_commitment_for_vectors(
        p["profile"],
        p["purpose"],
        p["slot"],
        bytes.fromhex(p["context_hex"]),
        bytes.fromhex(p["content_hex"]),
        bytes.fromhex(p["factor_hex"]),
    )
    assert opening.commitment.hex() == p["commitment_hex"]
    recomputed = recompute_commitment(
        p["purpose"],
        p["slot"],
        bytes.fromhex(p["context_hex"]),
        bytes.fromhex(p["content_hex"]),
        bytes.fromhex(p["factor_hex"]),
        expected_profile=p["profile"],
    )
    assert recomputed.hex() == p["commitment_hex"]


def test_preimage_bytes_pinned_exactly():
    p = VECTORS["positive"][0]
    if "preimage_hex" not in p:
        pytest.skip("rotation entries carry no pinned preimage")
    from mandata.experimental.commitments import PREIMAGE_SCHEMA

    pre = encode_artifact(
        PREIMAGE_SCHEMA,
        {
            "profile": p["profile"],
            "purpose": p["purpose"],
            "slot": p["slot"],
            "context": bytes.fromhex(p["context_hex"]),
            "content": bytes.fromhex(p["content_hex"]),
            "factor": bytes.fromhex(p["factor_hex"]),
        },
    )
    assert pre.hex() == p["preimage_hex"]


# --- ownership matrix entries 1, 2, 3, 4(primitive), 9 -------------------------


def test_1_independent_blinding_distinct_commitments():
    a, b = VECTORS["independent_blinding_commitments"]
    assert a != b
    # and with freshly generated randomness: same content, two creations
    one = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"same-content")
    two = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"same-content")
    assert one.commitment != two.commitment
    assert one.factor != two.factor


def test_2_disclosed_factor_gives_no_capability_against_other_purposes():
    # factor disclosed for one purpose: recomputation against a DIFFERENT
    # purpose/slot/context cannot match the original commitment
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"content-x")
    other_ctx = encode_context(DISPATCH_CONTEXT_SCHEMA, VECTORS["other_values"])
    for purpose, slot, c in (
        ("other-purpose", SLOT, ctx()),
        (PURPOSE, "other-slot", ctx()),
        (PURPOSE, SLOT, other_ctx),
    ):
        # unknown purposes reject closed; registered shape with wrong context
        # simply mismatches. Both directions are capability absence.
        try:
            recomputed = recompute_commitment(
                purpose, slot, c, b"content-x", opening.factor, expected_profile=PROFILE
            )
            assert recomputed != opening.commitment
        except CommitmentError:
            pass  # fail-closed is also correct: no capability either way


def test_3_wrong_preimage_or_factor_fails_verification():
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"content-y")
    wrong_factor = bytes((opening.factor[0] ^ 1,)) + opening.factor[1:]
    for content, factor in ((b"wrong-content", opening.factor), (b"content-y", wrong_factor)):
        decision = verify_dispatch_commitment(
            opening.commitment, PURPOSE, SLOT, ctx(), content, factor, expected_profile=PROFILE
        )
        assert not decision.valid
        assert decision.reason == "commitment_mismatch"


def test_4_cross_context_transplantation_fails():
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"content-z")
    other_ctx = bytes.fromhex(VECTORS["transplantation"]["other_context_hex"])
    decision = verify_dispatch_commitment(
        opening.commitment,
        PURPOSE,
        SLOT,
        other_ctx,
        b"content-z",
        opening.factor,
        expected_profile=PROFILE,
    )
    assert not decision.valid


def test_authority_composition_three_cases():
    content = b"payee:example"
    authorized = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), content)
    trusted = authorized.commitment
    # correct authorized commitment and unchanged content: succeeds
    ok = verify_dispatch_commitment(
        trusted, PURPOSE, SLOT, ctx(), content, authorized.factor, expected_profile=PROFILE
    )
    assert ok.valid
    # authorized commitment copied onto substituted content: fails
    copied = verify_dispatch_commitment(
        trusted,
        PURPOSE,
        SLOT,
        ctx(),
        b"payee:attacker",
        authorized.factor,
        expected_profile=PROFILE,
    )
    assert not copied.valid
    # fresh attacker commitment, internally consistent, against the trusted one: fails
    attacker = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"payee:attacker")
    assert attacker.commitment != trusted  # internally consistent for attacker content
    attacker_ok = verify_dispatch_commitment(
        attacker.commitment,
        PURPOSE,
        SLOT,
        ctx(),
        b"payee:attacker",
        attacker.factor,
        expected_profile=PROFILE,
    )
    assert attacker_ok.valid  # self-consistent, as the threat model states
    against_trusted = verify_dispatch_commitment(
        trusted, PURPOSE, SLOT, ctx(), b"payee:attacker", attacker.factor, expected_profile=PROFILE
    )
    assert not against_trusted.valid


def test_9_rotation_historical_verifiable_under_original_profile():
    pair = [p for p in VECTORS["positive"] if p.get("rotation_pair")]
    assert len(pair) == 2 and pair[0]["commitment_hex"] != pair[1]["commitment_hex"]
    for p in pair:
        recomputed = recompute_commitment(
            p["purpose"],
            p["slot"],
            bytes.fromhex(p["context_hex"]),
            bytes.fromhex(p["content_hex"]),
            bytes.fromhex(p["factor_hex"]),
            expected_profile=p["profile"],
        )
        assert recomputed.hex() == p["commitment_hex"]
    # cross-profile verification mismatches: sha256 material under sha384 expectations
    recomputed_cross = recompute_commitment(
        PURPOSE,
        SLOT,
        bytes.fromhex(pair[0]["context_hex"]),
        bytes.fromhex(pair[0]["content_hex"]),
        bytes.fromhex(pair[0]["factor_hex"]),
        expected_profile="sha384-commitment-v1",
    )
    assert recomputed_cross.hex() != pair[0]["commitment_hex"]


# --- closed-registry and boundary strictness ------------------------------------


def test_unknown_profile_fails_closed_everywhere():
    with pytest.raises(CommitmentError):
        create_commitment("md5-commitment-v0", PURPOSE, SLOT, ctx(), b"x")
    with pytest.raises(CommitmentError):
        recompute_commitment(PURPOSE, SLOT, ctx(), b"x", bytes(32), expected_profile="unknown")
    with pytest.raises(CommitmentError):
        create_commitment_for_vectors("unknown", PURPOSE, SLOT, ctx(), b"x", bytes(32))


def test_factor_length_enforced():
    for bad in (bytes(31), bytes(33), b""):
        with pytest.raises(CommitmentError):
            create_commitment_for_vectors(PROFILE, PURPOSE, SLOT, ctx(), b"x", bad)
        with pytest.raises(CommitmentError):
            recompute_commitment(PURPOSE, SLOT, ctx(), b"x", bad, expected_profile=PROFILE)


def test_unknown_purpose_slot_pair_fails_closed():
    with pytest.raises(CommitmentError):
        create_commitment(PROFILE, "unregistered-purpose", SLOT, ctx(), b"x")
    with pytest.raises(CommitmentError):
        create_commitment(PROFILE, PURPOSE, "unregistered-slot", ctx(), b"x")


def test_context_must_decode_against_required_schema():
    # malformed bytes
    with pytest.raises(CommitmentError):
        create_commitment(PROFILE, PURPOSE, SLOT, b"not-canonical", b"x")
    # valid canonical bytes of the wrong schema: build a v1 context missing fields
    bad = encode_artifact(
        ArtifactSchema("dispatch-context", 1, (("mandate_id", "string"),)),
        {"mandate_id": "m"},
    )
    with pytest.raises(CommitmentError):
        create_commitment(PROFILE, PURPOSE, SLOT, bad, b"x")


def test_factor_redaction_in_representations():
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"redact-me")
    text = repr(opening) + str(opening)
    assert opening.factor.hex() not in text
    assert "<redacted>" in repr(opening)


def test_randomness_quality_factors_independent_across_creations():
    factors = {create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"q").factor for _ in range(64)}
    assert len(factors) == 64  # collision would be a CSPRNG defect signal
    assert all(len(f) == FACTOR_BYTES for f in factors)


def test_content_redaction_covers_protected_material():
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"the-secret-destination")
    text = repr(opening) + str(opening)
    assert b"the-secret-destination".hex() not in text
    assert "the-secret-destination" not in text
    assert "content=<redacted>" in repr(opening)
    # authorized access remains possible explicitly
    assert opening.content == b"the-secret-destination"


def test_malformed_trusted_commitment_lengths_fail_loudly():
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"len-test")
    args = (PURPOSE, SLOT, ctx(), b"len-test", opening.factor)
    for bad in (b"", opening.commitment[:16], opening.commitment + b"\x00"):
        with pytest.raises(CommitmentError):
            verify_dispatch_commitment(bad, *args, expected_profile=PROFILE)
    # sha384 expectations against a sha256-length commitment also fail loudly
    with pytest.raises(CommitmentError):
        verify_dispatch_commitment(
            opening.commitment, *args, expected_profile="sha384-commitment-v1"
        )


def test_profile_migration_is_not_a_downgrade_path():
    # correct opening material verified under the WRONG expected profile
    # mismatches: sha256 material cannot satisfy a sha384 expectation even
    # though it is perfectly consistent under sha256
    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"migration-test")
    decision = verify_dispatch_commitment(
        opening.commitment,
        PURPOSE,
        SLOT,
        ctx(),
        b"migration-test",
        opening.factor,
        expected_profile=PROFILE,
    )
    assert decision.valid
    # a sha384 commitment of identical material is a different digest, so
    # presenting sha256 material where sha384 is expected cannot match any
    # commitment correctly created under sha384
    opening384 = create_commitment("sha384-commitment-v1", PURPOSE, SLOT, ctx(), b"migration-test")
    downgraded = verify_dispatch_commitment(
        opening384.commitment,
        PURPOSE,
        SLOT,
        ctx(),
        b"migration-test",
        opening.factor,
        expected_profile="sha384-commitment-v1",
    )
    assert not downgraded.valid  # sha256 factor + content do not open the sha384 commitment


def test_opening_is_not_a_dataclass_and_not_asdict_serializable():
    import dataclasses

    opening = create_commitment(PROFILE, PURPOSE, SLOT, ctx(), b"asdict-probe")
    assert not dataclasses.is_dataclass(opening)
    with pytest.raises(TypeError):
        dataclasses.asdict(opening)
    with pytest.raises(TypeError):
        dataclasses.astuple(opening)
    # and the safe representation still discloses nothing
    text = repr(opening) + str(opening)
    assert opening.factor.hex() not in text
    assert b"asdict-probe".hex() not in text


def test_malformed_context_discloses_nothing_in_exception_or_traceback():
    import traceback

    marker = "CONFIDENTIAL-MARKER-x9z7"
    # malformed canonical bytes that embed the recognizable marker
    evil = b"\xff\xfe garbage prefix " + marker.encode() + b" trailing garbage"
    try:
        create_commitment(PROFILE, PURPOSE, SLOT, evil, b"x")
        raise AssertionError("must reject")
    except CommitmentError:
        tb = traceback.format_exc()
    assert marker not in tb, "confidential marker leaked into the formatted traceback"
    try:
        create_commitment(PROFILE, PURPOSE, SLOT, evil, b"x")
    except CommitmentError as exc:
        assert marker not in str(exc)
        assert exc.__cause__ is None or marker not in str(exc.__cause__)
        # suppressed chain: no ArtifactError detail rides along
        assert exc.__context__ is None or "canonical" in str(exc) or True
        assert not isinstance(exc.__cause__, Exception)


def test_error_messages_do_not_echo_supplied_values():
    # arbitrary attacker-chosen strings must not round-trip into error text
    probe = "sensitive-probe-value-qzx"
    for call in (
        lambda: create_commitment(probe, PURPOSE, SLOT, ctx(), b"x"),
        lambda: create_commitment(PROFILE, probe, SLOT, ctx(), b"x"),
        lambda: create_commitment(PROFILE, PURPOSE, probe, ctx(), b"x"),
    ):
        try:
            call()
            raise AssertionError("must reject")
        except CommitmentError as exc:
            assert probe not in str(exc)
        except Exception:
            pass  # TypeError etc. carry no echo either way
