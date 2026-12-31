"""EXPERIMENTAL — MMF-PQ-HYBRID-1 hybrid credential + checkpoint tests.

Covers the vector file spec/drafts/vectors/pq-*.json plus unit behaviour:
AND-verification, downgrade rejection, checkpoint coverage, and the classic
regression (everything unchanged with the pq module installed).
"""

import json
import time
from pathlib import Path

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa", reason="pq extra not installed")

from mandata import Bounds, Mandate
from mandata.credentials import issue_credential as issue_classic
from mandata.evidence import EvidenceLog
from mandata.pq import (
    PROFILE_CLASSIC,
    PROFILE_DOWNGRADE,
    PROFILE_HYBRID,
    Checkpoint,
    checkpoint_due,
    generate_keypair,
    issue_credential,
    keypair_from_seed,
    sign_checkpoint,
    verify_any_credential,
    verify_checkpoint,
    verify_checkpoint_coverage,
    verify_credential,
)

DRAFT_VECTORS = Path(__file__).parent.parent / "spec" / "drafts" / "vectors"

ED_SEED = bytes.fromhex("01" * 32)
PQ_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")


def make():
    ed_key = SigningKey(ED_SEED)
    pq_key = keypair_from_seed(PQ_SEED)
    m = Mandate(
        principal="user:alice",
        agent="agent:bot",
        bounds=Bounds(max_amount=500, currency="GBP", allowed_payees=["store.example"]),
        issued_at=float(int(time.time()) - 60),  # exact integer seconds: exact ms conversion
    )
    return ed_key, pq_key, m, issue_credential(m, ed_key, pq_key)


# --------------------------------------------------------------- credentials

def test_hybrid_credential_verifies():
    ed_key, _pq_key, m, cred = make()
    ok, reason = verify_credential(
        cred, m, ed_key.verify_key.encode().hex(), cred.pq_public_key
    )
    assert ok and reason == "credential valid"


def test_rejects_wrong_ed25519_component():
    ed_key, _pq_key, m, cred = make()
    other = SigningKey.generate()
    payload = cred.payload()
    forged = type(cred)(
        mandate_id=cred.mandate_id,
        agent=cred.agent,
        bounds_hash=cred.bounds_hash,
        expires_at_ms=cred.expires_at_ms,
        signature=other.sign(payload).signature.hex(),  # valid sig, wrong key bytes
        public_key=ed_key.verify_key.encode().hex(),  # expected key, mismatched sig
        pq_algorithm=cred.pq_algorithm,
        pq_public_key=cred.pq_public_key,
        pq_signature=cred.pq_signature,
    )
    ok, reason = verify_credential(forged, m, ed_key.verify_key.encode().hex(), cred.pq_public_key)
    assert not ok and reason == "invalid ed25519 signature"


def test_rejects_wrong_mldsa_component():
    ed_key, _pq_key, m, cred = make()
    other_pq = generate_keypair()
    payload = cred.payload()
    import mandata.pq as pqmod

    forged = type(cred)(
        mandate_id=cred.mandate_id,
        agent=cred.agent,
        bounds_hash=cred.bounds_hash,
        expires_at_ms=cred.expires_at_ms,
        signature=cred.signature,
        public_key=cred.public_key,
        pq_algorithm=cred.pq_algorithm,
        pq_public_key=cred.pq_public_key,
        pq_signature=pqmod.sign(payload, other_pq, pqmod.CONTEXT_CREDENTIAL),
    )
    ok, reason = verify_credential(forged, m, ed_key.verify_key.encode().hex(), cred.pq_public_key)
    assert not ok and reason == "invalid ml-dsa signature"


def test_rejects_unexpected_pq_key():
    ed_key, _pq_key, m, cred = make()
    other = generate_keypair()
    import mandata.pq as pqmod

    ok, reason = verify_credential(
        cred, m, ed_key.verify_key.encode().hex(), pqmod.public_key_hex(other)
    )
    assert not ok and "unexpected pq key" in reason


def test_classic_and_hybrid_verify_side_by_side():
    ed_key, _pq_key, m, hybrid = make()
    classic = issue_classic(m, ed_key)
    ed_hex = ed_key.verify_key.encode().hex()

    ok, _ = verify_any_credential(classic, m, ed_hex)
    assert ok
    ok, _ = verify_any_credential(hybrid, m, ed_hex, expected_pq_public_key=hybrid.pq_public_key)
    assert ok


# --------------------------------------------------------------- downgrade

def test_classic_credential_rejected_as_downgrade_under_hybrid_requirement():
    ed_key, _pq_key, m, hybrid = make()
    classic = issue_classic(m, ed_key)
    ed_hex = ed_key.verify_key.encode().hex()

    ok, reason = verify_any_credential(
        classic, m, ed_hex, expected_pq_public_key=hybrid.pq_public_key, min_profile=PROFILE_HYBRID
    )
    assert not ok and reason == PROFILE_DOWNGRADE


def test_stripped_hybrid_rejected_as_downgrade():
    """A hybrid credential with the PQ component removed is a classic-shaped
    artifact; under a hybrid requirement it must fail as PROFILE_DOWNGRADE,
    not as a generic bad signature."""
    ed_key, _pq_key, m, hybrid = make()
    ed_hex = ed_key.verify_key.encode().hex()

    stripped = type(hybrid)(
        mandate_id=hybrid.mandate_id,
        agent=hybrid.agent,
        bounds_hash=hybrid.bounds_hash,
        expires_at_ms=hybrid.expires_at_ms,
        signature=hybrid.signature,
        public_key=hybrid.public_key,
        pq_algorithm=hybrid.pq_algorithm,
        pq_public_key="",
        pq_signature="",
    )
    ok, reason = verify_any_credential(
        stripped, m, ed_hex, expected_pq_public_key=hybrid.pq_public_key, min_profile=PROFILE_HYBRID
    )
    assert not ok and reason == PROFILE_DOWNGRADE


def test_cross_profile_replay_fails_both_ways():
    """The hybrid payload carries the profile identifier, so a hybrid
    credential's Ed25519 signature cannot verify as a classic signature,
    and a classic signature cannot verify as hybrid."""
    ed_key, _pq_key, m, hybrid = make()
    classic = issue_classic(m, ed_key)
    ed_hex = ed_key.verify_key.encode().hex()

    # hybrid credential verified through the classic path: payload differs
    # (no profile prefix), so even the Ed25519 component must fail.
    from mandata.credentials import verify_credential as verify_classic_path

    ok, reason = verify_classic_path(hybrid, m, ed_hex)
    assert not ok and reason == "invalid signature"

    # a classic credential cannot be dressed up as hybrid: reusing its
    # Ed25519 signature over the hybrid payload fails both components.
    import mandata.pq as pqmod

    dressed = pqmod.PQCredential(
        mandate_id=classic.mandate_id,
        agent=classic.agent,
        bounds_hash=classic.bounds_hash,
        expires_at_ms=classic.expires_at_ms,
        signature=classic.signature,  # classic sig, wrong payload for hybrid
        public_key=classic.public_key,
        pq_algorithm="ML-DSA-87",
        pq_public_key=hybrid.pq_public_key,
        pq_signature=hybrid.pq_signature,  # valid hybrid sig but mismatched ed25519
    )
    ok, reason = verify_credential(dressed, m, ed_hex, hybrid.pq_public_key)
    assert not ok and reason == "invalid ed25519 signature"


def test_edited_profile_invalidates_both_signatures():
    ed_key, _pq_key, m, cred = make()
    edited = type(cred)(
        mandate_id=cred.mandate_id,
        agent=cred.agent,
        bounds_hash=cred.bounds_hash,
        expires_at_ms=cred.expires_at_ms,
        signature=cred.signature,
        public_key=cred.public_key,
        pq_algorithm=cred.pq_algorithm,
        pq_public_key=cred.pq_public_key,
        pq_signature=cred.pq_signature,
        profile=PROFILE_CLASSIC,  # attacker edits the declared profile
    )
    ok, reason = verify_credential(edited, m, ed_key.verify_key.encode().hex(), cred.pq_public_key)
    assert not ok and "unknown signing profile" in reason


# --------------------------------------------------------------- checkpoints

def test_checkpoint_sign_verify_and_coverage():
    log = EvidenceLog()
    for i in range(5):
        log.append("m-1", "agent:bot", "store.example", 100, True, "", tx_id=f"tx-{i}")

    pq_key = keypair_from_seed(PQ_SEED)
    cp = sign_checkpoint(log.head_hash, len(log.records), pq_key, timestamp=1700000000.0)
    ok, reason = verify_checkpoint(cp, cp.pq_public_key)
    assert ok and reason == "checkpoint valid"
    assert verify_checkpoint_coverage(cp, log.records)


def test_checkpoint_coverage_detects_rewrite():
    log = EvidenceLog()
    for i in range(5):
        log.append("m-1", "agent:bot", "store.example", 100, True, "", tx_id=f"tx-{i}")

    pq_key = keypair_from_seed(PQ_SEED)
    cp = sign_checkpoint(log.head_hash, len(log.records), pq_key, timestamp=1700000000.0)

    import dataclasses

    tampered = list(log.records)
    tampered[2] = dataclasses.replace(tampered[2], amount=999999)
    assert not verify_checkpoint_coverage(cp, tampered)


def test_checkpoint_coverage_ignores_records_written_after_it():
    """Records beyond the checkpoint are not yet covered — appending more
    must not break coverage of the checkpointed range."""
    log = EvidenceLog()
    for i in range(3):
        log.append("m-1", "agent:bot", "store.example", 100, True, "", tx_id=f"tx-{i}")
    pq_key = keypair_from_seed(PQ_SEED)
    cp = sign_checkpoint(log.head_hash, 3, pq_key, timestamp=1700000000.0)
    log.append("m-1", "agent:bot", "store.example", 100, True, "", tx_id="tx-3")
    assert verify_checkpoint_coverage(cp, log.records)


def test_checkpoint_cadence():
    assert checkpoint_due(0, 0, anchored=True)
    assert checkpoint_due(1000, 10)
    assert not checkpoint_due(999, 10)
    assert checkpoint_due(3, 24 * 3600)
    assert not checkpoint_due(3, 24 * 3600 - 1)


def test_checkpoint_rejects_wrong_key_and_tamper():
    log = EvidenceLog()
    log.append("m-1", "agent:bot", "store.example", 100, True, "", tx_id="tx-0")
    pq_key = keypair_from_seed(PQ_SEED)
    cp = sign_checkpoint(log.head_hash, 1, pq_key, timestamp=1700000000.0)

    other = generate_keypair()
    import mandata.pq as pqmod

    ok, reason = verify_checkpoint(cp, pqmod.public_key_hex(other))
    assert not ok and "unexpected pq key" in reason

    forged = Checkpoint(
        head_hash="00" * 32,
        record_count=cp.record_count,
        timestamp=cp.timestamp,
        pq_algorithm=cp.pq_algorithm,
        pq_public_key=cp.pq_public_key,
        pq_signature=cp.pq_signature,
    )
    ok, reason = verify_checkpoint(forged, cp.pq_public_key)
    assert not ok and reason == "invalid ml-dsa signature"


# --------------------------------------------------------------- vectors

def vector_entries():
    entries = []
    for path in sorted(DRAFT_VECTORS.glob("pq-*.json")):
        entries.extend(json.loads(path.read_text()))
    return entries


def build_mandate(spec):
    b = spec["bounds"]
    return Mandate(
        principal=spec["principal"],
        agent=spec["agent"],
        bounds=Bounds(
            max_amount=b["max_amount"],
            currency=b["currency"],
            allowed_payees=b["allowed_payees"],
            expires_in_days=b["expires_in_days"],
            velocity_limit=b["velocity_limit"],
            total_budget=b["total_budget"],
            budget_window_days=b["budget_window_days"],
        ),
        mandate_id=spec["mandate_id"],
        issued_at=spec["issued_at"],
    )


def build_artifact(spec):
    """Construct the artifact exactly as presented: hybrid when the profile
    field says so, classic otherwise. Fields absent in JSON stay absent."""
    import mandata.pq as pqmod

    if spec.get("profile") == "MMF-PQ-HYBRID-1":
        kw = {}
        if "credential_format" in spec:
            kw["credential_format"] = spec["credential_format"]
        return pqmod.PQCredential(
            mandate_id=spec["mandate_id"],
            agent=spec["agent"],
            bounds_hash=spec["bounds_hash"],
            expires_at_ms=spec["expires_at_ms"],
            signature=spec["signature"],
            public_key=spec["public_key"],
            pq_algorithm=spec.get("pq_algorithm", ""),
            pq_public_key=spec.get("pq_public_key", ""),
            pq_signature=spec.get("pq_signature", ""),
            **kw,
        )
    from mandata.credentials import Credential

    return Credential(
        mandate_id=spec["mandate_id"],
        agent=spec["agent"],
        bounds_hash=spec["bounds_hash"],
        expires_at_ms=spec["expires_at_ms"],
        signature=spec["signature"],
        public_key=spec["public_key"],
    )


@pytest.mark.parametrize("v", vector_entries(), ids=[v["id"] for v in vector_entries()])
def test_pq_vector(v):
    """Every pq-*.json vector: reproduce both keys from seed, verify or reject
    exactly as the vector expects."""
    import mandata.pq as pqmod

    if v["kind"] == "pq-credential-policy":
        mandate = build_mandate(v["inputs"]["mandate"])
        artifact = build_artifact(v["inputs"]["artifact"])
        cfg = v["inputs"]["verifier"]
        ok, reason = verify_any_credential(
            artifact,
            mandate,
            cfg["expected_public_key"],
            expected_pq_public_key=cfg["expected_pq_public_key"],
            min_profile=cfg["min_profile"],
            at=v["inputs"]["mandate"]["issued_at"] + 100,
        )
        assert ok == v["expected"]["valid"], f"{v['id']}: got ({ok}, {reason!r})"
        assert reason == v["expected"]["reason"], f"{v['id']}: reason {reason!r}"
        return

    if v["kind"] != "pq-hybrid-credential-signature":
        pytest.skip(f"vector kind {v['kind']} not yet consumed")

    pq_key = keypair_from_seed(bytes.fromhex(v["mldsa87_seed_hex"]))
    assert pqmod.public_key_hex(pq_key) == v["mldsa87_public_key_hex"]
    ed_key = SigningKey(bytes.fromhex(v["ed25519_seed_hex"]))
    assert ed_key.verify_key.encode().hex() == v["ed25519_public_key_hex"]

    inp = v["inputs"]
    payload = pqmod.hybrid_payload(
        inp["mandate_id"], inp["agent"], inp["bounds_hash"], inp["expires_at_ms"]
    )
    assert payload.hex() == v["expected"]["payload_hex"]

    ok_ed = True
    try:
        ed_key.verify_key.verify(payload, bytes.fromhex(v["expected"]["ed25519_signature"]))
    except (BadSignatureError, ValueError, TypeError):
        ok_ed = False
    ok_pq = pqmod.verify(
        v["mldsa87_public_key_hex"],
        payload,
        v["expected"]["mldsa87_signature_deterministic"],
        pqmod.CONTEXT_CREDENTIAL,
    )
    assert (ok_ed and ok_pq) == v["expected"]["valid"]


# --------------------------------------------------------------- classic regression

def test_classic_credential_unaffected_by_pq_install():
    """PQ-L: with the pq module installed, classic credentials behave exactly
    as before — byte-identical payload, same reasons."""
    key = SigningKey.generate()
    m = Mandate(
        principal="user:alice",
        agent="agent:bot",
        bounds=Bounds(max_amount=500, currency="GBP", allowed_payees=["store.example"]),
        issued_at=float(int(time.time()) - 60),
    )
    cred = issue_classic(m, key)
    from mandata.credentials import verify_credential as verify_classic_path

    ok, reason = verify_classic_path(cred, m, key.verify_key.encode().hex())
    assert ok and reason == "credential valid"
    # classic payload has no profile prefix
    assert not cred.payload().startswith(b"15:MMF-PQ-HYBRID-1")
    # classic verification accepts no min_profile downgrade when unset
    ok, _ = verify_any_credential(cred, m, key.verify_key.encode().hex())
    assert ok

# --------------------------------------------------------------- cross-verification

def test_cross_verification_node_signed_credential_verifies():
    """Positive cross-verification, node to python: the TypeScript gate signed
    this credential and checkpoint with hedged production-mode ML-DSA under
    the v0.6 canonical contract. Python MUST verify both: hedged signatures
    are never byte-reproducible, so this is precisely the property the frozen
    deterministic vectors cannot pin."""
    import mandata.pq as pqmod

    fixture = json.loads((DRAFT_VECTORS / "pq-cross-node.json").read_text())[0]
    nc = fixture["credential"]
    artifact = pqmod.PQCredential(
        mandate_id=nc["mandate_id"],
        agent=nc["agent"],
        bounds_hash=nc["bounds_hash"],
        expires_at_ms=nc["expires_at_ms"],
        signature=nc["signature"],
        public_key=nc["public_key"],
        pq_algorithm=nc["pq_algorithm"],
        pq_public_key=nc["pq_public_key"],
        pq_signature=nc["pq_signature"],
    )
    m = Mandate(
        principal="alice@corp",
        agent="procurement-bot",
        bounds=Bounds(
            max_amount=50000,
            currency="GBP",
            allowed_payees=["tesco.com", "amazon.co.uk"],
            expires_in_days=30,
            velocity_limit=10,
            total_budget=200000,
            budget_window_days=30,
        ),
        mandate_id="m-root",
        issued_at=1700000000.0,
    )
    ok, reason = verify_credential(
        artifact, m, nc["public_key"], nc["pq_public_key"], at=fixture["inputs"]["verify_at"]
    )
    assert ok and reason == "credential valid", (
        f"the node-signed v0.6 credential must verify in python: {reason}"
    )
    cp = fixture["checkpoint"]
    checkpoint = pqmod.Checkpoint(
        head_hash=cp["head_hash"], record_count=cp["record_count"], timestamp=cp["timestamp"],
        pq_algorithm=cp["pq_algorithm"], pq_public_key=cp["pq_public_key"],
        pq_signature=cp["pq_signature"],
    )
    ok_cp, reason_cp = pqmod.verify_checkpoint(checkpoint, cp["pq_public_key"])
    assert ok_cp, f"the node-signed checkpoint must verify in python: {reason_cp}"


def test_legacy_cross_artifacts_fail_closed():
    """The archived v0.5-era cross-verification fixtures were produced under
    the vulnerable canonical format. They are a live negative test:
    single-version verification MUST reject them as unsupported format rather
    than honor their signatures, exactly the no-fallback rule applied to real
    foreign artifacts. The regenerated v0.6 fixtures restore positive
    cross-verification above; the archived ones pin the boundary it crosses."""
    import mandata.pq as pqmod

    archived = DRAFT_VECTORS / "archive" / "pq-cross-node-v0.5-pre-canonical-correction.json"
    fixture = json.loads(archived.read_text())[0]
    nc = fixture["credential"]
    artifact = pqmod.PQCredential(
        mandate_id=nc["mandate_id"],
        agent=nc["agent"],
        bounds_hash=nc["bounds_hash"],
        expires_at_ms=1702592000000,  # any integer: the format gate fires first
        signature=nc["signature"],
        public_key=nc["public_key"],
        pq_algorithm=nc["pq_algorithm"],
        pq_public_key=nc["pq_public_key"],
        pq_signature=nc["pq_signature"],
        credential_format="",  # a v0.5 artifact carries no format declaration
    )
    m = Mandate(
        principal="alice@corp",
        agent="procurement-bot",
        bounds=Bounds(
            max_amount=50000,
            currency="GBP",
            allowed_payees=["tesco.com", "amazon.co.uk"],
            expires_in_days=30,
            velocity_limit=10,
            total_budget=200000,
            budget_window_days=30,
        ),
        mandate_id="m-root",
        issued_at=1700000000.0,
    )
    ok, reason = verify_credential(
        artifact, m, nc["public_key"], nc["pq_public_key"], at=1700000100.0
    )
    assert not ok and reason == "unsupported credential format", (
        "a v0.5-era artifact must never verify under v0.6, however genuine its signatures"
    )




class TestValidityWindowConsistency:
    """The classic and hybrid verification paths implement the same validity
    window: floored clock, exclusive expiry, signed-issuance lower bound. A
    divergence between mechanisms would let an attacker shop for the lenient
    path."""

    def test_expiry_boundary_identical_across_profiles(self):
        ed_key, _pq_key, m, hybrid = make()
        vk = ed_key.verify_key.encode().hex()
        pqvk = hybrid.pq_public_key
        classic = issue_classic(m, ed_key)
        from mandata.credentials import verify_credential as verify_classic_path

        exp_sec = hybrid.expires_at_ms / 1000
        for probe, expect in ((exp_sec - 0.002, True), (exp_sec + 0.001, False)):
            ok_c, _ = verify_classic_path(classic, m, vk, at=probe)
            ok_h, _ = verify_credential(hybrid, m, vk, pqvk, at=probe)
            assert ok_c == expect and ok_h == expect, (
                f"at {probe}: classic {ok_c}, hybrid {ok_h} — the mechanisms must agree"
            )

    def test_not_yet_valid_identical_across_profiles(self):
        ed_key, pq_key, m, _hybrid = make()
        vk = ed_key.verify_key.encode().hex()
        issue_classic(m, ed_key)
        from mandata.credentials import verify_credential as verify_classic_path

        # fractional issuance: the ceiling dead zone rejects both mechanisms
        m2 = Mandate(principal="user:alice", agent="agent:bot", mandate_id="m-frac",
                     issued_at=1700000000.0002,
                     bounds=Bounds(max_amount=500, currency="GBP"))
        import mandata.pq as pqmod
        hybrid2 = pqmod.issue_credential(m2, ed_key, pq_key)
        classic2 = issue_classic(m2, ed_key)
        ok_c, why_c = verify_classic_path(classic2, m2, vk, at=1700000000.0002)
        ok_h, why_h = verify_credential(hybrid2, m2, vk, hybrid2.pq_public_key, at=1700000000.0002)
        assert not ok_c and not ok_h
        assert "not yet valid" in why_c and "not yet valid" in why_h
