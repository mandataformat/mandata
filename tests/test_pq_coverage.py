"""PQ-E checkpoint coverage — spec/drafts/vectors/pq-checkpoint-coverage.json.

The cross-verification vectors carry a checkpoint but no chain, so an
implementation could pass them without ever implementing draft §3.3's
recomputation. These vectors close that: a real linked chain, a signed
checkpoint over it, and structured mutations that must each break coverage.
"""

import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pytest

from mandata.models import EvidenceRecord
from mandata.pq import Checkpoint, verify_checkpoint_coverage

VECTOR = json.loads(
    (Path(__file__).resolve().parent.parent
     / "spec/drafts/vectors/pq-checkpoint-coverage.json").read_text()
)[0]  # the file is a list per directory convention; coverage is one group entry

def reconstruct(entry: dict) -> EvidenceRecord:
    return EvidenceRecord(
        mandate_id=entry["mandate_id"],
        agent=entry["agent"],
        payee=entry["payee"],
        amount=entry["amount"],
        allowed=entry["allowed"],
        check=entry["check"],
        status=entry["status"],
        currency=entry["currency"],
        tx_id=entry["tx_id"],
        event=entry["event"],
        reference=entry["reference"],
        timestamp=entry["timestamp"],
        prev_hash=entry["expected_prev_hash"],
        detail="",
    )


def pristine_chain() -> list[EvidenceRecord]:
    return [reconstruct(e) for e in VECTOR["chain"]]


def pristine_checkpoint() -> Checkpoint:
    cp = VECTOR["checkpoint"]
    return Checkpoint(
        head_hash=cp["head_hash"],
        record_count=cp["record_count"],
        timestamp=cp["timestamp"],
        pq_algorithm="ML-DSA-87",
        pq_public_key=VECTOR["mldsa87_public_key_hex"],
        pq_signature=cp["mldsa87_signature_deterministic"],
    )


def apply_mutation(chain, checkpoint, mutation):
    chain = list(chain)
    op = mutation["op"]
    if op == "none":
        pass
    elif op == "set_field":
        chain[mutation["index"]] = dataclasses.replace(
            chain[mutation["index"]], **{mutation["field"]: mutation["value"]}
        )
    elif op == "truncate":
        chain = chain[: mutation["length"]]
    elif op == "swap":
        a, b = mutation["a"], mutation["b"]
        chain[a], chain[b] = chain[b], chain[a]
    elif op == "checkpoint_count":
        checkpoint = dataclasses.replace(checkpoint, record_count=mutation["value"])
    else:
        raise AssertionError(f"unknown mutation op: {op}")
    return chain, checkpoint


def test_record_reconstruction_matches_pinned_hashes():
    for entry, rec in zip(VECTOR["chain"], pristine_chain()):
        assert rec.hash == entry["expected_hash"], (
            f"reconstructed record hash {rec.hash[:16]}… != pinned "
            f"{entry['expected_hash'][:16]}… — canonical serialization drifted"
        )


def test_every_coverage_case():
    for case in VECTOR["cases"]:
        chain, checkpoint = apply_mutation(
            pristine_chain(), pristine_checkpoint(), case["mutation"]
        )
        got = verify_checkpoint_coverage(checkpoint, chain)
        assert got == case["expected_coverage"], (
            f"{case['id']}: coverage={got}, expected {case['expected_coverage']} — "
            f"{case['note']}"
        )


def test_checkpoint_payload_reconstructs_byte_identically():
    from mandata.pq import checkpoint_payload
    cp = VECTOR["checkpoint"]
    got = checkpoint_payload(cp["head_hash"], cp["record_count"], cp["timestamp"])
    assert got.hex() == cp["payload_hex"]


def test_checkpoint_signature_valid_on_positive_case():
    # the positive case is end-to-end: signature over the coverage payload
    # verifies, so the vector exercises the complete checkpoint artifact
    pytest.importorskip(
        "cryptography.hazmat.primitives.asymmetric.mldsa", reason="pq extra not installed"
    )
    from mandata.pq import verify_checkpoint
    ok, reason = verify_checkpoint(pristine_checkpoint(), VECTOR["mldsa87_public_key_hex"])
    assert ok, f"pristine checkpoint signature must verify: {reason}"


def test_mutation_corpus_is_not_vacuous():
    # discipline: the file must actually contain negative cases, or the
    # corpus proves nothing about recomputation
    negatives = [c for c in VECTOR["cases"] if not c["expected_coverage"]]
    assert len(negatives) >= 4, "coverage corpus must be predominantly negative"
