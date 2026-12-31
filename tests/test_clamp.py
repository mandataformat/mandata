"""MMF v0.5 DRAFT conformance — spec/drafts/vectors/clamp-*.json.

Clamp is an optional feature (draft §10): an implementation that does not
implement it reports these vectors as NOT_MAPPABLE. This gate implements
it, so every vector MUST pass. Extra expect keys: clamped,
requested_amount, effective_amount, effective_cap.
"""

import json
from pathlib import Path

import pytest

from mandata import (
    Bounds,
    EvidenceLog,
    LifecycleError,
    Mandate,
    claim,
    delegate,
    enforce,
    settle,
    void,
)
from mandata.models import EvidenceRecord

SPEC = Path(__file__).parent.parent / "spec" / "drafts" / "vectors"
CLAMP_CORE = json.loads((SPEC / "clamp-core.json").read_text())["vectors"]
CLAMP_DELEG = json.loads((SPEC / "clamp-delegation.json").read_text())["vectors"]
CLAMP_EVIDENCE = json.loads((SPEC / "clamp-evidence.json").read_text())["vectors"]
CLAMP_CRED = json.loads((SPEC / "clamp-credential.json").read_text())["vectors"]

DECISION_KEYS = {
    "allowed",
    "check",
    "status",
    "replayed",
    "clamped",
    "requested_amount",
    "effective_amount",
    "effective_cap",
}


def build_bounds(b: dict) -> Bounds:
    return Bounds(
        max_amount=b.get("max_amount", 10**9),
        currency=b.get("currency", "GBP"),
        allowed_payees=b.get("allowed_payees", []),
        expires_in_days=b.get("expires_in_days", 30),
        velocity_limit=b.get("velocity_limit", 0),
        total_budget=b.get("total_budget"),
        budget_window_days=b.get("budget_window_days", 30),
        clamp=b.get("clamp", False),
    )


def build_mandate(spec: dict) -> Mandate:
    m = Mandate(
        principal=spec.get("principal", "u"),
        agent=spec.get("agent", "a"),
        bounds=build_bounds(spec.get("bounds", {})),
        issued_at=spec.get("issued_at", 0),
    )
    if "mandate_id" in spec:
        m.mandate_id = spec["mandate_id"]
    if spec.get("revoked"):
        m.revoke()
    return m


def run(m, tx, log):
    return enforce(
        m,
        tx["payee"],
        tx["amount"],
        tx.get("currency"),
        at=tx["at"],
        evidence_log=log,
        tx_id=tx.get("tx_id"),
    )


def assert_decision(d, expect: dict, vid: str) -> None:
    checks = {k: v for k, v in expect.items() if k in DECISION_KEYS}
    got = {k: getattr(d, k) for k in checks}
    assert got == checks, f"{vid}: {got} != {checks} ({d.reason})"


@pytest.mark.parametrize("v", CLAMP_CORE, ids=[v["id"] for v in CLAMP_CORE])
def test_clamp_core_vector(v):
    m = build_mandate(v["mandate"])
    log = EvidenceLog()
    for step in v["steps"]:
        expect = step["expect"]
        if "tx" in step:
            d = run(m, step["tx"], log)
            assert_decision(d, expect, v["id"])
            for k, val in expect.get("record", {}).items():
                assert getattr(log.records[-1], k) == val, f"{v['id']}: record.{k}"
            continue
        before = len(log.records)
        try:
            if "claim" in step:
                c = step["claim"]
                tx = claim(m, c["tx_id"], c["payee"], c["amount"], c["currency"],
                           evidence_log=log, at=step["at"])
            elif "settle" in step:
                tx = settle(m, step["settle"], evidence_log=log, at=step["at"])
            else:
                tx = void(m, step["void"], evidence_log=log, at=step["at"])
        except LifecycleError:
            assert expect.get("error"), f"{v['id']}: unexpected rejection"
            assert len(log.records) == before + 1
            rec = log.records[-1]
            assert rec.event == "REJECTED"
            if "check" in expect:
                assert rec.check == expect["check"]
        else:
            assert not expect.get("error"), f"{v['id']}: expected rejection"
            assert tx.status == expect["status"]
    if "events" in v:
        assert [r.event for r in log.records] == v["events"]
    assert log.verify_chain()


@pytest.mark.parametrize("v", CLAMP_DELEG, ids=[v["id"] for v in CLAMP_DELEG])
def test_clamp_delegation_vector(v):
    mandates = {"parent": build_mandate({"bounds": v["parent"], "issued_at": 0})}
    log = EvidenceLog()
    for step in v["steps"]:
        if "delegate" in step:
            source = mandates[step.get("from", "parent")]
            bounds = build_bounds(step["bounds"])
            if step["expect"] == "invalid":
                with pytest.raises(ValueError):
                    delegate(source, step["delegate"], bounds, at=1000)
            else:
                child = delegate(source, step["delegate"], bounds, at=1000)
                mandates[step["delegate"]] = child
        else:
            tx = step["tx"]
            d = run(mandates[tx["as"]], tx, log)
            assert_decision(d, step["expect"], v["id"])
    assert log.verify_chain()


@pytest.mark.parametrize("v", CLAMP_EVIDENCE, ids=[v["id"] for v in CLAMP_EVIDENCE])
def test_clamp_evidence_hash_vector(v):
    """Clamped-record canonical serialization + SHA-256, byte-for-byte (§6):
    exactly three fields inserted before prev_hash, only when clamped."""
    prev = "0" * 64
    for r, expected in zip(v["records"], v["expect"], strict=True):
        rec = EvidenceRecord(prev_hash=prev, **r)
        assert rec.canonical_payload() == expected["payload"]
        assert rec.hash == expected["hash"]
        prev = rec.hash
    assert prev == v["head"]


@pytest.mark.parametrize("v", CLAMP_CRED, ids=[v["id"] for v in CLAMP_CRED])
def test_clamp_credential_vector(v):
    """Golden canonical bytes, bounds_hash, payload and signature for a
    clamp:true mandate under the MMF-CREDENTIAL-v1 format: clamp is a typed
    boolean canonical entry, present in both states, so neither insertion
    nor removal of the restriction is byte-invisible."""
    from nacl.signing import SigningKey

    from mandata.canon import canonical_mandate_bytes
    from mandata.credentials import bounds_hash, expiry_ms, issue_credential

    i = v["inputs"]
    bounds = build_bounds(i["bounds"])
    m = Mandate(
        principal=i["principal"], agent=i["agent"], bounds=bounds,
        mandate_id=i["mandate_id"], issued_at=i["issued_at"],
        parent_mandate_id=i["parent_mandate_id"] or None,
    )
    exp = v["expected"]
    assert canonical_mandate_bytes(m).hex() == exp["canonical_mandate_hex"]
    assert bounds_hash(m) == exp["bounds_hash"]
    assert expiry_ms(m) == exp["expires_at_ms"]
    cred = issue_credential(m, SigningKey(bytes.fromhex(v["seed_hex"])))
    assert cred.payload().hex() == exp["payload_hex"]
    assert cred.signature == exp["signature"]
