"""MMF intent/confirm/refund DRAFT conformance — spec/drafts/vectors/intent-*.json.

Optional-feature draft: an implementation that does not implement intent
scope, CONFIRM, decay, revalidation or post-settlement events reports these
vectors as NOT_MAPPABLE. This gate implements them, so every vector MUST pass.
Step grammar extends the lifecycle format: `tx` steps may carry
merchant_category / merchant_geo / context_hash; op steps may be confirm,
reject, revalidate, refund, dispute or resolve_dispute.
"""

import json
from pathlib import Path

import pytest

from nacl.signing import SigningKey as _SK

from mandata import (
    Bounds,
    EvidenceLog,
    LifecycleError,
    Mandate,
    sign_revalidation,
    claim,
    confirm,
    dispute,
    enforce,
    refund,
    reject,
    resolve_dispute,
    revalidate,
    settle,
    void,
)

SPEC = Path(__file__).parent.parent / "spec" / "drafts" / "vectors"
INTENT = json.loads((SPEC / "intent-core.json").read_text())["vectors"]

HARNESS_SEED = bytes.fromhex("01" * 32)
HARNESS_VK = _SK(HARNESS_SEED).verify_key.encode().hex()

DECISION_KEYS = {"allowed", "check", "status", "replayed"}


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
        merchant_categories=b.get("merchant_categories", []),
        geo_scope=b.get("geo_scope", []),
        confirm_above=b.get("confirm_above"),
        confirm_new_payee=b.get("confirm_new_payee", False),
        confirm_unscoped=b.get("confirm_unscoped", False),
        confirm_ttl_seconds=b.get("confirm_ttl_seconds", 86400),
        decay_halflife_days=b.get("decay_halflife_days"),
        revalidate_after_days=b.get("revalidate_after_days"),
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
        merchant_category=tx.get("merchant_category"),
        merchant_geo=tx.get("merchant_geo"),
        context_hash=tx.get("context_hash"),
    )


@pytest.mark.parametrize("v", INTENT, ids=[v["id"] for v in INTENT])
def test_intent_vector(v):
    m = build_mandate(v["mandate"])
    log = EvidenceLog()
    for step in v["steps"]:
        expect = step["expect"]
        if "tx" in step:
            d = run(m, step["tx"], log)
            checks = {k: val for k, val in expect.items() if k in DECISION_KEYS}
            got = {k: getattr(d, k) for k in checks}
            assert got == checks, f"{v['id']}: {got} != {checks} ({d.reason})"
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
            elif "void" in step:
                tx = void(m, step["void"], evidence_log=log, at=step["at"],
                          cancellation=step.get("cancellation"))
            elif "confirm" in step:
                tx = confirm(m, step["confirm"], evidence_log=log, at=step["at"])
            elif "reject" in step:
                tx = reject(m, step["reject"], evidence_log=log, at=step["at"])
            elif "revalidate" in step:
                # draft 2.3.1: the harness principal signs an instruction for
                # this exact step — revalidated_at and a one-hour freshness
                # window anchored at the step time, fixed test seed.
                instr = sign_revalidation(
                    mandate_id=m.mandate_id,
                    principal=m.principal,
                    revalidated_at=step["at"],
                    instruction_expires_at=step["at"] + 3600.0,
                    seed=HARNESS_SEED,
                )
                revalidate(m, instr, expected_public_key=HARNESS_VK,
                           evidence_log=log, at=step["at"])
                tx = None
            elif "refund" in step:
                r = step["refund"]
                tx = refund(m, r["tx_id"], r["amount"], evidence_log=log, at=step["at"])
            elif "dispute" in step:
                tx = dispute(m, step["dispute"], evidence_log=log, at=step["at"])
            else:
                r = step["resolve_dispute"]
                tx = resolve_dispute(m, r["tx_id"], r.get("outcome", ""),
                                     evidence_log=log, at=step["at"])
        except LifecycleError:
            assert expect.get("error"), f"{v['id']}: unexpected rejection"
            # An expired-confirm failure appends the auto-void VOID record
            # before the REJECTED error record; other failures append one.
            assert len(log.records) > before
            rec = log.records[-1]
            assert rec.event == "REJECTED"
            if "check" in expect:
                assert rec.check == expect["check"]
        else:
            assert not expect.get("error"), f"{v['id']}: expected rejection"
            if tx is not None and "status" in expect:
                assert tx.status == expect["status"]
    if "events" in v:
        assert [r.event for r in log.records] == v["events"]
    assert log.verify_chain()
