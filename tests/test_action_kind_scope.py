"""Operation-kind scope (draft): Bounds.action_kinds evaluation rules.

Exercises every rule of the draft operation-kind dimension: mismatch
denial, fail-closed missing context, confirm_unscoped parking, delegation
chain evaluation, validation, and the receipt surface. Mirrors the
merchant-envelope pattern of tests/test_intent_confirm_refund.py.
"""

import pytest

from mandata import Bounds, Mandate, enforce
from mandata.delegation import delegate
from mandata.evidence import EvidenceLog

T0 = 1_700_000_000.0


def make(**bounds_kw):
    bounds_kw.setdefault("max_amount", 10_000_000)
    bounds_kw.setdefault("currency", "NGN")
    return Mandate("alice", "agent-1", Bounds(**bounds_kw), issued_at=T0)


def test_kind_within_scope_authorizes():
    m = make(action_kinds=["transfer"])
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, action_kind="transfer")
    assert d.allowed and d.check == "WITHIN"


def test_kind_outside_scope_denies():
    m = make(action_kinds=["transfer"])
    d = enforce(m, "mama_line", 500_000, "NGN", at=T0 + 60, action_kind="buy_airtime")
    assert not d.allowed and d.check == "ACTION_KIND"


def test_empty_action_kinds_imposes_no_requirement():
    m = make()
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60)
    assert d.allowed and d.check == "WITHIN"
    d2 = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 120, action_kind="buy_airtime", tx_id="t2")
    assert d2.allowed, "no declared kinds: any kind (or none) passes"


def test_missing_context_fails_closed():
    m = make(action_kinds=["transfer"])
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60)
    assert not d.allowed and d.check == "SCOPE_UNVERIFIED"
    assert not d.allowed


def test_missing_context_parks_under_confirm_unscoped():
    m = make(action_kinds=["transfer"], confirm_unscoped=True)
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60)
    assert d.allowed and d.check == "CONFIRM"


def test_supplied_out_of_scope_kind_denies_even_under_confirm_unscoped():
    m = make(action_kinds=["transfer"], confirm_unscoped=True)
    d = enforce(m, "mama_line", 500_000, "NGN", at=T0 + 60, action_kind="buy_airtime")
    assert not d.allowed and d.check == "ACTION_KIND", (
        "confirm_unscoped parks absent context; it never rescues a present mismatch"
    )


def test_ancestor_envelope_constrains_child():
    parent = make(action_kinds=["transfer", "buy_airtime"])
    child = delegate(parent, "agent-2", Bounds(max_amount=5_000_000, currency="NGN", action_kinds=["transfer"]), at=T0)
    d = enforce(child, "mama_line", 500_000, "NGN", at=T0 + 60, action_kind="buy_airtime")
    assert not d.allowed and d.check == "ACTION_KIND"
    d2 = enforce(child, "ibrahim", 500_000, "NGN", at=T0 + 60, action_kind="transfer", tx_id="t2")
    assert d2.allowed


def test_parent_narrower_than_child_denies():
    parent = make(action_kinds=["transfer"])
    child = delegate(parent, "agent-2", Bounds(max_amount=5_000_000, currency="NGN", action_kinds=["transfer", "buy_airtime"]), at=T0)
    d = enforce(child, "mama_line", 500_000, "NGN", at=T0 + 60, action_kind="buy_airtime")
    assert not d.allowed and d.check == "ACTION_KIND", (
        "a child cannot escape the ancestor envelope by declaring wider kinds"
    )


def test_kind_evaluated_before_merchant_envelope():
    m = make(action_kinds=["transfer"], merchant_categories=["5411"])
    d = enforce(m, "shop", 500_000, "NGN", at=T0 + 60, action_kind="buy_airtime", merchant_category="5411")
    assert not d.allowed and d.check == "ACTION_KIND", "operation kind is the coarsest dimension: first failure wins"


def test_validation_rejects_malformed_kinds():
    with pytest.raises(ValueError):
        Bounds(max_amount=100, currency="NGN", action_kinds="transfer")
    with pytest.raises(ValueError):
        Bounds(max_amount=100, currency="NGN", action_kinds=[""])


def test_validation_rejects_nonscalar_context():
    m = make(action_kinds=["transfer"])
    with pytest.raises((TypeError, ValueError)):
        enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, action_kind="transfer\ud800")


def test_receipt_renders_action_kinds():
    from mandata.receipt import render_receipt
    m = make(action_kinds=["transfer", "pay_bill"])
    log = EvidenceLog()
    enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, action_kind="transfer", evidence_log=log)
    text = render_receipt(m, log)
    assert "operations: transfer, pay_bill" in text
