import pytest

from mandata import Bounds, EvidenceLog, Mandate, delegate, enforce
from mandata.adapters import ap2, x402


def test_x402_adapter_builds_mandate():
    req = {"maxAmountRequired": "50", "asset": "usdc", "payTo": "merchant.example"}
    m = x402.from_payment_requirements(req, "u", "a")
    assert m.bounds.max_amount == 50
    assert m.bounds.currency == "USDC"
    assert m.bounds.allowed_payees == ["merchant.example"]


def test_ap2_adapter_builds_mandate():
    intent = {
        "mandate_details": {
            "max_amount": 200,
            "currency": "gbp",
            "allowed_merchants": ["tesco"],
            "expires_in_days": 60,
        }
    }
    m = ap2.from_intent_mandate(intent, "u", "a")
    assert m.bounds.max_amount == 20000  # AP2 values are major units: £200 = 20000p
    assert m.bounds.allowed_payees == ["tesco"]


def test_delegation_stricter_child_allowed():
    parent = Mandate(
        principal="u", agent="a", bounds=Bounds(max_amount=100, allowed_payees=["tesco"])
    )
    child = delegate(parent, "a-sub", Bounds(max_amount=50, allowed_payees=["tesco"]))
    assert child.parent_mandate_id == parent.mandate_id
    assert enforce(child, "tesco", 40, evidence_log=EvidenceLog(), currency="GBP").allowed


def test_delegation_rejects_looser_bounds():
    parent = Mandate(principal="u", agent="a", bounds=Bounds(max_amount=100))
    with pytest.raises(ValueError, match="widens scope"):
        delegate(parent, "a-sub", Bounds(max_amount=500))


def test_ap2_adapter_rejects_malformed_authority_collections():
    """Integration-level validation through from_intent_mandate: malformed
    authority input must error, never normalize into apparent validity."""
    import pytest as _pt

    from mandata.adapters.ap2 import from_intent_mandate
    base = {"mandate_details": {"max_amount": "500.00", "currency": "USD"}}

    def with_details(**extra):
        return {"mandate_details": dict(base["mandate_details"], **extra)}

    for bad, key in (
        ("US", "geo_scope"),
        ({}, "geo_scope"),
        ("", "geo_scope"),
        (b"US", "geo_scope"),
        ("shoprite", "payees"),
        ({}, "payees"),
        ({"5411": True}, "merchant_categories"),
        ("5411", "merchant_categories"),
    ):
        with _pt.raises((ValueError, TypeError)):
            from_intent_mandate(with_details(**{key: bad}), "alice", "agent")


def test_ap2_adapter_accepts_valid_collections():
    from mandata.adapters.ap2 import from_intent_mandate
    intent = {"mandate_details": {
        "max_amount": "500.00", "currency": "USD",
        "geo_scope": ["US"], "payees": ["shoprite"], "merchant_categories": ["5411"],
    }}
    m = from_intent_mandate(intent, "alice", "agent")
    assert list(m.bounds.geo_scope) == ["US"]
    assert list(m.bounds.allowed_payees) == ["shoprite"]
    assert list(m.bounds.merchant_categories) == ["5411"]


def test_ap2_adapter_explicit_empty_collection_does_not_fall_through():
    """First-present-key semantics: an explicitly empty collection is an
    explicit statement, not an invitation to consult a fallback key."""
    from mandata.adapters.ap2 import from_intent_mandate
    intent = {"mandate_details": {
        "max_amount": "500.00", "currency": "USD",
        "payees": [], "merchants": ["should-not-win"],
    }}
    m = from_intent_mandate(intent, "alice", "agent")
    assert list(m.bounds.allowed_payees) == []
