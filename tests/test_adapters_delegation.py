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


def _ap2_with_details(**extra):
    base = {"max_amount": "500.00", "currency": "USD"}
    return {"mandate_details": dict(base, **extra)}


def test_ap2_adapter_rejects_malformed_authority_collections():
    """Integration-level validation through from_intent_mandate: malformed
    authority input must error, never normalize into apparent validity."""
    import pytest as _pt

    from mandata.adapters.ap2 import from_intent_mandate
    with_details = _ap2_with_details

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


with_details = _ap2_with_details


def test_ap2_adapter_explicit_empty_single_declaration_is_unrestricted():
    """A single explicitly empty declaration is a valid statement of
    unrestricted authority: the caller said it once, unambiguously, and in
    Mandata an empty allowlist means unrestricted. What the adapter must
    never do is reconcile that statement against a contradictory one."""
    from mandata.adapters.ap2 import from_intent_mandate
    intent = {"mandate_details": {
        "max_amount": "500.00", "currency": "USD", "payees": [],
    }}
    m = from_intent_mandate(intent, "alice", "agent")
    assert list(m.bounds.allowed_payees) == []


def test_ap2_adapter_conflicting_aliases_rejected():
    """Empty versus non-empty is a contradiction, not a precedence question:
    empty means UNRESTRICTED, so resolving the conflict by either key either
    widens or narrows authority the caller never unambiguously granted. The
    same holds for two different non-empty declarations. Rejected, for every
    aliased authority field."""
    from mandata.adapters.ap2 import from_intent_mandate
    cases = [
        {"payees": [], "merchants": ["approved-merchant"]},
        {"payees": ["a"], "allowed_merchants": ["b"]},
        {"merchants": ["a"], "payees": ["a", "b"]},
        {"merchant_categories": ["5411"], "mccs": ["5412"]},
        {"geo_scope": [], "countries": ["US"]},
        {"action_kinds": ["purchase"], "actions": ["refund"]},
    ]
    for details in cases:
        with pytest.raises(ValueError, match="conflicting"):
            from_intent_mandate(with_details(**details), "alice", "agent")


def test_ap2_adapter_equivalent_aliases_accepted():
    """Multiple declarations of the SAME authority are not a conflict: order
    and duplication do not change what an allowlist permits."""
    from mandata.adapters.ap2 import from_intent_mandate
    m = from_intent_mandate(with_details(
        payees=["a", "b"], allowed_merchants=["b", "a"], merchants=["a", "b"],
    ), "alice", "agent")
    assert set(m.bounds.allowed_payees) == {"a", "b"}
    m2 = from_intent_mandate(with_details(payees=[], merchants=[]), "alice", "agent")
    assert list(m2.bounds.allowed_payees) == []


def test_ap2_adapter_validates_every_alias_not_just_the_winner():
    """A malformed value must not hide behind a well-formed alias: every
    present alias is validated in its raw form, selected or not."""
    from mandata.adapters.ap2 import from_intent_mandate
    with pytest.raises(TypeError):
        from_intent_mandate(with_details(payees=["a"], merchants="a"), "alice", "agent")
    with pytest.raises((TypeError, ValueError)):
        from_intent_mandate(with_details(geo_scope=["US"], countries={}), "alice", "agent")


def test_ap2_adapter_action_kinds_mapped():
    from mandata.adapters.ap2 import from_intent_mandate
    m = from_intent_mandate(with_details(action_kinds=["purchase"]), "alice", "agent")
    assert list(m.bounds.action_kinds) == ["purchase"]
    m2 = from_intent_mandate(with_details(actions=["purchase"]), "alice", "agent")
    assert list(m2.bounds.action_kinds) == ["purchase"]


def test_ap2_adapter_destinations_rejected_not_dropped():
    """The adapter has no faithful AP2 mapping for destination restrictions.
    Supplying one must error loudly: silently dropping it would manufacture
    unrestricted destination authority out of a declared restriction."""
    from mandata.adapters.ap2 import from_intent_mandate
    for key in ("allowed_destinations", "destinations"):
        with pytest.raises(ValueError, match="unrestricted destination authority"):
            from_intent_mandate(
                with_details(**{key: [("shoprite", "bank-ng", "0123456789")]}),
                "alice", "agent",
            )
