"""MMF v0.6 parent-identity binding: the resolved parent object must BE the
parent whose identity is declared (and signed into the credential). A
substituted ancestor would let enforcement evaluate the wrong revocation
status, cumulative budget and restrictions while the credential still
verifies, because credentials bind the declared identity, not the object
pointer. Regression coverage for the review finding that neither
implementation checked the correspondence."""

import pytest
from nacl.signing import SigningKey

from mandata import Bounds, Mandate
from mandata.credentials import issue_credential
from mandata.delegation import delegate
from mandata.enforce import LifecycleError, claim, enforce

T0 = 1_700_000_000.0


def root_mandate(mandate_id=None, **kw):
    bounds = Bounds(max_amount=10_000_000, currency="NGN", total_budget=20_000_000, **kw)
    args = {"principal": "user", "agent": "bot", "bounds": bounds, "issued_at": T0}
    if mandate_id is not None:
        args["mandate_id"] = mandate_id
    return Mandate(**args)


def test_control_consistent_chain_evaluates():
    root = root_mandate()
    child = delegate(root, "sub", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-C1", at=T0 + 10)
    assert d.allowed


def test_substituted_parent_object_is_invalid_chain():
    """Child declares parent X (and the credential signs X); the object
    hierarchy instead attaches a different mandate Y. Even if Y is a
    perfectly valid mandate, the relationship is inconsistent."""
    x = root_mandate(mandate_id="parent-X")
    y = root_mandate(mandate_id="parent-Y")
    child = delegate(x, "sub", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    object.__setattr__(child, "_parent", y)  # declared id still X, object now Y
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-S1", at=T0 + 10)
    assert not d.allowed
    assert d.check == "INVALID_CHAIN"
    assert "does not match declared parent" in d.reason


def test_substitution_cannot_escape_revocation():
    """The declared parent is revoked; the agent attaches an unrevoked
    impostor with laxer state. The mismatch is caught structurally, before
    revocation is even consulted."""
    x = root_mandate(mandate_id="parent-X")
    impostor = root_mandate(mandate_id="impostor")  # never revoked
    child = delegate(x, "sub", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    x.revoke()
    object.__setattr__(child, "_parent", impostor)
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-S2", at=T0 + 10)
    assert not d.allowed
    assert d.check == "INVALID_CHAIN"


def test_substitution_cannot_escape_exhausted_budget():
    """The declared parent's budget is exhausted; a fresh impostor parent
    has full budget. Substitution must not launder the exhaustion."""
    x = root_mandate(mandate_id="parent-X")
    child = delegate(x, "sub", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    # exhaust the declared parent's budget through the child before swapping
    for i in range(4):
        enforce(child, "ibrahim", 5_000_000, "NGN", tx_id=f"TX-E{i}", at=T0 + 10 + i)
    impostor = root_mandate(mandate_id="impostor")
    object.__setattr__(child, "_parent", impostor)
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-S3", at=T0 + 99)
    assert not d.allowed
    assert d.check == "INVALID_CHAIN"


def test_attached_parent_without_declared_identity_is_invalid():
    """A root-level mandate has no declared parent; attaching a parent
    object anyway smuggles unaccounted authority relationships into chain
    evaluation."""
    child = root_mandate()  # parent_mandate_id is None
    stranger = root_mandate()
    object.__setattr__(child, "_parent", stranger)
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-S4", at=T0 + 10)
    assert not d.allowed
    assert d.check == "INVALID_CHAIN"
    assert "without declared parent identity" in d.reason


def test_intermediate_substitution_caught_at_every_level():
    """Three-level chain: leaf -> mid -> root. Replacing mid's parent object
    (one level up from the leaf) is caught when the walk reaches mid."""
    root = root_mandate(mandate_id="root")
    mid = delegate(root, "mid", Bounds(max_amount=8_000_000, currency="NGN", total_budget=15_000_000), at=T0)
    leaf = delegate(mid, "leaf", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    stranger_root = root_mandate(mandate_id="stranger-root")
    object.__setattr__(mid, "_parent", stranger_root)  # mid still declares root
    d = enforce(leaf, "ibrahim", 500000, "NGN", tx_id="TX-S5", at=T0 + 10)
    assert not d.allowed
    assert d.check == "INVALID_CHAIN"


def test_signed_child_credential_does_not_launder_substitution():
    """End to end with genuinely signed credentials for both the child and
    the substituted ancestor: a valid credential over the true chain cannot
    authorize evaluation under the substituted object."""
    x = root_mandate(mandate_id="parent-X")
    child = delegate(x, "sub", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    key = SigningKey(b"\x01" * 32)
    cred_child = issue_credential(child, key)  # genuine, over X's identity
    impostor = root_mandate(mandate_id="impostor")
    cred_impostor = issue_credential(impostor, key)  # genuine, irrelevant
    from mandata.credentials import verify_credential
    vk = key.verify_key.encode().hex()
    assert verify_credential(cred_child, child, vk, at=T0 + 10)[0]
    assert verify_credential(cred_impostor, impostor, vk, at=T0 + 10)[0]
    object.__setattr__(child, "_parent", impostor)
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-S6", at=T0 + 10,
                credential=cred_child, principal_key=vk)
    assert not d.allowed
    assert d.check == "INVALID_CHAIN"


def test_substituted_chain_cannot_dispatch_existing_authorization():
    """An authorization granted under the consistent chain must not dispatch
    after the parent object is swapped, even apart from digest continuity:
    the chain is structurally invalid before continuity is consulted."""
    x = root_mandate(mandate_id="parent-X")
    child = delegate(x, "sub", Bounds(max_amount=5_000_000, currency="NGN", total_budget=10_000_000), at=T0)
    d = enforce(child, "ibrahim", 500000, "NGN", tx_id="TX-S7", at=T0 + 10)
    assert d.allowed
    object.__setattr__(child, "_parent", root_mandate(mandate_id="impostor"))
    with pytest.raises(LifecycleError) as exc_info:
        claim(child, "TX-S7", "ibrahim", 500000, "NGN", at=T0 + 20)
    assert "does not match declared parent" in str(exc_info.value)
