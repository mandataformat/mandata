"""Request identity includes evaluation context (issue #74).

A retry reusing a tx_id with the same payee/amount/currency but altered
or dropped scope context is a different request: TX_CONFLICT, never a
replay of the original decision. Covers the substitution shape across
authorisation, replay, confirm, claim and settlement, for both store
implementations.
"""

import pytest

from mandata import Bounds, Mandate, claim, confirm, enforce
from mandata.state import PENDING_CONFIRM, SQLiteStore

T0 = 1_700_000_000.0
DAY = 86400


def make_in_store(store, **bounds_kw):
    bounds_kw.setdefault("max_amount", 10_000)
    bounds_kw.setdefault("currency", "GBP")
    m = Mandate("alice", "agent-1", Bounds(**bounds_kw), issued_at=T0)
    if store is not None:
        m._state = store
    return m


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    if request.param == "memory":
        return None  # default in-memory
    return SQLiteStore(tmp_path / "s.db")


def test_altered_category_conflicts(store):
    m = make_in_store(store, merchant_categories=["5411"])
    d1 = enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-1")
    assert d1.allowed
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5999", tx_id="TX-1")
    assert not d2.allowed and d2.check == "TX_CONFLICT"
    assert not d2.replayed


def test_altered_geo_conflicts(store):
    m = make_in_store(store, geo_scope=["GB"])
    d1 = enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_geo="GB", tx_id="TX-2")
    assert d1.allowed
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_geo="US", tx_id="TX-2")
    assert not d2.allowed and d2.check == "TX_CONFLICT"


def test_dropped_context_conflicts(store):
    m = make_in_store(store, merchant_categories=["5411"])
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-3")
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, tx_id="TX-3")
    assert not d2.allowed and d2.check == "TX_CONFLICT", (
        "removing the context the decision was made under is substitution too"
    )


def test_added_context_conflicts(store):
    m = make_in_store(store)
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, tx_id="TX-4")
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5411", tx_id="TX-4")
    assert not d2.allowed and d2.check == "TX_CONFLICT", (
        "identity is strict even when the mandate declares no scope bounds: "
        "the context is part of the payment description"
    )


def test_identical_retry_still_replays(store):
    m = make_in_store(store, merchant_categories=["5411"])
    d1 = enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-5")
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5411", tx_id="TX-5")
    assert d2.replayed and d2.allowed == d1.allowed and d2.check == d1.check


def test_no_context_retry_still_replays(store):
    m = make_in_store(store)
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, tx_id="TX-6")
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, tx_id="TX-6")
    assert d2.replayed, "frozen no-context behaviour unchanged"


def test_conflict_after_claim(store):
    m = make_in_store(store, merchant_categories=["5411"])
    d1 = enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-7")
    assert d1.allowed
    claim(m, "TX-7", "tesco", 500, "GBP", merchant_category="5411", at=T0 + 90)
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5999", tx_id="TX-7")
    assert not d2.allowed and d2.check == "TX_CONFLICT"


def test_claim_rejects_altered_context(store):
    from mandata.enforce import LifecycleError
    m = make_in_store(store, merchant_categories=["5411"])
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-C1")
    with pytest.raises(LifecycleError):
        claim(m, "TX-C1", "tesco", 500, "GBP", merchant_category="5999", at=T0 + 90)


def test_claim_rejects_dropped_context(store):
    from mandata.enforce import LifecycleError
    m = make_in_store(store, merchant_categories=["5411"])
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-C2")
    with pytest.raises(LifecycleError):
        claim(m, "TX-C2", "tesco", 500, "GBP", at=T0 + 90)


def test_claim_binds_with_correct_context(store):
    m = make_in_store(store, merchant_categories=["5411"])
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-C3")
    rec = claim(m, "TX-C3", "tesco", 500, "GBP", merchant_category="5411", at=T0 + 90)
    assert rec.status == "CLAIMED"


def test_claim_no_context_legacy_path(store):
    m = make_in_store(store)
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, tx_id="TX-C4")
    rec = claim(m, "TX-C4", "tesco", 500, "GBP", at=T0 + 90)
    assert rec.status == "CLAIMED", "frozen no-context claim behaviour unchanged"


def test_pending_confirm_substitution_conflicts(store):
    m = make_in_store(store, merchant_categories=["5411"], confirm_above=100)
    d1 = enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-8")
    assert d1.status == PENDING_CONFIRM
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5999", tx_id="TX-8")
    assert not d2.allowed and d2.check == "TX_CONFLICT"
    # and the original parked decision is still confirmable, not poisoned
    ok = confirm(m, "TX-8", at=T0 + 150)
    assert ok.status == "AUTHORIZED"


def test_denied_decision_identity_also_strict(store):
    m = make_in_store(store, merchant_categories=["5411"])
    d1 = enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5999", tx_id="TX-9")
    assert not d1.allowed and d1.check == "CATEGORY"
    d2 = enforce(m, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5411", tx_id="TX-9")
    assert not d2.allowed and d2.check == "TX_CONFLICT", (
        "a denied decision cannot be laundered into re-evaluation by altering context"
    )


def test_sqlite_context_survives_restart(tmp_path):
    db = tmp_path / "restart.db"
    store1 = SQLiteStore(db)
    m = make_in_store(store1, merchant_categories=["5411"])
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-10")
    store2 = SQLiteStore(db)  # simulate process restart
    m2 = make_in_store(store2, merchant_categories=["5411"])
    m2.mandate_id = m.mandate_id
    d = enforce(m2, "tesco", 500, "GBP", at=T0 + 120, merchant_category="5999", tx_id="TX-10")
    assert not d.allowed and d.check == "TX_CONFLICT"
    d2 = enforce(m2, "tesco", 500, "GBP", at=T0 + 130, merchant_category="5411", tx_id="TX-10")
    assert d2.replayed and d2.allowed
