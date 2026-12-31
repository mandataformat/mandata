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

def insert_legacy_row(db_path, tx_id, mandate_id, payee="tesco", amount=500,
                      currency="GBP", status="AUTHORIZED", with_provenance=None):
    """Write a row exactly as pre-identity code would have: no context
    columns populated, no identity version. ``with_provenance`` supplies the
    (credential_format, chain_digest) pair so identity-guard tests isolate
    that dimension from the v0.6 provenance migration; leave it None to
    simulate a genuinely pre-v0.6 row."""
    import sqlite3
    conn = sqlite3.connect(db_path)
    cols = "tx_id, mandate_id, payee, amount, currency, allowed, check_id, status"
    vals = (tx_id, mandate_id, payee, amount, currency, 1, "WITHIN", status)
    if with_provenance is not None:
        cols += ", credential_format, chain_digest"
        vals += with_provenance
    conn.execute(
        f"INSERT OR REPLACE INTO txs ({cols}) VALUES ({', '.join('?' * len(vals))})",
        vals,
    )
    conn.commit()
    conn.close()


def _provenance(m):
    from mandata.credentials import chain_digest
    return ("", chain_digest(m.resolve_chain()[0]))


def test_legacy_row_on_scope_declaring_chain_cannot_claim(tmp_path):
    from mandata.enforce import LifecycleError
    db = tmp_path / "legacy.db"
    store = SQLiteStore(db)  # creates migrated schema
    m = make_in_store(store, merchant_categories=["5411"])
    insert_legacy_row(db, "TX-L1", m.mandate_id, with_provenance=_provenance(m))
    with pytest.raises(LifecycleError) as exc:
        claim(m, "TX-L1", "tesco", 500, "GBP", at=T0 + 90)
    assert "identity" in str(exc.value).lower() and "new tx_id" in str(exc.value), (
        "a pre-identity authorization on a scope-declaring chain must require "
        "re-authorization: NULL context provenance is unknowable"
    )


def test_legacy_row_on_scope_free_chain_claims_normally(tmp_path):
    db = tmp_path / "legacy2.db"
    store = SQLiteStore(db)
    m = make_in_store(store)  # no scope bounds anywhere
    insert_legacy_row(db, "TX-L2", m.mandate_id, with_provenance=_provenance(m))
    rec = claim(m, "TX-L2", "tesco", 500, "GBP", at=T0 + 90)
    assert rec.status == "CLAIMED", (
        "context could not have influenced a scope-free decision, so legacy "
        "rows there are unaffected"
    )


def test_new_row_on_scope_declaring_chain_unaffected(tmp_path):
    db = tmp_path / "fresh.db"
    store = SQLiteStore(db)
    m = make_in_store(store, merchant_categories=["5411"])
    enforce(m, "tesco", 500, "GBP", at=T0 + 60, merchant_category="5411", tx_id="TX-N1")
    rec = claim(m, "TX-N1", "tesco", 500, "GBP", merchant_category="5411", at=T0 + 90)
    assert rec.status == "CLAIMED"


def test_legacy_row_reads_back_version_zero(tmp_path):
    db = tmp_path / "legacy3.db"
    store = SQLiteStore(db)
    m = make_in_store(store)
    insert_legacy_row(db, "TX-L3", m.mandate_id)
    tx = store.get_tx("TX-L3")
    assert tx.identity_version == 0
    assert tx.merchant_category is None and tx.merchant_geo is None


def test_migrated_schema_preserves_existing_rows(tmp_path):
    """Opening a pre-migration database adds columns without touching data."""
    import sqlite3
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    # The realistic pre-identity schema: every column through the pre-#76
    # migration set (dispute_state), none of the identity columns.
    conn.execute(
        "CREATE TABLE txs (tx_id TEXT PRIMARY KEY, mandate_id TEXT, payee TEXT, "
        "amount INTEGER, currency TEXT, allowed INTEGER, check_id TEXT, status TEXT, "
        "clamped INTEGER NOT NULL DEFAULT 0, requested_amount INTEGER, "
        "effective_amount INTEGER, effective_cap INTEGER, "
        "decided_at REAL NOT NULL DEFAULT 0, refunded_amount INTEGER NOT NULL DEFAULT 0, "
        "dispute_state TEXT NOT NULL DEFAULT '')"
    )
    conn.execute(
        "INSERT INTO txs (tx_id, mandate_id, payee, amount, currency, allowed, check_id, status) "
        "VALUES ('TX-OLD', 'm1', 'tesco', 500, 'GBP', 1, 'WITHIN', 'AUTHORIZED')"
    )
    conn.execute(
        "CREATE TABLE spend (mandate_id TEXT, ts REAL, amount INTEGER, tx_id TEXT, "
        "released INTEGER NOT NULL DEFAULT 0)"
    )
    conn.commit()
    conn.close()
    store = SQLiteStore(db)  # migration runs here
    tx = store.get_tx("TX-OLD")
    assert tx is not None and tx.payee == "tesco" and tx.identity_version == 0

def test_kind_substitution_on_retry_conflicts(store):
    """The reviewer's scenario verbatim: authorized as transfer, retried as
    airtime under the same tx_id."""
    m = make_in_store(store, action_kinds=["transfer", "buy_airtime"])
    d1 = enforce(m, "mama", 500, "GBP", at=T0 + 60, action_kind="transfer", tx_id="TX-K1")
    assert d1.allowed
    d2 = enforce(m, "mama", 500, "GBP", at=T0 + 120, action_kind="buy_airtime", tx_id="TX-K1")
    assert not d2.allowed and d2.check == "TX_CONFLICT"


def test_kind_dropped_on_retry_conflicts(store):
    m = make_in_store(store, action_kinds=["transfer", "buy_airtime"])
    enforce(m, "mama", 500, "GBP", at=T0 + 60, action_kind="transfer", tx_id="TX-K2")
    d2 = enforce(m, "mama", 500, "GBP", at=T0 + 120, tx_id="TX-K2")
    assert not d2.allowed and d2.check == "TX_CONFLICT"


def test_kind_identical_retry_replays(store):
    m = make_in_store(store, action_kinds=["transfer"])
    enforce(m, "mama", 500, "GBP", at=T0 + 60, action_kind="transfer", tx_id="TX-K3")
    d2 = enforce(m, "mama", 500, "GBP", at=T0 + 120, action_kind="transfer", tx_id="TX-K3")
    assert d2.replayed and d2.allowed


def test_claim_kind_substitution_rejected(store):
    from mandata.enforce import LifecycleError
    m = make_in_store(store, action_kinds=["transfer", "buy_airtime"])
    enforce(m, "mama", 500, "GBP", at=T0 + 60, action_kind="transfer", tx_id="TX-K4")
    with pytest.raises(LifecycleError):
        claim(m, "TX-K4", "mama", 500, "GBP", action_kind="buy_airtime", at=T0 + 90)


def test_claim_binds_with_correct_kind(store):
    m = make_in_store(store, action_kinds=["transfer"])
    enforce(m, "mama", 500, "GBP", at=T0 + 60, action_kind="transfer", tx_id="TX-K5")
    rec = claim(m, "TX-K5", "mama", 500, "GBP", action_kind="transfer", at=T0 + 90)
    assert rec.status == "CLAIMED"


def test_legacy_row_on_kind_declaring_chain_cannot_claim(tmp_path):
    from mandata.enforce import LifecycleError
    db = tmp_path / "legacy-kind.db"
    store = SQLiteStore(db)
    m = make_in_store(store, action_kinds=["transfer"])
    insert_legacy_row(db, "TX-K6", m.mandate_id)
    with pytest.raises(LifecycleError):
        claim(m, "TX-K6", "tesco", 500, "GBP", action_kind="transfer", at=T0 + 90)


def test_kind_context_survives_sqlite_restart(tmp_path):
    db = tmp_path / "restart-kind.db"
    store1 = SQLiteStore(db)
    m = make_in_store(store1, action_kinds=["transfer", "buy_airtime"])
    enforce(m, "mama", 500, "GBP", at=T0 + 60, action_kind="transfer", tx_id="TX-K7")
    store2 = SQLiteStore(db)
    m2 = make_in_store(store2, action_kinds=["transfer", "buy_airtime"])
    m2.mandate_id = m.mandate_id
    d = enforce(m2, "mama", 500, "GBP", at=T0 + 120, action_kind="buy_airtime", tx_id="TX-K7")
    assert not d.allowed and d.check == "TX_CONFLICT"
    d2 = enforce(m2, "mama", 500, "GBP", at=T0 + 130, action_kind="transfer", tx_id="TX-K7")
    assert d2.replayed and d2.allowed

