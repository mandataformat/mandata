"""Destination-account binding (draft): Bounds.allowed_destinations rules.

Exercises the acceptance matrix for the destination-account dimension:
same-payee substitution resistance, payee-aware pair binding, fail-closed
missing context, delegation monotonicity, idempotency conflict on any
destination change, dispatch binding, restart persistence, legacy
migration fail-closed, validation, and unrestricted-mandate compatibility.

The mechanism's honest limit is stated here because the tests depend on
it: binding establishes whether an account is permitted, never whether it
was the account the customer intended. When two accounts are both
legitimately authorized, account restrictions cannot choose between them.
"""

import pytest

from mandata import Bounds, Mandate, claim, enforce
from mandata.delegation import delegate
from mandata.enforce import LifecycleError
from mandata.state import SQLiteStore

T0 = 1_700_000_000.0

NS = "ng-nip:guaranty-trust"
NS2 = "ng-nip:zenith"
ACCT = "0040123456"
ACCT2 = "0040654321"
TRIPLE = ("ibrahim", NS, ACCT)


def make(store=None, **bounds_kw):
    bounds_kw.setdefault("max_amount", 10_000_000)
    bounds_kw.setdefault("currency", "NGN")
    m = Mandate("alice", "agent-1", Bounds(**bounds_kw), issued_at=T0)
    if store is not None:
        m._state = store
    return m


def restricted(store=None, **kw):
    kw.setdefault("allowed_payees", ["ibrahim"])
    kw.setdefault("allowed_destinations", [TRIPLE])
    return make(store, **kw)


def pay(m, tx, **ctx):
    ctx.setdefault("destination_namespace", NS)
    ctx.setdefault("destination_account", ACCT)
    return enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id=tx, **ctx)


# --- core authorization behaviour -------------------------------------------

def test_correct_triple_authorizes():
    d = pay(restricted(), "t1")
    assert d.allowed and d.check == "WITHIN"


def test_same_payee_different_account_is_substitution():
    """ACC-E17's family: the payee is authorized, the account is not the
    permitted one. Display-name binding cannot see this; pair binding can."""
    d = pay(restricted(), "t2", destination_account=ACCT2)
    assert not d.allowed and d.check == "DESTINATION"


def test_same_account_different_payee_denies():
    """The pair binding is payee-aware: account A approved for payee X
    authorizes nothing for payee Y, even when Y is allowlisted."""
    m = make(allowed_payees=["ibrahim", "mama"], allowed_destinations=[TRIPLE])
    d = enforce(m, "mama", 500_000, "NGN", at=T0 + 60, tx_id="t3",
                destination_namespace=NS, destination_account=ACCT)
    assert not d.allowed and d.check == "DESTINATION"


def test_same_account_number_different_namespace_denies():
    """Account numbers are not unique across networks or institutions:
    the namespace is part of the identity, not a hint."""
    d = pay(restricted(), "t4", destination_namespace=NS2)
    assert not d.allowed and d.check == "DESTINATION"


def test_missing_destination_context_fails_closed():
    m = restricted()
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id="t5")
    assert not d.allowed and d.check == "SCOPE_UNVERIFIED"


def test_partial_context_fails_closed():
    """Half an identity is no identity: either field alone is unverifiable."""
    m = restricted()
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id="t6a",
                destination_account=ACCT)
    assert not d.allowed and d.check == "SCOPE_UNVERIFIED"
    d2 = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id="t6b",
                 destination_namespace=NS)
    assert not d2.allowed and d2.check == "SCOPE_UNVERIFIED"


def test_missing_context_parks_under_confirm_unscoped():
    m = restricted(confirm_unscoped=True)
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id="t7")
    assert d.allowed and d.check == "CONFIRM"


def test_present_mismatch_denies_even_under_confirm_unscoped():
    m = restricted(confirm_unscoped=True)
    d = pay(m, "t8", destination_account=ACCT2)
    assert not d.allowed and d.check == "DESTINATION", (
        "confirm_unscoped parks absent context; it never rescues a present substitution"
    )


def test_unrestricted_mandate_unchanged():
    """Compatibility: no declared destinations, no requirement, context or not."""
    m = make()
    d = enforce(m, "anyone", 500_000, "NGN", at=T0 + 60, tx_id="t9a")
    assert d.allowed
    d2 = enforce(m, "anyone", 500_000, "NGN", at=T0 + 120, tx_id="t9b",
                 destination_namespace=NS, destination_account=ACCT)
    assert d2.allowed, "carrying destination context must not become a restriction"


def test_multiple_permitted_destinations():
    m = make(allowed_payees=["ibrahim"],
             allowed_destinations=[TRIPLE, ("ibrahim", NS2, ACCT2)])
    assert pay(m, "t10a").allowed
    assert pay(m, "t10b", destination_namespace=NS2, destination_account=ACCT2).allowed
    d = pay(m, "t10c", destination_namespace=NS2, destination_account=ACCT)
    assert not d.allowed and d.check == "DESTINATION", (
        "crossing two permitted pairs is still substitution"
    )


# --- validation --------------------------------------------------------------

def test_validation_rejects_malformed_entries():
    with pytest.raises(ValueError):
        make(allowed_destinations=[("ibrahim", NS)])  # 2-tuple
    with pytest.raises(ValueError):
        make(allowed_destinations=[("ibrahim", NS, "")])  # empty account
    with pytest.raises(ValueError):
        make(allowed_destinations=["ibrahim@ng-nip:0040123456"])  # concatenated string
    with pytest.raises(ValueError):
        make(allowed_destinations=[{"payee": "ibrahim"}])  # not a triple


# --- delegation monotonicity -------------------------------------------------

def test_child_cannot_widen_destinations_at_delegate():
    parent = restricted()
    with pytest.raises(ValueError, match="destinations"):
        delegate(parent, "agent-2",
                 Bounds(max_amount=5_000_000, currency="NGN",
                        allowed_destinations=[TRIPLE, ("ibrahim", NS2, ACCT2)]), at=T0)


def test_child_narrowing_permitted():
    parent = make(allowed_payees=["ibrahim"],
                  allowed_destinations=[TRIPLE, ("ibrahim", NS2, ACCT2)])
    child = delegate(parent, "agent-2",
                     Bounds(max_amount=5_000_000, currency="NGN",
                            allowed_payees=["ibrahim"],
                            allowed_destinations=[TRIPLE]), at=T0)
    assert pay(child, "t11").allowed


def test_parent_destinations_bind_child_transactions():
    """Structural monotonicity: the gate evaluates the whole chain, so the
    parent's destinations bind every child transaction."""
    parent = restricted()
    child = delegate(parent, "agent-2",
                     Bounds(max_amount=5_000_000, currency="NGN",
                            allowed_payees=["ibrahim"],
                            allowed_destinations=[TRIPLE]), at=T0)
    d = pay(child, "t12", destination_account=ACCT2)
    assert not d.allowed and d.check == "DESTINATION"


# --- idempotency -------------------------------------------------------------

@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    if request.param == "memory":
        return None
    return SQLiteStore(tmp_path / "s.db")


def test_changed_destination_conflicts(store):
    m = restricted(store)
    assert pay(m, "TX-1").allowed
    d2 = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 120, tx_id="TX-1",
                 destination_namespace=NS, destination_account=ACCT2)
    assert not d2.allowed and d2.check == "TX_CONFLICT"
    assert not d2.replayed


def test_dropped_destination_conflicts(store):
    m = restricted(store)
    assert pay(m, "TX-2").allowed
    d2 = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 120, tx_id="TX-2")
    assert not d2.allowed and d2.check == "TX_CONFLICT", (
        "removing the destination on retry is substitution, not a replay"
    )


def test_added_destination_conflicts(store):
    m = make(store)  # unrestricted: first decision carries no destination
    enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id="TX-3")
    d2 = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 120, tx_id="TX-3",
                 destination_namespace=NS, destination_account=ACCT)
    assert not d2.allowed and d2.check == "TX_CONFLICT", (
        "adding a destination on retry is substitution too"
    )


def test_identical_retry_replays_with_destination(store):
    m = restricted(store)
    pay(m, "TX-4")
    d2 = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 120, tx_id="TX-4",
                 destination_namespace=NS, destination_account=ACCT)
    assert d2.replayed and d2.allowed


# --- dispatch binding --------------------------------------------------------

def test_claim_binds_correct_destination(store):
    m = restricted(store)
    pay(m, "TX-5")
    tx = claim(m, "TX-5", "ibrahim", 500_000, "NGN",
               destination_namespace=NS, destination_account=ACCT, at=T0 + 200)
    assert tx.status == "CLAIMED"


def test_claim_rejects_substituted_destination(store):
    """The strongest binding in the mechanism: at dispatch the destination
    IS the payment endpoint, so a mismatch here is money leaving for the
    wrong account."""
    m = restricted(store)
    pay(m, "TX-6")
    with pytest.raises(LifecycleError, match="does not bind"):
        claim(m, "TX-6", "ibrahim", 500_000, "NGN",
              destination_namespace=NS, destination_account=ACCT2, at=T0 + 200)


def test_claim_rejects_dropped_destination(store):
    m = restricted(store)
    pay(m, "TX-7")
    with pytest.raises(LifecycleError, match="does not bind"):
        claim(m, "TX-7", "ibrahim", 500_000, "NGN", at=T0 + 200)


# --- persistence -------------------------------------------------------------

def test_sqlite_destination_survives_restart(tmp_path):
    db = tmp_path / "restart.db"
    store1 = SQLiteStore(db)
    m = restricted(store1)
    pay(m, "TX-8")
    store2 = SQLiteStore(db)  # process restart
    m2 = restricted(store2)
    m2.mandate_id = m.mandate_id
    d = enforce(m2, "ibrahim", 500_000, "NGN", at=T0 + 200, tx_id="TX-8",
                destination_namespace=NS, destination_account=ACCT2)
    assert not d.allowed and d.check == "TX_CONFLICT", (
        "substitution must still conflict after a restart"
    )
    d2 = enforce(m2, "ibrahim", 500_000, "NGN", at=T0 + 210, tx_id="TX-8",
                 destination_namespace=NS, destination_account=ACCT)
    assert d2.replayed and d2.allowed
    tx = claim(m2, "TX-8", "ibrahim", 500_000, "NGN",
               destination_namespace=NS, destination_account=ACCT, at=T0 + 220)
    assert tx.status == "CLAIMED", "the correct destination must still claim after restart"


def test_legacy_row_on_destination_declaring_chain_cannot_claim(tmp_path):
    """Pre-identity rows carry no destination context; on a restricted chain
    that absence cannot be distinguished from substitution, so dispatch fails
    closed exactly as it does for the other scope dimensions."""
    import sqlite3
    db = tmp_path / "legacy.db"
    store = SQLiteStore(db)
    m = restricted(store)
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT OR REPLACE INTO txs (tx_id, mandate_id, payee, amount, currency, "
        "allowed, check_id, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("TX-LEG", m.mandate_id, "ibrahim", 500000, "NGN", 1, "WITHIN", "AUTHORIZED"),
    )
    conn.commit()
    conn.close()
    with pytest.raises(LifecycleError):
        claim(m, "TX-LEG", "ibrahim", 500000, "NGN",
              destination_namespace=NS, destination_account=ACCT, at=T0 + 200)


def test_legacy_row_on_unrestricted_chain_still_claims(tmp_path):
    """The migration cost falls only on scope-declaring chains."""
    import sqlite3
    db = tmp_path / "legacy-open.db"
    store = SQLiteStore(db)
    m = make(store)
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT OR REPLACE INTO txs (tx_id, mandate_id, payee, amount, currency, "
        "allowed, check_id, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("TX-LEG2", m.mandate_id, "ibrahim", 500000, "NGN", 1, "WITHIN", "AUTHORIZED"),
    )
    conn.commit()
    conn.close()
    tx = claim(m, "TX-LEG2", "ibrahim", 500000, "NGN", at=T0 + 200)
    assert tx.status == "CLAIMED"
