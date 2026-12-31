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
TRIPLE2 = ("ibrahim", NS, ACCT2)
PAYEE = "ibrahim"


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


def test_missing_context_never_parks():
    """Regression for the unscoped-confirmation bypass (#107 review): a parked
    transaction whose destination was never established could be confirmed into
    a claimable authorization, because confirm() does not collect or bind the
    missing context. Destination restrictions are hard authority boundaries:
    missing context denies, unconditionally, and completing it means a fresh
    evaluation under proper request identity."""
    m = restricted()
    d = enforce(m, "ibrahim", 500_000, "NGN", at=T0 + 60, tx_id="t7")
    assert not d.allowed and d.check == "SCOPE_UNVERIFIED" and d.status == "DENIED"
    fresh = pay(m, "t7b")
    assert fresh.allowed and fresh.check == "WITHIN", (
        "the resolution path is a fresh evaluation carrying complete context"
    )


def test_present_mismatch_denies():
    m = restricted()
    d = pay(m, "t8", destination_account=ACCT2)
    assert not d.allowed and d.check == "DESTINATION"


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


def _insert_legacy_row(db, mandate_id, tx_id="TX-LEG", identity_version=None,
                       status="AUTHORIZED", amount=500000, decided_at=None,
                       with_provenance=None):
    """Insert a row the way pre-destination code would have left it: no
    destination values, and the identity generation of its era.

    ``with_provenance`` supplies the (credential_format, chain_digest) pair a
    row carries when written by provenance-aware code. Identity-generation
    tests pass valid provenance deliberately, so the provenance migration
    gate is not what fires: each test exercises exactly the migration
    dimension it names. Rows simulating the genuinely pre-v0.6 era pass
    nothing and carry NULL provenance."""
    import sqlite3
    conn = sqlite3.connect(db)
    cols = ("tx_id, mandate_id, payee, amount, currency, allowed, check_id, status")
    vals = (tx_id, mandate_id, "ibrahim", amount, "NGN", 1, "WITHIN", status)
    if identity_version is not None:
        cols += ", identity_version"
        vals += (identity_version,)
    if decided_at is not None:
        cols += ", decided_at"
        vals += (decided_at,)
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
    """The provenance pair an uncredentialed post-v0.6 decision carries."""
    from mandata.credentials import chain_digest
    return ("", chain_digest(m.resolve_chain()[0]))


def test_legacy_v0_row_fails_at_legacy_guard_not_binding(tmp_path):
    """The guard itself must be what fires: claiming with no destination means
    the ordinary binding comparison passes (NULL equals NULL), so only the
    legacy-identity guard stands between this row and dispatch. A version-0
    row predates scope identity entirely."""
    db = tmp_path / "legacy.db"
    store = SQLiteStore(db)
    m = restricted(store)
    _insert_legacy_row(db, m.mandate_id, with_provenance=_provenance(m))  # identity_version defaults to 0
    store2 = SQLiteStore(db)  # cross-restart: reload through the store
    tx = store2.get_tx("TX-LEG")
    assert tx is not None and tx.identity_version == 0
    with pytest.raises(LifecycleError, match="before request identity covered scope context"):
        claim(m, "TX-LEG", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_legacy_v1_row_fails_at_legacy_guard_with_destination_generation(tmp_path):
    """Version-1 rows recorded merchant/geo/action-kind context but predate the
    destination columns: their NULL destination is exactly as ambiguous as any
    version-0 NULL. The dimension-aware guard names destination provenance."""
    db = tmp_path / "legacy1.db"
    store = SQLiteStore(db)
    m = restricted(store)
    _insert_legacy_row(db, m.mandate_id, identity_version=1, with_provenance=_provenance(m))
    with pytest.raises(LifecycleError, match="before request identity covered destination context"):
        claim(m, "TX-LEG", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_v1_row_with_missing_context_on_other_dimensions_fails_scope_incomplete(tmp_path):
    """A version-1 row with NULL merchant context on a merchant-declaring chain
    is not legacy — its NULL verifiably means no context. But under corrected
    enforcement such a row cannot exist: it is output of the removed
    unscoped-confirmation bypass, and the restriction was never established.
    The trust-boundary guard refuses it independently of generation logic."""
    db = tmp_path / "hole.db"
    store = SQLiteStore(db)
    m = make(store, merchant_categories=["groceries"])
    _insert_legacy_row(db, m.mandate_id, identity_version=1, with_provenance=_provenance(m))
    with pytest.raises(LifecycleError, match="lacks scope context the chain requires"):
        claim(m, "TX-LEG", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_current_generation_incomplete_destination_row_refused_independently(tmp_path):
    """Even a version-2 row is revalidated at the boundary: if its destination
    is somehow incomplete on a destination-declaring chain, claim refuses with
    SCOPE_INCOMPLETE. Current-generation rows cannot reach this state through
    the gate; the guard exists because the boundary must not assume it."""
    import dataclasses
    db = tmp_path / "anomaly.db"
    store = SQLiteStore(db)
    m = restricted(store)
    d = pay(m, "TX-A")  # proper authorization with complete destination
    assert d.allowed
    tx = store.get_tx("TX-A")
    anomalous = dataclasses.replace(tx, destination_namespace=None, destination_account=None)
    store.put_tx(anomalous)
    with pytest.raises(LifecycleError, match="lacks scope context the chain requires"):
        claim(m, "TX-A", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_migration_from_genuinely_pre_destination_schema(tmp_path):
    """The migration path is exercised against a database whose txs table truly
    lacks the destination columns, as a pre-#68 store would have it."""
    import sqlite3
    db = tmp_path / "old-schema.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE txs (tx_id TEXT PRIMARY KEY, mandate_id TEXT, payee TEXT, "
        "amount INTEGER, currency TEXT, allowed INTEGER, check_id TEXT, status TEXT)"
    )
    conn.execute(
        "INSERT INTO txs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("TX-OLD", "m-old", "ibrahim", 500000, "NGN", 1, "WITHIN", "AUTHORIZED"),
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS spend (mandate_id TEXT, ts REAL, amount INTEGER, "
        "tx_id TEXT, released INTEGER NOT NULL DEFAULT 0)"
    )
    conn.commit()
    conn.close()
    store = SQLiteStore(db)  # migration runs here
    cols = {r[1] for r in sqlite3.connect(db).execute("PRAGMA table_info(txs)")}
    assert {"destination_namespace", "destination_account", "identity_version"} <= cols
    tx = store.get_tx("TX-OLD")
    assert tx is not None and tx.destination_namespace is None and tx.identity_version == 0


def test_confirm_refuses_scope_incomplete_pending_record(tmp_path):
    """End-to-end bypass closure: a PENDING_CONFIRM row missing destination
    context on a restricted chain is precisely what the unscoped-parking hole
    produced. confirm() grants dispatch authority without re-evaluation, so it
    must refuse rather than turn an unproven restriction into a claimable one."""
    db = tmp_path / "pending-hole.db"
    store = SQLiteStore(db)
    m = restricted(store)
    _insert_legacy_row(db, m.mandate_id, tx_id="TX-PEND", identity_version=1,
                       status="PENDING_CONFIRM", decided_at=T0 + 100,
                       with_provenance=_provenance(m))
    from mandata import confirm
    with pytest.raises(LifecycleError, match="lacks scope context the chain requires"):
        confirm(m, "TX-PEND", store=store, at=T0 + 300)


def test_confirm_still_works_for_fully_scoped_pending():
    """The guard must not consume legitimate confirmations: confirm_above and
    confirm_new_payee park fully-proven envelopes, and those still confirm."""
    from mandata import confirm
    m = make(allowed_payees=["ibrahim"], allowed_destinations=[TRIPLE],
             confirm_above=100_000)
    d = pay(m, "TX-SCOPED")
    assert d.allowed and d.check == "CONFIRM" and d.status == "PENDING_CONFIRM"
    tx = confirm(m, "TX-SCOPED", at=T0 + 300)
    assert tx.status == "AUTHORIZED"


def test_legacy_row_on_unrestricted_chain_still_claims(tmp_path):
    """The identity-guard migration cost falls only on scope-declaring chains:
    a legacy-generation row on a scope-free chain claims when its credential
    provenance is in order. (The provenance migration dimension is universal
    and has its own tests below.)"""
    import sqlite3
    db = tmp_path / "legacy-open.db"
    store = SQLiteStore(db)
    m = make(store)
    fmt, digest = _provenance(m)
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT OR REPLACE INTO txs (tx_id, mandate_id, payee, amount, currency, "
        "allowed, check_id, status, credential_format, chain_digest) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("TX-LEG2", m.mandate_id, "ibrahim", 500000, "NGN", 1, "WITHIN", "AUTHORIZED",
         fmt, digest),
    )
    conn.commit()
    conn.close()
    tx = claim(m, "TX-LEG2", "ibrahim", 500000, "NGN", at=T0 + 200)
    assert tx.status == "CLAIMED"


# --- Finding 3: evidence commitment -------------------------------------

KEY = b"test-commitment-key-32bytes!!!!!"


def _record_for(log, tx_id, event=None):
    for rec in log.records:
        if rec.tx_id == tx_id and (event is None or rec.event == event):
            return rec
    raise AssertionError(f"no record for {tx_id}")


def test_decision_record_commits_destination_when_keyed():
    from mandata import EvidenceLog
    log = EvidenceLog(commitment_key=KEY)
    m = restricted()
    pay(m, "TX-EV", evidence_log=log)
    rec = _record_for(log, "TX-EV", "DECISION")
    assert rec.destination_commitment, "commitment must be a hashed record field"
    assert ACCT not in rec.detail and ACCT not in rec.destination_commitment


def test_claim_record_commitment_matches_decision_commitment():
    """The audit invariant: authorization and claim commit to the same
    canonical destination identity for the same transaction, so consistency
    is independently verifiable without either record disclosing the endpoint."""
    from mandata import EvidenceLog
    log = EvidenceLog(commitment_key=KEY)
    m = restricted()
    pay(m, "TX-EV2", evidence_log=log)
    claim(m, "TX-EV2", "ibrahim", 500000, "NGN",
          destination_namespace=NS, destination_account=ACCT,
          evidence_log=log, at=T0 + 200)
    d = _record_for(log, "TX-EV2", "DECISION")
    c = _record_for(log, "TX-EV2", "CLAIM")
    assert d.destination_commitment and d.destination_commitment == c.destination_commitment


def test_commitment_is_covered_by_the_chain_hash():
    """The load-bearing property: the commitment is not advisory text. Altering
    or removing it invalidates the record's hash and breaks chain verification,
    exactly like altering any canonical field."""
    import dataclasses

    from mandata import EvidenceLog
    log = EvidenceLog(commitment_key=KEY)
    m = restricted()
    pay(m, "TX-TAMPER", evidence_log=log)
    rec = _record_for(log, "TX-TAMPER", "DECISION")
    assert rec.destination_commitment
    assert log.verify_chain()
    tampered = dataclasses.replace(rec, destination_commitment="")
    assert tampered.hash != rec.hash, "removal must invalidate the record hash"
    swapped = dataclasses.replace(rec, destination_commitment="0" * 64)
    assert swapped.hash != rec.hash, "substitution must invalidate the record hash"


def test_commitment_binds_transaction_identity():
    """Transplant resistance: the same destination under a different tx_id
    commits differently, so a commitment valid for one transaction proves
    nothing about another. Repeated payments to the same account are
    unlinkable through their commitments."""
    from mandata import destination_commitment
    c1 = destination_commitment(KEY, "m1", "tx-1", "ibrahim", NS, ACCT)
    c2 = destination_commitment(KEY, "m1", "tx-2", "ibrahim", NS, ACCT)
    c3 = destination_commitment(KEY, "m2", "tx-1", "ibrahim", NS, ACCT)
    assert len({c1, c2, c3}) == 3, "tx and mandate identity must each distinguish"
    same = destination_commitment(KEY, "m1", "tx-1", "ibrahim", NS, ACCT)
    assert c1 == same, "same transaction, same inputs: deterministic consistency"


def test_commitment_distinguishes_destinations():
    from mandata import destination_commitment
    args = (KEY, "m1", "tx-1")
    c1 = destination_commitment(*args, "ibrahim", NS, ACCT)
    c2 = destination_commitment(*args, "ibrahim", NS, ACCT2)
    c3 = destination_commitment(*args, "ibrahim", NS2, ACCT)
    c4 = destination_commitment(*args, "mama", NS, ACCT)
    assert len({c1, c2, c3, c4}) == 4, (
        "account, namespace and payee must each distinguish the commitment"
    )


def test_commitment_is_keyed_not_unkeyed_hash():
    """The enumeration defense is structural: verification without the key is
    impossible, so exported evidence does not disclose predictable account
    numbers to unauthorized holders."""
    import hashlib

    from mandata import destination_commitment
    c = destination_commitment(KEY, "m1", "tx-1", "ibrahim", NS, ACCT)
    for candidate in (
        hashlib.sha256(f"ibrahim{NS}{ACCT}".encode()).hexdigest(),
        hashlib.sha256(ACCT.encode()).hexdigest(),
    ):
        assert c != candidate
    wrong = destination_commitment(b"wrong-key-32bytes!!!!!!!!!!!!!", "m1", "tx-1", "ibrahim", NS, ACCT)
    assert wrong != c, "verification requires the deployment's key"


def test_commitment_canonicalization_resists_delimiter_shift():
    from mandata import destination_commitment
    c1 = destination_commitment(KEY, "m1", "tx-1", "a|b", NS, ACCT)
    c2 = destination_commitment(KEY, "m1", "tx-1", "a", "b|" + NS, ACCT)
    assert c1 != c2


def test_unkeyed_log_writes_no_commitment():
    """No silent fallback: without a configured key the evidence carries no
    commitment. Absence is an explicit audit limitation, never independent
    destination evidence — see the spec text."""
    from mandata import EvidenceLog
    log = EvidenceLog()
    m = restricted()
    pay(m, "TX-NOKEY", evidence_log=log)
    assert not _record_for(log, "TX-NOKEY", "DECISION").destination_commitment


def test_commitment_verification_independent():
    """The auditor flow: given the key plus the record's mandate and
    transaction identity, a third party verifies what the record commits to
    without trusting the gate's say-so."""
    from mandata import EvidenceLog, destination_commitment
    key = b"audit-key-32bytes!!!!!!!!!!!!!!!!"
    log = EvidenceLog(commitment_key=key)
    m = restricted()
    pay(m, "TX-AUDIT", evidence_log=log)
    rec = _record_for(log, "TX-AUDIT", "DECISION")
    assert rec.destination_commitment == destination_commitment(
        key, rec.mandate_id, "TX-AUDIT", "ibrahim", NS, ACCT
    )
    assert rec.destination_commitment != destination_commitment(
        key, rec.mandate_id, "TX-AUDIT", "ibrahim", NS, ACCT2
    )


def test_commitment_survives_restart_through_sqlite(tmp_path):
    """Persistence: the hashed field round-trips through the store, so audit
    after a restart sees exactly what was committed at decision time."""
    from mandata import EvidenceLog
    db = tmp_path / "evid.db"
    store = SQLiteStore(db)
    log = EvidenceLog(store=store, commitment_key=KEY)
    m = restricted(store)
    pay(m, "TX-PERSIST", evidence_log=log, store=store)
    committed = _record_for(log, "TX-PERSIST", "DECISION").destination_commitment
    assert committed
    log2 = EvidenceLog(store=SQLiteStore(db), commitment_key=KEY)
    rec = _record_for(log2, "TX-PERSIST", "DECISION")
    assert rec.destination_commitment == committed
    assert log2.verify_chain(), "chain must verify across the restart"


# --- Finding 5: credential verification through the real path ------------


def _issue(mandate):
    from nacl.signing import SigningKey

    from mandata.credentials import issue_credential
    key = SigningKey(bytes(range(32)))
    return issue_credential(mandate, key), key.verify_key.encode().hex()


def _verify(cred, mandate, vk, at):
    from mandata.credentials import verify_credential
    return verify_credential(cred, mandate, vk, at=at)


def _mutable(bounds, **changes):
    import dataclasses
    return dataclasses.replace(bounds, **changes)


def test_credential_verifies_signed_destinations():
    m = Mandate("alice", "agent",
                Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"],
                       allowed_destinations=[TRIPLE]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    ok, reason = _verify(cred, m, vk, T0 + 10)
    assert ok, reason


def test_credential_fails_when_account_altered():
    m = Mandate("alice", "agent",
                Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"],
                       allowed_destinations=[TRIPLE]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    object.__setattr__(m.bounds, "allowed_destinations", [(PAYEE, NS, ACCT2)])
    ok, reason = _verify(cred, m, vk, T0 + 10)
    assert not ok and "bounds altered" in reason


def test_credential_fails_when_namespace_altered():
    m = Mandate("alice", "agent",
                Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"],
                       allowed_destinations=[TRIPLE]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    object.__setattr__(m.bounds, "allowed_destinations", [(PAYEE, NS2, ACCT)])
    ok, _ = _verify(cred, m, vk, T0 + 10)
    assert not ok


def test_credential_fails_when_payee_association_altered():
    m = Mandate("alice", "agent",
                Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"],
                       allowed_destinations=[TRIPLE]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    object.__setattr__(m.bounds, "allowed_destinations", [("mama", NS, ACCT)])
    ok, _ = _verify(cred, m, vk, T0 + 10)
    assert not ok


def test_credential_fails_when_restriction_removed():
    m = Mandate("alice", "agent",
                Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"],
                       allowed_destinations=[TRIPLE]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    object.__setattr__(m.bounds, "allowed_destinations", ())
    ok, _ = _verify(cred, m, vk, T0 + 10)
    assert not ok, "stripping the restriction entirely must invalidate the credential"


def test_credential_survives_reordering():
    m = Mandate("alice", "agent",
                Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"],
                       allowed_destinations=[TRIPLE, TRIPLE2]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    object.__setattr__(m.bounds, "allowed_destinations", [TRIPLE2, TRIPLE])
    ok, reason = _verify(cred, m, vk, T0 + 10)
    assert ok, f"ordering is not authority: {reason}"


def test_credential_delimiter_entries_commit_differently():
    def cred_for(entries):
        m = Mandate("alice", "agent",
                    Bounds(10_000_000, "NGN", allowed_destinations=entries),
                    issued_at=T0)
        m.mandate_id = "m-cred"
        cred, _ = _issue(m)
        return cred.bounds_hash
    h1 = cred_for([("a|b", NS, ACCT)])
    h2 = cred_for([("a", "b|" + NS, ACCT)])
    assert h1 != h2, "structurally distinct delimiter-carrying entries must commit differently"


def test_unrestricted_credential_behavior_preserved():
    m = Mandate("alice", "agent", Bounds(10_000_000, "NGN", allowed_payees=["ibrahim"]),
                issued_at=T0)
    m.mandate_id = "m-cred"
    cred, vk = _issue(m)
    ok, reason = _verify(cred, m, vk, T0 + 10)
    assert ok, reason
    object.__setattr__(m.bounds, "allowed_destinations", [TRIPLE])
    ok, _ = _verify(cred, m, vk, T0 + 10)
    assert not ok, "adding a restriction post-signature must invalidate the credential"


# --- Finding 4: collection validation ------------------------------------


def test_malformed_empty_containers_rejected():
    """Malformed input must never read as absence of a restriction."""
    for bad in ("", {}, {TRIPLE: 1}, 0, None, b""):
        with pytest.raises(Exception, match="allowed_destinations"):
            Bounds(10_000_000, "NGN", allowed_destinations=bad)


def test_non_string_iterable_rejected():
    with pytest.raises(Exception, match="allowed_destinations"):
        Bounds(10_000_000, "NGN", allowed_destinations="payee,ns,acct")


def test_unicode_entries_must_be_strings_not_bytes():
    with pytest.raises(Exception, match="allowed_destinations"):
        Bounds(10_000_000, "NGN", allowed_destinations=[(PAYEE.encode(), NS, ACCT)])


def test_genuine_empty_collection_is_unrestricted():
    b = Bounds(10_000_000, "NGN", allowed_destinations=())
    assert not b.allowed_destinations
    b2 = Bounds(10_000_000, "NGN", allowed_destinations=[])
    assert not b2.allowed_destinations


# --- Review round 3: canonicalization, disclosure, key lifecycle --------


def test_cross_field_digest_move_is_schema_invalid():
    """The review's exploit: moving the destination commitment into the
    artifact position (or vice versa) must not be representable at all —
    the schema makes each digest exclusive to its record purpose, and the
    canonical form domain-tags each position so even a constructed
    collision is impossible."""
    import dataclasses

    from mandata.models import EvidenceRecord
    rec = EvidenceRecord(mandate_id="m", agent="a", payee="p", amount=1, allowed=True,
                         check="WITHIN", timestamp=1.0, prev_hash="0" * 64, event="DECISION",
                         tx_id="t", destination_commitment="a" * 64)
    with pytest.raises(ValueError):
        dataclasses.replace(rec, artifact_digest=rec.destination_commitment,
                            destination_commitment="")
    rev = EvidenceRecord(mandate_id="m", agent="a", payee="p", amount=1, allowed=True,
                         check="REVALIDATED", timestamp=1.0, prev_hash="0" * 64,
                         event="REVALIDATED", tx_id="t", artifact_digest="b" * 64)
    with pytest.raises(ValueError):
        dataclasses.replace(rev, destination_commitment="b" * 64)
    with pytest.raises(ValueError):
        dataclasses.replace(rev, destination_commitment="c" * 64, artifact_digest="")


def test_digest_positions_are_domain_tagged():
    """Even setting schema validation aside: the canonical bytes themselves
    distinguish positions, so a tagged append can never collide with an
    untagged value in either direction."""
    from mandata.models import EvidenceRecord
    rec = EvidenceRecord(mandate_id="m", agent="a", payee="p", amount=1, allowed=True,
                         check="WITHIN", timestamp=1.0, prev_hash="0" * 64, event="DECISION",
                         tx_id="t", destination_commitment="a" * 64)
    assert "MMF-DEST-COMMIT-v1" in rec.canonical_payload()
    bare = EvidenceRecord(mandate_id="m", agent="a", payee="p", amount=1, allowed=True,
                          check="WITHIN", timestamp=1.0, prev_hash="0" * 64, event="DECISION",
                          tx_id="t")
    assert bare.canonical_payload() != rec.canonical_payload()
    # a record without either digest serializes byte-identically to the
    # pre-commitment form: no tags, no extra fields
    assert "MMF-" not in bare.canonical_payload()


def test_substituted_record_fails_signature_verification():
    """The cryptographic layer must independently catch the cross-field
    substitution even if schema validation is bypassed after the fact (a
    tampered database row is just bytes — nothing re-validates it on load).
    Before domain-tagging, moving the commitment into the artifact position
    left the canonical payload, the hash and the ORIGINAL SIGNATURE all
    valid; now the recomputed hash differs and the signature no longer
    verifies."""
    import dataclasses

    from nacl.signing import SigningKey

    from mandata import EvidenceLog
    key = SigningKey.generate()
    log = EvidenceLog(signing_key=key, commitment_key=KEY)
    m = restricted()
    pay(m, "t-sig", evidence_log=log)
    rec = _record_for(log, "t-sig", "DECISION")
    assert rec.destination_commitment and rec.signature
    assert log.verify_chain(public_key=key.verify_key.encode().hex())

    # simulate a database-level substitution: raw field surgery, no constructor
    tampered = dataclasses.replace(rec)
    object.__setattr__(tampered, "artifact_digest", rec.destination_commitment)
    object.__setattr__(tampered, "destination_commitment", "")
    assert tampered.hash != rec.hash, "domain tags make the positions structurally distinct"

    idx = log.records.index(rec)
    log.records[idx] = tampered
    assert not log.verify_chain(public_key=key.verify_key.encode().hex()), \
        "the original signature must not verify over the substituted record"


def test_digest_format_validation():
    from mandata.models import EvidenceRecord
    base = {"mandate_id": "m", "agent": "a", "payee": "p", "amount": 1, "allowed": True,
            "check": "WITHIN", "timestamp": 1.0, "prev_hash": "0" * 64, "event": "DECISION",
            "tx_id": "t"}
    for bad in ("nothex", "A" * 64, "a" * 63, "a" * 65, "g" * 64):
        with pytest.raises(ValueError, match="destination_commitment"):
            EvidenceRecord(**base, destination_commitment=bad)
    EvidenceRecord(**base, destination_commitment="a" * 64)  # valid passes


def test_denial_evidence_discloses_no_account():
    """The confidentiality model must hold on failure paths, not only
    successful ones: neither the proposed nor any authorized account appears
    in denial evidence."""
    from mandata import EvidenceLog
    log = EvidenceLog(commitment_key=KEY)
    m = restricted()
    d = enforce(m, "ibrahim", 500000, "NGN", at=T0 + 60, tx_id="t-deny",
                destination_namespace=NS, destination_account=ACCT2, evidence_log=log)
    assert not d.allowed and d.check == "DESTINATION"
    rec = _record_for(log, "t-deny", "DECISION")
    assert ACCT not in rec.detail, "the authorized account must not leak"
    assert ACCT2 not in rec.detail, "the proposed account must not leak"
    assert ACCT not in d.reason and ACCT2 not in d.reason


def test_rejected_claim_evidence_discloses_no_account():
    from mandata import EvidenceLog
    log = EvidenceLog(commitment_key=KEY)
    m = restricted()
    pay(m, "t-claimrej", evidence_log=log)
    with pytest.raises(LifecycleError) as exc_info:
        claim(m, "t-claimrej", "ibrahim", 500000, "NGN",
              destination_namespace=NS, destination_account=ACCT2,
              evidence_log=log, at=T0 + 200)
    msg = str(exc_info.value)
    assert ACCT not in msg, "the authorized account must not leak through the exception"
    assert ACCT2 not in msg, "the attempted account must not leak through the exception"
    rejected = [r for r in log.records if r.tx_id == "t-claimrej" and not r.allowed]
    assert rejected, "the rejection must be evidenced"
    for r in rejected:
        assert ACCT not in r.detail and ACCT2 not in r.detail


def test_commitment_key_validation():
    from mandata import EvidenceLog
    for bad in (b"", b"x" * 16, b"x" * 31):
        with pytest.raises(ValueError, match="commitment_key"):
            EvidenceLog(commitment_key=bad)
    EvidenceLog(commitment_key=b"x" * 32)  # minimum length passes


def test_changed_key_breaks_commitment_continuity():
    """Documented draft behavior: key rotation is unsupported, so a changed key
    between decision and claim produces different commitments — a visible
    audit discontinuity, never silently matching evidence. Continuity
    enforcement is #71/#83 design work."""
    from mandata import EvidenceLog
    key_a = b"a" * 32
    key_b = b"b" * 32
    m = restricted()
    log_a = EvidenceLog(commitment_key=key_a)
    pay(m, "t-keys", evidence_log=log_a)
    d_rec = _record_for(log_a, "t-keys", "DECISION")
    log_b = EvidenceLog(commitment_key=key_b)
    claim(m, "t-keys", "ibrahim", 500000, "NGN",
          destination_namespace=NS, destination_account=ACCT,
          evidence_log=log_b, at=T0 + 200)
    c_rec = _record_for(log_b, "t-keys", "CLAIM")
    assert d_rec.destination_commitment != c_rec.destination_commitment


def test_missing_key_at_claim_writes_no_commitment():
    """Decision keyed, claim unkeyed: the claim record carries no commitment.
    Absence is the explicit audit limitation, not a zero value."""
    from mandata import EvidenceLog
    m = restricted()
    log_keyed = EvidenceLog(commitment_key=KEY)
    pay(m, "t-nokey-claim", evidence_log=log_keyed)
    log_plain = EvidenceLog()
    claim(m, "t-nokey-claim", "ibrahim", 500000, "NGN",
          destination_namespace=NS, destination_account=ACCT,
          evidence_log=log_plain, at=T0 + 200)
    assert not _record_for(log_plain, "t-nokey-claim", "CLAIM").destination_commitment
