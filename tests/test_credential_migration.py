"""MMF v0.6 authorization migration rules: pre-v0.6 authorizations must never
become dispatchable through the arrival of corrected credentials, and
mutated-and-resigned authority must never carry an old authorization forward.
Preserve historical evidence without preserving insecure authority."""

import sqlite3

import pytest

from mandata import Bounds, Mandate
from mandata.credentials import chain_digest, issue_credential
from mandata.enforce import LifecycleError, claim, confirm, enforce, reject
from mandata.state import SQLiteStore

T0 = 1_700_000_000.0


def make(store=None, uncredentialed=True, **kw):
    bounds = Bounds(max_amount=10_000_000, currency="NGN", **kw)
    m = Mandate(principal="user", agent="bot", bounds=bounds,
                mandate_id="mig-test", issued_at=T0)
    if store is not None:
        m._state = store
    return m


def insert_pre_v06_row(db, mandate_id, tx_id="TX-OLD", status="AUTHORIZED", decided_at=None):
    """A row exactly as pre-v0.6 code left it: no credential provenance
    columns populated, whatever its era. NULL provenance is unknowable
    provenance."""
    conn = sqlite3.connect(db)
    cols = "tx_id, mandate_id, payee, amount, currency, allowed, check_id, status"
    vals = (tx_id, mandate_id, "ibrahim", 500000, "NGN", 1, "WITHIN", status)
    if decided_at is not None:
        cols += ", decided_at"
        vals += (decided_at,)
    conn.execute(
        f"INSERT OR REPLACE INTO txs ({cols}) VALUES ({', '.join('?' * len(vals))})", vals,
    )
    conn.commit()
    conn.close()


def test_pre_v06_authorized_row_cannot_claim(tmp_path):
    db = tmp_path / "a.db"
    store = SQLiteStore(db)
    m = make(store)
    insert_pre_v06_row(db, m.mandate_id)
    with pytest.raises(LifecycleError, match="MIGRATION_REQUIRED|predates credential"):
        claim(m, "TX-OLD", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_pre_v06_row_refuses_even_with_valid_corrected_credential(tmp_path):
    """The exact legitimization attack the migration rules exist to close: a
    genuine v0.6 credential for the same mandate, presented at claim time,
    must not carry the legacy authorization forward."""
    from nacl.signing import SigningKey
    db = tmp_path / "b.db"
    store = SQLiteStore(db)
    m = make(store)
    insert_pre_v06_row(db, m.mandate_id)
    key = SigningKey.generate()
    cred = issue_credential(m, key)  # genuine, valid, current-format
    assert cred.credential_format == "MMF-CREDENTIAL-v1"
    with pytest.raises(LifecycleError, match="MIGRATION_REQUIRED|predates credential"):
        claim(m, "TX-OLD", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_fresh_authorization_after_upgrade_claims_normally(tmp_path):
    db = tmp_path / "c.db"
    store = SQLiteStore(db)
    m = make(store)
    enforce(m, "ibrahim", 500000, "NGN", tx_id="TX-NEW", at=T0 + 100)
    tx = claim(m, "TX-NEW", "ibrahim", 500000, "NGN", at=T0 + 200)
    assert tx.status == "CLAIMED"
    row = store.get_tx("TX-NEW")
    assert row.credential_format == "" and row.chain_digest


def test_credentialed_decision_records_format_and_claims(tmp_path):
    from nacl.signing import SigningKey
    db = tmp_path / "d.db"
    store = SQLiteStore(db)
    m = make(store)
    key = SigningKey.generate()
    cred = issue_credential(m, key)
    enforce(m, "ibrahim", 500000, "NGN", tx_id="TX-CR", at=T0 + 100,
            credential=cred, principal_key=key.verify_key.encode().hex())
    row = store.get_tx("TX-CR")
    assert row.credential_format == "MMF-CREDENTIAL-v1"
    tx = claim(m, "TX-CR", "ibrahim", 500000, "NGN", at=T0 + 200)
    assert tx.status == "CLAIMED"


def test_mutated_and_resigned_authority_breaks_continuity(tmp_path):
    """Authority tightened after the decision, honestly re-signed by the
    principal: the new credential is genuine, but the authorization was
    granted under different authority and must not dispatch."""
    from nacl.signing import SigningKey
    db = tmp_path / "e.db"
    store = SQLiteStore(db)
    m = make(store, merchant_categories=["5411"])
    key = SigningKey.generate()
    cred = issue_credential(m, key)
    enforce(m, "ibrahim", 500000, "NGN", tx_id="TX-MUT", at=T0 + 100,
            merchant_category="5411",
            credential=cred, principal_key=key.verify_key.encode().hex())
    # principal tightens the mandate in place and re-signs: genuine reissuance
    object.__setattr__(m.bounds, "merchant_categories", ("5411", "4111"))
    cred2 = issue_credential(m, key)
    ok, _why = __import__("mandata.credentials", fromlist=["verify_credential"]).verify_credential(
        cred2, m, key.verify_key.encode().hex(), at=T0 + 150)
    assert ok, "the re-signed credential is genuinely valid for current authority"
    with pytest.raises(LifecycleError, match="AUTHORITY_CONTINUITY|authority chain no longer matches"):
        claim(m, "TX-MUT", "ibrahim", 500000, "NGN", merchant_category="5411", at=T0 + 200)


def test_legacy_pending_confirm_cannot_confirm_but_can_reject(tmp_path):
    db = tmp_path / "f.db"
    store = SQLiteStore(db)
    m = make(store, confirm_above=100)
    insert_pre_v06_row(db, m.mandate_id, tx_id="TX-PC", status="PENDING_CONFIRM",
                       decided_at=T0 + 100)
    with pytest.raises(LifecycleError, match="MIGRATION_REQUIRED|predates credential"):
        confirm(m, "TX-PC", store=store, at=T0 + 200)
    # abandoning a legacy authorization is always safe
    rej = reject(m, "TX-PC", store=store, at=T0 + 210)
    assert rej.status in ("DENIED", "VOIDED")


def test_replay_does_not_legitimize_legacy_authorization(tmp_path):
    """Re-presenting the identical request replays the stored legacy decision;
    the replay must carry the same undispatchable provenance, not a fresh one."""
    db = tmp_path / "g.db"
    store = SQLiteStore(db)
    m = make(store)
    insert_pre_v06_row(db, m.mandate_id)
    d = enforce(m, "ibrahim", 500000, "NGN", tx_id="TX-OLD", at=T0 + 150)
    assert d.allowed, "the stored decision replays"
    with pytest.raises(LifecycleError, match="MIGRATION_REQUIRED|predates credential"):
        claim(m, "TX-OLD", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_unknown_format_string_refused(tmp_path):
    db = tmp_path / "h.db"
    store = SQLiteStore(db)
    m = make(store)
    enforce(m, "ibrahim", 500000, "NGN", tx_id="TX-F", at=T0 + 100)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE txs SET credential_format = 'MMF-CREDENTIAL-v9' WHERE tx_id = 'TX-F'")
    conn.commit()
    conn.close()
    with pytest.raises(LifecycleError, match="MIGRATION_REQUIRED|unsupported"):
        claim(m, "TX-F", "ibrahim", 500000, "NGN", at=T0 + 200)


def test_revalidation_does_not_break_continuity(tmp_path):
    """Positive control: lifecycle mutation that is not authority mutation
    must not strand authorizations. revalidated_at is lifecycle state, so a
    renewal leaves the chain digest untouched."""
    db = tmp_path / "i.db"
    store = SQLiteStore(db)
    m = make(store, revalidate_after_days=30)
    enforce(m, "ibrahim", 500000, "NGN", tx_id="TX-RV", at=T0 + 100)
    before = chain_digest(m.resolve_chain()[0])
    object.__setattr__(m, "revalidated_at", T0 + 150)
    after = chain_digest(m.resolve_chain()[0])
    assert before == after, "lifecycle state is outside the canonical authority set"
    tx = claim(m, "TX-RV", "ibrahim", 500000, "NGN", at=T0 + 200)
    assert tx.status == "CLAIMED"
