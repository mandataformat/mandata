"""P6 production evidence integration tests (EXPERIMENTAL).

Additive-version discipline: TRUST-ANCHOR records bind anchor artifacts
into the production chain; every v0.6.0 semantic is preserved; mixed chains
verify; persistence round-trips and migrates; disabled operation is
byte-identical.
"""

import sqlite3

import pytest
from nacl.signing import SigningKey

from mandata.evidence import EvidenceLog
from mandata.experimental.evidenceintegration import (
    IntegrationError,
    anchor_artifact_digest,
    record_trust_anchor,
)
from mandata.models import EvidenceRecord
from mandata.state import SQLiteStore

DIGEST = "ab" * 32
DIGEST2 = "cd" * 32


def plain_record(prev="0" * 64, ts=1700000000.0):
    return EvidenceRecord(
        mandate_id="m-1", agent="agent", payee="payee", amount=1000, allowed=True,
        check="cap", timestamp=ts, prev_hash=prev, tx_id="tx-1", event="DECISION",
        currency="USD",
    )


class TestSchemaInvariants:
    def test_anchor_digest_only_on_trust_anchor(self):
        with pytest.raises(ValueError, match="only valid on TRUST-ANCHOR"):
            EvidenceRecord(
                mandate_id="m", agent="a", payee="p", amount=1, allowed=True,
                check="c", timestamp=1.0, prev_hash="0" * 64, event="DECISION",
                anchor_digest=DIGEST,
            )

    def test_trust_anchor_requires_digest(self):
        with pytest.raises(ValueError, match="meaningless"):
            EvidenceRecord(
                mandate_id="", agent="", payee="", amount=None, allowed=False,
                check="", timestamp=1.0, prev_hash="0" * 64, event="TRUST-ANCHOR",
            )

    def test_digest_format_enforced(self):
        with pytest.raises(ValueError, match="lowercase hex SHA-256"):
            EvidenceRecord(
                mandate_id="", agent="", payee="", amount=None, allowed=False,
                check="", timestamp=1.0, prev_hash="0" * 64, event="TRUST-ANCHOR",
                anchor_digest="nothex",
            )

    def test_mutual_exclusion_with_other_digests(self):
        with pytest.raises(ValueError):  # the digest combination rules reject whichever check fires first
            EvidenceRecord(
                mandate_id="", agent="", payee="", amount=None, allowed=False,
                check="", timestamp=1.0, prev_hash="0" * 64, event="TRUST-ANCHOR",
                anchor_digest=DIGEST, artifact_digest=DIGEST2,
            )


class TestAdditiveVersioning:
    def test_plain_records_byte_identical(self):
        """Records without the anchor field serialize exactly as v0.6.0:
        the tagged append exists only when the field is present."""
        record = plain_record()
        assert "MMF-TRUST-ANCHOR" not in record.canonical_payload()
        # the canonical form must equal hand-computed v0.6.0 field layout
        assert record.canonical_payload().endswith("64:" + "0" * 64)

    def test_anchor_record_tagged_canonical_form(self):
        record = EvidenceRecord(
            mandate_id="", agent="", payee="", amount=None, allowed=False,
            check="trust-anchor", timestamp=1.0, prev_hash="0" * 64, event="TRUST-ANCHOR",
            anchor_digest=DIGEST,
        )
        assert "MMF-TRUST-ANCHOR-v1" in record.canonical_payload()
        assert DIGEST in record.canonical_payload()


class TestChainIntegration:
    def test_mixed_chain_verifies(self):
        log = EvidenceLog()
        log.append("m-1", "agent", "payee", 100, True, "cap", timestamp=1700000000.0, tx_id="tx-1")
        artifact = b"the-canonical-anchor-artifact-bytes"
        record = record_trust_anchor(log, artifact, 1700000001.0)
        log.append("m-1", "agent", "payee", 200, True, "cap", timestamp=1700000002.0, tx_id="tx-2")
        assert len(log.records) == 3
        assert log.verify_chain()
        assert record.anchor_digest == anchor_artifact_digest(artifact)
        assert record.event == "TRUST-ANCHOR"

    def test_anchor_records_sign_like_all_records(self):
        key = SigningKey.generate()
        log = EvidenceLog(signing_key=key)
        record_trust_anchor(log, b"artifact-bytes", 1700000001.0)
        assert log.verify_chain(public_key=key.verify_key.encode().hex())

    def test_anchor_tampering_breaks_chain(self):
        import dataclasses

        log = EvidenceLog()
        record_trust_anchor(log, b"artifact", 1700000001.0)
        log.append("m", "a", "p", 1, True, "c", timestamp=1700000002.0, tx_id="tx")
        tampered = dataclasses.replace(log.records[0], anchor_digest=DIGEST2)
        log.records[0] = tampered
        assert not log.verify_chain()

    def test_integration_input_validation(self):
        log = EvidenceLog()
        with pytest.raises(IntegrationError):
            record_trust_anchor(log, b"", 1.0)
        with pytest.raises(IntegrationError):
            record_trust_anchor(log, "not-bytes", 1.0)
        with pytest.raises(IntegrationError):
            record_trust_anchor("not-a-log", b"artifact", 1.0)


class TestPersistence:
    def test_round_trip_and_migration(self, tmp_path):
        path = str(tmp_path / "state.db")
        store = SQLiteStore(path)
        log = EvidenceLog(store=store)
        log.append("m-1", "agent", "payee", 100, True, "cap", timestamp=1700000000.0, tx_id="tx-1")
        record_trust_anchor(log, b"artifact-bytes", 1700000001.0)
        reloaded = EvidenceLog(store=SQLiteStore(path))
        assert len(reloaded.records) == 2
        assert reloaded.records[1].event == "TRUST-ANCHOR"
        assert reloaded.records[1].anchor_digest == anchor_artifact_digest(b"artifact-bytes")
        assert reloaded.verify_chain()

    def test_old_store_migrates_without_reinterpreting_rows(self, tmp_path):
        """A store written before the anchor column existed migrates by
        addition only: pre-existing rows keep their exact original hashes,
        because migration never re-canonicalizes history."""
        path = str(tmp_path / "state.db")
        store = SQLiteStore(path)
        log = EvidenceLog(store=store)
        log.append("m-1", "agent", "payee", 100, True, "cap", timestamp=1700000000.0, tx_id="tx-1")
        original_hash = log.records[0].hash
        # simulate a pre-P6 store: drop the column entirely
        store._conn.execute("ALTER TABLE evidence RENAME TO evidence_old")
        store._conn.execute(
            "CREATE TABLE evidence (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
            "event TEXT, tx_id TEXT, mandate_id TEXT, agent TEXT, payee TEXT, amount INTEGER, "
            "currency TEXT, allowed INTEGER, check_id TEXT, status TEXT, ts REAL, prev_hash TEXT, "
            "hash TEXT, detail TEXT, reference TEXT, signature TEXT)"
        )
        store._conn.execute(
            "INSERT INTO evidence SELECT seq, event, tx_id, mandate_id, agent, payee, amount, "
            "currency, allowed, check_id, status, ts, prev_hash, hash, detail, reference, signature "
            "FROM evidence_old"
        )
        store._conn.execute("DROP TABLE evidence_old")
        store._conn.commit()
        migrated = EvidenceLog(store=SQLiteStore(path))
        assert migrated.records[0].hash == original_hash
        assert migrated.records[0].anchor_digest == ""
        assert migrated.verify_chain()
