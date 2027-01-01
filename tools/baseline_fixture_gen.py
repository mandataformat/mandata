"""Generate the historical-compatibility fixtures for the regression baseline.

Run inside a venv with the TARGET historical version installed from PyPI:

    python3 -m venv /tmp/fixgen && /tmp/fixgen/bin/pip install mandata==0.5.0
    /tmp/fixgen/bin/python tools/baseline_fixture_gen.py outdir/

Produces:
    legacy-v050.db          SQLite store created by the historical version,
                            with transactions in AUTHORIZED, SETTLED and
                            CLAIMED states plus recorded spend rows
    legacy-v050-chain.json  evidence records exported from the same run,
                            with the fields needed to reconstruct each record
                            and recompute its hash

The baseline check then verifies that the CURRENT tree reads the store and
reproduces every hash byte-identically. Anyone can regenerate the fixtures
against the published artifact and must obtain identical contents (the script
uses fixed timestamps and identifiers throughout).
"""

import json
import sys
from pathlib import Path

from mandata import Bounds, EvidenceLog, Mandate, SQLiteStore, claim, enforce, settle


def main(outdir: str) -> None:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    db_path = out / "legacy-v050.db"
    if db_path.exists():
        db_path.unlink()

    store = SQLiteStore(str(db_path))
    log = EvidenceLog()
    m = Mandate(
        principal="user:fixture", agent="agent:fixture",
        bounds=Bounds(max_amount=10000, currency="GBP", expires_in_days=30),
        mandate_id="fixture-m1", issued_at=1000.0,
    )

    # AUTHORIZED: evaluated, never claimed
    enforce(m, "shop", 5000, currency="GBP", tx_id="fixture-t-authorized", at=2000.0, evidence_log=log, store=store)
    # SETTLED: full lifecycle
    enforce(m, "shop", 1000, currency="GBP", tx_id="fixture-t-settled", at=2001.0, evidence_log=log, store=store)
    claim(m, "fixture-t-settled", "shop", 1000, currency="GBP", evidence_log=log, store=store, at=2002.0)
    settle(m, "fixture-t-settled", evidence_log=log, store=store, at=2003.0)
    # CLAIMED: claimed, never settled (in-flight at capture time)
    enforce(m, "shop", 3000, currency="GBP", tx_id="fixture-t-claimed", at=2004.0, evidence_log=log, store=store)
    claim(m, "fixture-t-claimed", "shop", 3000, currency="GBP", evidence_log=log, store=store, at=2005.0)
    # one more AUTHORIZED for chain depth
    enforce(m, "shop", 500, currency="GBP", tx_id="fixture-t-fresh", at=2006.0, evidence_log=log, store=store)

    chain = []
    for r in log.records:
        chain.append({
            "tx_id": r.tx_id, "event": r.event, "mandate_id": r.mandate_id,
            "agent": r.agent, "payee": r.payee, "amount": r.amount,
            "allowed": r.allowed, "check": r.check, "timestamp": r.timestamp,
            "status": r.status, "currency": r.currency, "detail": r.detail,
            "reference": r.reference, "prev_hash": r.prev_hash, "hash": r.hash,
        })
    (out / "legacy-v050-chain.json").write_text(json.dumps({
        "generator": "tools/baseline_fixture_gen.py",
        "records": chain,
    }, indent=1, sort_keys=True) + "\n")
    print(f"fixture written: {db_path} ({len(chain)} evidence records)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/fixture-out")
