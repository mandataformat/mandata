"""Reconciliation-sufficiency probe (issue #63 audit instrument).

Exercises the reference implementation through the five audit shapes of
docs/reconciliation-sufficiency-audit.md and prints, as JSON, exactly what
an auditor holding only the evidence records could reconstruct. The report
pins the expected outputs at commit b88b8e5; rerunning against a later
commit and diffing is the regression surface for the audit's conclusions.

Invocation:  python tools/audit_reconciliation_probe.py
Requires:    the package importable (pip install -e .) or run from the
             repository root with src on the path, as below.
"""

from __future__ import annotations

import inspect
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata import Bounds, EvidenceLog, Mandate, claim, enforce, settle, void  # noqa: E402


def fresh():
    log = EvidenceLog()
    b = Bounds(
        max_amount=50000,
        currency="GBP",
        allowed_payees=["shop"],
        expires_in_days=30,
    )
    return Mandate(principal="user:alice", agent="agent:bot", bounds=b), log


def probe() -> dict:
    results: dict = {}

    # Shape 1: approved, claimed, settled; the agent reports failure.
    m, log = fresh()
    enforce(m, "shop", 5000, currency="GBP", evidence_log=log, tx_id="tx-s1")
    claim(m, "tx-s1", "shop", 5000, currency="GBP", evidence_log=log)
    settle(m, "tx-s1", evidence_log=log)
    recs = [r for r in log.records if r.tx_id == "tx-s1"]
    results["s1_events"] = [[r.event, r.allowed] for r in recs]
    results["s1_terminal_settle_present"] = any(r.event == "SETTLE" for r in recs)

    # Shape 2a: denied at the gate; the agent reports success.
    m, log = fresh()
    d2 = enforce(m, "shop", 99999, currency="GBP", evidence_log=log, tx_id="tx-s2")
    recs = [r for r in log.records if r.tx_id == "tx-s2"]
    results["s2a_decision_allowed"] = d2.allowed
    results["s2a_events"] = [[r.event, r.allowed, r.check] for r in recs]

    # Shape 2b: what attestation do the lifecycle transitions require?
    results["s2b_settle_params"] = list(inspect.signature(settle).parameters)
    results["s2b_settle_requires_rail_reference"] = (
        "reference" in inspect.getsource(settle)
    )
    results["s2b_void_requires_cancellation"] = (
        "cancellation" in inspect.getsource(void)
    )

    # Shape 3: claimed, neither settled nor voided; the agent reports terminal.
    m, log = fresh()
    enforce(m, "shop", 5000, currency="GBP", evidence_log=log, tx_id="tx-s3")
    claim(m, "tx-s3", "shop", 5000, currency="GBP", evidence_log=log)
    events = [r.event for r in log.records if r.tx_id == "tx-s3"]
    results["s3_events"] = events
    results["s3_no_terminal_record"] = "SETTLE" not in events and "VOID" not in events

    # Shape 4: what does the DECISION record capture versus what the caller
    # received? Delivery itself is probed by field inspection: any record
    # field evidencing transmission, receipt or acknowledgement.
    m, log = fresh()
    d4 = enforce(m, "shop", 5000, currency="GBP", evidence_log=log, tx_id="tx-s4")
    rec = [r for r in log.records if r.tx_id == "tx-s4" and r.event == "DECISION"][0]
    rf = sorted(f for f in rec.__dataclass_fields__ if not f.startswith("_"))
    df = sorted(f for f in d4.__dataclass_fields__ if not f.startswith("_"))
    results["s4_record_fields"] = rf
    results["s4_decision_fields"] = df
    results["s4_decision_not_in_record"] = sorted(set(df) - set(rf))
    results["s4_delivery_evidence"] = [
        f for f in rf if any(k in f for k in ("deliver", "channel", "returned", "ack"))
    ]

    # Shape 5: three transactions under one mandate plus one idempotent
    # replay; per-record attribution and replay semantics.
    m, log = fresh()
    for i in range(3):
        enforce(m, "shop", 1000 * (i + 1), currency="GBP", evidence_log=log, tx_id=f"tx-m{i}")
    enforce(m, "shop", 1000, currency="GBP", evidence_log=log, tx_id="tx-m0")
    results["s5_records"] = sorted(
        [r.tx_id, r.amount, r.event] for r in log.records
    )
    tx_events = Counter((r.tx_id, r.event) for r in log.records)
    results["s5_record_counts"] = {f"{k[0]}/{k[1]}": v for k, v in sorted(tx_events.items())}

    return results


if __name__ == "__main__":
    print(json.dumps(probe(), indent=1, default=str))
