"""Regression-baseline battery runner (Python).

Executes a fixed, fully deterministic scripted battery against whichever
`mandata` is importable and writes every observable outcome as JSON. The
TypeScript runner (tools/baseline_run.js) mirrors this script statement for
statement; the two outputs must be byte-identical, and both must match the
frozen baseline in baseline/v0.6.0/ captured from the published artifacts.

Determinism rules: every timestamp is passed explicitly, every identifier is
fixed, the signing key is fixed-seed, no randomness, no wall clock, no
network. Evidence hashes chain over every field, so the chain head is a
fingerprints-everything digest of the entire battery.

Usage: python tools/baseline_run.py > output.json
"""

import json
import sys

from nacl.signing import SigningKey

from mandata import (
    Bounds,
    EvidenceLog,
    InMemoryRegistry,
    InMemoryStore,
    Mandate,
    claim,
    delegate,
    dispute,
    enforce,
    from_minor,
    refund,
    resolve_dispute,
    revalidate,
    settle,
    to_minor,
    void,
)
from mandata.credentials import issue_credential, verify_credential
from mandata.revalidation import sign_revalidation

SEED = bytes(range(32))
KEY = SigningKey(SEED)
PRINCIPAL_HEX = KEY.verify_key.encode().hex()

out = {"implementation": "python", "sections": {}}


def record_decision(section, label, d):
    out["sections"][section].append({
        "op": label,
        "allowed": d.allowed,
        "check": d.check,
        "status": d.status,
        "replayed": d.replayed,
        "clamped": getattr(d, "clamped", None),
    })


def record_lifecycle(section, label, fn, *args, **kwargs):
    try:
        rec = fn(*args, **kwargs)
        entry = {"op": label, "result": "ok"}
        if rec is not None:
            entry["status"] = rec.status
        out["sections"][section].append(entry)
    except Exception as e:  # noqa: BLE001 - the exception type is the recorded behavior
        out["sections"][section].append({"op": label, "result": type(e).__name__})


# ---------------------------------------------------------------- money ----
sec = out["sections"]["money"] = []
MONEY_INPUTS = [
    "0", "0.00", "1", "1.00", "49.99", "100.00", "0.01", "999999999.99",
    "1e2", "1E2", "1e-2", "0.1e3", "+5", "-5", "007", "1_000", " 100", "100 ",
    "١٢٣", "１２３", "1.5e1", "12345678901234567890", "0.0001", "5.",
    ".5", "1.0000000000000000001", "1e1000", "1e-1000", "9" * 2000,
]
for raw in MONEY_INPUTS:
    try:
        sec.append({"input": raw, "result": "ok", "minor": to_minor(raw, "USD")})
    except Exception as e:  # noqa: BLE001 - the exception type is the recorded behavior
        sec.append({"input": raw, "result": type(e).__name__})
for bad_type, rep in [(1.5, "float-frac"), (100.0, "float-int"), (True, "bool"), (None, "null"), ([1], "list"), ({"a": 1}, "dict")]:
    try:
        sec.append({"input": rep, "result": "ok", "minor": to_minor(bad_type, "USD")})
    except Exception as e:  # noqa: BLE001 - the exception type is the recorded behavior
        sec.append({"input": rep, "result": type(e).__name__})
sec.append({"input": "int-large", "result": "ok", "minor": to_minor(10**12, "USD")})
sec.append({"input": "roundtrip", "result": from_minor(4999, "USD")})
sec.append({"input": "JPY-zero-decimals", "result": "ok", "minor": to_minor("1000", "JPY")})
try:
    sec.append({"input": "JPY-fractional", "result": "ok", "minor": to_minor("1000.5", "JPY")})
except Exception as e:  # noqa: BLE001 - the exception type is the recorded behavior
    sec.append({"input": "JPY-fractional", "result": type(e).__name__})

# ------------------------------------------------------------ enforcement ----
out["sections"]["enforcement"] = []
log = EvidenceLog()
store = InMemoryStore()
mandate = Mandate(
    principal="user:baseline", agent="agent:baseline",
    bounds=Bounds(
        max_amount=50000, currency="GBP", allowed_payees=["shop", "mum", "utilities"],
        expires_in_days=30, velocity_limit=3, total_budget=120000, budget_window_days=30,
    ),
    mandate_id="bl-mandate-1", issued_at=1000.0,
)

steps = [
    ("enforce-allow", {"payee": "shop", "amount": 4999, "currency": "GBP", "tx_id": "bl-t01", "at": 2000.0}),
    ("enforce-cap-deny", {"payee": "shop", "amount": 60000, "currency": "GBP", "tx_id": "bl-t02", "at": 2001.0}),
    ("enforce-payee-deny", {"payee": "evil", "amount": 100, "currency": "GBP", "tx_id": "bl-t03", "at": 2002.0}),
    ("enforce-second-allow", {"payee": "mum", "amount": 1000, "currency": "GBP", "tx_id": "bl-t04", "at": 2003.0}),
    ("enforce-replay", {"payee": "shop", "amount": 4999, "currency": "GBP", "tx_id": "bl-t01", "at": 2004.0}),
    ("enforce-conflict", {"payee": "shop", "amount": 5000, "currency": "GBP", "tx_id": "bl-t01", "at": 2005.0}),
    ("enforce-velocity-3", {"payee": "shop", "amount": 100, "currency": "GBP", "tx_id": "bl-t05", "at": 2006.0}),
    ("enforce-velocity-4", {"payee": "shop", "amount": 100, "currency": "GBP", "tx_id": "bl-t06", "at": 2007.0}),
]
for label, kw in steps:
    d = enforce(mandate, evidence_log=log, store=store, **kw)
    record_decision("enforcement", label, d)

# lifecycle on bl-t01 (AUTHORIZED 4999)
record_lifecycle("enforcement", "claim-t01", claim, mandate, "bl-t01", "shop", 4999, currency="GBP", evidence_log=log, store=store, at=2100.0)
record_lifecycle("enforcement", "settle-t01", settle, mandate, "bl-t01", evidence_log=log, store=store, at=2101.0)
record_lifecycle("enforcement", "settle-t01-again", settle, mandate, "bl-t01", evidence_log=log, store=store, at=2102.0)
# lifecycle on bl-t04 (AUTHORIZED 1000): void path
record_lifecycle("enforcement", "void-t04", void, mandate, "bl-t04", evidence_log=log, store=store, at=2103.0)
# illegal: settle a voided tx
record_lifecycle("enforcement", "settle-voided", settle, mandate, "bl-t04", evidence_log=log, store=store, at=2104.0)
# illegal: claim unknown tx
record_lifecycle("enforcement", "claim-unknown", claim, mandate, "bl-t99", "shop", 100, currency="GBP", evidence_log=log, store=store, at=2105.0)

# budget exhaustion: total_budget 120000, spent 4999 so far settled... push large
d = enforce(mandate, payee="utilities", amount=45000, currency="GBP", tx_id="bl-t07", at=2200.0, evidence_log=log, store=store)
record_decision("enforcement", "enforce-big-allow", d)
record_lifecycle("enforcement", "claim-t07", claim, mandate, "bl-t07", "utilities", 45000, currency="GBP", evidence_log=log, store=store, at=2201.0)
record_lifecycle("enforcement", "settle-t07", settle, mandate, "bl-t07", evidence_log=log, store=store, at=2202.0)
d = enforce(mandate, payee="utilities", amount=40000, currency="GBP", tx_id="bl-t08", at=2203.0, evidence_log=log, store=store)
record_decision("enforcement", "enforce-budget-edge", d)

# refund + dispute path on settled t01
record_lifecycle("enforcement", "refund-t01", refund, mandate, "bl-t01", 4999, evidence_log=log, store=store, at=2300.0)
record_lifecycle("enforcement", "dispute-t07", dispute, mandate, "bl-t07", evidence_log=log, store=store, at=2301.0)
record_lifecycle("enforcement", "resolve-t07", resolve_dispute, mandate, "bl-t07", evidence_log=log, store=store, at=2302.0)

# expiry: evaluate far beyond expires_in_days=30
d = enforce(mandate, payee="shop", amount=100, currency="GBP", tx_id="bl-t09", at=1000.0 + 31 * 86400, evidence_log=log, store=store)
record_decision("enforcement", "enforce-expired", d)

# ------------------------------------------------- delegation + revocation ----
out["sections"]["delegation"] = []
log2 = EvidenceLog()
store2 = InMemoryStore()
parent = Mandate(
    principal="user:baseline", agent="agent:parent",
    bounds=Bounds(max_amount=50000, currency="GBP", allowed_payees=["shop", "mum"], expires_in_days=30),
    mandate_id="bl-parent", issued_at=1000.0,
)
child = delegate(parent, "agent:child", Bounds(max_amount=10000, currency="GBP", allowed_payees=["shop"], expires_in_days=30), at=1500.0)
child.mandate_id = "bl-child"
d = enforce(child, payee="shop", amount=9000, currency="GBP", tx_id="bl-d01", at=2500.0, evidence_log=log2, store=store2)
record_decision("delegation", "child-within", d)
d = enforce(child, payee="shop", amount=11000, currency="GBP", tx_id="bl-d02", at=2501.0, evidence_log=log2, store=store2)
record_decision("delegation", "child-exceeds-narrowed", d)
d = enforce(child, payee="mum", amount=1000, currency="GBP", tx_id="bl-d03", at=2502.0, evidence_log=log2, store=store2)
record_decision("delegation", "child-payee-not-narrowed-in", d)
parent.revoke()
d = enforce(child, payee="shop", amount=1000, currency="GBP", tx_id="bl-d04", at=2503.0, evidence_log=log2, store=store2)
record_decision("delegation", "child-after-parent-revoked", d)

# registry revocation path
reg = InMemoryRegistry()
fresh = Mandate(
    principal="user:baseline", agent="agent:r",
    bounds=Bounds(max_amount=1000, currency="GBP", expires_in_days=30),
    mandate_id="bl-rev", issued_at=1000.0,
)
d = enforce(fresh, payee="any", amount=100, currency="GBP", tx_id="bl-r01", at=2600.0, evidence_log=log2, store=store2, registry=reg)
record_decision("delegation", "registry-pre-revocation", d)
reg.revoke("bl-rev")
d = enforce(fresh, payee="any", amount=100, currency="GBP", tx_id="bl-r02", at=2601.0, evidence_log=log2, store=store2, registry=reg)
record_decision("delegation", "registry-post-revocation", d)

# -------------------------------------------------------------- credentials ----
out["sections"]["credentials"] = []
cred_mandate = Mandate(
    principal="user:baseline", agent="agent:cred",
    bounds=Bounds(max_amount=5000, currency="GBP", expires_in_days=30),
    mandate_id="bl-cred-mandate", issued_at=1000.0,
)
cred = issue_credential(cred_mandate, KEY)
out["sections"]["credentials"].append({
    "op": "issue", "signature": cred.signature, "public_key": cred.public_key,
    "bounds_hash": cred.bounds_hash, "expires_at_ms": cred.expires_at_ms,
})
ok, detail = verify_credential(cred, cred_mandate, PRINCIPAL_HEX, 1500.0)
out["sections"]["credentials"].append({"op": "verify-honest", "valid": ok, "detail": detail})
ok, detail = verify_credential(cred, cred_mandate, PRINCIPAL_HEX, 1500.0 + 31 * 86400)
out["sections"]["credentials"].append({"op": "verify-expired", "valid": ok, "detail": detail})
wrong = SigningKey(bytes(reversed(range(32))))
ok, detail = verify_credential(cred, cred_mandate, wrong.verify_key.encode().hex(), 1500.0)
out["sections"]["credentials"].append({"op": "verify-wrong-key", "valid": ok, "detail": detail})
other_mandate = Mandate(
    principal="user:baseline", agent="agent:cred",
    bounds=Bounds(max_amount=9999, currency="GBP", expires_in_days=30),
    mandate_id="bl-cred-other", issued_at=1000.0,
)
ok, detail = verify_credential(cred, other_mandate, PRINCIPAL_HEX, 1500.0)
out["sections"]["credentials"].append({"op": "verify-wrong-mandate", "valid": ok, "detail": detail})

# credential-bound enforcement
log3 = EvidenceLog()
store3 = InMemoryStore()
d = enforce(cred_mandate, payee="x", amount=100, currency="GBP", tx_id="bl-c01", at=3000.0,
            evidence_log=log3, store=store3, credential=cred, principal_key=PRINCIPAL_HEX)
record_decision("credentials", "enforce-credentialed", d)

# -------------------------------------------------------------- revalidation ----
out["sections"]["revalidation"] = []
reval_mandate = Mandate(
    principal="user:baseline", agent="agent:reval",
    bounds=Bounds(max_amount=1000, currency="GBP", expires_in_days=90, revalidate_after_days=7),
    mandate_id="bl-reval", issued_at=1000.0,
)
log4 = EvidenceLog()
store4 = InMemoryStore()
d = enforce(reval_mandate, payee="x", amount=100, currency="GBP", tx_id="bl-v01", at=1000.0 + 6 * 86400, evidence_log=log4, store=store4)
record_decision("revalidation", "within-window", d)
d = enforce(reval_mandate, payee="x", amount=100, currency="GBP", tx_id="bl-v02", at=1000.0 + 8 * 86400, evidence_log=log4, store=store4)
record_decision("revalidation", "past-window", d)
instr = sign_revalidation(
    mandate_id="bl-reval", principal="user:baseline",
    revalidated_at=1000.0 + 8 * 86400 + 100, instruction_expires_at=1000.0 + 9 * 86400,
    seed=SEED,
)
record_lifecycle("revalidation", "revalidate", revalidate, reval_mandate, instr, expected_public_key=PRINCIPAL_HEX, evidence_log=log4, at=1000.0 + 8 * 86400 + 100)
d = enforce(reval_mandate, payee="x", amount=100, currency="GBP", tx_id="bl-v03", at=1000.0 + 8 * 86400 + 200, evidence_log=log4, store=store4)
record_decision("revalidation", "after-revalidation", d)

# ------------------------------------------------------------------- scope ----
out["sections"]["scope"] = []
scoped = Mandate(
    principal="user:baseline", agent="agent:scope",
    bounds=Bounds(
        max_amount=1000, currency="GBP", expires_in_days=30,
        merchant_categories=["5411"], geo_scope=["GB"], action_kinds=["purchase"],
    ),
    mandate_id="bl-scope", issued_at=1000.0,
)
log5 = EvidenceLog()
store5 = InMemoryStore()
scope_cases = [
    ("scope-honest", {"merchant_category": "5411", "merchant_geo": "GB", "action_kind": "purchase"}),
    ("scope-wrong-mcc", {"merchant_category": "5999", "merchant_geo": "GB", "action_kind": "purchase"}),
    ("scope-wrong-geo", {"merchant_category": "5411", "merchant_geo": "US", "action_kind": "purchase"}),
    ("scope-wrong-action", {"merchant_category": "5411", "merchant_geo": "GB", "action_kind": "transfer"}),
    ("scope-missing-context", {}),
]
for i, (label, extra) in enumerate(scope_cases):
    d = enforce(scoped, payee="x", amount=100, currency="GBP", tx_id=f"bl-s{i:02d}", at=4000.0 + i,
                evidence_log=log5, store=store5, **extra)
    record_decision("scope", label, d)

# ------------------------------------------------------------ chain heads ----
out["chain_heads"] = {
    "enforcement": log.records[-1].hash if log.records else None,
    "delegation": log2.records[-1].hash if log2.records else None,
    "credential_enforcement": log3.records[-1].hash if log3.records else None,
    "revalidation": log4.records[-1].hash if log4.records else None,
    "scope": log5.records[-1].hash if log5.records else None,
}
out["record_counts"] = {
    "enforcement": len(log.records), "delegation": len(log2.records),
    "credential_enforcement": len(log3.records), "revalidation": len(log4.records),
    "scope": len(log5.records),
}
# full evidence chain for the enforcement log: the strongest fingerprint
out["enforcement_chain"] = [
    {"tx_id": r.tx_id, "event": r.event, "check": r.check, "status": r.status, "hash": r.hash}
    for r in log.records
]

json.dump(out, sys.stdout, indent=1, sort_keys=True)
sys.stdout.write("\n")
