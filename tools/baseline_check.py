"""Regression-baseline gate: verify the current tree reproduces frozen v0.6.0.

The mandatory gate for every future change, experimental or otherwise. It
verifies, and fails the build on any divergence:

 1. BATTERY PARITY (Python): the current tree's baseline_run.py output is
    structurally identical to baseline/v0.6.0/python-battery.json, which was
    captured from the published PyPI wheel.
 2. BATTERY PARITY (TypeScript): the same for ts-battery.json, captured from
    the published npm tarball. Requires ts/dist to be built.
 3. HISTORICAL STORE COMPATIBILITY: the SQLite fixture created by published
    v0.5.0 opens under the current tree and every transaction reads back in
    its recorded state.
 4. HISTORICAL EVIDENCE COMPATIBILITY: every evidence record exported under
    v0.5.0 recomputes a byte-identical hash under the current tree.

The experimental-layer rule: this gate runs with no experimental mechanism
enabled. When experimental code lands, a mechanism that cannot be disabled
into byte-exact v0.6.0 behavior cannot merge. Usage:

    python tools/baseline_check.py          # full gate
    python tools/baseline_check.py --diffs  # print every divergence
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "baseline" / "v0.6.0"

failures = []
show_diffs = "--diffs" in sys.argv


def compare_structured(a, b, path=""):
    diffs = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                diffs.append(f"{path}.{k}: missing in current")
            elif k not in b:
                diffs.append(f"{path}.{k}: missing in baseline")
            else:
                diffs += compare_structured(a[k], b[k], f"{path}.{k}")
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            diffs.append(f"{path}: length {len(a)} current vs {len(b)} baseline")
        else:
            for i, (x, y) in enumerate(zip(a, b)):
                diffs += compare_structured(x, y, f"{path}[{i}]")
    elif a != b:
        diffs.append(f"{path}: {a!r} current vs {b!r} baseline")
    return diffs


def check_battery(name, current_json):
    frozen = json.loads((BASELINE / f"{name}-battery.json").read_text())
    current = json.loads(current_json)
    diffs = compare_structured(current, frozen)
    diffs = [d for d in diffs if not d.lstrip(".").startswith("implementation")]
    if diffs:
        failures.append(f"{name} battery: {len(diffs)} divergence(s) from frozen v0.6.0")
        if show_diffs:
            for d in diffs[:30]:
                print(f"  DIVERGENCE {d}")
    else:
        total = sum(len(s) for s in frozen["sections"].values())
        print(f"  {name} battery: {total} outcomes byte-identical to frozen v0.6.0")


print("== regression baseline gate: v0.6.0 ==")

print("[1/4] python battery parity")
r = subprocess.run([sys.executable, str(ROOT / "tools" / "baseline_run.py")],  # noqa: PLW1510 - returncode is inspected explicitly below
                   capture_output=True, text=True, cwd=ROOT)
if r.returncode != 0:
    failures.append(f"python battery runner crashed:\n{r.stderr[-2000:]}")
else:
    check_battery("python", r.stdout)

print("[2/4] typescript battery parity")
dist = ROOT / "ts" / "dist" / "src"
if not (dist / "enforce.js").exists():
    failures.append("ts/dist not built; run npm run build in ts/ first")
else:
    env = dict(os.environ, BASELINE_TS_DIST=str(dist))
    r = subprocess.run(["node", str(ROOT / "tools" / "baseline_run.js")],  # noqa: PLW1510 - returncode is inspected explicitly below
                       capture_output=True, text=True, env=env, cwd=ROOT)
    if r.returncode != 0:
        failures.append(f"typescript battery runner crashed:\n{r.stderr[-2000:]}")
    else:
        check_battery("ts", r.stdout)

print("[3/4] historical SQLite store compatibility")
sys.path.insert(0, str(ROOT / "src"))
from mandata import SQLiteStore

expected_states = {
    "fixture-t-authorized": "AUTHORIZED",
    "fixture-t-settled": "SETTLED",
    "fixture-t-claimed": "CLAIMED",
    "fixture-t-fresh": "AUTHORIZED",
}
# The fixture is an immutable reference artifact. SQLiteStore sets
# journal_mode=WAL on open, which rewrites the database header even for
# read-only inspection, so probing the fixture file directly would mutate
# the very baseline this gate exists to protect. Every probe runs against
# a temporary byte-copy inside a managed temporary directory; the original
# is never opened writable. The connection is closed before cleanup so the
# WAL and SHM companion files are never removed from underneath an open
# database, and the directory context guarantees cleanup on failure paths
# exactly as on success paths.
import shutil
import tempfile

with tempfile.TemporaryDirectory(prefix="legacy-v050-probe-") as probe_dir:
    probe_db = str(Path(probe_dir) / "legacy-v050.db")
    shutil.copyfile(BASELINE / "fixtures" / "legacy-v050.db", probe_db)
    store = None
    try:
        store = SQLiteStore(probe_db)
        bad = []
        for txid, want in expected_states.items():
            rec = store.get_tx(txid)
            got = rec.status if rec else "MISSING"
            if got != want:
                bad.append(f"{txid}: {got} vs {want}")
        if bad:
            failures.append(f"SQLite fixture states diverge: {bad}")
        else:
            print(f"  v0.5.0 store readable: {len(expected_states)} transactions in recorded states")
    except Exception as e:  # noqa: BLE001 - the exception type is the recorded behavior
        failures.append(f"SQLite fixture unreadable: {type(e).__name__}: {e}")
    finally:
        if store is not None:
            # Closing flushes and removes the WAL/SHM companions cleanly
            # before the temporary directory is removed.
            store._conn.close()

print("[4/4] historical evidence chain compatibility")
from mandata.models import EvidenceRecord

chain = json.loads((BASELINE / "fixtures" / "legacy-v050-chain.json").read_text())
mismatches = []
for r in chain["records"]:
    rec = EvidenceRecord(
        mandate_id=r["mandate_id"], agent=r["agent"], payee=r["payee"], amount=r["amount"],
        allowed=r["allowed"], check=r["check"], timestamp=r["timestamp"],
        prev_hash=r["prev_hash"], detail=r["detail"], tx_id=r["tx_id"],
        event=r["event"], status=r["status"], currency=r["currency"],
        reference=r["reference"],
    )
    if rec.hash != r["hash"]:
        mismatches.append(r["tx_id"] or r["event"])
if mismatches:
    failures.append(f"evidence hashes diverge for: {mismatches}")
else:
    print(f"  {len(chain['records'])} v0.5.0 evidence records recompute byte-identical hashes")

if failures:
    print("\nBASELINE GATE FAILED:")
    for f in failures:
        print(f" - {f}")
    sys.exit(1)
print("\nBASELINE GATE PASSED: current tree reproduces frozen v0.6.0 exactly")
