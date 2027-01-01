"""CI driver for the cross-language money differential (issue #103).

Runs the fixed-seed corpus first (deterministic, reproducible across runs),
then a time-budgeted random component: seeds drawn from the run date and a
counter, so CI explores fresh input space over time while any failure remains
reproducible from the printed seed. Any divergence in any round fails the job.

Requires the TypeScript gate already built (ts/dist). Usage:
    python tools/differential_money_ci.py [--budget-seconds 120]
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_round(seed: int, random_count: int, tmp: Path) -> bool:
    cases = tmp / f"cases-{seed}.jsonl"
    py_out = tmp / f"py-{seed}.jsonl"
    ts_out = tmp / f"ts-{seed}.jsonl"
    gen = subprocess.run(
        [sys.executable, str(ROOT / "tools/differential_money_gen.py"),
         "--seed", str(seed), "--random-count", str(random_count), "--out", str(cases)],
        capture_output=True, text=True, check=False)
    if gen.returncode != 0:
        print(gen.stderr)
        return False
    for cmd in (
        [sys.executable, str(ROOT / "tools/differential_money_run.py"), str(cases), str(py_out)],
        ["node", str(ROOT / "tools/differential_money_run.js"), str(cases), str(ts_out)],
    ):
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, check=False)
        if result.returncode != 0:
            print(result.stderr or result.stdout)
            return False
    cmp_result = subprocess.run(
        [sys.executable, str(ROOT / "tools/differential_money_compare.py"),
         str(cases), str(py_out), str(ts_out)],
        capture_output=True, text=True, check=False)
    print(f"seed {seed}: {cmp_result.stdout.strip().splitlines()[0] if cmp_result.stdout else 'comparator error'}")
    if cmp_result.returncode != 0:
        print(f"divergence at seed {seed}; reproduce with:")
        print(f"  python tools/differential_money_gen.py --seed {seed} --random-count {random_count} --out cases.jsonl")
        print(cmp_result.stdout[:4000])
        return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget-seconds", type=int, default=120)
    args = ap.parse_args()
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        if not run_round(42, 2000, tmp):
            print("FAIL: fixed-seed corpus divergent")
            return 1
        # Random component: seeds derive from the date so a failure is
        # reproducible for that day, while the explored space grows over time.
        base = int(date.today().strftime("%Y%m%d"))
        rounds = 0
        while time.monotonic() - start < args.budget_seconds and rounds < 200:
            rounds += 1
            if not run_round(base + rounds, 1500, tmp):
                print("FAIL: random-component corpus divergent")
                return 1
        elapsed = time.monotonic() - start
        print(f"clean: fixed corpus plus {rounds} random rounds in {elapsed:.0f}s, zero divergence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
