"""EXPERIMENTAL — MMF-PQ-HYBRID-1 sign/verify microbenchmarks.

Run:  python benchmarks/pq_sign_verify.py [--trials 5] [--n 200]

Measures ML-DSA-87 sign and verify latency for the hybrid credential payload,
with Ed25519 shown for comparison. These are sequential microbenchmarks on one
machine, not production performance: no concurrency, no I/O, key material
already in memory. No performance claim is made anywhere in the spec or docs;
draft section 5 defers to these measurements existing at all.
"""

from __future__ import annotations

import argparse
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nacl.signing import SigningKey

try:
    from mandata.pq import (
        CONTEXT_CREDENTIAL,
        generate_keypair,
        hybrid_payload,
        public_key_hex,
        sign,
        verify,
    )
except ImportError as e:  # pragma: no cover
    sys.exit(f"pq extra not installed: {e}")

PAYLOAD = hybrid_payload("m-root", "procurement-bot", "e36b67c5" + "0" * 56, 1702592000.0)


def bench(fn, n: int) -> float:
    """Median milliseconds per call over n iterations."""
    start = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - start) * 1000 / n


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--n", type=int, default=200)
    args = ap.parse_args()

    pq_key = generate_keypair()
    pub_hex = public_key_hex(pq_key)
    ed_key = SigningKey(bytes.fromhex("01" * 32))

    print(f"machine: {platform.platform()} / python {platform.python_version()}")
    print(f"payload: {len(PAYLOAD)} bytes (hybrid credential shape)")
    print()

    rows = []
    for label, fn in [
        ("ed25519 sign", lambda: ed_key.sign(PAYLOAD)),
        ("ed25519 verify", None),  # filled after first sign
        ("ml-dsa-87 sign (hedged)", lambda: sign(PAYLOAD, pq_key, CONTEXT_CREDENTIAL)),
        ("ml-dsa-87 verify", None),  # filled after first sign
    ]:
        rows.append([label, fn])

    ed_sig = ed_key.sign(PAYLOAD).signature
    pq_sig = bytes.fromhex(sign(PAYLOAD, pq_key, CONTEXT_CREDENTIAL))
    rows[1][1] = lambda: ed_key.verify_key.verify(PAYLOAD, ed_sig)
    rows[3][1] = lambda: verify(pub_hex, PAYLOAD, pq_sig.hex(), CONTEXT_CREDENTIAL)

    print(f"{'operation':<28} {'median ms/call':>14}  (trials: {args.trials} x {args.n} calls)")
    for label, fn in rows:
        fn()  # warm-up
        medians = [bench(fn, args.n) for _ in range(args.trials)]
        print(f"{label:<28} {statistics.median(medians):>14.3f}")

    print()
    print("note: ML-DSA-87 signatures are 4,627 bytes vs Ed25519's 64 — the size")
    print("cost is a format property (draft section 5), not measured here.")


if __name__ == "__main__":
    main()
