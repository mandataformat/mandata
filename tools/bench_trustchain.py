"""P6 trust chain performance benchmark (not a correctness gate).

The final P6 design review requires measuring extension-verification cost
across large anchoring backlogs before reconsidering the sequential-chain
architecture. This benchmark measures and reports; it asserts nothing, so
shared-CPU noise never blocks a build. Run:

    .venv/bin/python tools/bench_trustchain.py

Linear scaling is the design expectation. A quadratic blowup here is the
evidence that would justify an independently versioned tree-based profile.
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.experimental.trustchain import chain_head, verify_extension

DOMAIN = "bench-domain"


class Event:
    def __init__(self, position):
        self.position = position
        self.event_id = f"ev-{position}"
        self.event_bytes = b"bench-event-" + position.to_bytes(4, "big")
        self.kind = "registration-event"
        self.proofs = {"control": b"bench-proof-" + position.to_bytes(4, "big")}
        self.applied_at_ms = 1700000000000 + position


def bench(count: int) -> None:
    events = tuple(Event(p) for p in range(1, count + 1))
    start = time.perf_counter()
    head = chain_head(events, DOMAIN)
    full_ms = (time.perf_counter() - start) * 1000
    half = count // 2
    prefix_head = chain_head(events[:half], DOMAIN)
    start = time.perf_counter()
    ok = verify_extension(events, DOMAIN, half, prefix_head)
    ext_ms = (time.perf_counter() - start) * 1000
    assert ok and head
    print(f"{count:>6} events: full chain {full_ms:8.1f}ms, extension over half {ext_ms:8.1f}ms, ratio {ext_ms / max(full_ms, 0.001):.2f}")


def main() -> None:
    for count in (500, 1000, 2000, 4000):
        bench(count)
    print("scaling is linear if doubling the input roughly doubles the cost")


if __name__ == "__main__":
    main()
