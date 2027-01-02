"""Generate the P6 trust-chain golden vectors (EXPERIMENTAL).

Deterministic fixed inputs: no randomness, no wall-clock. The vector file
records canonical link preimages, link hashes, sequence identities and chain
heads so BOTH implementations prove byte-identical construction against one
shared reference. Regeneration must be byte-identical; CI diffs catch drift.
"""

import json
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.experimental.trustchain import (
    chain_head,
    compute_link_hash,
    encode_link_preimage,
    sequence_identity_for,
)

DOMAIN = "chain-vector-domain"
BASE_MS = 1700000000000


def event(index):
    return {
        "position": index,
        "event_bytes": b"vector-event-" + bytes([index]) + b"-" + DOMAIN.encode(),
        "proofs": {
            "authorization": b"vector-sig-auth-" + bytes([index]),
            "control": b"vector-sig-control-" + bytes([index]),
        },
        "applied_at_ms": BASE_MS + index * 1000,
    }


class Ev:
    def __init__(self, d):
        self.position = d["position"]
        self.event_bytes = d["event_bytes"]
        self.proofs = d["proofs"]
        self.applied_at_ms = d["applied_at_ms"]


def main():
    events = [Ev(event(i)) for i in (1, 2, 3, 4)]
    seq_id = sequence_identity_for(DOMAIN, events[0].event_bytes)

    links = []
    predecessor = bytes(32)
    for ev in events:
        preimage = encode_link_preimage(
            DOMAIN, seq_id, ev.position, ev.event_bytes, ev.proofs, ev.applied_at_ms, predecessor
        )
        digest = compute_link_hash(
            DOMAIN, seq_id, ev.position, ev.event_bytes, ev.proofs, ev.applied_at_ms, predecessor
        )
        links.append(
            {
                "position": ev.position,
                "preimage_hex": preimage.hex(),
                "link_hash_hex": digest.hex(),
            }
        )
        predecessor = digest

    doc = {
        "format": "experimental-trustchain-vectors-v1",
        "genesis_predecessor_hex": bytes(32).hex(),
        "trust_domain": DOMAIN,
        "sequence_identity_hex": seq_id.hex(),
        "events": [
            {
                "position": ev.position,
                "event_bytes_hex": ev.event_bytes.hex(),
                "proofs": {role: proof.hex() for role, proof in sorted(ev.proofs.items())},
                "applied_at_ms": ev.applied_at_ms,
            }
            for ev in events
        ],
        "links": links,
        "chain_head_hex": chain_head(events, DOMAIN).hex(),
        "prefix_heads_hex": [chain_head(events[:n], DOMAIN).hex() for n in range(1, 5)],
    }
    out = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-trustchain.json"
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print("wrote", out, "sha256", sha256(out.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
