"""Generate the P6 anchor artifact conformance vectors (deterministic).

Cross-language byte-identity of anchor artifacts is an acceptance property:
the TypeScript suite regenerates every context, proof and artifact byte-
identically against this Python-generated reference. Fixed inputs: event
content, proofs, application times, the medium's signing key and its clock.
"""

import json
import sys
from pathlib import Path

from nacl.signing import SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.experimental.anchors import create_anchor, encode_anchor_context
from mandata.experimental.medium import InMemoryMedium
from mandata.experimental.trustchain import chain_head, sequence_identity_for

DOMAIN = "vector-anchor-domain"
MEDIUM_KEY_SEED = bytes([51] * 32)
MEDIUM_TIME = 1700000000000

OUT = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-anchors.json"


class VectorEvent:
    def __init__(self, position):
        self.position = position
        self.event_id = f"ev-{position}"
        self.event_bytes = b"vector-anchor-event-" + bytes([position])
        self.kind = "registration-event"
        self.proofs = {"control": b"vector-proof-" + bytes([position]), "registrar_authorization": b"vector-reg-" + bytes([position])}
        self.applied_at_ms = MEDIUM_TIME + position


def generate() -> dict:
    events = tuple(VectorEvent(p) for p in (1, 2, 3))
    medium = InMemoryMedium("vector-medium", SigningKey(MEDIUM_KEY_SEED), lambda: MEDIUM_TIME)
    seq = sequence_identity_for(DOMAIN, events[0].event_bytes)
    positions = []
    for position in (1, 2, 3):
        head = chain_head(events[:position], DOMAIN)
        context = encode_anchor_context(DOMAIN, seq, position, head)
        artifact = create_anchor(events, DOMAIN, position, medium)
        positions.append(
            {
                "position": position,
                "chain_head_hex": head.hex(),
                "context_hex": context.hex(),
                "artifact_hex": artifact.hex(),
                "artifact_sha256": __import__("hashlib").sha256(artifact).hexdigest(),
            }
        )
    return {
        "format": "experimental-anchor-vectors-v1",
        "trust_domain": DOMAIN,
        "sequence_identity_hex": seq.hex(),
        "medium_identity": "vector-medium",
        "medium_key_seed_hex": MEDIUM_KEY_SEED.hex(),
        "medium_time_ms": MEDIUM_TIME,
        "events": [
            {
                "position": e.position,
                "event_bytes_hex": e.event_bytes.hex(),
                "proofs": {role: proof.hex() for role, proof in e.proofs.items()},
                "applied_at_ms": e.applied_at_ms,
            }
            for e in events
        ],
        "positions": positions,
    }


def main() -> None:
    vectors = generate()
    OUT.write_text(json.dumps(vectors, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
