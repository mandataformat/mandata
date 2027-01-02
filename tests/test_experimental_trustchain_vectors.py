"""P6 chain golden-vector verification (EXPERIMENTAL).

Every link preimage, link hash, sequence identity and chain head in the
shared vector file must regenerate byte-identically. TypeScript runs the
identical verification: construction divergence is two chains sharing a
specification's vocabulary, which the parity contract forbids.
"""

import json
from pathlib import Path

from mandata.experimental.trustchain import (
    chain_head,
    compute_link_hash,
    encode_link_preimage,
    sequence_identity_for,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-trustchain.json").read_text()
)


class Ev:
    def __init__(self, d):
        self.position = d["position"]
        self.event_bytes = bytes.fromhex(d["event_bytes_hex"])
        self.proofs = {role: bytes.fromhex(proof) for role, proof in d["proofs"].items()}
        self.applied_at_ms = d["applied_at_ms"]


EVENTS = [Ev(d) for d in VECTORS["events"]]
DOMAIN = VECTORS["trust_domain"]


def test_genesis_predecessor_pinned_exactly():
    """Acceptance clarification: the exact 32-byte zero representation is
    pinned in the shared vectors, so neither language may drift."""
    assert VECTORS["genesis_predecessor_hex"] == "00" * 32


def test_format_and_identity():
    assert VECTORS["format"] == "experimental-trustchain-vectors-v1"
    assert sequence_identity_for(DOMAIN, EVENTS[0].event_bytes).hex() == VECTORS["sequence_identity_hex"]


def test_every_link_preimage_and_hash_regenerates_byte_identically():
    predecessor = bytes(32)
    for ev, link in zip(EVENTS, VECTORS["links"], strict=True):
        preimage = encode_link_preimage(
            DOMAIN,
            bytes.fromhex(VECTORS["sequence_identity_hex"]),
            ev.position,
            ev.event_bytes,
            ev.proofs,
            ev.applied_at_ms,
            predecessor,
        )
        assert preimage.hex() == link["preimage_hex"], f"preimage divergence at position {ev.position}"
        digest = compute_link_hash(
            DOMAIN,
            bytes.fromhex(VECTORS["sequence_identity_hex"]),
            ev.position,
            ev.event_bytes,
            ev.proofs,
            ev.applied_at_ms,
            predecessor,
        )
        assert digest.hex() == link["link_hash_hex"], f"link hash divergence at position {ev.position}"
        predecessor = digest


def test_chain_head_and_prefix_heads_regenerate_byte_identically():
    assert chain_head(EVENTS, DOMAIN).hex() == VECTORS["chain_head_hex"]
    for n, expected in enumerate(VECTORS["prefix_heads_hex"], start=1):
        assert chain_head(EVENTS[:n], DOMAIN).hex() == expected, f"prefix head divergence at {n}"


def test_vectors_regenerate_byte_identical_file():
    """The generator is deterministic: regenerating reproduces the committed
    file byte-for-byte, so vector drift is impossible without CI visibility."""
    import subprocess
    import sys

    root = Path(__file__).resolve().parent.parent
    target = root / "spec" / "vectors" / "experimental-trustchain.json"
    before = target.read_bytes()
    subprocess.run([sys.executable, str(root / "tools" / "generate_chain_vectors.py")], check=True, capture_output=True)
    assert target.read_bytes() == before
