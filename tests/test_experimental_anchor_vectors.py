"""P6 anchor artifact golden vectors: cross-language byte-identity.

The TypeScript suite regenerates every context and artifact byte-identically
against the Python-generated reference. Byte-identity of artifacts is what
makes anchor validation language-neutral: a proof verifiable against bytes
in one implementation must be the same bytes in the other."""

import json
from pathlib import Path

from nacl.signing import SigningKey

from mandata.experimental.anchors import create_anchor, encode_anchor_context, validate_anchor
from mandata.experimental.medium import InMemoryMedium
from mandata.experimental.trustchain import chain_head, sequence_identity_for

VECTORS = json.loads((Path(__file__).parent.parent / "spec" / "vectors" / "experimental-anchors.json").read_text())


def vector_events():
    class E:
        def __init__(self, data):
            self.position = data["position"]
            self.event_id = f"ev-{data['position']}"
            self.event_bytes = bytes.fromhex(data["event_bytes_hex"])
            self.kind = "registration-event"
            self.proofs = {role: bytes.fromhex(p) for role, p in data["proofs"].items()}
            self.applied_at_ms = data["applied_at_ms"]

    return tuple(E(d) for d in VECTORS["events"])


def vector_medium():
    return InMemoryMedium(
        VECTORS["medium_identity"],
        SigningKey(bytes.fromhex(VECTORS["medium_key_seed_hex"])),
        lambda: VECTORS["medium_time_ms"],
    )


class TestAnchorVectors:
    def test_sequence_identity_matches(self):
        events = vector_events()
        assert sequence_identity_for(VECTORS["trust_domain"], events[0].event_bytes).hex() == VECTORS["sequence_identity_hex"]

    def test_every_position_byte_identical(self):
        events = vector_events()
        medium = vector_medium()
        for entry in VECTORS["positions"]:
            position = entry["position"]
            head = chain_head(events[:position], VECTORS["trust_domain"])
            assert head.hex() == entry["chain_head_hex"]
            seq = sequence_identity_for(VECTORS["trust_domain"], events[0].event_bytes)
            context = encode_anchor_context(VECTORS["trust_domain"], seq, position, head)
            assert context.hex() == entry["context_hex"]
            # regenerate the artifact fresh: submission idempotence in the
            # shared medium means the proof bytes are stable either way
            artifact = create_anchor(events, VECTORS["trust_domain"], position, medium)
            assert artifact.hex() == entry["artifact_hex"], f"position {position} artifact diverges from the golden vector"

    def test_vector_artifacts_validate(self):
        medium = vector_medium()
        for entry in VECTORS["positions"]:
            validation = validate_anchor(bytes.fromhex(entry["artifact_hex"]), medium)
            assert validation.valid, validation.reason

    def test_generator_reproduces_committed_file(self):
        import subprocess
        import sys

        root = Path(__file__).parent.parent
        before = (root / "spec" / "vectors" / "experimental-anchors.json").read_bytes()
        subprocess.run([sys.executable, str(root / "tools" / "generate_anchor_vectors.py")], check=True, capture_output=True)
        after = (root / "spec" / "vectors" / "experimental-anchors.json").read_bytes()
        assert before == after, "the committed anchor vectors diverge from deterministic regeneration"
