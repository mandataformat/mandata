"""P7 lifecycle golden-vector verification (EXPERIMENTAL).

Every committed event byte sequence, every proof and every state digest in
the shared vector file must regenerate byte-identically by re-driving the
real Python service against the recorded inputs. TypeScript runs the
identical verification: construction or reconstruction divergence is two
machines sharing a specification's vocabulary, which the parity contract
forbids.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import generate_lifecycle_vectors as gen

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-lifecycle.json").read_text()
)


def test_format_and_inputs_pinned():
    assert VECTORS["format"] == "experimental-lifecycle-vectors-v1"
    assert VECTORS["trust_domain"] == gen.DOMAIN
    assert VECTORS["customer_seed_hex"] == gen.CUSTOMER_SEED.hex()
    assert VECTORS["recon_seed_hex"] == gen.RECON_SEED.hex()
    assert [bytes.fromhex(f) for f in VECTORS["factors_hex"]] == gen.FACTORS
    assert len(VECTORS["steps"]) == len(VECTORS["records"]) == 29


def test_every_event_and_digest_regenerates_byte_identically():
    records = gen.execute_scenario(gen.build_scenario())
    assert len(records) == len(VECTORS["records"])
    for expected, actual in zip(VECTORS["records"], records, strict=True):
        assert actual["event_id"] == expected["event_id"]
        assert actual["position"] == expected["position"]
        assert actual["event_bytes_hex"] == expected["event_bytes_hex"], (
            f"canonical event bytes diverge at {expected['event_id']}"
        )
        assert actual["proofs"] == expected["proofs"], f"proof bytes diverge at {expected['event_id']}"
        assert actual["applied_at_ms"] == expected["applied_at_ms"]
        assert actual["state_digest"] == expected["state_digest"], (
            f"state history diverges at {expected['event_id']}"
        )


def test_vectors_regenerate_byte_identical_file():
    """The generator is deterministic end to end: regenerating reproduces
    the committed file byte-for-byte, so drift is impossible to hide."""
    steps = gen.build_scenario()
    records = gen.execute_scenario(steps)
    document = {
        "format": "experimental-lifecycle-vectors-v1",
        "trust_domain": gen.DOMAIN,
        "customer_seed_hex": gen.CUSTOMER_SEED.hex(),
        "recon_seed_hex": gen.RECON_SEED.hex(),
        "factors_hex": [f.hex() for f in gen.FACTORS],
        "steps": steps,
        "records": records,
    }
    serialized = json.dumps(document, indent=1) + "\n"
    assert serialized == (Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-lifecycle.json").read_text()
