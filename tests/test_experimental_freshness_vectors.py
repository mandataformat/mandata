"""P8 freshness golden-vector verification (EXPERIMENTAL).

Every committed event byte sequence and every state digest in the shared
vector file must regenerate byte-identically by re-driving the real
Python service against the recorded inputs. TypeScript runs the
identical verification: construction or reconstruction divergence is two
machines sharing a specification's vocabulary, which the parity contract
forbids.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import generate_freshness_vectors as gen

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-freshness.json").read_text()
)


def test_format_and_inputs_pinned():
    assert VECTORS["format"] == "experimental-freshness-vectors-v2"
    assert VECTORS["trust_domain"] == gen.DOMAIN
    assert [bytes.fromhex(n) for n in VECTORS["nonces_hex"]] == gen.NONCES
    assert len(VECTORS["steps"]) == len(VECTORS["records"]) == 18


def test_every_event_and_digest_regenerates_byte_identically():
    records = gen.execute_scenario(gen.build_scenario())
    assert len(records) == len(VECTORS["records"])
    for expected, actual in zip(VECTORS["records"], records, strict=True):
        assert actual["event_id"] == expected["event_id"]
        assert len(actual["events"]) == len(expected["events"])
        for expected_event, actual_event in zip(expected["events"], actual["events"], strict=True):
            assert actual_event["position"] == expected_event["position"]
            assert actual_event["kind"] == expected_event["kind"]
            assert actual_event["event_bytes_hex"] == expected_event["event_bytes_hex"], (
                f"canonical event bytes diverge at {expected['event_id']}"
            )
            assert actual_event["applied_at_ms"] == expected_event["applied_at_ms"]
        assert actual["state_digest"] == expected["state_digest"], (
            f"state history diverges at {expected['event_id']}"
        )


def test_vectors_regenerate_byte_identical_file():
    """The generator is deterministic end to end: regenerating reproduces
    the committed file byte-for-byte, so drift is impossible to hide."""
    steps = gen.build_scenario()
    records = gen.execute_scenario(steps)
    document = {
        "format": "experimental-freshness-vectors-v2",
        "trust_domain": gen.DOMAIN,
        "authority_seed_hex": gen.AUTHORITY_SEED.hex(),
        "nonces_hex": [n.hex() for n in gen.NONCES],
        "steps": steps,
        "records": records,
    }
    serialized = json.dumps(document, indent=1) + "\n"
    assert serialized == (Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-freshness.json").read_text()
