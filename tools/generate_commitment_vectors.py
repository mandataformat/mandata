"""Generate the confidential-commitment conformance vectors (dev tool).

Emits spec/vectors/experimental-commitments.json: positive vectors pin the
exact preimage bytes and exact digests under fixed deterministic factors, so
both implementations verify byte-exact reproduction against one source.
Deterministic throughout; deterministic factors exist only here, through the
restricted conformance interface, never in production paths.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from mandata.experimental._conformance import create_commitment_for_vectors
from mandata.experimental.artifacts import encode_artifact
from mandata.experimental.commitments import (
    DISPATCH_CONTEXT_SCHEMA,
    PREIMAGE_SCHEMA,
    encode_context,
)

DISPATCH_VALUES = {
    "mandate_id": "mandate-0001",
    "transaction_id": "txn-0001",
    "identity": "agent-0001",
}

OTHER_VALUES = {
    "mandate_id": "mandate-0002",
    "transaction_id": "txn-0002",
    "identity": "agent-0002",
}

# deterministic factors: clearly artificial, never random-looking, so any
# appearance outside vector files is immediately suspicious
FACTOR_A = bytes(range(32))
FACTOR_B = bytes(range(32, 64))

CONTENT_CASES = [
    b"payee:example-merchant;account:00112233",
    b"",  # empty content is content too: distinct encodings rule applies
    bytes(range(256)),  # arbitrary binary
    "unicode content ü€\U0001d518 with embedded\x00nul".encode(),
]

positive = []
ctx = encode_context(DISPATCH_CONTEXT_SCHEMA, DISPATCH_VALUES)
for i, content in enumerate(CONTENT_CASES):
    opening = create_commitment_for_vectors(
        "sha256-commitment-v1",
        "dispatch-authorization",
        "destination",
        ctx,
        content,
        FACTOR_A if i % 2 == 0 else FACTOR_B,
    )
    preimage = encode_artifact(
        PREIMAGE_SCHEMA,
        {
            "profile": "sha256-commitment-v1",
            "purpose": "dispatch-authorization",
            "slot": "destination",
            "context": ctx,
            "content": content,
            "factor": FACTOR_A if i % 2 == 0 else FACTOR_B,
        },
    )
    positive.append(
        {
            "profile": "sha256-commitment-v1",
            "purpose": "dispatch-authorization",
            "slot": "destination",
            "context_hex": ctx.hex(),
            "content_hex": content.hex(),
            "factor_hex": (FACTOR_A if i % 2 == 0 else FACTOR_B).hex(),
            "preimage_hex": preimage.hex(),
            "commitment_hex": opening.commitment.hex(),
        }
    )

# rotation pair: identical opening material under both registered profiles
for prof in ("sha256-commitment-v1", "sha384-commitment-v1"):
    opening = create_commitment_for_vectors(
        prof, "dispatch-authorization", "destination", ctx, CONTENT_CASES[0], FACTOR_A
    )
    positive.append(
        {
            "profile": prof,
            "purpose": "dispatch-authorization",
            "slot": "destination",
            "context_hex": ctx.hex(),
            "content_hex": CONTENT_CASES[0].hex(),
            "factor_hex": FACTOR_A.hex(),
            "commitment_hex": opening.commitment.hex(),
            "rotation_pair": True,
        }
    )

# independent-blinding pair: same everything, different factors -> distinct commitments
independent = []
for fx in (FACTOR_A, FACTOR_B):
    opening = create_commitment_for_vectors(
        "sha256-commitment-v1",
        "dispatch-authorization",
        "destination",
        ctx,
        CONTENT_CASES[0],
        fx,
    )
    independent.append(opening.commitment.hex())
assert independent[0] != independent[1]

# second context for transplantation tests
ctx2 = encode_context(DISPATCH_CONTEXT_SCHEMA, OTHER_VALUES)

out = {
    "format": "experimental-commitment-vectors-v1",
    "dispatch_context_schema": {
        "artifact_type": DISPATCH_CONTEXT_SCHEMA.artifact_type,
        "version": DISPATCH_CONTEXT_SCHEMA.version,
        "fields": [list(f) for f in DISPATCH_CONTEXT_SCHEMA.fields],
    },
    "dispatch_values": DISPATCH_VALUES,
    "other_values": OTHER_VALUES,
    "positive": positive,
    "independent_blinding_commitments": independent,
    "transplantation": {
        "original_context_hex": ctx.hex(),
        "other_context_hex": ctx2.hex(),
    },
}

path = Path(__file__).parent.parent / "spec" / "vectors" / "experimental-commitments.json"
path.write_text(json.dumps(out, indent=1) + "\n")
print(f"wrote {len(positive)} positive commitment vectors")
