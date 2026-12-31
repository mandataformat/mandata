"""Regenerate spec/vectors/registry.json from the Python reference registry.

Run this whenever canon.FIELD_REGISTRY intentionally changes; both
implementations' guard tests compare their registries against the artifact,
so a one-sided classification fails CI in the other language."""

import json

from mandata.canon import CANONICAL_ORDER, FIELD_REGISTRY

doc = {
    "format": "MMF canonical field registry parity artifact v1 (MMF v0.6)",
    "notes": [
        "Generated from the Python reference registry by tools/generate_registry_artifact.py.",
        "Both implementations verify their registry keys and classes against this artifact:",
        "a field classified on one side only fails the cross-language guard.",
    ],
    "registry": {k: v.cls for k, v in FIELD_REGISTRY.items()},
    "canonical_order": list(CANONICAL_ORDER),
}
with open("spec/vectors/registry.json", "w") as fh:
    json.dump(doc, fh, indent=1)
    fh.write("\n")
print(f"wrote registry artifact: {len(doc['registry'])} fields")
