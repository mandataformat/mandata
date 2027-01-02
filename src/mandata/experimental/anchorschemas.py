"""Artifact schemas for the P6 evidence-anchoring layer (EXPERIMENTAL).

Three canonical artifact types, per the approved contract:

trust-anchor-context is the authenticated commitment context itself. The
medium's proof authenticates these exact bytes, covering all five required
fields: trust domain, stable sequence identity, chain format version,
covered position and chain head. Nothing in that list may ever be
established from unauthenticated metadata, which is why the context is one
canonical artifact: the bytes the medium signs ARE the context, whole.

trust-anchor is the anchor artifact: the authenticated context bytes exactly
as submitted, the medium identity, the medium's opaque proof bytes and any
witness or consistency-verification material the medium offers. Witness
material is opaque at this layer because its structure is medium-defined;
the witness policy evaluation lives in the assurance module.

trust-observation is the content-bound observation: position alone proves
nothing, so observations bind domain, sequence identity, format version,
position, chain head, trusted observation time and the provenance of the
observation (which entity observed, under what authentication claim).
An observation missing any binding is not security-relevant and must not
be consumed as one.
"""

from .artifacts import ArtifactSchema

ANCHOR_CONTEXT_SCHEMA = ArtifactSchema(
    "trust-anchor-context",
    1,
    (
        ("trust_domain", "string"),
        ("sequence_identity", "bytes"),
        ("chain_format_version", "int"),
        ("position", "int"),
        ("chain_head", "bytes"),
    ),
)

ANCHOR_SCHEMA = ArtifactSchema(
    "trust-anchor",
    1,
    (
        ("anchor_context", "bytes"),
        ("medium_identity", "string"),
        ("medium_proof", "bytes"),
        ("witness_material", "bytes?"),
    ),
)

OBSERVATION_SCHEMA = ArtifactSchema(
    "trust-observation",
    1,
    (
        ("trust_domain", "string"),
        ("sequence_identity", "bytes"),
        ("chain_format_version", "int"),
        ("position", "int"),
        ("chain_head", "bytes"),
        ("observed_at_ms", "int"),
        ("observer", "string"),
        ("authentication", "string"),
    ),
)

ANCHOR_SCHEMAS = {
    (schema.artifact_type, schema.version): schema
    for schema in (ANCHOR_CONTEXT_SCHEMA, ANCHOR_SCHEMA, OBSERVATION_SCHEMA)
}
