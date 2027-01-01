"""Artifact schemas for the P4/P5 trust layer (EXPERIMENTAL), separated so
the folding module and both primitives share one definition.

The conformance-corpus fixtures named registration-record and revocation-event
are synthetic shapes exercising P1 field kinds. They carry no semantic
authority, are structurally incapable of being registry artifacts (unsigned,
unsequenced, wrong shape), and the types defined here deliberately do not
collide with them: any byte stream decoding as the fixture types is test
material and nothing else.

expected_position is the authoritative head position the signer observed
when authorizing the artifact, inside signed content in both types. It is
the cryptographic binding of the artifact to its intended predecessor
state: an artifact authorized against head N cannot be applied against any
other head, so a stale authority-restoring artifact requires fresh
authorization rather than silently applying against a state it was never
approved for.
"""

from .artifacts import ArtifactSchema

REGISTRATION_SCHEMA = ArtifactSchema(
    "identity-registration",
    1,
    (
        ("identity", "string"),
        ("trust_domain", "string"),
        ("external_reference", "string?"),
        ("identity_class", "string"),
        ("role", "string"),
        ("signature_profile", "string"),
        ("ed25519_public_key", "bytes"),
        ("mldsa87_public_key", "bytes?"),
        ("custody_claim", "string"),
        ("key_version", "int"),
        ("valid_from_ms", "int"),
        ("valid_until_ms", "int"),
        ("predecessor", "string"),
        ("predecessor_relationship", "string"),
    ),
)

EVENT_SCHEMA = ArtifactSchema(
    "registration-event",
    1,
    (
        ("trust_domain", "string"),
        ("event_type", "string"),
        ("event_id", "string"),
        ("registration", "bytes"),
        ("retires_predecessor", "bool"),
        ("genesis_config_hash", "bytes?"),
        ("expected_position", "int"),
    ),
)

# One act artifact type with the act inside signed content: cross-act
# confusion is impossible because the act type is part of what the signer
# signed, and application validates it against the closed vocabulary.
ACT_SCHEMA = ArtifactSchema(
    "effectiveness-act",
    1,
    (
        ("trust_domain", "string"),
        ("act", "string"),
        ("act_id", "string"),
        ("identity", "string"),
        ("key_version", "int?"),
        ("expected_position", "int"),
    ),
)

ACT_SCHEMAS = (ACT_SCHEMA,)

ACTS = ("key-revocation", "identity-suspension", "identity-revocation", "reinstatement")

ROLES = (
    "agent-presentation",
    "independent-approval",
    "settlement-attestation",
    "origination",
    "registrar",
    "revoker",
)

# The closed identity-class-to-role eligibility matrix. Agent-class
# identities cannot acquire approval authority at all: no registration
# event with that combination survives the matrix.
CLASS_ROLE_MATRIX = {
    "agent-class": ("agent-presentation",),
    "principal-class": (
        "independent-approval",
        "settlement-attestation",
        "origination",
        "registrar",
        "revoker",
    ),
}

EVENT_TYPES = ("first-registration", "rotation", "replacement", "succession-registration")

PROFILES = ("ed25519-v1", "ed25519+mldsa87-hybrid-v1")


def registry_artifact_registry() -> dict:
    return {
        (REGISTRATION_SCHEMA.artifact_type, REGISTRATION_SCHEMA.version): REGISTRATION_SCHEMA,
        (EVENT_SCHEMA.artifact_type, EVENT_SCHEMA.version): EVENT_SCHEMA,
        (ACT_SCHEMA.artifact_type, ACT_SCHEMA.version): ACT_SCHEMA,
    }
