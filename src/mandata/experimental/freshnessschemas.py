"""Artifact schemas for P8 freshness and replay protection (EXPERIMENTAL).

One freshness event type with the record kind inside committed content,
following the registry and lifecycle precedent: cross-record confusion is
impossible because the record kind is part of the canonical bytes any
authentication covers, and application validates it against the closed
vocabulary. Fields covering only some records encode as explicit absence
elsewhere, per the P1 discipline.

The registry model is two-phase, matching the shape real consumption-class
artifacts actually have: intake registration records the identity-content
binding without effect, and consumption is the single-use act the effect
commits against. Separating the phases is what makes the conflict matrix's
before-consumption row reachable at all: an authenticated conflict detected
at intake blocks before any effect, while one detected after consumption
preserves the completed effect and blocks further authority.

Challenges carry their window in the artifact itself: the canonical
window convention of the approved contract (opening inclusive, closing
exclusive) is artifact content, so verification recomputes the same
arithmetic at every boundary in both languages.
"""

from .artifacts import ArtifactSchema

# The closed record vocabulary. Decode and application both refuse
# anything outside it; new records join only through spec revision.
RECORDS = (
    "artifact-registered",
    "consumption-registered",
    "conflict-recorded",
    "challenge-minted",
    "challenge-consumed",
    "mark-advanced",
    "evidence-admitted",
    "consumption-maintained",
    "mark-maintained",
)

# Records denoting standalone registry maintenance: conservation state
# without authority. They exist so recovery and reconciliation can bring
# the registry level with effects already conserved elsewhere, and they
# are structurally incapable of representing authority-bearing acts:
# the fold validates that authority-bearing consumptions pair with their
# owning-layer effect in history, and maintenance records never pair.
MAINTENANCE_RECORDS = ("consumption-maintained", "mark-maintained")

CHALLENGE_ARTIFACT_SCHEMA = ArtifactSchema(
    "challenge-artifact",
    1,
    (
        # The identity is the hexadecimal encoding of the nonce itself:
        # 256 bits of verifier-side randomness makes collision negligible
        # and the identity self-certifying, exactly the content discipline
        # the contract canonizes where the owning design can make it so.
        ("challenge_identity", "string"),
        ("verifier_identity", "string"),
        ("purpose", "string"),
        ("opening_ms", "int"),
        ("closing_ms", "int"),
        ("nonce", "bytes"),
    ),
)

FRESHNESS_EVENT_SCHEMA = ArtifactSchema(
    "freshness-event",
    1,
    (
        ("trust_domain", "string"),
        ("record", "string"),
        ("event_id", "string"),
        # Generic registry fields: intake registration and consumption.
        # content_binding is the SHA-256 digest of the exact artifact bytes
        # presented, because the registry enforces the identity-content
        # binding whether or not the artifact type is content-addressed.
        ("artifact_identity", "string?"),
        ("content_binding", "bytes?"),
        ("context_binding", "string?"),
        # Conflict evidence: the digest of the conflicting authenticated
        # content, so the record proves exactly what deviated.
        ("conflicting_content_binding", "bytes?"),
        # Challenge lifecycle fields.
        ("challenge_identity", "string?"),
        ("verifier_identity", "string?"),
        ("purpose", "string?"),
        ("opening_ms", "int?"),
        ("closing_ms", "int?"),
        # Monotonic mark fields.
        ("mark_scope", "string?"),
        ("ordering_signal", "int?"),
        ("detail", "string?"),
        # The exact presented artifact bytes for externally-driven acts:
        # retention makes every recorded fact independently recoverable,
        # because extraction is a pure function of content and any holder
        # of history can re-extract and compare against the recorded
        # interpretation. Null for internal acts (challenge lifecycle),
        # whose content already lives in the minted artifact itself.
        ("artifact_bytes", "bytes?"),
        # The authoritative head the acting component observed, exactly as
        # the registry and lifecycle layers bind it.
        ("expected_position", "int"),
    ),
)
