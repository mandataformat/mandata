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
        # The retained content the extraction composition authorizes for
        # externally-driven acts: the composition is the confidentiality-aware
        # boundary, retaining the exact bytes of non-confidential artifacts so
        # recorded facts stay independently recoverable, and retaining nothing
        # beyond the digest for confidential artifacts whose content lives in
        # P3 custody. The service never retains more than extraction
        # authorizes, so history replication cannot become a disclosure
        # channel for confidential instruction content.
        ("artifact_bytes", "bytes?"),
        # The SHA-256 digest of the owning-layer effect event's exact bytes:
        # the durable content-bound group identity of an authority-bearing
        # act. Positional arrangement shows how events lie in history; this
        # binding proves they belong together, because the effect bytes are
        # fixed before the freshness event is encoded and no interleaving or
        # tampering can satisfy both the position and the digest.
        ("paired_effect_binding", "bytes?"),
        # The authoritative head the acting component observed, exactly as
        # the registry and lifecycle layers bind it.
        ("expected_position", "int"),
    ),
)
