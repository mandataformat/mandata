"""Artifact schemas for the P7 lifecycle state machine (EXPERIMENTAL).

One lifecycle event type with the transition inside committed content,
following the registry layer's precedent: cross-transition confusion is
impossible because the transition kind is part of the canonical bytes any
authentication covers, and application validates it against the closed
vocabulary. Fields covering only some transitions encode as explicit
absence elsewhere, per the P1 discipline: an absent field is a visible
fact about the event, never a field that quietly dropped off.

The confidentiality boundary is structural, not documentary. Instruction
content never appears in any field of any schema in this module: content
enters the sequence exclusively as blinded commitment digests computed
under the P3 discipline, with the blinding factors held in the custody
boundary and never in any event. The digest fields are bytes, binding
without testability, exactly as the approved contract's section 4.6
requires. An implementation placing canonical instruction content, or a
bare unblinded hash of it, into any lifecycle artifact violates the
contract regardless of how convenient it makes debugging.

expected_position binds every event to the authoritative head the acting
component observed, exactly as the registry layer binds it: an event
constructed against head N cannot apply against any other head, so stale
authority requires fresh evaluation rather than silently applying against
a state it was never validated for.
"""

from .artifacts import ArtifactSchema

# The closed transition vocabulary. Decode and application both refuse
# anything outside it; new transitions join only through spec revision.
TRANSITIONS = (
    "origination-registration",
    "proposal",
    "lineage-registration",
    "version-recording",
    "halt",
    "cancel",
    "expire",
    "approval-intake",
    "authorization",
    "claim",
    "void",
    "settlement-observation",
    "execution-consequence",
    "non-execution-consequence",
    "reversal-observation",
)

LINEAGE_STATES = ("active", "halted", "cancelled", "executed", "expired")

VOID_CAUSES = ("cancellation", "expiry", "supersession", "policy")

# The outcome taxonomy of the approved contract's section 4.5, closed.
# Partial execution is distinct from both confirmed execution and
# confirmed non-execution, and conservation treats it as execution.
OBSERVATION_OUTCOMES = (
    "execution",
    "non-execution",
    "partial-execution",
    "discrepancy",
)

LIFECYCLE_EVENT_SCHEMA = ArtifactSchema(
    "lifecycle-event",
    1,
    (
        ("trust_domain", "string"),
        ("transition", "string"),
        ("event_id", "string"),
        # Origination registration: the key triple and the registered
        # value, exactly the key/value distinction of the approved
        # whole-instruction binding design.
        ("principal_identity", "string?"),
        ("origination_authority", "string?"),
        ("instruction_identifier", "string?"),
        ("original_content_commitment", "bytes?"),
        ("recurrence_authorization", "bool?"),
        ("entitlement_identity", "string?"),
        # Lineage and version references. Lineage identity is the
        # registered entitlement identity; version references are blinded
        # commitment digests, never content.
        ("lineage", "string?"),
        ("version", "bytes?"),
        ("predecessor_version", "bytes?"),
        ("version_number", "int?"),
        ("version_content_commitment", "bytes?"),
        ("occurrence_identity", "string?"),
        ("recurring", "bool?"),
        # Transaction attempt and approval references.
        ("transaction", "string?"),
        ("approval_identity", "string?"),
        ("approval_binding_version", "bytes?"),
        ("approval_valid_until_ms", "int?"),
        ("approval_occurrence_binding", "string?"),
        ("authorization_identity", "string?"),
        ("claimant", "string?"),
        # Transition detail: void causes, halt reasons, settlement
        # outcomes, correction provenance.
        ("cause", "string?"),
        ("detail", "string?"),
        ("observation_outcome", "string?"),
        ("observation_evidence_commitment", "bytes?"),
        # The binding the consequence record owes the audit trail per the
        # contract's evidence obligations: the digest of the exact
        # reconciliation evidence whose verification powered the
        # entitlement transition. The evidence itself is the attestation
        # layer's artifact and never enters this sequence; the commitment
        # binds it without embedding foreign artifact bytes.
        ("reconciliation_evidence_commitment", "bytes?"),
        ("consuming_authorization", "string?"),
        # The operational mode distinction the contract requires remain
        # visible everywhere: authenticated origination and legacy mode
        # never blend, and every interface exposing lineage state carries
        # which one applies.
        ("origination_mode", "string?"),
        # Timing and position binding.
        ("expected_position", "int"),
        ("boundary_time_ms", "int"),
    ),
)

# The approval artifact the intake transition verifies and records. P7
# does not own approval authentication, which belongs to the confirmation
# layer; it consumes artifact structure, signature validity under P2,
# version binding and consumption state. The artifact binds exactly what
# the contract requires: the approval identity, the version it approves,
# the authority that approved and the consumption non-reuse discipline.
APPROVAL_ARTIFACT_SCHEMA = ArtifactSchema(
    "approval-artifact",
    1,
    (
        ("approval_identity", "string"),
        ("trust_domain", "string"),
        ("version_binding", "bytes"),
        ("approving_authority", "string"),
        ("valid_until_ms", "int"),
        # The occurrence binding recurring instructions require: per
        # section 4.1, per-execution approvals bind the occurrence identity,
        # and an occurrence identifier presented alone is never sufficient
        # authority. Null for one-shot lineages, where occurrence identity
        # is meaningless; required for recurring versions, where the binding
        # is the independent establishment of the occurrence.
        ("occurrence_binding", "string?"),
    ),
)

ORIGINATION_MODES = ("authenticated", "legacy")

# The custody context schema for version commitment computation. The
# context binds the lineage and version position into the commitment
# preimage so a commitment transplanted across lineages or positions
# cannot recompute, per the P3 binding discipline.
VERSION_COMMITMENT_PURPOSE = "instruction-version-binding"
VERSION_COMMITMENT_SLOT = "complete-content"
VERSION_COMMITMENT_PROFILE = "sha256-commitment-v1"
