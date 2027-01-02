/**
 * Artifact schemas for the P7 lifecycle state machine (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the design narrative.
 * Byte-identical canonical encoding across languages is the conformance
 * property, so the schema definitions are identical field for field.
 */

import { makeSchema } from "./artifacts";

export const TRANSITIONS = [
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
] as const;

export const LINEAGE_STATES = ["active", "halted", "cancelled", "executed", "expired"] as const;

export const VOID_CAUSES = ["cancellation", "expiry", "supersession", "policy"] as const;

export const OBSERVATION_OUTCOMES = ["execution", "non-execution", "partial-execution", "discrepancy"] as const;

export const LIFECYCLE_EVENT_SCHEMA = makeSchema("lifecycle-event", 1, [
  ["trust_domain", "string"],
  ["transition", "string"],
  ["event_id", "string"],
  ["principal_identity", "string?"],
  ["origination_authority", "string?"],
  ["instruction_identifier", "string?"],
  ["original_content_commitment", "bytes?"],
  ["recurrence_authorization", "bool?"],
  ["entitlement_identity", "string?"],
  ["lineage", "string?"],
  ["version", "bytes?"],
  ["predecessor_version", "bytes?"],
  ["version_number", "int?"],
  ["version_content_commitment", "bytes?"],
  ["occurrence_identity", "string?"],
  ["recurring", "bool?"],
  ["transaction", "string?"],
  ["approval_identity", "string?"],
  ["approval_binding_version", "bytes?"],
  ["approval_valid_until_ms", "int?"],
  ["approval_occurrence_binding", "string?"],
  ["authorization_identity", "string?"],
  ["claimant", "string?"],
  ["cause", "string?"],
  ["detail", "string?"],
  ["observation_outcome", "string?"],
  ["observation_evidence_commitment", "bytes?"],
  ["reconciliation_evidence_commitment", "bytes?"],
  ["consuming_authorization", "string?"],
  ["origination_mode", "string?"],
  ["expected_position", "int"],
  ["boundary_time_ms", "int"],
]);

export const APPROVAL_ARTIFACT_SCHEMA = makeSchema("approval-artifact", 1, [
  ["approval_identity", "string"],
  ["trust_domain", "string"],
  ["version_binding", "bytes"],
  ["approving_authority", "string"],
  ["valid_until_ms", "int"],
  // The occurrence binding recurring instructions require: per section
  // 4.1, per-execution approvals bind the occurrence identity, and an
  // occurrence identifier presented alone is never sufficient authority.
  // Null for one-shot lineages; required for recurring versions.
  ["occurrence_binding", "string?"],
]);

export const ORIGINATION_MODES = ["authenticated", "legacy"] as const;

export const VERSION_COMMITMENT_PURPOSE = "instruction-version-binding";
export const VERSION_COMMITMENT_SLOT = "complete-content";
export const VERSION_COMMITMENT_PROFILE = "sha256-commitment-v1";
