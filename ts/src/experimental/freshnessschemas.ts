/**
 * Artifact schemas for P8 freshness and replay protection (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 */

import { makeSchema } from "./artifacts";

export const RECORDS = [
  "artifact-registered",
  "consumption-registered",
  "conflict-recorded",
  "challenge-minted",
  "challenge-consumed",
  "mark-advanced",
  "evidence-admitted",
  "consumption-maintained",
  "mark-maintained",
] as const;

export const MAINTENANCE_RECORDS = ["consumption-maintained", "mark-maintained"] as const;

export const CHALLENGE_ARTIFACT_SCHEMA = makeSchema("challenge-artifact", 1, [
  ["challenge_identity", "string"],
  ["verifier_identity", "string"],
  ["purpose", "string"],
  ["opening_ms", "int"],
  ["closing_ms", "int"],
  ["nonce", "bytes"],
]);

export const FRESHNESS_EVENT_SCHEMA = makeSchema("freshness-event", 1, [
  ["trust_domain", "string"],
  ["record", "string"],
  ["event_id", "string"],
  ["artifact_identity", "string?"],
  ["content_binding", "bytes?"],
  ["context_binding", "string?"],
  ["conflicting_content_binding", "bytes?"],
  ["challenge_identity", "string?"],
  ["verifier_identity", "string?"],
  ["purpose", "string?"],
  ["opening_ms", "int?"],
  ["closing_ms", "int?"],
  ["mark_scope", "string?"],
  ["ordering_signal", "int?"],
  ["detail", "string?"],
  ["artifact_bytes", "bytes?"],
  ["paired_effect_binding", "bytes?"],
  ["expected_position", "int"],
]);
