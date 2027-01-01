/**
 * Artifact schemas for the P4/P5 trust layer (EXPERIMENTAL). Mirrors the
 * Python module; see it for the conformance-fixture distinction.
 */

import { makeSchema } from "./artifacts";

export const REGISTRATION_SCHEMA = makeSchema("identity-registration", 1, [
  ["identity", "string"],
  ["trust_domain", "string"],
  ["external_reference", "string?"],
  ["identity_class", "string"],
  ["role", "string"],
  ["signature_profile", "string"],
  ["ed25519_public_key", "bytes"],
  ["mldsa87_public_key", "bytes?"],
  ["custody_claim", "string"],
  ["key_version", "int"],
  ["valid_from_ms", "int"],
  ["valid_until_ms", "int"],
  ["predecessor", "string"],
  ["predecessor_relationship", "string"],
]);

export const EVENT_SCHEMA = makeSchema("registration-event", 1, [
  ["trust_domain", "string"],
  ["event_type", "string"],
  ["event_id", "string"],
  ["registration", "bytes"],
  ["retires_predecessor", "bool"],
  ["genesis_config_hash", "bytes?"],
  ["expected_position", "int"],
]);

export const ACT_SCHEMA = makeSchema("effectiveness-act", 1, [
  ["trust_domain", "string"],
  ["act", "string"],
  ["act_id", "string"],
  ["identity", "string"],
  ["key_version", "int?"],
  ["expected_position", "int"],
]);

export const ACTS = ["key-revocation", "identity-suspension", "identity-revocation", "reinstatement"];

export const ROLES = [
  "agent-presentation",
  "independent-approval",
  "settlement-attestation",
  "origination",
  "registrar",
  "revoker",
];

export const CLASS_ROLE_MATRIX: Record<string, readonly string[]> = {
  "agent-class": ["agent-presentation"],
  "principal-class": ["independent-approval", "settlement-attestation", "origination", "registrar", "revoker"],
};

export const EVENT_TYPES = ["first-registration", "rotation", "replacement", "succession-registration"];

export const PROFILES = ["ed25519-v1", "ed25519+mldsa87-hybrid-v1"];

import type { ArtifactSchema } from "./artifacts";

export function registryArtifactRegistry(): Map<string, ArtifactSchema> {
  return new Map<string, ArtifactSchema>([
    ["identity-registration\x001", REGISTRATION_SCHEMA],
    ["registration-event\x001", EVENT_SCHEMA],
    ["effectiveness-act\x001", ACT_SCHEMA],
  ]);
}
