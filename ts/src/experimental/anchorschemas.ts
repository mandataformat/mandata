/**
 * Artifact schemas for the P6 evidence-anchoring layer (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 */

import type { ArtifactSchema } from "./artifacts";

export const ANCHOR_CONTEXT_SCHEMA: ArtifactSchema = {
  artifactType: "trust-anchor-context",
  version: 1,
  fields: [
    ["trust_domain", "string"],
    ["sequence_identity", "bytes"],
    ["chain_format_version", "int"],
    ["position", "int"],
    ["chain_head", "bytes"],
  ],
};

export const ANCHOR_SCHEMA: ArtifactSchema = {
  artifactType: "trust-anchor",
  version: 1,
  fields: [
    ["anchor_context", "bytes"],
    ["medium_identity", "string"],
    ["medium_proof", "bytes"],
    ["witness_material", "bytes?"],
  ],
};

export const OBSERVATION_SCHEMA: ArtifactSchema = {
  artifactType: "trust-observation",
  version: 1,
  fields: [
    ["trust_domain", "string"],
    ["sequence_identity", "bytes"],
    ["chain_format_version", "int"],
    ["position", "int"],
    ["chain_head", "bytes"],
    ["observed_at_ms", "int"],
    ["observer", "string"],
    ["authentication", "string"],
  ],
};

export function anchorArtifactRegistry(): Map<string, ArtifactSchema> {
  return new Map<string, ArtifactSchema>([
    ["trust-anchor-context\x001", ANCHOR_CONTEXT_SCHEMA],
    ["trust-anchor\x001", ANCHOR_SCHEMA],
    ["trust-observation\x001", OBSERVATION_SCHEMA],
  ]);
}
