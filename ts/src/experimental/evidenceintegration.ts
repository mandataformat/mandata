/**
 * P6 production evidence integration (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * TRUST-ANCHOR records bind validated anchor artifact digests into the
 * production chain. Strictly additive: the tagged digest field appends
 * only when present, so records without it serialize byte-identically to
 * the frozen v0.6.0 baseline. Historical records are never reinterpreted
 * or re-canonicalized.
 */

import { createHash } from "node:crypto";

import { EvidenceLog } from "../evidence";
import type { EvidenceRecord } from "../models";

export class IntegrationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IntegrationError";
  }
}

export function anchorArtifactDigest(artifactBytes: Buffer): string {
  if (!Buffer.isBuffer(artifactBytes) || artifactBytes.length === 0) {
    throw new IntegrationError("the anchor artifact must be non-empty bytes");
  }
  return createHash("sha256").update(artifactBytes).digest("hex");
}

export function recordTrustAnchor(evidenceLog: EvidenceLog, artifactBytes: Buffer, timestamp: number): EvidenceRecord {
  if (!(evidenceLog instanceof EvidenceLog)) {
    throw new IntegrationError("integration appends to the production evidence log");
  }
  const digest = anchorArtifactDigest(artifactBytes);
  return evidenceLog.append({
    mandateId: "",
    agent: "",
    payee: "",
    amount: null,
    allowed: false,
    check: "trust-anchor",
    timestamp,
    event: "TRUST-ANCHOR",
    anchorDigest: digest,
  });
}
