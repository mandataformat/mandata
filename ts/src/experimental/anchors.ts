/**
 * P6 anchor and observation artifacts: creation and validation (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * The authenticated context binding: the canonical trust-anchor-context
 * bytes are the ONLY source of the five context fields. The schemas make
 * the rule structural: context bytes are opaque inside the anchor artifact,
 * so the only way to know the context is to decode the authenticated bytes.
 */

import { ANCHOR_CONTEXT_SCHEMA, ANCHOR_SCHEMA, OBSERVATION_SCHEMA, anchorArtifactRegistry } from "./anchorschemas";
import { ArtifactError, decodeArtifact, encodeArtifact } from "./artifacts";
import type { AnchorMedium } from "./medium";
import { CHAIN_FORMAT_VERSION, chainHead, sequenceIdentityFor, type ChainEventLike } from "./trustchain";

export class AnchorError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AnchorError";
  }
}

export interface AnchorContextValues {
  trust_domain: string;
  sequence_identity: Buffer;
  chain_format_version: number;
  position: number;
  chain_head: Buffer;
}

export function encodeAnchorContext(
  trustDomain: string,
  sequenceIdentity: Buffer,
  position: number,
  chainHeadBytes: Buffer,
): Buffer {
  if (typeof trustDomain !== "string" || trustDomain.length === 0) {
    throw new AnchorError("trust domain must be a non-empty string");
  }
  if (!Buffer.isBuffer(sequenceIdentity) || sequenceIdentity.length !== 32) {
    throw new AnchorError("sequence identity must be a 32-byte digest");
  }
  if (!Number.isInteger(position) || position < 1) {
    throw new AnchorError("anchor positions are positive integers");
  }
  if (!Buffer.isBuffer(chainHeadBytes) || chainHeadBytes.length !== 32) {
    throw new AnchorError("chain head must be a 32-byte digest");
  }
  return encodeArtifact(ANCHOR_CONTEXT_SCHEMA, {
    trust_domain: trustDomain,
    sequence_identity: sequenceIdentity,
    chain_format_version: CHAIN_FORMAT_VERSION,
    position,
    chain_head: chainHeadBytes,
  });
}

export function decodeAnchorContext(data: Buffer): AnchorContextValues {
  let schema: unknown;
  let values: Record<string, unknown>;
  try {
    [schema, values] = decodeArtifact(data, anchorArtifactRegistry()) as [unknown, Record<string, unknown>];
  } catch (e) {
    if (e instanceof ArtifactError) {
      throw new AnchorError(`malformed anchor context: ${e.message}`);
    }
    throw e;
  }
  if (schema !== ANCHOR_CONTEXT_SCHEMA) {
    throw new AnchorError("artifact is not an anchor context");
  }
  const v = values as unknown as AnchorContextValues;
  if (v.chain_format_version !== CHAIN_FORMAT_VERSION) {
    throw new AnchorError("unsupported chain format version: cross-version verification never happens silently");
  }
  return v;
}

export function buildAnchorArtifact(
  anchorContext: Buffer,
  mediumIdentity: string,
  mediumProof: Buffer,
  witnessMaterial: Buffer | null = null,
): Buffer {
  decodeAnchorContext(anchorContext);
  if (typeof mediumIdentity !== "string" || mediumIdentity.length === 0) {
    throw new AnchorError("anchor artifacts require the medium identity");
  }
  if (!Buffer.isBuffer(mediumProof) || mediumProof.length === 0) {
    throw new AnchorError("medium proof must be non-empty bytes");
  }
  if (witnessMaterial !== null && !Buffer.isBuffer(witnessMaterial)) {
    throw new AnchorError("witness material must be bytes or absent");
  }
  return encodeArtifact(ANCHOR_SCHEMA, {
    anchor_context: anchorContext,
    medium_identity: mediumIdentity,
    medium_proof: mediumProof,
    witness_material: witnessMaterial,
  });
}

export interface DecodedAnchor {
  context: AnchorContextValues;
  contextBytes: Buffer;
  mediumIdentity: string;
  mediumProof: Buffer;
  witnessMaterial: Buffer | null;
}

export function decodeAnchor(data: Buffer): DecodedAnchor {
  let schema: unknown;
  let values: Record<string, unknown>;
  try {
    [schema, values] = decodeArtifact(data, anchorArtifactRegistry()) as [unknown, Record<string, unknown>];
  } catch (e) {
    if (e instanceof ArtifactError) {
      throw new AnchorError(`malformed anchor artifact: ${e.message}`);
    }
    throw e;
  }
  if (schema !== ANCHOR_SCHEMA) {
    throw new AnchorError("artifact is not a trust anchor");
  }
  const contextBytes = values.anchor_context as Buffer;
  const context = decodeAnchorContext(contextBytes);
  return {
    context,
    contextBytes,
    mediumIdentity: values.medium_identity as string,
    mediumProof: values.medium_proof as Buffer,
    witnessMaterial: (values.witness_material as Buffer | null) ?? null,
  };
}

export function createAnchor(
  events: readonly ChainEventLike[],
  trustDomain: string,
  position: number,
  medium: AnchorMedium,
  witnessMaterial: Buffer | null = null,
): Buffer {
  if (!Number.isInteger(position) || position < 1 || position > events.length) {
    throw new AnchorError("anchor position must cover committed history");
  }
  const head = chainHead(events.slice(0, position), trustDomain);
  const seqId = sequenceIdentityFor(trustDomain, events[0].eventBytes);
  const context = encodeAnchorContext(trustDomain, seqId, position, head);
  const proof = medium.submit(context); // throws MediumUnavailable when down
  return buildAnchorArtifact(context, medium.identity, proof, witnessMaterial);
}

export function encodeObservation(
  trustDomain: string,
  sequenceIdentity: Buffer,
  position: number,
  chainHeadBytes: Buffer,
  observedAtMs: number,
  observer: string,
  authentication: string,
): Buffer {
  if (typeof observer !== "string" || observer.length === 0) {
    throw new AnchorError("observations require an observer identity: anonymous evidence has no evaluable weight");
  }
  if (typeof authentication !== "string" || authentication.length === 0) {
    throw new AnchorError("observations require an authentication claim");
  }
  if (!Number.isInteger(observedAtMs) || observedAtMs < 0) {
    throw new AnchorError("observation time must be a non-negative integer millisecond value");
  }
  if (typeof trustDomain !== "string" || trustDomain.length === 0) {
    throw new AnchorError("trust domain must be a non-empty string");
  }
  if (!Buffer.isBuffer(sequenceIdentity) || sequenceIdentity.length !== 32) {
    throw new AnchorError("sequence identity must be a 32-byte digest");
  }
  if (!Number.isInteger(position) || position < 1) {
    throw new AnchorError("observed positions are positive integers");
  }
  if (!Buffer.isBuffer(chainHeadBytes) || chainHeadBytes.length !== 32) {
    throw new AnchorError("chain head must be a 32-byte digest");
  }
  return encodeArtifact(OBSERVATION_SCHEMA, {
    trust_domain: trustDomain,
    sequence_identity: sequenceIdentity,
    chain_format_version: CHAIN_FORMAT_VERSION,
    position,
    chain_head: chainHeadBytes,
    observed_at_ms: observedAtMs,
    observer,
    authentication,
  });
}

export function decodeObservation(data: Buffer): Record<string, unknown> {
  let schema: unknown;
  let values: Record<string, unknown>;
  try {
    [schema, values] = decodeArtifact(data, anchorArtifactRegistry()) as [unknown, Record<string, unknown>];
  } catch (e) {
    if (e instanceof ArtifactError) {
      throw new AnchorError(`malformed observation: ${e.message}`);
    }
    throw e;
  }
  if (schema !== OBSERVATION_SCHEMA) {
    throw new AnchorError("artifact is not an observation");
  }
  if (values.chain_format_version !== CHAIN_FORMAT_VERSION) {
    throw new AnchorError("unsupported chain format version");
  }
  return values;
}

export interface AnchorValidation {
  valid: boolean;
  reason: string;
  anchor: DecodedAnchor | null;
  proofTimestampMs?: number | null;
}

export function validateAnchor(data: Buffer, medium: AnchorMedium): AnchorValidation {
  let anchor: DecodedAnchor;
  try {
    anchor = decodeAnchor(data);
  } catch (e) {
    if (e instanceof AnchorError) {
      return { valid: false, reason: `malformed: ${e.message}`, anchor: null };
    }
    throw e;
  }
  if (anchor.mediumIdentity !== medium.identity) {
    return { valid: false, reason: "medium_identity_mismatch", anchor };
  }
  if (!medium.validateProof(anchor.contextBytes, anchor.mediumProof)) {
    return { valid: false, reason: "medium_proof_invalid", anchor };
  }
  // The authenticated timestamp extracted from the validated proof, when
  // the medium carries one: the only recording time anchoring operations
  // ever trust.
  let proofTimestampMs: number | null = null;
  const extractor = (medium as { proofTimestampMs?: (c: Buffer, p: Buffer) => number | null }).proofTimestampMs;
  if (typeof extractor === "function") {
    proofTimestampMs = extractor.call(medium, anchor.contextBytes, anchor.mediumProof);
  }
  return { valid: true, reason: "valid", anchor, proofTimestampMs };
}
