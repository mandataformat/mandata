/**
 * Conformance-vector construction interfaces for P8 (EXPERIMENTAL,
 * internal). Deterministic nonce injection exists ONLY for shared
 * conformance vectors. This module is underscore-private, is never
 * re-exported through the experimental package interface, and its name
 * is deliberately greppable, exactly the separation discipline P3
 * established for deterministic factors.
 */

import { FreshnessError, FreshnessOutcome, FreshnessService, CHALLENGE_NONCE_BYTES } from "./freshness";

export function mintChallengeForVectors(
  service: FreshnessService,
  params: {
    eventId: string;
    verifierIdentity: string;
    purpose: string;
    validForMs: number;
    nonce: Buffer;
  },
): { outcome: FreshnessOutcome; artifactBytes: Buffer | null } {
  const fixedRandomness = (size: number): Buffer => {
    if (params.nonce.length !== size || size !== CHALLENGE_NONCE_BYTES) {
      throw new FreshnessError("the conformance nonce must match the canonical nonce size");
    }
    return Buffer.from(params.nonce);
  };
  return service.mintChallengeImpl({
    eventId: params.eventId,
    verifierIdentity: params.verifierIdentity,
    purpose: params.purpose,
    validForMs: params.validForMs,
    randomness: fixedRandomness,
  });
}
