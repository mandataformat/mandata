/**
 * Conformance-vector construction interfaces (EXPERIMENTAL, test tooling).
 * Deterministic factor injection exists ONLY for shared conformance
 * vectors. This module is never re-exported through the experimental
 * package index; it is imported by the vector generator and test suites
 * only. Mirrors the Python mandata.experimental._conformance module.
 */

import { CommitmentOpening, createWithFactor } from "./commitments";

/** Create a commitment with a caller-supplied deterministic factor.
 * Restricted to vector generation and conformance testing. */
export function createCommitmentForVectors(
  profile: string,
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
  factor: Buffer,
): CommitmentOpening {
  return createWithFactor(profile, purpose, slot, contextBytes, contentBytes, factor);
}
