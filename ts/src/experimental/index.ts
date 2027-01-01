/**
 * EXPERIMENTAL — the stage-1 shared trust and cryptographic foundation.
 * Nothing here is production behavior; importing the production package
 * never loads this namespace, mirroring the mandata.pq precedent. See the
 * Python experimental package docstring for the governing rule.
 */
export * from "./artifacts";
export {
  CommitmentError,
  CommitmentOpening,
  createCommitment,
  encodeContext,
  recomputeCommitment,
  verifyDispatchCommitment,
  CONTEXT_REQUIREMENTS,
  DISPATCH_CONTEXT_SCHEMA,
  FACTOR_BYTES,
  PREIMAGE_SCHEMA,
} from "./commitments";
export type { VerifyDecision } from "./commitments";
// NOTE: createWithFactor and the conformance module are deliberately absent
// here: deterministic factor construction is test tooling, never public API.
