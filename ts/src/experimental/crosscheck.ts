/**
 * P6 cross-check comparison (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Five outcomes: consistent, divergent, regressive, incomparable,
 * insufficient_evidence. Failure to obtain the sequence content needed for
 * extension verification is never divergence: absence of content is an
 * availability fact, not a cryptographic one.
 */

import { ChainError, chainHead, type ChainEventLike } from "./trustchain";

export const CONSISTENT = "consistent";
export const DIVERGENT = "divergent";
export const REGRESSIVE = "regressive";
export const INCOMPARABLE = "incomparable";
export const INSUFFICIENT = "insufficient_evidence";

export const OUTCOMES = [CONSISTENT, DIVERGENT, REGRESSIVE, INCOMPARABLE, INSUFFICIENT] as const;

export class CrossCheckError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CrossCheckError";
  }
}

export interface Commitment {
  trust_domain: string;
  sequence_identity: Buffer;
  chain_format_version: number;
  position: number;
  chain_head: Buffer;
}

export function validateCommitment(c: Commitment): void {
  if (typeof c.trust_domain !== "string" || c.trust_domain.length === 0) {
    throw new CrossCheckError("commitments require a non-empty trust domain");
  }
  if (!Buffer.isBuffer(c.sequence_identity) || c.sequence_identity.length !== 32) {
    throw new CrossCheckError("commitments require a 32-byte sequence identity");
  }
  if (!Number.isInteger(c.chain_format_version) || c.chain_format_version < 1) {
    throw new CrossCheckError("commitments require a positive integer chain format version");
  }
  if (!Number.isInteger(c.position) || c.position < 1) {
    throw new CrossCheckError("commitments require a positive integer position");
  }
  if (!Buffer.isBuffer(c.chain_head) || c.chain_head.length !== 32) {
    throw new CrossCheckError("commitments require a 32-byte chain head");
  }
}

export interface Comparison {
  outcome: string;
  detail: string;
}

export function compareCommitments(
  earlier: Commitment,
  later: Commitment,
  events?: readonly ChainEventLike[] | null,
): Comparison {
  validateCommitment(earlier);
  validateCommitment(later);
  if (
    earlier.trust_domain !== later.trust_domain ||
    !earlier.sequence_identity.equals(later.sequence_identity) ||
    earlier.chain_format_version !== later.chain_format_version
  ) {
    return { outcome: INCOMPARABLE, detail: "commitments differ in domain, sequence identity or format version" };
  }
  if (later.position < earlier.position) {
    return { outcome: REGRESSIVE, detail: "the presented commitment covers a lower position than the recorded one" };
  }
  if (later.position === earlier.position) {
    if (later.chain_head.equals(earlier.chain_head)) {
      return { outcome: CONSISTENT, detail: "identical commitments" };
    }
    return { outcome: DIVERGENT, detail: "equal positions with different heads: proof of equivocation" };
  }
  if (events === undefined || events === null) {
    return { outcome: INSUFFICIENT, detail: "no sequence content supplied for extension verification" };
  }
  if (events.length < later.position) {
    return { outcome: INSUFFICIENT, detail: "the supplied sequence does not reach the later position" };
  }
  try {
    if (!chainHead(events.slice(0, later.position), earlier.trust_domain).equals(later.chain_head)) {
      return {
        outcome: INSUFFICIENT,
        detail:
          "the supplied content does not recompute to the later commitment: " +
          "no evidence about the relationship exists, and manipulation of the " +
          "comparison input is indistinguishable from honest unavailability",
      };
    }
    if (!chainHead(events.slice(0, earlier.position), earlier.trust_domain).equals(earlier.chain_head)) {
      return {
        outcome: DIVERGENT,
        detail: "the later history does not extend the earlier commitment: the two cannot describe one append-only history",
      };
    }
  } catch (e) {
    if (e instanceof ChainError) {
      return { outcome: INSUFFICIENT, detail: `the supplied content is not a valid dense sequence: ${e.message}` };
    }
    throw e;
  }
  return { outcome: CONSISTENT, detail: "extension verified" };
}
