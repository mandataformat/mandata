/**
 * P6 independently trusted checkpoints (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Verifier-side independent retention: validated commitments accumulate,
 * advancement is monotonic and extension-verified, acceptance is never
 * destructive, and absent reference material is reported as absence, never
 * as consistency. Trusted configuration identifies the expected sequence
 * identity per domain; re-bootstrapped sequences require explicit
 * authorization and never silently continue their predecessors.
 */

import {
  CONSISTENT,
  DIVERGENT,
  REGRESSIVE,
  compareCommitments,
  validateCommitment,
  type Commitment,
} from "./crosscheck";
import type { ChainEventLike } from "./trustchain";

export const UNEXPECTED_SEQUENCE = "unexpected_sequence";

export class CheckpointError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CheckpointError";
  }
}

export interface RecordOutcome {
  outcome: string;
  detail: string;
  accepted: boolean;
}

export interface RetainedCheckpoint {
  commitment: Commitment;
  provenance: string;
  recordedAtMs: number;
}

interface SequenceState {
  maxPosition: number;
  // The separation is load-bearing: only ACCEPTED checkpoints may establish
  // the authoritative comparison point. Discrepancy evidence is preserved
  // forever but never verifies anything.
  accepted: RetainedCheckpoint[];
  discrepancies: RetainedCheckpoint[];
}

function copyCommitment(c: Commitment): Commitment {
  // Deep ownership at the retention boundary: buffers entering trusted
  // state are copied, because TypeScript buffers are mutable and shared
  // storage would let callers rewrite retained evidence after the fact.
  return {
    trust_domain: c.trust_domain,
    sequence_identity: Buffer.from(c.sequence_identity),
    chain_format_version: c.chain_format_version,
    position: c.position,
    chain_head: Buffer.from(c.chain_head),
  };
}

export class CheckpointStore {
  private readonly expected: Map<string, Buffer> = new Map();
  private readonly authorized: Map<string, Buffer> = new Map();
  private readonly bySequence: Map<string, SequenceState> = new Map();

  constructor(expectedSequences: Readonly<Record<string, Buffer>>) {
    for (const [domain, identity] of Object.entries(expectedSequences ?? {})) {
      if (typeof domain !== "string" || domain.length === 0) {
        throw new CheckpointError("expected-sequence domains must be non-empty strings");
      }
      if (!Buffer.isBuffer(identity) || identity.length !== 32) {
        throw new CheckpointError("expected-sequence identities must be 32-byte digests");
      }
      this.expected.set(domain, Buffer.from(identity));
    }
  }

  authorizeSequence(trustDomain: string, sequenceIdentity: Buffer): void {
    if (typeof trustDomain !== "string" || trustDomain.length === 0) {
      throw new CheckpointError("domains must be non-empty strings");
    }
    if (!Buffer.isBuffer(sequenceIdentity) || sequenceIdentity.length !== 32) {
      throw new CheckpointError("sequence identities must be 32-byte digests");
    }
    this.authorized.set(trustDomain, Buffer.from(sequenceIdentity));
  }

  private expectedIdentity(trustDomain: string): Buffer | undefined {
    return this.authorized.get(trustDomain) ?? this.expected.get(trustDomain);
  }

  record(
    commitment: Commitment,
    provenance: string,
    recordedAtMs: number,
    events?: readonly ChainEventLike[] | null,
  ): RecordOutcome {
    validateCommitment(commitment);
    if (typeof provenance !== "string" || provenance.length === 0) {
      throw new CheckpointError("checkpoints require provenance: unauthenticated evidence has no evaluable weight");
    }
    if (!Number.isInteger(recordedAtMs) || recordedAtMs < 0) {
      throw new CheckpointError("recording time must be a non-negative integer millisecond value");
    }
    const key = commitment.sequence_identity.toString("hex");
    const expected = this.expectedIdentity(commitment.trust_domain);
    if (expected === undefined || !expected.equals(commitment.sequence_identity)) {
      return {
        outcome: UNEXPECTED_SEQUENCE,
        detail:
          "the sequence identity is not the trusted configuration's expected identity " +
          "for this domain: accepting a re-bootstrapped sequence is an explicit " +
          "deployment authorization decision, never silent continuity",
        accepted: false,
      };
    }
    let state = this.bySequence.get(key);
    if (state === undefined) {
      state = { maxPosition: 0, accepted: [], discrepancies: [] };
      this.bySequence.set(key, state);
    }
    const entry: RetainedCheckpoint = { commitment: copyCommitment(commitment), provenance, recordedAtMs };
    if (state.maxPosition === 0) {
      state.accepted.push(entry);
      state.maxPosition = commitment.position;
      return { outcome: CONSISTENT, detail: "first checkpoint for the sequence", accepted: true };
    }
    // Compare against the maximum-position ACCEPTED commitment only: a
    // divergent or regressive presentation is evidence of inconsistency, and
    // treating it as a reference would let unverified material define what
    // consistency means for everything after it.
    const current = state.accepted.reduce((a, b) => (a.commitment.position >= b.commitment.position ? a : b));
    const comparison = compareCommitments(current.commitment, commitment, events);
    if (comparison.outcome === CONSISTENT) {
      state.accepted.push(entry);
      if (commitment.position > state.maxPosition) {
        state.maxPosition = commitment.position;
      }
      return { outcome: CONSISTENT, detail: comparison.detail, accepted: true };
    }
    if (comparison.outcome === DIVERGENT || comparison.outcome === REGRESSIVE) {
      state.discrepancies.push(entry);
      return { outcome: comparison.outcome, detail: comparison.detail, accepted: false };
    }
    return { outcome: comparison.outcome, detail: comparison.detail, accepted: false };
  }

  maxPosition(sequenceIdentity: Buffer): number {
    if (!Buffer.isBuffer(sequenceIdentity) || sequenceIdentity.length !== 32) {
      throw new CheckpointError("sequence identities must be 32-byte digests");
    }
    return this.bySequence.get(sequenceIdentity.toString("hex"))?.maxPosition ?? 0;
  }

  retained(sequenceIdentity: Buffer): readonly RetainedCheckpoint[] {
    if (!Buffer.isBuffer(sequenceIdentity) || sequenceIdentity.length !== 32) {
      throw new CheckpointError("sequence identities must be 32-byte digests");
    }
    const state = this.bySequence.get(sequenceIdentity.toString("hex"));
    if (state === undefined) return [];
    // Accepted checkpoints only: discrepancy evidence never enters the
    // verification surface. Copies out as well as in.
    return state.accepted.map((r) => ({
      commitment: copyCommitment(r.commitment),
      provenance: r.provenance,
      recordedAtMs: r.recordedAtMs,
    }));
  }

  /** Retained divergent and regressive presentations: dispute evidence,
   * never verification input. */
  discrepancies(sequenceIdentity: Buffer): readonly RetainedCheckpoint[] {
    if (!Buffer.isBuffer(sequenceIdentity) || sequenceIdentity.length !== 32) {
      throw new CheckpointError("sequence identities must be 32-byte digests");
    }
    const state = this.bySequence.get(sequenceIdentity.toString("hex"));
    if (state === undefined) return [];
    return state.discrepancies.map((r) => ({
      commitment: copyCommitment(r.commitment),
      provenance: r.provenance,
      recordedAtMs: r.recordedAtMs,
    }));
  }
}
