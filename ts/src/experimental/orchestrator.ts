/**
 * P6 anchoring operations: the state machine (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Governing invariant: recovery restores established assurance; it never
 * manufactures new assurance because the system restarted. Recovery runs
 * every artifact through the same validation, continuity and extension
 * verification path as normal anchoring; the original trusted recording
 * time is persisted and restored verbatim; retained assurance binds the
 * sequence identity and chain-head content commitment, never position
 * alone.
 *
 * Availability isolation in this runtime is structural: the evaluation
 * path contains no medium interaction at all, so there is nothing for a
 * medium failure to block. JavaScript's single-threaded synchronous
 * execution makes the Python lock separation unnecessary here, but the
 * separation of paths is the same mechanical property: evaluateForDecision
 * performs pure local computation over retained state and presented
 * content, and no code path from evaluation reaches the medium.
 *
 * Time provenance: an authentic anchor does not necessarily establish
 * authenticated freshness. The recording time's tier decides what the
 * freshness property may claim, and only medium-authenticated time
 * survives restart with provenance intact. Clock continuity spans restart
 * through the persisted high-water mark and is exactly as strong as that
 * persistence and the configured time source; deployments requiring
 * stronger guarantees must inject a trusted clock provider. The
 * implementation claims no more than that.
 */

import { AnchorError, createAnchor, validateAnchor, type AnchorContextValues } from "./anchors";
import { TrustedCadencePolicy } from "./anchorpolicy";
import { TIME_MEDIUM_AUTHENTICATED, TIME_OPERATOR_UNAUTHENTICATED, TIME_VERIFIER_TRUSTED, evaluateAssurance, type AssuranceEvaluation } from "./assurance";
import { CheckpointStore } from "./checkpoints";
import { CONSISTENT, type Commitment } from "./crosscheck";
import { MediumUnavailable, type AnchorMedium } from "./medium";
import { chainHead, sequenceIdentityFor, type ChainEventLike } from "./trustchain";

export class OrchestratorError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OrchestratorError";
  }
}

export interface AssuranceState {
  maxAnchoredPosition: number | null;
  anchorRecordedMs: number | null;
  validationOk: boolean;
  consistencyOk: boolean;
  sequenceIdentity: Buffer | null;
  chainHead: Buffer | null;
}

export class InMemoryAnchorPersistence {
  private entries: Array<[Buffer, number]> = [];
  private clockHighwater: number | null = null;
  failNextStore = false;
  corruptNextRead = false;

  /** Persist the evaluation-clock high-water mark: continuity across
   * restart reads it back. Monotonic by construction. */
  storeClockHighwater(nowMs: number): void {
    if (!Number.isInteger(nowMs) || nowMs < 0) {
      throw new OrchestratorError("the clock high-water mark must be a non-negative integer millisecond value");
    }
    this.clockHighwater = this.clockHighwater === null ? nowMs : Math.max(nowMs, this.clockHighwater);
  }

  /** The persisted high-water mark, or null when none exists. Absence
   * degrades continuity enforcement to the service lifetime, documented
   * rather than hidden. */
  loadClockHighwater(): number | null {
    return this.clockHighwater;
  }

  storeArtifact(artifact: Buffer, recordedAtMs: number): void {
    if (this.failNextStore) {
      this.failNextStore = false;
      throw new OrchestratorError("injected persistence failure");
    }
    this.entries.push([Buffer.from(artifact), recordedAtMs]);
  }

  loadArtifacts(): Array<[Buffer, number]> {
    const out = this.entries.map(([a, t]): [Buffer, number] => [Buffer.from(a), t]);
    if (this.corruptNextRead) {
      this.corruptNextRead = false;
      out.push([Buffer.from("corrupted-partial-artifact"), 0]);
    }
    return out;
  }
}

export interface AnchorCycleResult {
  outcome: string;
  position: number;
  detail: string;
}

export class AnchoringService {
  private readonly domain: string;
  private readonly medium: AnchorMedium;
  private readonly persistence: InMemoryAnchorPersistence;
  private readonly checkpoints: CheckpointStore;
  private readonly policy: TrustedCadencePolicy;
  private maxAnchored: number | null = null;
  private anchorRecorded: number | null = null;
  private validationOk = false;
  private consistencyOk = false;
  private sequenceIdentity: Buffer | null = null;
  private anchoredChainHead: Buffer | null = null;
  private lastEvaluationMs: number | null = null;
  private timeProvenance: string | null = null;
  private trustedTimeSource: (() => number) | null = null;

  constructor(
    trustDomain: string,
    medium: AnchorMedium,
    persistence: InMemoryAnchorPersistence,
    checkpoints: CheckpointStore,
    cadencePolicy: TrustedCadencePolicy,
    trustedTimeSource?: () => number,
  ) {
    if (typeof trustDomain !== "string" || trustDomain.length === 0) {
      throw new OrchestratorError("the anchoring service binds one non-empty trust domain");
    }
    if (!(cadencePolicy instanceof TrustedCadencePolicy)) {
      throw new OrchestratorError("the cadence policy must be the trusted deployment configuration object");
    }
    if (!(checkpoints instanceof CheckpointStore)) {
      throw new OrchestratorError("the checkpoint store must be the verifier-side independent retention object");
    }
    this.domain = trustDomain;
    this.medium = medium;
    this.persistence = persistence;
    this.checkpoints = checkpoints;
    this.policy = cadencePolicy;
    // Optional injected trusted time source for media whose proofs carry no
    // authenticated timestamp. Its contract is the deployment's documented
    // trust assumption; the reference implementation claims nothing about it.
    if (trustedTimeSource !== undefined && typeof trustedTimeSource !== "function") {
      throw new OrchestratorError("a trusted time source must be a callable producing strict integer milliseconds");
    }
    this.trustedTimeSource = trustedTimeSource ?? null;
    // Restart-spanning clock continuity: the high-water mark of evaluation
    // times, restored from persistence when available.
    const restoredMark = this.persistence.loadClockHighwater();
    if (restoredMark !== null) {
      this.lastEvaluationMs = restoredMark;
    }
  }

  anchorNow(events: readonly ChainEventLike[], position: number, nowMs: number): AnchorCycleResult {
    if (!Number.isInteger(nowMs) || nowMs < 0) {
      throw new OrchestratorError("evaluation time must be a non-negative integer millisecond value");
    }
    let artifact: Buffer;
    try {
      artifact = createAnchor(events, this.domain, position, this.medium);
    } catch (e) {
      if (e instanceof MediumUnavailable) {
        return {
          outcome: "medium_unavailable",
          position,
          detail: "the medium is unreachable: commitment continues, assurance does not advance",
        };
      }
      if (e instanceof AnchorError) {
        throw new OrchestratorError(`anchor construction failed on locally valid inputs: ${e.message}`);
      }
      throw e;
    }
    const validation = validateAnchor(artifact, this.medium);
    if (!validation.valid) {
      return { outcome: "validation_failed", position, detail: validation.reason };
    }
    return this.acceptValidatedArtifact(artifact, validation.anchor!.context, events, nowMs, validation.proofTimestampMs ?? null, position, true);
  }

  private acceptValidatedArtifact(
    artifact: Buffer,
    context: AnchorContextValues,
    events: readonly ChainEventLike[],
    operatorMs: number,
    proofTimestampMs: number | null,
    position: number,
    fresh: boolean,
  ): AnchorCycleResult {
    // Time provenance resolution, exactly the contract's tier table:
    // medium-authenticated proof time permits freshness evaluation; an
    // injected trusted verifier source permits it under the deployment's
    // documented assumptions; the unauthenticated operator argument never
    // does. On recovery there is no legitimate second tier: operator-side
    // persisted metadata is not integrity-protected, so anything without
    // proof authentication degrades to unauthenticated.
    let recordedMs: number;
    let provenance: string;
    if (proofTimestampMs !== null && proofTimestampMs !== undefined) {
      recordedMs = proofTimestampMs;
      provenance = TIME_MEDIUM_AUTHENTICATED;
    } else if (fresh && this.trustedTimeSource !== null) {
      const reading = this.trustedTimeSource();
      if (!Number.isInteger(reading) || reading < 0) {
        throw new OrchestratorError("the trusted time source must produce non-negative integer milliseconds");
      }
      recordedMs = reading;
      provenance = TIME_VERIFIER_TRUSTED;
    } else {
      recordedMs = operatorMs;
      provenance = TIME_OPERATOR_UNAUTHENTICATED;
    }
    const commitment: Commitment = {
      trust_domain: context.trust_domain,
      sequence_identity: context.sequence_identity,
      chain_format_version: context.chain_format_version,
      position: context.position,
      chain_head: context.chain_head,
    };
    if (fresh) {
      try {
        this.persistence.storeArtifact(artifact, recordedMs);
      } catch (e) {
        return { outcome: "persistence_failed", position, detail: (e as Error).message };
      }
    }
    // The SAME checkpoint machinery in both paths: sequence continuity,
    // unexpected-identity refusal and extension-verified advancement apply
    // identically to fresh anchors and recovered ones.
    const record = this.checkpoints.record(commitment, this.medium.identity, recordedMs, events);
    const consistent = record.outcome === CONSISTENT;
    if (consistent) {
      this.maxAnchored = commitment.position;
      this.anchorRecorded = recordedMs;
      this.timeProvenance = provenance;
      this.validationOk = true;
      this.consistencyOk = true;
      this.sequenceIdentity = Buffer.from(commitment.sequence_identity);
      this.anchoredChainHead = Buffer.from(commitment.chain_head);
    } else {
      this.validationOk = true;
      this.consistencyOk = false;
    }
    return { outcome: "anchored", position, detail: consistent ? "anchored and checkpointed" : record.detail };
  }

  assuranceState(): AssuranceState {
    return {
      maxAnchoredPosition: this.maxAnchored,
      anchorRecordedMs: this.anchorRecorded,
      validationOk: this.validationOk,
      consistencyOk: this.consistencyOk,
      sequenceIdentity: this.sequenceIdentity === null ? null : Buffer.from(this.sequenceIdentity),
      chainHead: this.anchoredChainHead === null ? null : Buffer.from(this.anchoredChainHead),
    };
  }

  evaluateForDecision(events: readonly ChainEventLike[], nowMs: number): AssuranceEvaluation {
    if (!Number.isInteger(nowMs) || nowMs < 0) {
      throw new OrchestratorError("evaluation time must be a non-negative integer millisecond value");
    }
    // Trusted clock continuity: freshness arithmetic assumes time moves
    // forward. A clock that runs backwards invalidates every elapsed-time
    // comparison this service has already made, so regression within the
    // service lifetime refuses closed rather than evaluating on a broken
    // time base.
    if (this.lastEvaluationMs !== null && nowMs < this.lastEvaluationMs) {
      throw new OrchestratorError(
        `evaluation clock regressed from ${this.lastEvaluationMs}ms to ${nowMs}ms: trusted clock continuity violated, refusing rather than evaluating on a broken time base`,
      );
    }
    this.lastEvaluationMs = nowMs;
    // The high-water mark persists across restart, so continuity is a
    // deployment property rather than a process-lifetime accident. The
    // guarantee is exactly as strong as the persistence of the mark.
    this.persistence.storeClockHighwater(nowMs);
    const state = {
      maxAnchored: this.maxAnchored,
      recorded: this.anchorRecorded,
      validationOk: this.validationOk,
      consistencyOk: this.consistencyOk,
      identity: this.sequenceIdentity,
      head: this.anchoredChainHead,
      provenance: this.timeProvenance,
    };
    let consistent = state.consistencyOk;
    if (state.maxAnchored !== null) {
      if (events.length === 0) {
        consistent = false;
      } else {
        const identity = sequenceIdentityFor(this.domain, events[0].eventBytes);
        if (state.identity === null || !identity.equals(state.identity)) {
          consistent = false;
        } else if (events.length < state.maxAnchored) {
          consistent = false;
        } else {
          // No memoisation: sequence identity pins the genesis, not the
          // immutability of subsequently presented content, and detecting
          // unauthorised changes to that content is the reason P6 exists.
          // Correctness over optimisation until an independently trusted
          // immutable snapshot mechanism can establish cache validity.
          const recomputed = chainHead(events.slice(0, state.maxAnchored), this.domain);
          if (state.head === null || !recomputed.equals(state.head)) {
            consistent = false;
          }
        }
      }
    }
    return evaluateAssurance(
      state.maxAnchored,
      state.recorded,
      events.length,
      nowMs,
      this.policy,
      state.validationOk,
      consistent,
      state.provenance ?? TIME_OPERATOR_UNAUTHENTICATED,
    );
  }

  recover(events: readonly ChainEventLike[], nowMs: number): Array<[string, string]> {
    if (!Number.isInteger(nowMs) || nowMs < 0) {
      throw new OrchestratorError("evaluation time must be a non-negative integer millisecond value");
    }
    const outcomes: Array<[string, string]> = [];
    for (const [artifact, recordedMs] of this.persistence.loadArtifacts()) {
      const validation = validateAnchor(artifact, this.medium);
      if (!validation.valid) {
        outcomes.push(["rejected", validation.reason]);
        continue;
      }
      const context = validation.anchor!.context;
      // The authoritative recording time is recomputed from the artifact's
      // own authenticated proof, never trusted from operator-side metadata.
      // A disagreement is tamper evidence: reported, authenticated value
      // prevailing.
      const proofTime = validation.proofTimestampMs ?? null;
      let tamperNoted = "";
      if (proofTime !== null && recordedMs !== proofTime) {
        tamperNoted = "; persisted timestamp disagrees with the authenticated proof time, metadata tampering evident";
      }
      const result = this.acceptValidatedArtifact(artifact, context, events, recordedMs, proofTime, context.position, false);
      if (result.detail === "anchored and checkpointed") {
        outcomes.push(["restored", `position ${context.position}${tamperNoted}`]);
      } else {
        outcomes.push(["not_restored", result.detail + tamperNoted]);
      }
    }
    return outcomes;
  }
}
