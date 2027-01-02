/**
 * P6 anchoring operations: the state machine (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Four ordered acts (compute, submit, receive, validate-persist-checkpoint)
 * with recovery at every boundary. Medium unavailability, validation
 * failure and persistence failure are distinct operational classes.
 * Transactions consume only the validated retained state; they never
 * perform network interaction.
 */

import { AnchorError, createAnchor, validateAnchor } from "./anchors";
import { TrustedCadencePolicy } from "./anchorpolicy";
import { evaluateAssurance, type AssuranceEvaluation } from "./assurance";
import { CheckpointStore } from "./checkpoints";
import { CONSISTENT } from "./crosscheck";
import { MediumUnavailable, type AnchorMedium } from "./medium";
import type { ChainEventLike } from "./trustchain";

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
}

export class InMemoryAnchorPersistence {
  private artifacts: Buffer[] = [];
  failNextStore = false;
  corruptNextRead = false;

  storeArtifact(artifact: Buffer): void {
    if (this.failNextStore) {
      this.failNextStore = false;
      throw new OrchestratorError("injected persistence failure");
    }
    this.artifacts.push(Buffer.from(artifact));
  }

  loadArtifacts(): Buffer[] {
    const out = this.artifacts.map((a) => Buffer.from(a));
    if (this.corruptNextRead) {
      this.corruptNextRead = false;
      out.push(Buffer.from("corrupted-partial-artifact"));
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

  constructor(
    trustDomain: string,
    medium: AnchorMedium,
    persistence: InMemoryAnchorPersistence,
    checkpoints: CheckpointStore,
    cadencePolicy: TrustedCadencePolicy,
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
    try {
      this.persistence.storeArtifact(artifact);
    } catch (e) {
      return { outcome: "persistence_failed", position, detail: (e as Error).message };
    }
    const anchor = validation.anchor!;
    const commitment = {
      trust_domain: anchor.context.trust_domain,
      sequence_identity: anchor.context.sequence_identity,
      chain_format_version: anchor.context.chain_format_version,
      position: anchor.context.position,
      chain_head: anchor.context.chain_head,
    };
    const record = this.checkpoints.record(commitment, this.medium.identity, nowMs, events);
    const consistent = record.outcome === CONSISTENT;
    if (consistent) {
      this.maxAnchored = commitment.position;
      this.anchorRecorded = nowMs;
      this.validationOk = true;
      this.consistencyOk = true;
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
    };
  }

  evaluateForDecision(currentHead: number, nowMs: number): AssuranceEvaluation {
    const state = this.assuranceState();
    return evaluateAssurance(
      state.maxAnchoredPosition,
      state.anchorRecordedMs,
      currentHead,
      nowMs,
      this.policy,
      state.validationOk,
      state.consistencyOk,
    );
  }

  recover(nowMs: number): Array<[string, string]> {
    if (!Number.isInteger(nowMs) || nowMs < 0) {
      throw new OrchestratorError("evaluation time must be a non-negative integer millisecond value");
    }
    const outcomes: Array<[string, string]> = [];
    for (const artifact of this.persistence.loadArtifacts()) {
      const validation = validateAnchor(artifact, this.medium);
      if (!validation.valid) {
        outcomes.push(["rejected", validation.reason]);
        continue;
      }
      const position = validation.anchor!.context.position;
      if (this.maxAnchored === null || position > this.maxAnchored) {
        this.maxAnchored = position;
        this.anchorRecorded = nowMs;
        this.validationOk = true;
        this.consistencyOk = true;
      }
      outcomes.push(["restored", `position ${position}`]);
    }
    return outcomes;
  }
}
