/**
 * Reconstruction of freshness registry state from the committed sequence.
 * Mirrors the Python module exactly; see it for the contract narrative.
 */

import { ArtifactError, ArtifactSchema, decodeArtifact } from "./artifacts";
import { FRESHNESS_EVENT_SCHEMA, RECORDS } from "./freshnessschemas";
import { AppliedEvent } from "./store";

export const FRESHNESS_REGISTRY: Map<string, ArtifactSchema> = new Map([
  ["freshness-event\x001", FRESHNESS_EVENT_SCHEMA],
]);

export class FreshnessFoldError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FreshnessFoldError";
  }
}

export interface RegistrationFacts {
  contentBinding: Buffer;
  contextBinding: string | null;
  position: number;
}

export interface ConsumptionFacts {
  contentBinding: Buffer;
  contextBinding: string;
  position: number;
}

export interface ConflictFacts {
  conflictingContentBinding: Buffer;
  position: number;
  consumptionPreceded: boolean;
}

export interface ChallengeFacts {
  verifierIdentity: string;
  purpose: string;
  openingMs: number;
  closingMs: number;
  contentBinding: Buffer;
  mintedPosition: number;
  consumedPosition: number | null;
  consumedContextBinding: string | null;
}

export interface EvidenceFacts {
  contentBinding: Buffer;
  openingMs: number;
  closingMs: number;
  position: number;
}

export interface FreshnessState {
  registrations: ReadonlyMap<string, RegistrationFacts>;
  consumptions: ReadonlyMap<string, ConsumptionFacts>;
  conflicts: ReadonlyMap<string, ConflictFacts>;
  marks: ReadonlyMap<string, number>;
  challenges: ReadonlyMap<string, ChallengeFacts>;
  evidence: ReadonlyMap<string, EvidenceFacts>;
}

export function consumptionBlocked(state: FreshnessState, artifactIdentity: string): boolean {
  return state.conflicts.has(artifactIdentity);
}

export function foldFreshnessEvents(events: readonly AppliedEvent[]): FreshnessState {
  const registrations = new Map<string, RegistrationFacts>();
  const consumptions = new Map<string, ConsumptionFacts>();
  const conflicts = new Map<string, ConflictFacts>();
  const marks = new Map<string, number>();
  const challenges = new Map<string, ChallengeFacts>();
  const evidence = new Map<string, EvidenceFacts>();

  for (const applied of events) {
    if (applied.kind !== "freshness-event") continue;
    let ev: Record<string, unknown>;
    try {
      ev = decodeArtifact(Buffer.from(applied.eventBytes), FRESHNESS_REGISTRY)[1] as Record<string, unknown>;
    } catch (exc) {
      if (exc instanceof ArtifactError) {
        throw new FreshnessFoldError(`freshness event at position ${applied.position} does not decode: ${exc.message}`);
      }
      throw exc;
    }
    const record = ev["record"] as string;
    if (!(RECORDS as readonly string[]).includes(record)) {
      throw new FreshnessFoldError(`unknown freshness record ${record} at position ${applied.position}`);
    }
    const pos = applied.position;

    if (record === "artifact-registered") {
      const identity = ev["artifact_identity"] as string;
      const prior = registrations.get(identity);
      if (prior !== undefined) {
        if (!prior.contentBinding.equals(ev["content_binding"] as Buffer)) {
          throw new FreshnessFoldError(`conflicting registration under ${identity} without a conflict record at position ${pos}`);
        }
        throw new FreshnessFoldError(`duplicate registration act under ${identity} at position ${pos}`);
      }
      registrations.set(identity, {
        contentBinding: Buffer.from(ev["content_binding"] as Buffer),
        contextBinding: ev["context_binding"] as string | null,
        position: pos,
      });
    } else if (record === "consumption-registered") {
      const identity = ev["artifact_identity"] as string;
      const registration = registrations.get(identity);
      if (registration === undefined) {
        throw new FreshnessFoldError(`consumption without intake registration under ${identity} at position ${pos}`);
      }
      if (consumptions.has(identity)) {
        throw new FreshnessFoldError(`second consumption under ${identity} at position ${pos}: conservation violated in history`);
      }
      if (!registration.contentBinding.equals(ev["content_binding"] as Buffer)) {
        throw new FreshnessFoldError(`consumption content deviates from registration under ${identity} at position ${pos}`);
      }
      consumptions.set(identity, {
        contentBinding: Buffer.from(ev["content_binding"] as Buffer),
        contextBinding: ev["context_binding"] as string,
        position: pos,
      });
    } else if (record === "conflict-recorded") {
      const identity = ev["artifact_identity"] as string;
      if (conflicts.has(identity)) {
        throw new FreshnessFoldError(`second conflict record under ${identity} at position ${pos}`);
      }
      conflicts.set(identity, {
        conflictingContentBinding: Buffer.from(ev["conflicting_content_binding"] as Buffer),
        position: pos,
        consumptionPreceded: consumptions.has(identity),
      });
    } else if (record === "challenge-minted") {
      const challenge = ev["challenge_identity"] as string;
      if (challenges.has(challenge)) {
        throw new FreshnessFoldError(`second minting of challenge ${challenge} at position ${pos}`);
      }
      challenges.set(challenge, {
        verifierIdentity: ev["verifier_identity"] as string,
        purpose: ev["purpose"] as string,
        openingMs: ev["opening_ms"] as number,
        closingMs: ev["closing_ms"] as number,
        contentBinding: Buffer.from(ev["content_binding"] as Buffer),
        mintedPosition: pos,
        consumedPosition: null,
        consumedContextBinding: null,
      });
    } else if (record === "challenge-consumed") {
      const challenge = ev["challenge_identity"] as string;
      const facts = challenges.get(challenge);
      if (facts === undefined) {
        throw new FreshnessFoldError(`consumption of never-minted challenge ${challenge} at position ${pos}`);
      }
      if (facts.consumedPosition !== null) {
        throw new FreshnessFoldError(`second consumption of challenge ${challenge} at position ${pos}: conservation violated in history`);
      }
      facts.consumedPosition = pos;
      facts.consumedContextBinding = ev["context_binding"] as string;
    } else if (record === "evidence-admitted") {
      const identity = ev["artifact_identity"] as string;
      if (evidence.has(identity)) {
        throw new FreshnessFoldError(`second admission act under evidence identity ${identity} at position ${pos}`);
      }
      evidence.set(identity, {
        contentBinding: Buffer.from(ev["content_binding"] as Buffer),
        openingMs: ev["opening_ms"] as number,
        closingMs: ev["closing_ms"] as number,
        position: pos,
      });
    } else if (record === "mark-advanced") {
      const scope = ev["mark_scope"] as string;
      const signal = ev["ordering_signal"] as number;
      const recorded = marks.get(scope);
      if (recorded !== undefined && signal <= recorded) {
        throw new FreshnessFoldError(`non-advancing mark in history for scope ${scope} at position ${pos}: rewind violated in history`);
      }
      marks.set(scope, signal);
    }
  }

  return { registrations, consumptions, conflicts, marks, challenges, evidence };
}
