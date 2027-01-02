/**
 * Reconstruction of freshness registry state from the committed
 * sequence. The fold is the only read path with authority, and it
 * validates the load-bearing invariants live evaluation enforces:
 * application-time continuity across the sequence, window shape in
 * committed records, the temporal invariant of challenge consumption,
 * conservation of single-use acts. History violating them could not
 * come from the honest acts, so reconstruction fails loud: silently
 * reconstructing around violations would convert tampering into
 * authoritative-looking state.
 */

import { createHash } from "crypto";
import { decodeArtifact, ArtifactError, ArtifactSchema } from "./artifacts";
import { FRESHNESS_EVENT_SCHEMA, RECORDS } from "./freshnessschemas";
import { AppliedEvent } from "./store";

export const FRESHNESS_REGISTRY: Map<string, ArtifactSchema> = new Map([["freshness-event\x001", FRESHNESS_EVENT_SCHEMA]]);

export class FreshnessFoldError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FreshnessFoldError";
  }
}

function validateWindowShape(openingMs: unknown, closingMs: unknown, pos: number): void {
  if (
    typeof openingMs !== "number" ||
    !Number.isInteger(openingMs) ||
    typeof closingMs !== "number" ||
    !Number.isInteger(closingMs) ||
    openingMs < 0 ||
    closingMs < 0 ||
    openingMs >= closingMs
  ) {
    throw new FreshnessFoldError(`malformed validity window in history at position ${pos}`);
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
  authorityBearing: boolean;
}

export interface MarkFacts {
  signal: number;
  authorityBearing: boolean;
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
  marks: ReadonlyMap<string, MarkFacts>;
  challenges: ReadonlyMap<string, ChallengeFacts>;
  evidence: ReadonlyMap<string, EvidenceFacts>;
}

export function consumptionBlocked(state: FreshnessState, artifactIdentity: string): boolean {
  return state.conflicts.has(artifactIdentity);
}

function validatePairing(
  events: readonly AppliedEvent[],
  pos: number,
  applied: AppliedEvent,
  ev: Record<string, unknown>,
  label: string,
): void {
  // The content-bound group identity: positional arrangement and digest
  // equality together, because arrangement shows how events lie in
  // history while the binding proves they belong together.
  const pairedBinding = ev["paired_effect_binding"] as Buffer | null;
  if (pairedBinding === null || pairedBinding === undefined) {
    throw new FreshnessFoldError(
      `authority-bearing ${label} without its content-bound group identity at position ${pos}: failing closed`,
    );
  }
  const following = pos < events.length ? events[pos] : undefined;
  if (
    following === undefined ||
    following.kind === "freshness-event" ||
    following.appliedAtMs !== applied.appliedAtMs ||
    following.position !== pos + 1 ||
    !createHash("sha256").update(following.eventBytes).digest().equals(pairedBinding)
  ) {
    throw new FreshnessFoldError(
      `authority-bearing ${label} unpaired with its owning-layer effect at position ${pos}: the content-bound group identity does not verify against retained history, failing closed`,
    );
  }
}

export function foldFreshnessEvents(events: readonly AppliedEvent[]): FreshnessState {
  const registrations = new Map<string, RegistrationFacts>();
  const consumptions = new Map<string, ConsumptionFacts>();
  const conflicts = new Map<string, ConflictFacts>();
  const marks = new Map<string, MarkFacts>();
  const challenges = new Map<string, ChallengeFacts>();
  const evidence = new Map<string, EvidenceFacts>();
  let lastAppliedMs = 0;
  for (const applied of events) {
    // Application-time continuity across the whole sequence, every kind:
    // the store enforces non-regression at write time, and reconstruction
    // re-enforces it because continuity violations in retained history
    // are tampering evidence, never data.
    if (applied.appliedAtMs < lastAppliedMs) {
      throw new FreshnessFoldError(
        `application-time regression in history at position ${applied.position}: clock continuity is a write-time invariant history must preserve`,
      );
    }
    lastAppliedMs = Math.max(lastAppliedMs, applied.appliedAtMs);
    if (applied.kind !== "freshness-event") continue;
    let ev: Record<string, unknown>;
    try {
      ev = decodeArtifact(applied.eventBytes, FRESHNESS_REGISTRY)[1] as Record<string, unknown>;
    } catch (exc) {
      throw new FreshnessFoldError(`freshness event at position ${applied.position} does not decode: ${(exc as ArtifactError).message}`);
    }
    const record = ev["record"] as string;
    if (!(RECORDS as readonly string[]).includes(record)) {
      throw new FreshnessFoldError(`unknown freshness record ${record} at position ${applied.position}`);
    }
    const pos = applied.position;

    if (record === "artifact-registered") {
      const identity = ev["artifact_identity"] as string;
      if (registrations.has(identity)) {
        const prior = registrations.get(identity)!;
        if (!prior.contentBinding.equals(ev["content_binding"] as Buffer)) {
          throw new FreshnessFoldError(`conflicting registration under ${identity} without a conflict record at position ${pos}`);
        }
        throw new FreshnessFoldError(`duplicate registration act under ${identity} at position ${pos}`);
      }
      registrations.set(identity, {
        contentBinding: ev["content_binding"] as Buffer,
        contextBinding: ev["context_binding"] as string | null,
        position: pos,
      });
    } else if (record === "consumption-registered" || record === "consumption-maintained") {
      const identity = ev["artifact_identity"] as string;
      if (!registrations.has(identity)) {
        throw new FreshnessFoldError(`consumption without intake registration under ${identity} at position ${pos}`);
      }
      if (consumptions.has(identity)) {
        throw new FreshnessFoldError(`second consumption under ${identity} at position ${pos}: conservation violated in history`);
      }
      if (!registrations.get(identity)!.contentBinding.equals(ev["content_binding"] as Buffer)) {
        throw new FreshnessFoldError(`consumption content deviates from registration under ${identity} at position ${pos}`);
      }
      if (record === "consumption-registered") {
        validatePairing(events, pos, applied, ev, "consumption");
      }
      consumptions.set(identity, {
        contentBinding: ev["content_binding"] as Buffer,
        contextBinding: ev["context_binding"] as string,
        position: pos,
        authorityBearing: record === "consumption-registered",
      });
    } else if (record === "conflict-recorded") {
      const identity = ev["artifact_identity"] as string;
      if (conflicts.has(identity)) {
        throw new FreshnessFoldError(`second conflict record under ${identity} at position ${pos}`);
      }
      conflicts.set(identity, {
        conflictingContentBinding: ev["conflicting_content_binding"] as Buffer,
        position: pos,
        consumptionPreceded: consumptions.has(identity),
      });
    } else if (record === "challenge-minted") {
      const challenge = ev["challenge_identity"] as string;
      if (challenges.has(challenge)) {
        throw new FreshnessFoldError(`second minting of challenge ${challenge} at position ${pos}`);
      }
      validateWindowShape(ev["opening_ms"], ev["closing_ms"], pos);
      challenges.set(challenge, {
        verifierIdentity: ev["verifier_identity"] as string,
        purpose: ev["purpose"] as string,
        openingMs: ev["opening_ms"] as number,
        closingMs: ev["closing_ms"] as number,
        contentBinding: ev["content_binding"] as Buffer,
        mintedPosition: pos,
        consumedPosition: null,
        consumedContextBinding: null,
      });
    } else if (record === "challenge-consumed") {
      const challenge = ev["challenge_identity"] as string;
      if (!challenges.has(challenge)) {
        throw new FreshnessFoldError(`consumption of never-minted challenge ${challenge} at position ${pos}`);
      }
      const facts = challenges.get(challenge)!;
      if (facts.consumedPosition !== null) {
        throw new FreshnessFoldError(`second consumption of challenge ${challenge} at position ${pos}: conservation violated in history`);
      }
      // The temporal invariant live evaluation enforces: consumption
      // inside the window at the boundary instant. History violating it
      // could not have been produced by the honest act.
      if (!(facts.openingMs <= applied.appliedAtMs && applied.appliedAtMs < facts.closingMs)) {
        throw new FreshnessFoldError(
          `challenge consumption outside its window in history at position ${pos}: the temporal invariant live evaluation enforces is violated, failing closed`,
        );
      }
      challenges.set(challenge, { ...facts, consumedPosition: pos, consumedContextBinding: ev["context_binding"] as string });
    } else if (record === "evidence-admitted") {
      const identity = ev["artifact_identity"] as string;
      if (evidence.has(identity)) {
        throw new FreshnessFoldError(`second admission act under evidence identity ${identity} at position ${pos}`);
      }
      validateWindowShape(ev["opening_ms"], ev["closing_ms"], pos);
      evidence.set(identity, {
        contentBinding: ev["content_binding"] as Buffer,
        openingMs: ev["opening_ms"] as number,
        closingMs: ev["closing_ms"] as number,
        position: pos,
      });
    } else if (record === "mark-advanced" || record === "mark-maintained") {
      const scope = ev["mark_scope"] as string;
      const signal = ev["ordering_signal"] as number;
      if (marks.has(scope) && signal <= marks.get(scope)!.signal) {
        throw new FreshnessFoldError(`non-advancing mark in history for scope ${scope} at position ${pos}: rewind violated in history`);
      }
      if (record === "mark-advanced") {
        validatePairing(events, pos, applied, ev, "mark advancement");
      }
      marks.set(scope, { signal, authorityBearing: record === "mark-advanced" });
    }
  }

  return { registrations, consumptions, conflicts, marks, challenges, evidence };
}
