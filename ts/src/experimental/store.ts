import { createHash } from "node:crypto";

import { TrustedRoleProfilePolicy } from "./rolepolicy";

/**
 * The shared authoritative state store contract (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Positions monotonic, mutations through transact() only, idempotent
 * re-delivery, conflict refusal, immutable history, strict integer time
 * validation at every entry point, atomic observation capture, and
 * retention of the detached proofs that authorized every event.
 * Single-threaded runtimes linearize trivially; the contract is what any
 * backing store must provide.
 */

export const MAX_TIME_MS = Number.MAX_SAFE_INTEGER;

export class StoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoreError";
  }
}

export interface AppliedEvent {
  position: number;
  eventId: string;
  eventBytes: Buffer;
  kind: string;
  proofs: Readonly<Record<string, Buffer | null>>;
  appliedAtMs: number;
}

export interface TransactResult {
  committed: boolean;
  position: number;
  reason: string;
}

export type AuthorizeFn = (history: readonly AppliedEvent[]) => string | null;

export function validateTimeMs(nowMs: number): void {
  // The single strict time validation every store entry point shares.
  // Number.isInteger rejects NaN, infinity, fractions and non-numbers in
  // one test; the range bound keeps arithmetic total in both languages.
  if (!Number.isInteger(nowMs)) {
    throw new StoreError("evaluation time must be an integer millisecond value");
  }
  if ((nowMs as number) < 0 || (nowMs as number) > MAX_TIME_MS) {
    throw new StoreError("evaluation time outside the representable integer millisecond range");
  }
}

export class AuthoritativeStore {
  // The deployment's cryptographic profile requirements for
  // authority-exercising roles bind HERE, at construction of the
  // authoritative store, never as a decision-time input to any application
  // path. A deployment without profile restrictions binds nothing (or an
  // explicitly empty policy); a deployment with requirements binds exactly
  // one immutable policy object, and every ceremony committing against
  // this store answers to it. Substituting a different policy requires
  // constructing a different store, which is the deployment's trust
  // decision, not a caller's.
  private readonly boundRoleProfilePolicy: TrustedRoleProfilePolicy | null;

  constructor(roleProfilePolicy: TrustedRoleProfilePolicy | null = null) {
    if (roleProfilePolicy !== null && !(roleProfilePolicy instanceof TrustedRoleProfilePolicy)) {
      throw new TypeError("the role profile policy must be the trusted deployment configuration object");
    }
    this.boundRoleProfilePolicy = roleProfilePolicy;
  }

  // The deployment policy bound at construction, or null for an
  // unrestricted deployment. A getter without a setter: reassignment
  // throws in strict mode at runtime, matching Python's property
  // enforcement exactly rather than relying on compile-time readonly.
  get roleProfilePolicy(): TrustedRoleProfilePolicy | null {
    return this.boundRoleProfilePolicy;
  }

  private events: AppliedEvent[] = [];
  private byId = new Map<string, Buffer>();
  private maxObservedMs = 0;
  // Reentrancy state. Authorization callbacks receive the exact snapshot
  // they must evaluate; every store entry point refuses for the duration
  // of that evaluation, because a recursive transact would mutate the very
  // history the outer transaction commits against, and even recursive
  // reads would confuse the snapshot the callback was given with live
  // state it must not consult.
  private authorizing = false;

  private checkNotAuthorizing(): void {
    if (this.authorizing) {
      throw new StoreError(
        "store entry points refuse during authorization evaluation: authorize callbacks " +
          "must evaluate against the snapshot they receive, never recursively against the store",
      );
    }
  }

  // Deeply independent snapshots. JavaScript arrays, objects and Buffers
  // are mutable, so a shallow copy shares everything that matters: a caller
  // mutating a returned event buffer would rewrite authoritative history.
  // Every event object, event buffer and proof buffer is copied into
  // independent ownership at the snapshot boundary. Copying per snapshot is
  // the honest cost of the contract in this runtime; backing stores with
  // immutable structures may avoid it, but the contract is what the
  // conformance suite pins: no mutation of a returned snapshot can alter
  // authoritative history.
  private snapshotEvents(events: readonly AppliedEvent[] = this.events): AppliedEvent[] {
    return events.map((e) => {
      const proofs: Record<string, Buffer | null> = {};
      for (const [role, proof] of Object.entries(e.proofs)) {
        proofs[role] = proof === null ? null : Buffer.from(proof);
      }
      return {
        position: e.position,
        eventId: e.eventId,
        eventBytes: Buffer.from(e.eventBytes),
        kind: e.kind,
        proofs: Object.freeze(proofs),
        appliedAtMs: e.appliedAtMs,
      };
    });
  }

  headPosition(): number {
    this.checkNotAuthorizing();
    return this.events.length;
  }

  checkClock(nowMs: number): void {
    this.checkNotAuthorizing();
    validateTimeMs(nowMs);
    if (nowMs < this.maxObservedMs) {
      throw new StoreError(
        "evaluation time precedes a prior authoritative observation: detected clock rollback fails closed",
      );
    }
    this.maxObservedMs = nowMs;
  }

  observeHistory(nowMs: number): readonly AppliedEvent[] {
    // Atomic authoritative capture: time validation, ceiling update and the
    // event history snapshot as ONE operation. Consumers binding
    // observations to a head position and observation time must capture
    // through this path: separate reads can interleave a mutation between
    // the two halves of what is supposed to be one observation. In this
    // single-threaded runtime atomicity is structural; the interface fixes
    // the discipline any concurrent backing store must provide.
    this.checkNotAuthorizing();
    validateTimeMs(nowMs);
    if (nowMs < this.maxObservedMs) {
      throw new StoreError(
        "evaluation time precedes a prior authoritative observation: detected clock rollback fails closed",
      );
    }
    this.maxObservedMs = nowMs;
    return this.snapshotEvents();
  }

  transact(
    expectedPosition: number,
    eventId: string,
    eventBytes: Buffer,
    kind: string,
    nowMs: number,
    authorize: AuthorizeFn,
    proofs: Record<string, Buffer | null> = {},
  ): TransactResult {
    // The single mutation path. expectedPosition is the signed value from
    // inside the artifact content, never a caller convenience read.
    this.checkNotAuthorizing();
    validateTimeMs(nowMs);
    if (!Number.isInteger(expectedPosition) || expectedPosition < 0) {
      throw new StoreError("expected position must be a non-negative integer");
    }
    if (typeof eventId !== "string" || eventId.length === 0) {
      throw new StoreError("events require a non-empty unique event identity");
    }
    if (kind !== "registration-event" && kind !== "effectiveness-act" && kind !== "lifecycle-event" && kind !== "freshness-event") {
      throw new StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only");
    }
    if (!Buffer.isBuffer(eventBytes)) {
      throw new TypeError("event bytes must be a Buffer");
    }
    const proofCopy: Record<string, Buffer | null> = {};
    for (const [role, proof] of Object.entries(proofs)) {
      if (proof !== null && !Buffer.isBuffer(proof)) {
        throw new TypeError("proofs must be Buffers or null");
      }
      proofCopy[role] = proof === null ? null : Buffer.from(proof);
    }
    if (nowMs < this.maxObservedMs) {
      return { committed: false, position: this.events.length, reason: "clock_rollback" };
    }
    this.maxObservedMs = Math.max(this.maxObservedMs, nowMs);
    const prior = this.byId.get(eventId);
    if (prior !== undefined) {
      if (prior.equals(eventBytes)) {
        return { committed: true, position: this.events.length, reason: "idempotent_redelivery" };
      }
      return { committed: false, position: this.events.length, reason: "event_conflict" };
    }
    const head = this.events.length;
    if (expectedPosition !== head) {
      return { committed: false, position: head, reason: "position_conflict" };
    }
    this.authorizing = true;
    let refusal: string | null;
    try {
      refusal = authorize(this.snapshotEvents());
    } finally {
      this.authorizing = false;
    }
    if (refusal !== null) {
      return { committed: false, position: head, reason: refusal };
    }
    this.events.push({
      position: head + 1,
      eventId,
      eventBytes: Buffer.from(eventBytes),
      kind,
      proofs: Object.freeze(proofCopy),
      appliedAtMs: nowMs,
    });
    this.byId.set(eventId, Buffer.from(eventBytes));
    return { committed: true, position: head + 1, reason: "committed" };
  }

  transactGroup(
    expectedPosition: number,
    items: readonly { eventId: string; eventBytes: Buffer; kind: string; proofs?: Record<string, Buffer | null> }[],
    timeSource: () => number,
    authorize: (snapshot: readonly AppliedEvent[], nowMs: number) => string | null,
  ): TransactResult {
    // The multi-event atomic mutation path: one serialized decision
    // commits every item or none. Time is established inside the
    // serialization: the trusted clock is sampled here, before
    // evaluation, and the single sample governs authorization,
    // continuity checking and every item's recorded application time.
    this.checkNotAuthorizing();
    if (!Number.isInteger(expectedPosition) || expectedPosition < 0) {
      throw new StoreError("expected position must be a non-negative integer");
    }
    if (!Array.isArray(items) || items.length === 0) {
      throw new StoreError("a transaction group requires at least one item");
    }
    if (typeof timeSource !== "function") {
      throw new StoreError("the trusted time source must be callable");
    }
    const prepared: { eventId: string; eventBytes: Buffer; kind: string; proofs: Record<string, Buffer | null> }[] = [];
    const seenIds = new Set<string>();
    for (const item of items) {
      if (typeof item.eventId !== "string" || item.eventId.length === 0) {
        throw new StoreError("events require a non-empty unique event identity");
      }
      if (seenIds.has(item.eventId)) {
        throw new StoreError("duplicate event identity within a transaction group");
      }
      seenIds.add(item.eventId);
      if (item.kind !== "registration-event" && item.kind !== "effectiveness-act" && item.kind !== "lifecycle-event" && item.kind !== "freshness-event") {
        throw new StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only");
      }
      if (!Buffer.isBuffer(item.eventBytes)) {
        throw new TypeError("event bytes must be a Buffer");
      }
      const proofCopy: Record<string, Buffer | null> = {};
      for (const [role, proof] of Object.entries(item.proofs ?? {})) {
        if (proof !== null && !Buffer.isBuffer(proof)) {
          throw new TypeError("proofs must be Buffers or null");
        }
        proofCopy[role] = proof === null ? null : Buffer.from(proof);
      }
      prepared.push({ eventId: item.eventId, eventBytes: Buffer.from(item.eventBytes), kind: item.kind, proofs: proofCopy });
    }
    const sample = timeSource();
    validateTimeMs(sample);
    const nowMs = sample;
    if (nowMs < this.maxObservedMs) {
      return { committed: false, position: this.events.length, reason: "clock_rollback" };
    }
    const existing = prepared.filter((item) => this.byId.has(item.eventId));
    if (existing.length > 0) {
      const allRedelivered = existing.length === prepared.length && existing.every((item) => this.byId.get(item.eventId)!.equals(item.eventBytes));
      if (allRedelivered) {
        this.maxObservedMs = Math.max(this.maxObservedMs, nowMs);
        return { committed: true, position: this.events.length, reason: "idempotent_redelivery" };
      }
      return { committed: false, position: this.events.length, reason: "event_conflict" };
    }
    const head = this.events.length;
    if (expectedPosition !== head) {
      return { committed: false, position: head, reason: "position_conflict" };
    }
    this.maxObservedMs = Math.max(this.maxObservedMs, nowMs);
    this.authorizing = true;
    let refusal: string | null;
    try {
      refusal = authorize(this.snapshotEvents(), nowMs);
    } finally {
      this.authorizing = false;
    }
    if (refusal !== null) {
      return { committed: false, position: head, reason: refusal };
    }
    prepared.forEach((item, index) => {
      this.events.push({
        position: head + 1 + index,
        eventId: item.eventId,
        eventBytes: item.eventBytes,
        kind: item.kind,
        proofs: Object.freeze(item.proofs),
        appliedAtMs: nowMs,
      });
      this.byId.set(item.eventId, item.eventBytes);
    });
    return { committed: true, position: head + prepared.length, reason: "committed" };
  }

  eventsTo(position?: number): readonly AppliedEvent[] {
    // Positions are exact: negative values, non-integers and positions
    // beyond the head are contract violations, never silent clamping,
    // because a historical query answered for the wrong position is a
    // wrong answer delivered with confidence.
    this.checkNotAuthorizing();
    if (position === undefined) {
      return this.snapshotEvents();
    }
    if (!Number.isInteger(position)) {
      throw new StoreError("positions must be integers");
    }
    if (position < 0 || position > this.events.length) {
      throw new StoreError("position outside the authoritative history");
    }
    return this.snapshotEvents(this.events.slice(0, position));
  }

  eventExists(eventId: string): boolean {
    this.checkNotAuthorizing();
    return this.byId.has(eventId);
  }
}

export function eventIdFor(eventBytes: Buffer): string {
  // Content-derived event identity for the genesis path and idempotency
  // cross-checking; act and registration artifacts carry explicit identities.
  return createHash("sha256").update(eventBytes).digest("hex");
}
