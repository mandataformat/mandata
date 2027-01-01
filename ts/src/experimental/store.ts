import { createHash } from "node:crypto";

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
  private events: AppliedEvent[] = [];
  private byId = new Map<string, Buffer>();
  private maxObservedMs = 0;

  headPosition(): number {
    return this.events.length;
  }

  checkClock(nowMs: number): void {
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
    validateTimeMs(nowMs);
    if (nowMs < this.maxObservedMs) {
      throw new StoreError(
        "evaluation time precedes a prior authoritative observation: detected clock rollback fails closed",
      );
    }
    this.maxObservedMs = nowMs;
    return this.events.slice();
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
    validateTimeMs(nowMs);
    if (!Number.isInteger(expectedPosition) || expectedPosition < 0) {
      throw new StoreError("expected position must be a non-negative integer");
    }
    if (typeof eventId !== "string" || eventId.length === 0) {
      throw new StoreError("events require a non-empty unique event identity");
    }
    if (kind !== "registration-event" && kind !== "effectiveness-act") {
      throw new StoreError("unknown event kind: the store admits registry and effectiveness events only");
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
    const refusal = authorize(this.events.slice());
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

  eventsTo(position?: number): readonly AppliedEvent[] {
    // Positions are exact: negative values, non-integers and positions
    // beyond the head are contract violations, never silent clamping,
    // because a historical query answered for the wrong position is a
    // wrong answer delivered with confidence.
    if (position === undefined) {
      return this.events.slice();
    }
    if (!Number.isInteger(position)) {
      throw new StoreError("positions must be integers");
    }
    if (position < 0 || position > this.events.length) {
      throw new StoreError("position outside the authoritative history");
    }
    return this.events.slice(0, position);
  }

  eventExists(eventId: string): boolean {
    return this.byId.has(eventId);
  }
}

export function eventIdFor(eventBytes: Buffer): string {
  // Content-derived event identity for the genesis path and idempotency
  // cross-checking; act and registration artifacts carry explicit identities.
  return createHash("sha256").update(eventBytes).digest("hex");
}
