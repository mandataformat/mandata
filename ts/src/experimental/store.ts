/**
 * The shared authoritative state store contract (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Positions monotonic, mutations through transact() only, idempotent
 * re-delivery, conflict refusal, immutable history, verifier-supplied time
 * with rollback failing closed. Single-threaded runtimes linearize
 * trivially; the contract is what any backing store must provide.
 */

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
}

export interface TransactResult {
  committed: boolean;
  position: number;
  reason: string;
}

export type AuthorizeFn = (history: readonly AppliedEvent[]) => string | null;

export class AuthoritativeStore {
  private events: AppliedEvent[] = [];
  private byId = new Map<string, Buffer>();
  private maxObservedMs = 0;

  headPosition(): number {
    return this.events.length;
  }

  checkClock(nowMs: number): void {
    if (!Number.isInteger(nowMs) || nowMs < 0) {
      throw new StoreError("evaluation time must be a non-negative integer millisecond value");
    }
    if (nowMs < this.maxObservedMs) {
      throw new StoreError(
        "evaluation time precedes a prior authoritative observation: detected clock rollback fails closed",
      );
    }
    this.maxObservedMs = nowMs;
  }

  transact(
    expectedPosition: number,
    eventId: string,
    eventBytes: Buffer,
    kind: string,
    nowMs: number,
    authorize: AuthorizeFn,
  ): TransactResult {
    if (typeof eventId !== "string" || eventId.length === 0) {
      throw new StoreError("events require a non-empty unique event identity");
    }
    if (kind !== "registration-event" && kind !== "effectiveness-act") {
      throw new StoreError("unknown event kind: the store admits registry and effectiveness events only");
    }
    if (!Buffer.isBuffer(eventBytes)) {
      throw new TypeError("event bytes must be a Buffer");
    }
    const head = this.events.length;
    if (nowMs < this.maxObservedMs) {
      return { committed: false, position: head, reason: "clock_rollback" };
    }
    if (nowMs > this.maxObservedMs) {
      this.maxObservedMs = nowMs;
    }
    const prior = this.byId.get(eventId);
    if (prior !== undefined) {
      if (prior.equals(eventBytes)) {
        return { committed: true, position: head, reason: "idempotent_redelivery" };
      }
      return { committed: false, position: head, reason: "event_conflict" };
    }
    if (expectedPosition !== head) {
      return { committed: false, position: head, reason: "position_conflict" };
    }
    const refusal = authorize(this.events.slice());
    if (refusal !== null) {
      return { committed: false, position: head, reason: refusal };
    }
    const stored = Buffer.from(eventBytes);
    this.events.push({ position: head + 1, eventId, eventBytes: stored, kind });
    this.byId.set(eventId, stored);
    return { committed: true, position: head + 1, reason: "committed" };
  }

  eventsTo(position?: number): readonly AppliedEvent[] {
    const end = position === undefined ? this.events.length : Math.min(position, this.events.length);
    return this.events.slice(0, end);
  }
}

import { createHash } from "node:crypto";

export function eventIdFor(eventBytes: Buffer): string {
  return createHash("sha256").update(eventBytes).digest("hex");
}
