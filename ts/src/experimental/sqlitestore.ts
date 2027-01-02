/**
 * SQLite backing for the authoritative store contract (EXPERIMENTAL),
 * mirroring the Python implementation exactly. The in-memory reference
 * store proves the contract's semantics in one process; this backing
 * demonstrates that evaluation-plus-append linearization holds across
 * independent processes sharing one database file, because BEGIN
 * IMMEDIATE acquires the database write lock at transaction start and
 * SQLite serializes writers absolutely. See the Python module for the
 * full contract mapping. node:sqlite is a Node 22 experimental builtin;
 * this backing is reference infrastructure for conformance demonstration,
 * never a production database design.
 */

import { DatabaseSync } from "node:sqlite";

import { openSqliteDatabase } from "./sqliteopen";
import { AppliedEvent, StoreError, TransactResult, validateTimeMs } from "./store";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS mmf_store_events (
    position INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    event_bytes BLOB NOT NULL,
    applied_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mmf_store_proofs (
    position INTEGER NOT NULL,
    role TEXT NOT NULL,
    proof BLOB,
    PRIMARY KEY (position, role)
);
CREATE TABLE IF NOT EXISTS mmf_store_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
`;

const ADMITTED_KINDS = ["registration-event", "effectiveness-act", "lifecycle-event", "freshness-event"];

interface EventRow {
  position: number | bigint;
  event_id: string;
  kind: string;
  event_bytes: Buffer | Uint8Array;
  applied_at_ms: number | bigint;
}

export class SqliteAuthoritativeStore {
  private readonly conn: DatabaseSync;
  private readonly roleProfilePolicy: unknown;

  constructor(path: string, roleProfilePolicy: unknown = null) {
    if (typeof path !== "string" || !path) {
      throw new StoreError("the backing requires a database path");
    }
    // The open discipline lives in the shared helper: retry against the
    // close-checkpoint race no busy timeout can cover, then busy_timeout
    // as the first statement so everything after it waits correctly.
    this.conn = openSqliteDatabase(path);
    this.conn.exec("PRAGMA journal_mode=WAL");
    this.conn.exec("PRAGMA synchronous=NORMAL");
    this.conn.exec(SCHEMA);
    this.roleProfilePolicy = roleProfilePolicy;
  }

  close(): void {
    this.conn.close();
  }

  private maxObserved(): number {
    const row = this.conn
      .prepare("SELECT value FROM mmf_store_meta WHERE key='max_observed_ms'")
      .get() as { value: number | bigint } | undefined;
    return row === undefined ? 0 : Number(row.value);
  }

  private count(): number {
    const row = this.conn.prepare("SELECT COUNT(*) AS n FROM mmf_store_events").get() as {
      n: number | bigint;
    };
    return Number(row.n);
  }

  headPosition(): number {
    return this.count();
  }

  checkClock(nowMs: number): void {
    validateTimeMs(nowMs);
    if (nowMs < this.maxObserved()) {
      throw new StoreError(
        "evaluation time precedes a prior authoritative observation: detected " +
          "clock rollback fails closed",
      );
    }
  }

  private loadEvents(position?: number): readonly AppliedEvent[] {
    const rows = this.conn
      .prepare(
        "SELECT position, event_id, kind, event_bytes, applied_at_ms FROM mmf_store_events ORDER BY position",
      )
      .all() as unknown as EventRow[];
    const events: AppliedEvent[] = rows.map((row) => {
      const proofRows = this.conn
        .prepare("SELECT role, proof FROM mmf_store_proofs WHERE position=?")
        .all(Number(row.position)) as unknown as { role: string; proof: Buffer | Uint8Array | null }[];
      const proofs: Record<string, Buffer | null> = {};
      for (const pr of proofRows) {
        proofs[pr.role] = pr.proof === null ? null : Buffer.from(pr.proof as Uint8Array);
      }
      return {
        position: Number(row.position),
        eventId: row.event_id,
        eventBytes: Buffer.from(row.event_bytes as Uint8Array),
        kind: row.kind,
        proofs,
        appliedAtMs: Number(row.applied_at_ms),
      };
    });
    if (position !== undefined) {
      return events.slice(0, position);
    }
    return events;
  }

  eventsTo(position?: number): readonly AppliedEvent[] {
    if (position !== undefined) {
      if (!Number.isInteger(position)) {
        throw new StoreError("positions must be integers");
      }
      if (position < 0 || position > this.headPosition()) {
        throw new StoreError("position outside the authoritative history");
      }
    }
    return this.loadEvents(position);
  }

  observeHistory(nowMs: number): readonly AppliedEvent[] {
    validateTimeMs(nowMs);
    const prior = this.maxObserved();
    if (nowMs < prior) {
      throw new StoreError(
        "evaluation time precedes a prior authoritative observation: detected " +
          "clock rollback fails closed",
      );
    }
    this.conn.exec("BEGIN IMMEDIATE");
    try {
      this.conn
        .prepare("INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)")
        .run(Math.max(prior, nowMs));
      const events = this.loadEvents();
      this.conn.exec("COMMIT");
      return events;
    } catch (exc) {
      this.conn.exec("ROLLBACK");
      throw exc;
    }
  }

  eventExists(eventId: string): boolean {
    const row = this.conn
      .prepare("SELECT 1 FROM mmf_store_events WHERE event_id=?")
      .get(eventId);
    return row !== undefined;
  }

  transact(
    expectedPosition: number,
    eventId: string,
    eventBytes: Buffer,
    kind: string,
    nowMs: number,
    authorize: (history: readonly AppliedEvent[]) => string | null,
    proofs: Record<string, Buffer | null> | null = null,
  ): TransactResult {
    validateTimeMs(nowMs);
    if (!Number.isInteger(expectedPosition) || expectedPosition < 0) {
      throw new StoreError("expected position must be a non-negative integer");
    }
    if (!eventId || typeof eventId !== "string") {
      throw new StoreError("events require a non-empty unique event identity");
    }
    if (!ADMITTED_KINDS.includes(kind)) {
      throw new StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only");
    }
    if (!Buffer.isBuffer(eventBytes)) {
      throw new TypeError("event bytes must be bytes");
    }
    const proofCopy: Record<string, Buffer | null> = {};
    for (const [role, proof] of Object.entries(proofs ?? {})) {
      if (!role) {
        throw new StoreError("proof roles must be non-empty strings");
      }
      proofCopy[role] = proof === null ? null : Buffer.from(proof);
    }

    this.conn.exec("BEGIN IMMEDIATE");
    try {
      const priorTime = this.maxObserved();
      if (nowMs < priorTime) {
        this.conn.exec("ROLLBACK");
        return { committed: false, position: this.count(), reason: "clock_rollback" };
      }
      const existing = this.conn
        .prepare("SELECT event_bytes FROM mmf_store_events WHERE event_id=?")
        .get(eventId) as { event_bytes: Buffer | Uint8Array } | undefined;
      if (existing !== undefined) {
        const head = this.count();
        if (Buffer.from(existing.event_bytes as Uint8Array).equals(eventBytes)) {
          this.conn.exec("COMMIT");
          return { committed: true, position: head, reason: "idempotent_redelivery" };
        }
        this.conn.exec("ROLLBACK");
        return { committed: false, position: head, reason: "event_conflict" };
      }
      const head = this.count();
      if (expectedPosition !== head) {
        this.conn.exec("ROLLBACK");
        return { committed: false, position: head, reason: "position_conflict" };
      }
      const snapshot = this.loadEvents();
      const refusal = authorize(snapshot);
      if (refusal !== null) {
        this.conn.exec("ROLLBACK");
        return { committed: false, position: head, reason: refusal };
      }
      const position = head + 1;
      this.conn
        .prepare(
          "INSERT INTO mmf_store_events (position, event_id, kind, event_bytes, applied_at_ms) VALUES (?, ?, ?, ?, ?)",
        )
        .run(position, eventId, kind, new Uint8Array(eventBytes), nowMs);
      for (const [role, proof] of Object.entries(proofCopy)) {
        this.conn
          .prepare("INSERT INTO mmf_store_proofs (position, role, proof) VALUES (?, ?, ?)")
          .run(position, role, proof === null ? null : new Uint8Array(proof));
      }
      this.conn
        .prepare("INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)")
        .run(Math.max(priorTime, nowMs));
      this.conn.exec("COMMIT");
      return { committed: true, position, reason: "committed" };
    } catch (exc) {
      try {
        this.conn.exec("ROLLBACK");
      } catch {
        // already rolled back
      }
      throw exc;
    }
  }

  transactGroup(
    expectedPosition: number,
    items: readonly { eventId: string; eventBytes: Buffer; kind: string; proofs?: Record<string, Buffer | null> }[],
    timeSource: () => number,
    authorize: (snapshot: readonly AppliedEvent[], nowMs: number) => string | null,
  ): TransactResult {
    // The multi-event atomic mutation path. Time is established inside
    // the database write transaction: the trusted clock is sampled after
    // BEGIN IMMEDIATE has excluded competing writers, and the one sample
    // governs authorization, continuity checking and every item's
    // recorded application time alike.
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
      if (!item.eventId || typeof item.eventId !== "string") {
        throw new StoreError("events require a non-empty unique event identity");
      }
      if (seenIds.has(item.eventId)) {
        throw new StoreError("duplicate event identity within a transaction group");
      }
      seenIds.add(item.eventId);
      if (!ADMITTED_KINDS.includes(item.kind)) {
        throw new StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only");
      }
      if (!Buffer.isBuffer(item.eventBytes)) {
        throw new TypeError("event bytes must be bytes");
      }
      const proofCopy: Record<string, Buffer | null> = {};
      for (const [role, proof] of Object.entries(item.proofs ?? {}) as [string, Buffer | null][]) {
        if (!role) {
          throw new StoreError("proof roles must be non-empty strings");
        }
        proofCopy[role] = proof === null || proof === undefined ? null : Buffer.from(proof);
      }
      prepared.push({ eventId: item.eventId, eventBytes: Buffer.from(item.eventBytes), kind: item.kind, proofs: proofCopy });
    }

    this.conn.exec("BEGIN IMMEDIATE");
    try {
      const sample = timeSource();
      validateTimeMs(sample);
      const nowMs = sample;
      const priorTime = this.maxObserved();
      if (nowMs < priorTime) {
        this.conn.exec("ROLLBACK");
        return { committed: false, position: this.count(), reason: "clock_rollback" };
      }
      const priors = prepared.map((item) => {
        const row = this.conn
          .prepare("SELECT event_bytes FROM mmf_store_events WHERE event_id=?")
          .get(item.eventId) as { event_bytes: Buffer | Uint8Array } | undefined;
        return { item, row };
      });
      const existing = priors.filter((p) => p.row !== undefined);
      const head = this.count();
      if (existing.length > 0) {
        const allRedelivered =
          existing.length === prepared.length &&
          existing.every((p) => Buffer.from(p.row!.event_bytes as Uint8Array).equals(p.item.eventBytes));
        if (allRedelivered) {
          this.conn
            .prepare("INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)")
            .run(Math.max(priorTime, nowMs));
          this.conn.exec("COMMIT");
          return { committed: true, position: head, reason: "idempotent_redelivery" };
        }
        this.conn.exec("ROLLBACK");
        return { committed: false, position: head, reason: "event_conflict" };
      }
      if (expectedPosition !== head) {
        this.conn.exec("ROLLBACK");
        return { committed: false, position: head, reason: "position_conflict" };
      }
      const snapshot = this.loadEvents();
      const refusal = authorize(snapshot, nowMs);
      if (refusal !== null) {
        this.conn.exec("ROLLBACK");
        return { committed: false, position: head, reason: refusal };
      }
      prepared.forEach((item, index) => {
        const position = head + 1 + index;
        this.conn
          .prepare(
            "INSERT INTO mmf_store_events (position, event_id, kind, event_bytes, applied_at_ms) VALUES (?, ?, ?, ?, ?)",
          )
          .run(position, item.eventId, item.kind, new Uint8Array(item.eventBytes), nowMs);
        for (const [role, proof] of Object.entries(item.proofs)) {
          this.conn
            .prepare("INSERT INTO mmf_store_proofs (position, role, proof) VALUES (?, ?, ?)")
            .run(position, role, proof === null ? null : new Uint8Array(proof));
        }
      });
      this.conn
        .prepare("INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)")
        .run(Math.max(priorTime, nowMs));
      this.conn.exec("COMMIT");
      return { committed: true, position: head + prepared.length, reason: "committed" };
    } catch (exc) {
      try {
        this.conn.exec("ROLLBACK");
      } catch {
        // already rolled back
      }
      throw exc;
    }
  }
}
