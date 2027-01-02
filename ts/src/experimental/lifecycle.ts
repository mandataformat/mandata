/**
 * P7 lifecycle state machinery: the transition service (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the full contract
 * narrative. One component with one transition table: every transition is
 * exactly one canonical lifecycle-event artifact committed through the
 * authoritative store's transact with its evidence inside the same atomic
 * act, every precondition evaluates inside the store's serialization
 * against the authoritative snapshot, and state reconstruction is the
 * fold, so recovery IS reconstruction.
 *
 * Single-threaded runtime note: JavaScript linearizes synchronous
 * execution trivially within one process, which changes nothing about the
 * contract. Cross-process serialization is the backing store's property,
 * and the SQLite backing demonstrates it exactly as in Python.
 */

import { createHash, timingSafeEqual } from "node:crypto";

import { openSqliteDatabase } from "./sqliteopen";

import { decodeArtifact, encodeArtifact } from "./artifacts";
import { CommitmentOpening, createCommitment, encodeContext, recomputeCommitment, VERSION_CONTEXT_SCHEMA } from "./commitments";
import {
  foldLifecycleEvents,
  LifecycleState,
  occurrenceState,
  registrationKey,
} from "./lifecyclefold";
import {
  APPROVAL_ARTIFACT_SCHEMA,
  LIFECYCLE_EVENT_SCHEMA,
  OBSERVATION_OUTCOMES,
  TRANSITIONS,
  VERSION_COMMITMENT_PROFILE,
  VERSION_COMMITMENT_PURPOSE,
  VERSION_COMMITMENT_SLOT,
  VOID_CAUSES,
} from "./lifecycleschemas";
import { validateTimeMs } from "./store";

export class LifecycleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LifecycleError";
  }
}

export interface TransitionOutcome {
  readonly accepted: boolean;
  readonly eventId: string;
  readonly refusal: string | null;
  readonly position: number;
}

export interface CommitmentOpeningLike {
  readonly commitment: Buffer;
  readonly purpose: string;
  readonly slot: string;
  readonly profile: string;
  factor(): Buffer;
  content(): Buffer;
  context(): Buffer;
}

/**
 * The durable persistence backend contract for custody material. Factors
 * enter at version recording and never leave except for in-boundary
 * recomputation; no event, log or representation carries them. Deployment
 * custody is infrastructure; this demonstrates the interface.
 */
export interface CustodyPersistence {
  persist(commitment: Buffer, opening: CommitmentOpeningLike): void;
  loadAll(): readonly [Buffer, CommitmentOpeningLike][];
}

/**
 * The reference custody boundary for version-commitment blinding factors.
 * Custody is deployment infrastructure: the contract's confidentiality
 * guarantee holds exactly as far as the custody boundary holds, and this
 * reference implementation demonstrates the interface, not production-grade
 * key management. Factors enter custody at version recording and never
 * leave it except for in-boundary recomputation; no event, log or public
 * representation carries them.
 *
 * The durability distinction is explicit because the guarantees differ
 * absolutely. Durable custody binds a persistence backend: material
 * survives process restart, and the ordering contract is meaningful.
 * Ephemeral custody is memory-only reference custody: its availability
 * guarantees die with the process, nothing it holds is recoverable after
 * restart, and no composition may present enforcement under ephemeral
 * custody as durable recovery capability. Ephemeral custody exists for
 * single-process demonstration and conformance generation, and the
 * durability property says which kind is in use so the distinction is
 * inspectable rather than assumed.
 */
export class FactorCustody {
  private readonly factors = new Map<string, CommitmentOpeningLike>();
  private readonly persistence: CustodyPersistence | null;

  constructor(persistence?: CustodyPersistence | null) {
    this.persistence = persistence ?? null;
    if (this.persistence !== null) {
      for (const [commitment, opening] of this.persistence.loadAll()) {
        this.factors.set(commitment.toString("hex"), opening);
      }
    }
  }

  retain(commitment: Buffer, opening: CommitmentOpeningLike): void {
    if (!Buffer.isBuffer(commitment) || commitment.length !== 32) {
      throw new LifecycleError("custody keys are 32-byte commitment digests");
    }
    if (this.persistence !== null) {
      // Durable write BEFORE the in-memory retention, and always before the
      // dependent transition commits: the ordering is the custody
      // architecture's contract, and a backend failure propagates before
      // any authority-bearing state advances.
      this.persistence.persist(commitment, opening);
    }
    this.factors.set(commitment.toString("hex"), opening);
  }

  openingFor(commitment: Buffer): CommitmentOpeningLike | undefined {
    return this.factors.get(commitment.toString("hex"));
  }

  /**
   * Test and recovery-conservation inspection surface: the count of
   * committed versions whose material is present. Never exposes material.
   */
  hasOpening(commitment: Buffer): boolean {
    return this.factors.has(commitment.toString("hex"));
  }

  verifyContent(commitment: Buffer, contentBytes: Buffer): boolean {
    const opening = this.factors.get(commitment.toString("hex"));
    if (opening === undefined) {
      return false;
    }
    const recomputed = recomputeCommitment(
      opening.purpose,
      opening.slot,
      opening.context(),
      contentBytes,
      opening.factor(),
      opening.profile,
    );
    return timingSafeEqual(recomputed, commitment);
  }

  /**
   * Which custody class this boundary is: "durable" with a persistence
   * backend bound, "ephemeral" without. The distinction is part of the
   * custody posture the architecture requires deployments to state, and
   * reporting surfaces carry it so ephemeral enforcement is never
   * presented as durable recovery. Ephemeral custody's availability
   * guarantees die with the process; nothing it holds is recoverable
   * after restart.
   */
  get durability(): string {
    return this.persistence !== null ? "durable" : "ephemeral";
  }

  /**
   * The dispatch-enforcement query: is mandatory opening material for
   * this commitment both present AND consistent, where consistent means
   * the retained material recomputes exactly the commitment it is held
   * under. Presence without consistency is corruption or tampering, not
   * availability.
   */
  openingConsistent(commitment: Buffer): boolean {
    const opening = this.factors.get(commitment.toString("hex"));
    if (opening === undefined) {
      return false;
    }
    const recomputed = recomputeCommitment(
      opening.purpose,
      opening.slot,
      opening.context(),
      opening.content(),
      opening.factor(),
      opening.profile,
    );
    return timingSafeEqual(recomputed, commitment);
  }
}

/**
 * Reference durable persistence backend for custody material, SQLite
 * backed under the same write-ahead discipline as the authoritative
 * store. Every write is its own committed transaction, so process death
 * between the write and the dependent lifecycle commit still leaves the
 * material durable, which is the ordering contract's point. This is
 * deployment-secret infrastructure in composition: the reference
 * demonstrates the persistence ordering, not production key management.
 */
export class SqliteFactorPersistence implements CustodyPersistence {
  private readonly db: import("node:sqlite").DatabaseSync;

  constructor(path: string) {
    // The same open discipline as the authoritative store backing: the
    // custody database is exactly as shared across processes, because the
    // dispatching processes recover material through it concurrently.
    this.db = openSqliteDatabase(path);
    this.db.exec("PRAGMA journal_mode=WAL");
    this.db.exec("PRAGMA synchronous=FULL");
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS custody (" +
        "commitment BLOB PRIMARY KEY, purpose TEXT NOT NULL, slot TEXT NOT NULL, " +
        "profile TEXT NOT NULL, context BLOB NOT NULL, content BLOB NOT NULL, factor BLOB NOT NULL)",
    );
  }

  persist(commitment: Buffer, opening: CommitmentOpeningLike): void {
    this.db
      .prepare("INSERT OR REPLACE INTO custody VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(commitment, opening.purpose, opening.slot, opening.profile, opening.context(), opening.content(), opening.factor());
  }

  loadAll(): readonly [Buffer, CommitmentOpeningLike][] {
    const rows = this.db
      .prepare("SELECT commitment, purpose, slot, profile, context, content, factor FROM custody")
      .all() as unknown as Array<{
      commitment: Uint8Array;
      purpose: string;
      slot: string;
      profile: string;
      context: Uint8Array;
      content: Uint8Array;
      factor: Uint8Array;
    }>;
    return rows.map((row) => {
      const commitment = Buffer.from(row.commitment);
      const opening = new CommitmentOpening({
        commitment,
        purpose: row.purpose,
        slot: row.slot,
        profile: row.profile,
        context: Buffer.from(row.context),
        content: Buffer.from(row.content),
        factor: Buffer.from(row.factor),
      });
      return [commitment, opening as CommitmentOpeningLike];
    });
  }

  close(): void {
    this.db.close();
  }
}

export function versionCommitmentContext(domain: string, lineage: string, versionNumber: number): Buffer {
  if (!domain || !lineage || versionNumber < 1) {
    throw new LifecycleError("version commitment context requires domain, lineage and positive position");
  }
  return encodeContext(VERSION_CONTEXT_SCHEMA, {
    trust_domain: domain,
    lineage,
    version_number: versionNumber,
  });
}

export type AuthorityVerifier = (actBytes: Buffer, proofs: Record<string, Buffer | null>) => true | string;
export type SigningChannel = (actBytes: Buffer) => Record<string, Buffer | null> | null;

export interface PresentTenseInputs {
  mandateValidity(input: PresentTenseCall): true | string;
  revocationEffectiveness(input: PresentTenseCall): true | string;
  anchoringAssurance(input: PresentTenseCall): true | string;
}

export interface PresentTenseCall {
  readonly state: unknown;
  readonly lineage: string;
  readonly version: Buffer;
  readonly transaction: string;
  readonly nowMs: number;
}

export type ReconciliationVerifier = (input: {
  transaction: string;
  outcome: string;
  evidence: Buffer;
  state: unknown;
}) => true | string;

export interface LifecycleConfig {
  readonly trustDomain: string;
  readonly authorityVerifier?: AuthorityVerifier | null;
  readonly haltTtlMs?: number;
  readonly authorizationTtlMs?: number;
  readonly presentTense?: PresentTenseInputs | null;
  readonly reconciliationVerifier?: ReconciliationVerifier | null;
}

interface StoreLike {
  transact(
    expectedPosition: number,
    eventId: string,
    eventBytes: Buffer,
    kind: string,
    nowMs: number,
    authorize: (history: readonly unknown[]) => string | null,
    proofs?: Record<string, Buffer | null> | null,
  ): { committed: boolean; position: number; reason: string };
  eventsTo(position?: number): readonly unknown[];
  headPosition(): number;
}

export class LifecycleService {
  private readonly store: StoreLike;
  private readonly custody: FactorCustody;
  private readonly domain: string;
  private readonly verifier: AuthorityVerifier | null;
  private readonly haltTtlMs: number;
  private readonly authorizationTtlMs: number;
  private readonly presentTense: PresentTenseInputs | null;
  private readonly reconciliationVerifier: ReconciliationVerifier | null;

  constructor(store: StoreLike, custody: FactorCustody, config: LifecycleConfig) {
    for (const method of ["transact", "eventsTo", "headPosition"] as const) {
      if (typeof (store as unknown as Record<string, unknown>)[method] !== "function") {
        throw new LifecycleError(`the lifecycle machine requires an authoritative store providing ${method}`);
      }
    }
    if (!(custody instanceof FactorCustody)) {
      throw new LifecycleError("the lifecycle machine requires a factor custody boundary");
    }
    if (!config.trustDomain || typeof config.trustDomain !== "string") {
      throw new LifecycleError("the trust domain is required");
    }
    if (config.presentTense != null) {
      for (const method of ["mandateValidity", "revocationEffectiveness", "anchoringAssurance"] as const) {
        if (typeof config.presentTense[method] !== "function") {
          throw new LifecycleError(`the present-tense composition must provide ${method}`);
        }
      }
    }
    if (config.reconciliationVerifier != null && typeof config.reconciliationVerifier !== "function") {
      throw new LifecycleError("the reconciliation verifier must be callable when supplied");
    }
    this.presentTense = config.presentTense ?? null;
    this.reconciliationVerifier = config.reconciliationVerifier ?? null;
    this.store = store;
    this.custody = custody;
    this.domain = config.trustDomain;
    this.verifier = config.authorityVerifier ?? null;
    this.haltTtlMs = config.haltTtlMs ?? 3_600_000;
    this.authorizationTtlMs = config.authorizationTtlMs ?? 600_000;
    for (const [name, value] of [
      ["haltTtlMs", this.haltTtlMs],
      ["authorizationTtlMs", this.authorizationTtlMs],
    ] as const) {
      if (!Number.isInteger(value) || value <= 0) {
        throw new LifecycleError(`${name} must be a positive integer millisecond value`);
      }
    }
  }

  private storeEvents(): readonly import("./store").AppliedEvent[] {
    return this.store.eventsTo() as readonly import("./store").AppliedEvent[];
  }

  private verifyAuthority(eventBytes: Buffer, proofs: Record<string, Buffer | null> | null): string | null {
    if (this.verifier === null) {
      return "no authority verification is configured: authority-granting transitions fail closed";
    }
    let verdict: true | string;
    try {
      verdict = this.verifier(eventBytes, proofs ?? {});
    } catch (exc) {
      return `authority verification unavailable: ${(exc as Error).name}`;
    }
    if (verdict === true) {
      return null;
    }
    return verdict;
  }

  private resolveProofs(
    fields: Record<string, unknown>,
    proofs: Record<string, Buffer | null> | null,
    sign: SigningChannel | null,
  ): Record<string, Buffer | null> | null {
    if (proofs !== null && sign !== null) {
      throw new LifecycleError("present proofs or a signing channel, never both");
    }
    if (sign !== null) {
      const produced = sign(encodeArtifact(LIFECYCLE_EVENT_SCHEMA, fields as never));
      if (produced !== null && typeof produced !== "object") {
        throw new LifecycleError("the signing channel must return a proofs mapping or null");
      }
      return produced;
    }
    return proofs;
  }

  private commit(
    fields: Record<string, unknown>,
    proofs: Record<string, Buffer | null> | null,
    nowMs: number,
    authorize: (state: LifecycleState) => string | null,
  ): TransitionOutcome {
    const eventBytes = encodeArtifact(LIFECYCLE_EVENT_SCHEMA, fields as never);
    const captured: string[] = [];
    const result = this.store.transact(
      fields["expected_position"] as number,
      fields["event_id"] as string,
      eventBytes,
      "lifecycle-event",
      nowMs,
      (snapshot) => {
        const refusal = authorize(foldLifecycleEvents(snapshot as never));
        if (refusal !== null) {
          captured.push(refusal);
        }
        return refusal;
      },
      proofs ?? {},
    );
    if (result.committed) {
      return { accepted: true, eventId: fields["event_id"] as string, refusal: null, position: result.position };
    }
    return {
      accepted: false,
      eventId: fields["event_id"] as string,
      refusal: captured.length > 0 ? captured[0] : result.reason,
      position: result.position,
    };
  }

  private baseFields(transition: string, eventId: string, nowMs: number): Record<string, unknown> {
    if (!(TRANSITIONS as readonly string[]).includes(transition)) {
      throw new LifecycleError(`unknown transition ${transition}`);
    }
    if (!eventId || typeof eventId !== "string") {
      throw new LifecycleError("events require a non-empty unique identity");
    }
    return {
      trust_domain: this.domain,
      transition,
      event_id: eventId,
      principal_identity: null,
      origination_authority: null,
      instruction_identifier: null,
      original_content_commitment: null,
      recurrence_authorization: null,
      entitlement_identity: null,
      lineage: null,
      version: null,
      predecessor_version: null,
      version_number: null,
      version_content_commitment: null,
      occurrence_identity: null,
      recurring: null,
      transaction: null,
      approval_identity: null,
      approval_binding_version: null,
      approval_valid_until_ms: null,
      approval_occurrence_binding: null,
      authorization_identity: null,
      claimant: null,
      cause: null,
      detail: null,
      observation_outcome: null,
      observation_evidence_commitment: null,
      reconciliation_evidence_commitment: null,
      consuming_authorization: null,
      origination_mode: null,
      expected_position: this.store.headPosition(),
      boundary_time_ms: nowMs,
    };
  }

  /**
   * The section 4.7 composition, consumed inside the serialization at every
   * authority-granting boundary that requires it. P7 implements none of the
   * underlying verifications: mandate validity belongs to the enforcement
   * layer, revocation and suspension state to P5, anchoring assurance to
   * P6. What P7 owns is the coordination, and the coordination is
   * fail-closed: the determinations are actively consumed at the decision
   * boundary rather than assumed, and any input absent, erroneous or
   * negative refuses the boundary.
   */
  private consumePresentTense(
    state: unknown,
    lineage: string,
    version: Buffer,
    transaction: string,
    nowMs: number,
  ): string | null {
    const pt = this.presentTense;
    if (pt === null) {
      return (
        "present-tense authority composition is not configured: mandate validity, " +
        "revocation effectiveness and anchoring assurance are consumed determinations, " +
        "never assumptions, and the boundary fails closed without them"
      );
    }
    for (const method of ["mandateValidity", "revocationEffectiveness", "anchoringAssurance"] as const) {
      const fn = pt[method];
      if (typeof fn !== "function") {
        return `the present-tense input ${method} is unavailable: the boundary fails closed`;
      }
      let verdict: true | string;
      try {
        verdict = fn.call(pt, { state, lineage, version, transaction, nowMs });
      } catch {
        return `the present-tense input ${method} errored during evaluation: the boundary fails closed`;
      }
      if (verdict !== true) {
        const detail = typeof verdict === "string" ? verdict : "the determination is negative or unavailable";
        return `present-tense input ${method}: ${detail}`;
      }
    }
    return null;
  }

  private presentTenseState(lin: { state: string; stateEnteredAtMs: number }, nowMs: number): string {
    // Expiry is a time fact, not a storage fact: a halted lineage whose
    // window has lapsed under trusted boundary time IS expired for every
    // executability question, whether or not any expire event is recorded.
    if (lin.state === "cancelled" || lin.state === "expired" || lin.state === "executed") {
      return lin.state;
    }
    if (lin.state === "halted" && nowMs > lin.stateEnteredAtMs + this.haltTtlMs) {
      return "expired";
    }
    return lin.state;
  }

  private executabilityRefusal(
    state: LifecycleState,
    lineageId: string,
    version: Buffer,
    nowMs: number,
  ): string | null {
    const lin = state.lineages.get(lineageId);
    if (lin === undefined) {
      return "unknown lineage";
    }
    if (lin.headVersion === null || !lin.headVersion.equals(version)) {
      return "the referenced version is not the current eligible head of its lineage";
    }
    const present = this.presentTenseState(lin, nowMs);
    if (present !== "active") {
      return `the lineage is in execution-blocking state ${present}`;
    }
    return null;
  }

  registerOrigination(args: {
    eventId: string;
    principalIdentity: string;
    originationAuthority: string;
    instructionIdentifier: string;
    originalContentCommitment: Buffer;
    recurrenceAuthorization: boolean;
    entitlementIdentity: string;
    authenticated: boolean;
    proofs?: Record<string, Buffer | null> | null;
    sign?: SigningChannel | null;
    nowMs: number;
  }): TransitionOutcome {
    for (const [name, value] of [
      ["principalIdentity", args.principalIdentity],
      ["originationAuthority", args.originationAuthority],
      ["instructionIdentifier", args.instructionIdentifier],
      ["entitlementIdentity", args.entitlementIdentity],
    ] as const) {
      if (!value || typeof value !== "string") {
        throw new LifecycleError(`${name} is required`);
      }
    }
    if (!Buffer.isBuffer(args.originalContentCommitment) || args.originalContentCommitment.length !== 32) {
      throw new LifecycleError("the original content commitment must be a 32-byte digest");
    }
    validateTimeMs(args.nowMs);
    const mode = args.authenticated ? "authenticated" : "legacy";
    const fields = this.baseFields("origination-registration", args.eventId, args.nowMs);
    Object.assign(fields, {
      principal_identity: args.principalIdentity,
      origination_authority: args.originationAuthority,
      instruction_identifier: args.instructionIdentifier,
      original_content_commitment: args.originalContentCommitment,
      recurrence_authorization: args.recurrenceAuthorization,
      entitlement_identity: args.entitlementIdentity,
      origination_mode: mode,
    });
    const key = registrationKey(args.principalIdentity, args.originationAuthority, args.instructionIdentifier);
    const proofs = this.resolveProofs(fields, args.proofs ?? null, args.sign ?? null);
    const eventBytes = encodeArtifact(LIFECYCLE_EVENT_SCHEMA, fields as never);

    return this.commit(fields, proofs, args.nowMs, (state) => {
      if (args.authenticated) {
        const authRefusal = this.verifyAuthority(eventBytes, proofs);
        if (authRefusal !== null) {
          return authRefusal;
        }
      }
      const existing = state.registrations.get(key);
      if (existing !== undefined) {
        const identical =
          existing.originalContentCommitment.equals(args.originalContentCommitment) &&
          existing.recurrenceAuthorization === args.recurrenceAuthorization &&
          existing.entitlementIdentity === args.entitlementIdentity &&
          existing.originationMode === mode;
        if (identical) {
          return null; // idempotent re-registration: no new entitlement
        }
        return (
          "conflicting registration: this key already carries a different value; " +
          "refused without modifying the existing registration or any derived authority"
        );
      }
      return null;
    });
  }

  propose(args: {
    eventId: string;
    lineage: string | null;
    contentCommitment: Buffer;
    detail: string;
    nowMs: number;
  }): TransitionOutcome {
    if (!Buffer.isBuffer(args.contentCommitment) || args.contentCommitment.length !== 32) {
      throw new LifecycleError("the proposed content commitment must be a 32-byte digest");
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("proposal", args.eventId, args.nowMs);
    Object.assign(fields, {
      lineage: args.lineage,
      version_content_commitment: args.contentCommitment,
      detail: args.detail,
    });
    return this.commit(fields, null, args.nowMs, () => null);
  }

  registerLineage(args: {
    eventId: string;
    lineage: string;
    principalIdentity: string;
    originationAuthority: string;
    instructionIdentifier: string;
    recurring: boolean;
    proofs?: Record<string, Buffer | null> | null;
    nowMs: number;
  }): TransitionOutcome {
    if (!args.lineage || typeof args.lineage !== "string") {
      throw new LifecycleError("the lineage identity is required");
    }
    validateTimeMs(args.nowMs);
    const key = registrationKey(args.principalIdentity, args.originationAuthority, args.instructionIdentifier);
    const fields = this.baseFields("lineage-registration", args.eventId, args.nowMs);
    const optimistic = foldLifecycleEvents(this.storeEvents());
    const registration = optimistic.registrations.get(key);
    Object.assign(fields, {
      lineage: args.lineage,
      origination_mode: registration ? registration.originationMode : "legacy",
      recurring: registration ? registration.recurrenceAuthorization : args.recurring,
    });
    return this.commit(fields, args.proofs ?? null, args.nowMs, (state) => {
      if (state.lineages.has(args.lineage)) {
        return "duplicate lineage registration";
      }
      const reg = state.registrations.get(key);
      if (reg === undefined) {
        return "no origination registration exists for this key: unregistered lineages carry no authority";
      }
      if (reg.entitlementIdentity !== args.lineage) {
        return "the lineage identity does not match the registration's entitlement identity";
      }
      return null;
    });
  }

  correct(args: {
    eventId: string;
    lineage: string;
    contentBytes: Buffer;
    proofs?: Record<string, Buffer | null> | null;
    sign?: SigningChannel | null;
    nowMs: number;
  }): TransitionOutcome {
    if (!args.lineage || typeof args.lineage !== "string") {
      throw new LifecycleError("the lineage identity is required");
    }
    if (!Buffer.isBuffer(args.contentBytes) || args.contentBytes.length === 0) {
      throw new LifecycleError("corrected content must be non-empty canonical bytes");
    }
    validateTimeMs(args.nowMs);
    const state = foldLifecycleEvents(this.storeEvents());
    const lin = state.lineages.get(args.lineage);
    if (lin === undefined) {
      throw new LifecycleError("cannot correct an unknown lineage");
    }
    const nextNumber = lin.headVersionNumber + 1;
    const opening = createCommitment(
      VERSION_COMMITMENT_PROFILE,
      VERSION_COMMITMENT_PURPOSE,
      VERSION_COMMITMENT_SLOT,
      versionCommitmentContext(this.domain, args.lineage, nextNumber),
      args.contentBytes,
    );
    const versionDigest = opening.commitment;
    const predecessor = lin.headVersion;

    const fields = this.baseFields("version-recording", args.eventId, args.nowMs);
    Object.assign(fields, {
      lineage: args.lineage,
      version: versionDigest,
      predecessor_version: predecessor,
      version_number: nextNumber,
      version_content_commitment: versionDigest,
    });
    const proofs = this.resolveProofs(fields, args.proofs ?? null, args.sign ?? null);
    const eventBytes = encodeArtifact(LIFECYCLE_EVENT_SCHEMA, fields as never);

    const correctionAuthorize = (authState: import("./lifecyclefold").LifecycleState): string | null => {
      const authRefusal = this.verifyAuthority(eventBytes, proofs);
      if (authRefusal !== null) {
        return authRefusal;
      }
      const authLin = authState.lineages.get(args.lineage);
      if (authLin === undefined) {
        return "unknown lineage";
      }
      const present = this.presentTenseState(authLin, args.nowMs);
      if (present === "cancelled" || present === "expired" || present === "executed") {
        return `terminal lineage state ${present} admits no correction`;
      }
      const headsDiffer =
        authLin.headVersion === null
          ? predecessor !== null
          : predecessor === null || !authLin.headVersion.equals(predecessor);
      if (headsDiffer) {
        return "the predecessor this correction references is no longer the head: a concurrent correction linearized first";
      }
      if (authLin.headVersionNumber + 1 !== nextNumber) {
        return "version number discontinuity";
      }
      return null;
    };
    // The custody architecture's ordering contract, enforced: confidential
    // material persists BEFORE the authority transition that depends on it,
    // never after. retain() writes through the persistence backend first
    // and throws on failure, so a failed confidential-store write refuses
    // the correction here with nothing committed. A factor retained for a
    // version whose commit then loses a race binds nothing, because no
    // committed artifact references it: persistence first is mandatory
    // precisely because that direction is benign.
    this.custody.retain(versionDigest, opening);
    return this.commit(fields, proofs, args.nowMs, correctionAuthorize as never);
  }

  halt(args: { eventId: string; lineage: string; detail: string; nowMs: number }): TransitionOutcome {
    if (!args.lineage) {
      throw new LifecycleError("the lineage identity is required");
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("halt", args.eventId, args.nowMs);
    Object.assign(fields, { lineage: args.lineage, detail: args.detail });
    return this.commit(fields, null, args.nowMs, (state) => {
      const lin = state.lineages.get(args.lineage);
      if (lin === undefined) {
        return "unknown lineage";
      }
      const present = this.presentTenseState(lin, args.nowMs);
      if (present === "cancelled" || present === "expired" || present === "executed") {
        return `terminal lineage state ${present} admits no halt`;
      }
      return null;
    });
  }

  cancel(args: {
    eventId: string;
    lineage: string;
    proofs?: Record<string, Buffer | null> | null;
    sign?: SigningChannel | null;
    nowMs: number;
  }): TransitionOutcome {
    if (!args.lineage) {
      throw new LifecycleError("the lineage identity is required");
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("cancel", args.eventId, args.nowMs);
    Object.assign(fields, { lineage: args.lineage });
    const proofs = this.resolveProofs(fields, args.proofs ?? null, args.sign ?? null);
    const eventBytes = encodeArtifact(LIFECYCLE_EVENT_SCHEMA, fields as never);
    return this.commit(fields, proofs, args.nowMs, (state) => {
      const authRefusal = this.verifyAuthority(eventBytes, proofs);
      if (authRefusal !== null) {
        return authRefusal;
      }
      const lin = state.lineages.get(args.lineage);
      if (lin === undefined) {
        return "unknown lineage";
      }
      if (lin.state === "cancelled") {
        return null; // idempotent: cancellation of the cancelled is the same fact
      }
      if (lin.state === "expired" || lin.state === "executed") {
        return `lineage state ${lin.state} is already terminal`;
      }
      return null;
    });
  }

  expire(args: { eventId: string; lineage: string; nowMs: number }): TransitionOutcome {
    if (!args.lineage) {
      throw new LifecycleError("the lineage identity is required");
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("expire", args.eventId, args.nowMs);
    Object.assign(fields, { lineage: args.lineage });
    return this.commit(fields, null, args.nowMs, (state) => {
      const lin = state.lineages.get(args.lineage);
      if (lin === undefined) {
        return "unknown lineage";
      }
      if (lin.state === "cancelled" || lin.state === "expired" || lin.state === "executed") {
        return `lineage state ${lin.state} is already terminal`;
      }
      if (this.presentTenseState(lin, args.nowMs) !== "expired") {
        return "trusted time shows no lapse: expiry is a time fact and cannot be recorded into existence";
      }
      return null;
    });
  }

  intakeApproval(args: {
    eventId: string;
    approvalBytes: Buffer;
    proofs?: Record<string, Buffer | null> | null;
    sign?: SigningChannel | null;
    nowMs: number;
  }): TransitionOutcome {
    if (!Buffer.isBuffer(args.approvalBytes) || args.approvalBytes.length === 0) {
      throw new LifecycleError("the approval artifact must be non-empty bytes");
    }
    validateTimeMs(args.nowMs);
    let artifact: Record<string, unknown>;
    try {
      const registry = new Map([["approval-artifact\x001", APPROVAL_ARTIFACT_SCHEMA]]);
      artifact = decodeArtifact(args.approvalBytes, registry)[1] as Record<string, unknown>;
    } catch (exc) {
      throw new LifecycleError(`the approval artifact does not decode strictly: ${(exc as Error).message}`);
    }
    const approvalId = artifact["approval_identity"] as string;
    const versionBinding = artifact["version_binding"] as Buffer;
    let proofs = args.proofs ?? null;
    if (args.sign) {
      proofs = args.sign(args.approvalBytes);
    }
    const occurrenceBinding = (artifact["occurrence_binding"] as string | null) ?? null;
    if (occurrenceBinding !== null && occurrenceBinding === "") {
      throw new LifecycleError("an occurrence binding, when present, must be a non-empty identity");
    }
    const fields = this.baseFields("approval-intake", args.eventId, args.nowMs);
    Object.assign(fields, {
      approval_identity: approvalId,
      approval_binding_version: versionBinding,
      approval_valid_until_ms: artifact["valid_until_ms"],
      approval_occurrence_binding: occurrenceBinding,
      detail: artifact["approving_authority"],
    });
    return this.commit(fields, proofs, args.nowMs, (state) => {
      const authRefusal = this.verifyAuthority(args.approvalBytes, proofs);
      if (authRefusal !== null) {
        return authRefusal;
      }
      if (state.approvals.has(approvalId)) {
        return "duplicate approval identity";
      }
      const target = state.versions.get(versionBinding.toString("hex"));
      if (target === undefined) {
        return "the approval binds a version that does not exist";
      }
      if (target.retired) {
        return "the approval binds a retired version: supersession invalidates approval exactly as it invalidates the instruction";
      }
      const lin = state.lineages.get(target.lineage);
      if (lin === undefined || lin.headVersion === null || !lin.headVersion.equals(versionBinding)) {
        return "the approval binds a version that is not the current head of its lineage";
      }
      if ((artifact["valid_until_ms"] as number) <= args.nowMs) {
        return "the approval is already expired at intake";
      }
      // The occurrence-binding discipline of section 4.1, validated at
      // intake so malformed artifacts never enter the evidence chain:
      // recurring instructions require per-execution approvals binding the
      // occurrence identity; one-shot lineages have no occurrences.
      if (lin.recurring && occurrenceBinding === null) {
        return (
          "approvals for recurring instructions must bind the occurrence identity: " +
          "an occurrence identifier alone is never sufficient authority, and an " +
          "unbound approval establishes nothing"
        );
      }
      if (!lin.recurring && occurrenceBinding !== null) {
        return "occurrence bindings are meaningless for a one-shot lineage";
      }
      return null;
    });
  }

  authorize(args: {
    eventId: string;
    transaction: string;
    lineage: string;
    version: Buffer;
    approvalIdentity: string | null;
    authorizationIdentity: string;
    occurrenceIdentity?: string | null;
    nowMs: number;
  }): TransitionOutcome {
    for (const [name, value] of [
      ["transaction", args.transaction],
      ["lineage", args.lineage],
      ["authorizationIdentity", args.authorizationIdentity],
    ] as const) {
      if (!value || typeof value !== "string") {
        throw new LifecycleError(`${name} is required`);
      }
    }
    if (!Buffer.isBuffer(args.version) || args.version.length !== 32) {
      throw new LifecycleError("the version reference must be a 32-byte commitment digest");
    }
    validateTimeMs(args.nowMs);
    const occurrence = args.occurrenceIdentity ?? null;
    const fields = this.baseFields("authorization", args.eventId, args.nowMs);
    Object.assign(fields, {
      transaction: args.transaction,
      lineage: args.lineage,
      version: args.version,
      approval_identity: args.approvalIdentity,
      authorization_identity: args.authorizationIdentity,
      consuming_authorization: args.approvalIdentity ? args.authorizationIdentity : null,
      occurrence_identity: occurrence,
    });
    return this.commit(fields, null, args.nowMs, (state) => {
      if (state.attempts.has(args.transaction)) {
        return "this transaction identity already carries lifecycle state";
      }
      const refusal = this.executabilityRefusal(state, args.lineage, args.version, args.nowMs);
      if (refusal !== null) {
        return refusal;
      }
      let approval = null;
      if (args.approvalIdentity !== null) {
        approval = state.approvals.get(args.approvalIdentity) ?? null;
        if (approval === null) {
          return "the approval does not exist";
        }
        if (approval.consumed) {
          return (
            "the approval is already consumed: consumption is final under every " +
            "outcome and a consumed approval never authorizes again"
          );
        }
        if (!approval.versionBinding.equals(args.version)) {
          return "the approval binds a different version: approval transplant across versions refuses";
        }
        if (args.nowMs >= approval.validUntilMs) {
          // Validity is boundary-dependent, and this boundary is
          // authorization: the approval must be valid here exactly as at
          // intake and at claim, per section 4.7.
          return "the approval's validity window has lapsed at the authorization boundary";
        }
      }
      const lin = state.lineages.get(args.lineage);
      if (lin === undefined) {
        return "unknown lineage";
      }
      if (lin.recurring) {
        if (!occurrence) {
          return (
            "recurring instructions conserve per authenticated occurrence: " +
            "the occurrence identity is required and missing"
          );
        }
        // The occurrence identifier alone is never sufficient authority.
        // The independently established occurrence is the one an
        // occurrence-bound approval establishes.
        if (approval === null) {
          return (
            "recurring execution requires an occurrence-bound approval: " +
            "the occurrence identifier alone carries no authority"
          );
        }
        if (approval.occurrenceBinding !== occurrence) {
          return (
            "the approval does not bind this occurrence: one occurrence's approval " +
            "cannot be spent on another or skipped across occurrences"
          );
        }
        const [occState] = occurrenceState(lin, occurrence);
        if (occState !== "free") {
          return (
            `the occurrence entitlement is ${occState}: one recurring authorization ` +
            "cannot be spent twice on the same occurrence"
          );
        }
      } else if (occurrence !== null) {
        return "occurrence identity is meaningless for a one-shot lineage";
      } else if (lin.entitlement !== "free") {
        return (
          `the lineage entitlement is ${lin.entitlement}: no simultaneous exercisable ` +
          "entitlement can exist for a one-shot lineage"
        );
      }
      // Every local precondition passed. Now the section 4.7 composition,
      // actively consumed at this serialized boundary, fail-closed.
      return this.consumePresentTense(state, args.lineage, args.version, args.transaction, args.nowMs);
    });
  }

  claim(args: { eventId: string; transaction: string; claimant: string; nowMs: number }): TransitionOutcome {
    if (!args.transaction || !args.claimant) {
      throw new LifecycleError("transaction and claimant are required");
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("claim", args.eventId, args.nowMs);
    Object.assign(fields, { transaction: args.transaction, claimant: args.claimant });
    const optimistic = foldLifecycleEvents(this.storeEvents());
    const att = optimistic.attempts.get(args.transaction);
    if (att !== undefined) {
      Object.assign(fields, { lineage: att.lineage, version: att.version });
    }
    return this.commit(fields, null, args.nowMs, (state) => {
      const attempt = state.attempts.get(args.transaction);
      if (attempt === undefined) {
        return "unknown transaction";
      }
      if (attempt.state !== "authorized") {
        return (
          `the attempt is in state ${attempt.state}, not authorized: one live claimant per ` +
          "attempt, and dispatch authority cannot be duplicated"
        );
      }
      const refusal = this.executabilityRefusal(state, attempt.lineage, attempt.version, args.nowMs);
      if (refusal !== null) {
        return refusal;
      }
      if (args.nowMs > attempt.authorizedAtMs + this.authorizationTtlMs) {
        return "the authorization's validity window has lapsed under trusted time";
      }
      if (attempt.consumedApproval !== null) {
        const approval = state.approvals.get(attempt.consumedApproval);
        if (
          approval === undefined ||
          !approval.consumed ||
          approval.consumingAuthorization !== attempt.authorizationIdentity
        ) {
          return (
            "the consumption binding is broken: the approval powering this authorization " +
            "was not validly consumed for this specific authorization"
          );
        }
        if (args.nowMs >= approval.validUntilMs) {
          return "the approval's own validity window has lapsed";
        }
      }
      const lin = state.lineages.get(attempt.lineage);
      if (lin === undefined) {
        return "unknown lineage";
      }
      if (lin.recurring) {
        const held = lin.occurrences.some((entry) => entry[2] === args.transaction && entry[1] === "reserved");
        if (!held) {
          return "the occurrence entitlement is not reserved against this attempt";
        }
      } else if (lin.entitlement !== "reserved" || lin.entitlementHolder !== args.transaction) {
        return "the entitlement is not reserved against this attempt";
      }
      // The claim precondition of section 4.4 is explicit: the boundary
      // re-verification passes in full INCLUDING the present-tense inputs
      // of section 4.7. Consumption here is as fail-closed as at
      // authorization.
      // The custody architecture's dispatch rule is enforced here because
      // this is the boundary it names: claim is where dispatch rights are
      // acquired, and before dispatch, unavailable mandatory opening
      // material blocks dispatch, because authorizing execution against
      // unrecoverable evidence manufactures exactly the unaccountable
      // execution the architecture exists to prevent. Presence is not
      // enough: the material must recompute the very commitment this
      // attempt executes against. After dispatch the temporal table
      // inverts, which is why this check exists only here: loss after
      // dispatch is an accountability limitation and never invalidates
      // what executed.
      if (!this.custody.hasOpening(attempt.version)) {
        return (
          "mandatory custody material unavailable before dispatch: the version this " +
          "attempt executes against has no opening material inside the custody boundary, " +
          "and dispatch against unrecoverable evidence refuses"
        );
      }
      if (!this.custody.openingConsistent(attempt.version)) {
        return (
          "custody material inconsistent with the committed version: the retained " +
          "opening material does not recompute the commitment this attempt executes " +
          "against, and dispatch against corruption refuses"
        );
      }
      return this.consumePresentTense(state, attempt.lineage, attempt.version, args.transaction, args.nowMs);
    });
  }

  void(args: { eventId: string; transaction: string; cause: string; nowMs: number }): TransitionOutcome {
    if (!(VOID_CAUSES as readonly string[]).includes(args.cause)) {
      throw new LifecycleError(`void cause must be one of the closed vocabulary, got ${args.cause}`);
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("void", args.eventId, args.nowMs);
    Object.assign(fields, { transaction: args.transaction, cause: args.cause });
    const optimistic = foldLifecycleEvents(this.storeEvents());
    const att = optimistic.attempts.get(args.transaction);
    if (att !== undefined) {
      Object.assign(fields, { lineage: att.lineage, version: att.version });
    }
    return this.commit(fields, null, args.nowMs, (state) => {
      const attempt = state.attempts.get(args.transaction);
      if (attempt === undefined) {
        return "unknown transaction";
      }
      if (attempt.state !== "authorized") {
        return (
          `the attempt is in state ${attempt.state}: void applies to authorized-unclaimed ` +
          "attempts only, and a claimed attempt is the uncertainty machinery's concern"
        );
      }
      if (attempt.claimant !== null) {
        return "the attempt has been claimed";
      }
      const lin = state.lineages.get(attempt.lineage);
      if (lin === undefined) {
        return "unknown lineage";
      }
      if (args.cause === "cancellation" && lin.state !== "cancelled") {
        return "a cancellation void requires the cancelled lineage state";
      }
      if (args.cause === "expiry" && this.presentTenseState(lin, args.nowMs) !== "expired" && lin.state !== "expired") {
        return "an expiry void requires lapsed time under trusted evaluation";
      }
      return null;
    });
  }

  recordObservation(args: {
    eventId: string;
    transaction: string;
    outcome: string;
    evidenceCommitment: Buffer | null;
    nowMs: number;
  }): TransitionOutcome {
    if (!(OBSERVATION_OUTCOMES as readonly string[]).includes(args.outcome)) {
      throw new LifecycleError(`observation outcome must be one of the closed taxonomy, got ${args.outcome}`);
    }
    if (
      args.evidenceCommitment !== null &&
      (!Buffer.isBuffer(args.evidenceCommitment) || args.evidenceCommitment.length !== 32)
    ) {
      throw new LifecycleError("the evidence commitment must be a 32-byte digest when present");
    }
    validateTimeMs(args.nowMs);
    const fields = this.baseFields("settlement-observation", args.eventId, args.nowMs);
    const optimistic = foldLifecycleEvents(this.storeEvents());
    const att = optimistic.attempts.get(args.transaction);
    if (att !== undefined) {
      Object.assign(fields, { lineage: att.lineage, version: att.version });
    }
    Object.assign(fields, {
      transaction: args.transaction,
      observation_outcome: args.outcome,
      observation_evidence_commitment: args.evidenceCommitment,
    });
    return this.commit(fields, null, args.nowMs, (state) => {
      if (!state.attempts.has(args.transaction)) {
        return "observations attach to known transaction attempts";
      }
      return null;
    });
  }

  applyExecution(args: { eventId: string; transaction: string; reconciliationEvidence: Buffer; nowMs: number }): TransitionOutcome {
    return this.consequence("execution-consequence", args.eventId, args.transaction, args.reconciliationEvidence, args.nowMs);
  }

  applyNonExecution(args: { eventId: string; transaction: string; reconciliationEvidence: Buffer; nowMs: number }): TransitionOutcome {
    return this.consequence("non-execution-consequence", args.eventId, args.transaction, args.reconciliationEvidence, args.nowMs);
  }

  applyReversal(args: { eventId: string; transaction: string; reconciliationEvidence: Buffer; nowMs: number }): TransitionOutcome {
    return this.consequence("reversal-observation", args.eventId, args.transaction, args.reconciliationEvidence, args.nowMs);
  }

  private consequence(
    transition: string,
    eventId: string,
    transaction: string,
    reconciliationEvidence: Buffer,
    nowMs: number,
  ): TransitionOutcome {
    if (!Buffer.isBuffer(reconciliationEvidence) || reconciliationEvidence.length === 0) {
      throw new LifecycleError(
        "verified reconciliation evidence is a mandatory prerequisite for settlement-driven " +
          "entitlement changes: the consequence path consumes the attestation layer's " +
          "authenticated determinations and implements none of their cryptography",
      );
    }
    validateTimeMs(nowMs);
    const fields = this.baseFields(transition, eventId, nowMs);
    const optimistic = foldLifecycleEvents(this.storeEvents());
    const att = optimistic.attempts.get(transaction);
    if (att !== undefined) {
      const lin = optimistic.lineages.get(att.lineage);
      let occurrence: string | null = null;
      if (lin !== undefined && lin.recurring) {
        for (const entry of lin.occurrences) {
          if (entry[2] === transaction) {
            occurrence = entry[0];
            break;
          }
        }
      }
      Object.assign(fields, { lineage: att.lineage, version: att.version, occurrence_identity: occurrence });
    }
    Object.assign(fields, {
      transaction,
      // The consequence record binds the exact evidence it consumed:
      // reconstruction can prove which authenticated reconciliation
      // powered which entitlement transition.
      reconciliation_evidence_commitment: createHash("sha256").update(reconciliationEvidence).digest(),
    });
    const outcomeKind =
      transition === "execution-consequence"
        ? "execution"
        : transition === "non-execution-consequence"
          ? "non-execution"
          : "reversal";
    return this.commit(fields, null, nowMs, (state) => {
      const attempt = state.attempts.get(transaction);
      if (attempt === undefined) {
        return "unknown transaction";
      }
      // Verified, transaction-bound reconciliation is the mandatory
      // prerequisite, consumed inside this serialization before any
      // entitlement effect is even evaluated. The verifier is the
      // attestation layer's composition: P7 performs none of its
      // cryptography and fails closed when the determination is absent,
      // erroneous or negative. Uncertainty, missing evidence and
      // conflicting observations preserve execution blocking because no
      // honest verifier can establish an outcome from them.
      const verifier = this.reconciliationVerifier;
      if (verifier === null) {
        return (
          "reconciliation verification is not configured: settlement-driven entitlement " +
          "changes fail closed, and uncertainty never resolves toward execution authority"
        );
      }
      let verdict: true | string;
      try {
        verdict = verifier({ transaction, outcome: outcomeKind, evidence: reconciliationEvidence, state });
      } catch {
        return "reconciliation verification errored: execution blocking is preserved";
      }
      if (verdict !== true) {
        const detail = typeof verdict === "string" ? verdict : "the reconciliation evidence does not verify";
        return `reconciliation not established: ${detail}`;
      }
      if (transition === "execution-consequence" || transition === "non-execution-consequence") {
        if (attempt.state !== "claimed") {
          return (
            `the attempt is in state ${attempt.state}: consequences resolve ` +
            "claimed-unresolved attempts, and an unclaimed attempt has nothing to reconcile"
          );
        }
        const lin = state.lineages.get(attempt.lineage);
        if (lin === undefined) {
          return "unknown lineage";
        }
        if (lin.state === "cancelled" || lin.state === "expired") {
          // Termination ends execution eligibility, never reconciliation
          // accounting. An attempt claimed before termination remains
          // awaiting reconciliation, and its verified resolution is
          // admissible: it completes the dispatch and financial record
          // while the terminal lifecycle state persists untouched.
          if (!lin.awaitingReconciliation.includes(transaction)) {
            return "the attempt is not awaiting reconciliation on this terminated lineage";
          }
        } else if (lin.recurring) {
          const held = lin.occurrences.some((entry) => entry[2] === transaction && entry[1] === "blocked");
          if (!held) {
            return "the occurrence entitlement is not blocked against this attempt";
          }
        } else if (lin.entitlement !== "blocked" || lin.entitlementHolder !== transaction) {
          return "the entitlement is not blocked against this attempt";
        }
      } else {
        if (attempt.state !== "resolved") {
          return "reversal evidence attaches to resolved attempts";
        }
      }
      return null;
    });
  }

  lineageState(lineage: string): Record<string, unknown> | null {
    const state = foldLifecycleEvents(this.storeEvents());
    const lin = state.lineages.get(lineage);
    if (lin === undefined) {
      return null;
    }
    return {
      state: lin.state,
      originationMode: lin.originationMode,
      recurring: lin.recurring,
      entitlement: lin.entitlement,
      entitlementHolder: lin.entitlementHolder,
      headVersionNumber: lin.headVersionNumber,
      awaitingReconciliation: lin.awaitingReconciliation,
    };
  }

  /**
   * Recovery consistency between committed versions and mandatory custody
   * material: every committed version-recording must have its opening
   * material inside the custody boundary. A deployment verifying recovery
   * treats any missing entry as a custody-consistency failure, detected
   * rather than assumed away.
   */
  /**
   * Recovery consistency between committed versions and mandatory custody
   * material. The report is a diagnostic surface, not the enforcement:
   * enforcement is the claim boundary refusing dispatch when mandatory
   * material is unavailable or inconsistent. The durability class is part
   * of the report because the consistency verdict means different things
   * under each class: under durable custody a clean report evidences
   * recovery capability across restart; under ephemeral custody it
   * evidences presence within this process lifetime only, and presenting
   * the latter as the former is exactly the overstatement the custody
   * architecture forbids.
   */
  custodyConsistencyReport(): {
    committedVersions: number;
    missingCustody: string[];
    inconsistentCustody: string[];
    consistent: boolean;
    custodyDurability: string;
  } {
    const state = foldLifecycleEvents(this.storeEvents());
    const missing: string[] = [];
    const inconsistent: string[] = [];
    for (const key of [...state.versions.keys()].sort()) {
      const commitment = Buffer.from(key, "hex");
      if (!this.custody.hasOpening(commitment)) {
        missing.push(key);
      } else if (!this.custody.openingConsistent(commitment)) {
        inconsistent.push(key);
      }
    }
    return {
      committedVersions: state.versions.size,
      missingCustody: missing,
      inconsistentCustody: inconsistent,
      consistent: missing.length === 0 && inconsistent.length === 0,
      custodyDurability: this.custody.durability,
    };
  }

  evaluateExecutability(
    transaction: string,
    nowMs: number,
  ): { executable: boolean; refusal: string | null } {
    validateTimeMs(nowMs);
    const state = foldLifecycleEvents(this.storeEvents());
    const attempt = state.attempts.get(transaction);
    if (attempt === undefined) {
      return { executable: false, refusal: "unknown transaction" };
    }
    let refusal = this.executabilityRefusal(state, attempt.lineage, attempt.version, nowMs);
    if (refusal === null && nowMs > attempt.authorizedAtMs + this.authorizationTtlMs) {
      refusal = "the authorization's validity window has lapsed";
    }
    return { executable: refusal === null, refusal };
  }

  verifyVersionContent(version: Buffer, contentBytes: Buffer): boolean {
    if (!Buffer.isBuffer(version) || version.length !== 32) {
      throw new LifecycleError("the version reference must be a 32-byte commitment digest");
    }
    return this.custody.verifyContent(version, contentBytes);
  }
}
