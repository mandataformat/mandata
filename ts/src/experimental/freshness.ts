/**
 * P8 freshness and replay protection (EXPERIMENTAL).
 *
 * The canonical artifact-validity machinery of the approved contract,
 * composed against the authoritative store so detection, registration
 * and effect commit in one serialized act. The corrections of the first
 * code review are structural: trusted time is composition-bound and
 * sampled inside serialization, freshness facts enter through strict
 * typed extraction over the exact authenticated bytes, authentication is
 * digest-based so history stays verifiable, owning-layer effects
 * conserve with freshness facts in one atomic group transaction, and
 * deterministic challenge minting is confined to the underscore-private
 * conformance module exactly as P3 confines deterministic factors.
 */

import { createHash, randomBytes } from "crypto";
import { decodeArtifact, encodeArtifact, ArtifactError } from "./artifacts";
import { foldFreshnessEvents, FRESHNESS_REGISTRY, FreshnessState } from "./freshnessfold";
import { CHALLENGE_ARTIFACT_SCHEMA, FRESHNESS_EVENT_SCHEMA, RECORDS } from "./freshnessschemas";
import { MAX_TIME_MS, validateTimeMs, AppliedEvent, TransactResult } from "./store";

export const CHALLENGE_NONCE_BYTES = 32; // 256 bits, twice the contract's 128-bit entropy floor

// Records driven by externally-presented artifacts, whose authentication
// evidence verified reconstruction re-verifies.
const EXTERNAL_RECORDS = new Set([
  "artifact-registered",
  "consumption-registered",
  "conflict-recorded",
  "mark-advanced",
  "evidence-admitted",
]);

export class FreshnessError extends Error {
  // Contract violations at the freshness boundary: malformed input,
  // invalid construction. Fail-closed refusals, never silent correction.
  constructor(message: string) {
    super(message);
    this.name = "FreshnessError";
  }
}

export class AuthenticationHistoryError extends Error {
  // Verified reconstruction found authentication evidence missing or
  // invalid in retained history.
  constructor(message: string) {
    super(message);
    this.name = "AuthenticationHistoryError";
  }
}

function validateIntMs(value: number, name: string): void {
  if (!Number.isInteger(value)) {
    throw new FreshnessError(`${name} must be an integer millisecond value`);
  }
  if (value < 0 || value > MAX_TIME_MS) {
    throw new FreshnessError(`${name} outside the representable integer millisecond range`);
  }
}

export function validateWindow(openingMs: number, closingMs: number): void {
  validateIntMs(openingMs, "window opening");
  validateIntMs(closingMs, "window closing");
  if (openingMs >= closingMs) {
    throw new FreshnessError("validity windows require opening strictly before closing: reversed or equal endpoints are malformed");
  }
}

export function evaluateWindow(openingMs: number, closingMs: number, nowMs: number): "before" | "inside" | "expired" {
  validateWindow(openingMs, closingMs);
  validateTimeMs(nowMs);
  if (nowMs < openingMs) return "before";
  if (nowMs >= closingMs) return "expired";
  return "inside";
}

export function evaluateIssuance(claimedIssuanceMs: number, nowMs: number): "post-dated" | "consistent" {
  validateIntMs(claimedIssuanceMs, "claimed issuance");
  validateTimeMs(nowMs);
  return claimedIssuanceMs > nowMs ? "post-dated" : "consistent";
}

export function strictlyExceeds(candidateSignal: number, recordedSignal: number): boolean {
  if (!Number.isInteger(candidateSignal) || !Number.isInteger(recordedSignal)) {
    throw new FreshnessError("ordering signals must be integers");
  }
  return candidateSignal > recordedSignal;
}

export interface ArtifactFacts {
  artifactIdentity: string;
  contextBinding?: string | null;
  openingMs?: number | null;
  closingMs?: number | null;
  markScope?: string | null;
  orderingSignal?: number | null;
  // The extraction composition's confidentiality decision: the exact
  // presented bytes history may retain, or null for confidential
  // artifacts whose content belongs in P3 custody.
  retainedContent?: Buffer | null;
}

export interface OwningEffect {
  eventId: string;
  eventBytes: Buffer;
  kind: string;
  authorize: (snapshot: readonly AppliedEvent[], nowMs: number) => string | null;
  proofs?: Record<string, Buffer | null> | null;
}

export interface FreshnessOutcome {
  committed: boolean;
  eventId: string;
  disposition: string;
  refusal: string | null;
  position: number;
}

export interface EvidenceAdmission {
  authentic: boolean;
  admitted: boolean;
  eligible: boolean;
  outcome: FreshnessOutcome;
}

export function validateFacts(
  facts: ArtifactFacts,
  options: { requireWindow?: boolean; requireMark?: boolean } = {},
): ArtifactFacts {
  if (facts === null || typeof facts !== "object") {
    throw new FreshnessError("the extraction composition must return the typed ArtifactFacts object");
  }
  if (typeof facts.artifactIdentity !== "string" || facts.artifactIdentity.length === 0) {
    throw new FreshnessError("extracted artifact identity must be a non-empty string");
  }
  if (facts.contextBinding !== null && facts.contextBinding !== undefined && (typeof facts.contextBinding !== "string" || facts.contextBinding.length === 0)) {
    throw new FreshnessError("extracted context binding, when present, must be a non-empty string");
  }
  const hasWindow = facts.openingMs !== null && facts.openingMs !== undefined || facts.closingMs !== null && facts.closingMs !== undefined;
  if (hasWindow) {
    if (facts.openingMs === null || facts.openingMs === undefined || facts.closingMs === null || facts.closingMs === undefined) {
      throw new FreshnessError("extracted windows require both endpoints");
    }
    validateWindow(facts.openingMs, facts.closingMs);
  }
  if (options.requireWindow && !hasWindow) {
    throw new FreshnessError("this artifact class requires extracted validity window facts");
  }
  const hasMark = facts.markScope !== null && facts.markScope !== undefined || facts.orderingSignal !== null && facts.orderingSignal !== undefined;
  if (hasMark) {
    if (facts.markScope === null || facts.markScope === undefined || facts.orderingSignal === null || facts.orderingSignal === undefined) {
      throw new FreshnessError("extracted ordering facts require both scope and signal");
    }
    if (typeof facts.markScope !== "string" || facts.markScope.length === 0) {
      throw new FreshnessError("extracted mark scope must be a non-empty string");
    }
    if (!Number.isInteger(facts.orderingSignal)) {
      throw new FreshnessError("extracted ordering signal must be an integer");
    }
    if (facts.orderingSignal < 0 || facts.orderingSignal > MAX_TIME_MS) {
      throw new FreshnessError("extracted ordering signal outside the representable range");
    }
  }
  if (options.requireMark && !hasMark) {
    throw new FreshnessError("this artifact class requires extracted ordering facts");
  }
  if (facts.retainedContent !== null && facts.retainedContent !== undefined && !Buffer.isBuffer(facts.retainedContent)) {
    throw new FreshnessError("extracted retained content must be a Buffer or absent");
  }
  return facts;
}

interface StoreLike {
  transactGroup(
    expectedPosition: number,
    items: readonly { eventId: string; eventBytes: Buffer; kind: string; proofs?: Record<string, Buffer | null> }[],
    timeSource: () => number,
    authorize: (snapshot: readonly AppliedEvent[], nowMs: number) => string | null,
  ): TransactResult;
  eventsTo(position?: number): readonly AppliedEvent[];
  headPosition(): number;
}

function sha256(data: Buffer): Buffer {
  return createHash("sha256").update(data).digest();
}

export class FreshnessService {
  private readonly store: StoreLike;
  private readonly domain: string;
  private readonly verifier: ((binding: Buffer, proofs: Record<string, Buffer | null>) => true | string) | null;
  private readonly clock: () => number;

  constructor(
    store: StoreLike,
    options: {
      trustDomain: string;
      artifactVerifier?: ((binding: Buffer, proofs: Record<string, Buffer | null>) => true | string) | null;
      trustedClock: () => number;
    },
  ) {
    for (const method of ["transactGroup", "eventsTo", "headPosition"] as const) {
      if (typeof (store as never)[method] !== "function") {
        throw new FreshnessError(`the freshness registry requires an authoritative store providing ${method}`);
      }
    }
    if (!options.trustDomain || typeof options.trustDomain !== "string") {
      throw new FreshnessError("the trust domain is required");
    }
    if (typeof options.trustedClock !== "function") {
      throw new FreshnessError(
        "the trusted clock is mandatory construction configuration: freshness evaluation never consumes caller-supplied time",
      );
    }
    this.store = store;
    this.domain = options.trustDomain;
    this.verifier = options.artifactVerifier ?? null;
    this.clock = options.trustedClock;
  }

  reconstruct(): FreshnessState {
    return foldFreshnessEvents(this.store.eventsTo());
  }

  reconstructVerified(): FreshnessState {
    // Reconstruction with authentication continuity: the fold's
    // structural and temporal invariants plus re-verification of the
    // authentication evidence of every externally-driven act in retained
    // history. Missing evidence or invalid evidence fails closed.
    const events = this.store.eventsTo();
    const state = foldFreshnessEvents(events);
    if (this.verifier === null) {
      throw new AuthenticationHistoryError(
        "no artifact verification is configured: authenticated reconstruction is impossible, failing closed",
      );
    }
    for (const applied of events) {
      if (applied.kind !== "freshness-event") continue;
      const ev = decodeArtifact(applied.eventBytes, FRESHNESS_REGISTRY)[1] as Record<string, unknown>;
      const record = ev["record"] as string;
      if (!EXTERNAL_RECORDS.has(record)) continue;
      const binding = record !== "conflict-recorded" ? (ev["content_binding"] as Buffer) : (ev["conflicting_content_binding"] as Buffer);
      const retained = ev["artifact_bytes"] as Buffer | null;
      if (retained !== null && retained !== undefined && !sha256(retained).equals(binding)) {
        throw new AuthenticationHistoryError(
          `retained content inconsistent with the recorded commitment at position ${applied.position}: the facts of history are not independently recoverable, failing closed`,
        );
      }
      const proofs: Record<string, Buffer | null> = { ...applied.proofs };
      const hasProof = Object.values(proofs).some((proof) => proof !== null);
      if (!hasProof) {
        throw new AuthenticationHistoryError(
          `authentication evidence unavailable for ${record} at position ${applied.position}: retained history cannot re-verify, failing closed`,
        );
      }
      let verdict: true | string;
      try {
        verdict = this.verifier(binding, proofs);
      } catch (exc) {
        throw new AuthenticationHistoryError(
          `authentication verification unavailable at position ${applied.position}: ${(exc as Error).name}`,
        );
      }
      if (verdict !== true) {
        throw new AuthenticationHistoryError(
          `authentication evidence invalid for ${record} at position ${applied.position}: ${verdict}`,
        );
      }
    }
    return state;
  }

  private verifyDigest(binding: Buffer, proofs: Record<string, Buffer | null> | null | undefined): string | null {
    if (this.verifier === null) {
      return "no artifact verification is configured: registry mutations fail closed";
    }
    const hasProof = proofs !== null && proofs !== undefined && Object.values(proofs).some((proof) => proof !== null);
    if (!hasProof) {
      return "detached authentication evidence is required: registry mutations without retained proofs can never re-verify";
    }
    let verdict: true | string;
    try {
      verdict = this.verifier(binding, proofs ?? {});
    } catch (exc) {
      return `artifact verification unavailable: ${(exc as Error).name}`;
    }
    if (verdict === true) return null;
    if (typeof verdict === "string") return verdict;
    return "artifact verification refused the presentation";
  }

  private foldVerified(events: readonly AppliedEvent[]): FreshnessState {
    // The reconstruction authority-bearing decisions consume: structural
    // and temporal fold plus re-verification of authentication evidence
    // inside the same serialization the decision commits through.
    const state = foldFreshnessEvents(events);
    for (const applied of events) {
      if (applied.kind !== "freshness-event") continue;
      const ev = decodeArtifact(applied.eventBytes, FRESHNESS_REGISTRY)[1] as Record<string, unknown>;
      const record = ev["record"] as string;
      if (!EXTERNAL_RECORDS.has(record)) continue;
      if (this.verifier === null) {
        throw new AuthenticationHistoryError(
          "no artifact verification is configured but externally-authenticated acts exist in history: authority-bearing evaluation fails closed",
        );
      }
      const binding = (record !== "conflict-recorded" ? ev["content_binding"] : ev["conflicting_content_binding"]) as Buffer | null;
      const retained = ev["artifact_bytes"] as Buffer | null;
      if (binding === null || binding === undefined) {
        throw new AuthenticationHistoryError(
          `externally-driven act without a content commitment at position ${applied.position}: failing closed`,
        );
      }
      if (retained !== null && retained !== undefined && !sha256(retained).equals(binding)) {
        throw new AuthenticationHistoryError(
          `retained content inconsistent with the recorded commitment at position ${applied.position}: the facts of history are not independently recoverable, failing closed`,
        );
      }
      const proofs: Record<string, Buffer | null> = { ...applied.proofs };
      const hasProof = Object.values(proofs).some((proof) => proof !== null);
      if (!hasProof) {
        throw new AuthenticationHistoryError(
          `authentication evidence unavailable for ${record} at position ${applied.position}: failing closed`,
        );
      }
      let verdict: true | string;
      try {
        verdict = this.verifier(binding, proofs);
      } catch (exc) {
        throw new AuthenticationHistoryError(
          `authentication verification unavailable at position ${applied.position}: ${(exc as Error).name}`,
        );
      }
      if (verdict !== true) {
        throw new AuthenticationHistoryError(
          `authentication evidence invalid for ${record} at position ${applied.position}: ${verdict}`,
        );
      }
    }
    return state;
  }

  private requireEffect(effect: OwningEffect | null, operation: string): OwningEffect {
    if (effect === null || typeof effect.authorize !== "function") {
      throw new FreshnessError(
        `${operation} is authority-bearing and requires the owning effect composition: use the explicit maintenance operation for standalone registry repair`,
      );
    }
    return effect;
  }

  private extract(
    artifactBytes: Buffer,
    extractFacts: (bytes: Buffer) => ArtifactFacts,
    options: { requireWindow?: boolean; requireMark?: boolean } = {},
  ): { facts: ArtifactFacts; binding: Buffer } {
    if (!Buffer.isBuffer(artifactBytes) || artifactBytes.length === 0) {
      throw new FreshnessError("the artifact must be non-empty bytes");
    }
    if (typeof extractFacts !== "function") {
      throw new FreshnessError("the extraction composition is mandatory: freshness facts are extracted, never asserted");
    }
    let facts: ArtifactFacts;
    try {
      facts = extractFacts(artifactBytes);
    } catch (exc) {
      if (exc instanceof FreshnessError) throw exc;
      throw new FreshnessError(`the extraction composition failed: ${(exc as Error).name}`);
    }
    validateFacts(facts, options);
    if (facts.retainedContent !== null && facts.retainedContent !== undefined && !facts.retainedContent.equals(artifactBytes)) {
      throw new FreshnessError(
        "retained content must be the exact presented bytes or absent: partial retention breaks the digest binding that makes history independently verifiable",
      );
    }
    return { facts, binding: sha256(artifactBytes) };
  }

  private baseFields(record: string, eventId: string): Record<string, unknown> {
    if (!(RECORDS as readonly string[]).includes(record)) {
      throw new FreshnessError(`unknown freshness record ${record}`);
    }
    if (!eventId || typeof eventId !== "string") {
      throw new FreshnessError("events require a non-empty unique identity");
    }
    return {
      trust_domain: this.domain,
      record,
      event_id: eventId,
      artifact_identity: null,
      content_binding: null,
      context_binding: null,
      conflicting_content_binding: null,
      challenge_identity: null,
      verifier_identity: null,
      purpose: null,
      opening_ms: null,
      closing_ms: null,
      mark_scope: null,
      ordering_signal: null,
      detail: null,
      artifact_bytes: null,
      paired_effect_binding: null,
      expected_position: this.store.headPosition(),
    };
  }

  private commit(
    fields: Record<string, unknown>,
    proofs: Record<string, Buffer | null> | null | undefined,
    authorize: (snapshot: readonly AppliedEvent[], nowMs: number) => string | null,
    effect: OwningEffect | null = null,
  ): { result: TransactResult; refusal: string | null } {
    // The single commit path every freshness act shares. Time does not
    // appear here at all by design: the store samples the trusted clock
    // inside the serialization and hands the boundary time to the
    // authorization evaluation.
    if (effect !== null) {
      fields["paired_effect_binding"] = sha256(effect.eventBytes);
    }
    const eventBytes = encodeArtifact(FRESHNESS_EVENT_SCHEMA, fields as never);
    const captured: string[] = [];
    const capturingAuthorize = (snapshot: readonly AppliedEvent[], nowMs: number): string | null => {
      let refusal = authorize(snapshot, nowMs);
      if (refusal === null && effect !== null) {
        try {
          refusal = effect.authorize(snapshot, nowMs);
        } catch (exc) {
          refusal = `owning-layer evaluation unavailable: ${(exc as Error).name}`;
        }
      }
      if (refusal !== null) captured.push(refusal);
      return refusal;
    };
    const items: { eventId: string; eventBytes: Buffer; kind: string; proofs?: Record<string, Buffer | null> }[] = [
      { eventId: fields["event_id"] as string, eventBytes, kind: "freshness-event", proofs: proofs ?? {} },
    ];
    if (effect !== null) {
      if (typeof effect.authorize !== "function") {
        throw new FreshnessError("the owning effect requires its validation composition");
      }
      items.push({ eventId: effect.eventId, eventBytes: effect.eventBytes, kind: effect.kind, proofs: effect.proofs ?? {} });
    }
    const result = this.store.transactGroup(fields["expected_position"] as number, items, this.clock, capturingAuthorize);
    const refusal = captured.length > 0 ? captured[0] : result.committed ? null : result.reason ?? null;
    return { result, refusal };
  }

  registerArtifact(params: {
    eventId: string;
    artifactBytes: Buffer;
    extractFacts: (bytes: Buffer) => ArtifactFacts;
    proofs?: Record<string, Buffer | null> | null;
    effect?: OwningEffect | null;
  }): FreshnessOutcome {
    const { eventId, artifactBytes, extractFacts, proofs = null, effect = null } = params;
    const { facts, binding } = this.extract(artifactBytes, extractFacts);
    const authRefusal = this.verifyDigest(binding, proofs);
    if (authRefusal !== null) {
      return { committed: false, eventId, disposition: "refused", refusal: `unauthenticated presentation: ${authRefusal}`, position: this.store.headPosition() };
    }
    const artifactIdentity = facts.artifactIdentity;
    const contextBinding = facts.contextBinding ?? null;

    const state = this.reconstruct();
    const prior = state.registrations.get(artifactIdentity);
    if (prior !== undefined) {
      if (prior.contentBinding.equals(binding) && prior.contextBinding === contextBinding) {
        return { committed: false, eventId, disposition: "redelivery", refusal: null, position: prior.position };
      }
      if (prior.contentBinding.equals(binding)) {
        return {
          committed: false, eventId, disposition: "refused",
          refusal: "byte-identical artifact re-registered in a different context: transplant attempts fail on binding, never on uniqueness",
          position: this.store.headPosition(),
        };
      }
      return this.recordConflict({
        eventId, artifactIdentity, conflictingBinding: binding, proofs,
        detail: "authenticated conflicting content presented at intake before consumption",
        retainedContent: facts.retainedContent ?? null,
      });
    }

    const fields = this.baseFields("artifact-registered", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["content_binding"] = binding;
    fields["context_binding"] = contextBinding;
    fields["artifact_bytes"] = facts.retainedContent ?? null;

    const authorize = (snapshot: readonly AppliedEvent[]): string | null => {
      const folded = foldFreshnessEvents(snapshot);
      const existing = folded.registrations.get(artifactIdentity);
      if (existing !== undefined) {
        if (existing.contentBinding.equals(binding) && existing.contextBinding === contextBinding) {
          return "redelivery-race";
        }
        return "conflict-race";
      }
      if (folded.conflicts.has(artifactIdentity)) {
        return "the identity is conflict-blocked: registration under a poisoned identity is refusal, never revival";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize, effect);
    return this.interpret(result, refusal, eventId, artifactIdentity, binding, contextBinding);
  }

  consumeArtifact(params: {
    eventId: string;
    artifactBytes: Buffer;
    extractFacts: (bytes: Buffer) => ArtifactFacts;
    contextBinding: string;
    proofs?: Record<string, Buffer | null> | null;
    effect?: OwningEffect | null;
  }): FreshnessOutcome {
    const { eventId, artifactBytes, extractFacts, contextBinding, proofs = null, effect = null } = params;
    const { facts, binding } = this.extract(artifactBytes, extractFacts);
    this.requireEffect(effect, "consumption");
    if (typeof contextBinding !== "string" || contextBinding.length === 0) {
      throw new FreshnessError("consumption requires a non-empty context binding");
    }
    if (facts.contextBinding !== null && facts.contextBinding !== undefined && facts.contextBinding !== contextBinding) {
      return {
        committed: false, eventId, disposition: "refused",
        refusal: "the presentation context deviates from the context binding inside the artifact's own content: transplant attempts fail on binding",
        position: this.store.headPosition(),
      };
    }
    const authRefusal = this.verifyDigest(binding, proofs);
    if (authRefusal !== null) {
      return { committed: false, eventId, disposition: "refused", refusal: `unauthenticated presentation: ${authRefusal}`, position: this.store.headPosition() };
    }
    const artifactIdentity = facts.artifactIdentity;

    const state = this.reconstruct();
    const consumed = state.consumptions.get(artifactIdentity);
    if (consumed !== undefined) {
      if (consumed.contentBinding.equals(binding) && consumed.contextBinding === contextBinding) {
        return { committed: false, eventId, disposition: "redelivery", refusal: null, position: consumed.position };
      }
      if (consumed.contentBinding.equals(binding)) {
        return {
          committed: false, eventId, disposition: "refused",
          refusal: "byte-identical artifact presented in a different context: transplant attempts fail on binding, never on uniqueness",
          position: this.store.headPosition(),
        };
      }
      return this.recordConflict({
        eventId, artifactIdentity, conflictingBinding: binding, proofs,
        detail: "authenticated conflicting content presented after consumption completed",
        retainedContent: facts.retainedContent ?? null,
      });
    }
    const prior = state.registrations.get(artifactIdentity);
    if (prior !== undefined && !prior.contentBinding.equals(binding)) {
      return this.recordConflict({
        eventId, artifactIdentity, conflictingBinding: binding, proofs,
        detail: "authenticated conflicting content presented at consumption before any effect",
        retainedContent: facts.retainedContent ?? null,
      });
    }

    const fields = this.baseFields("consumption-registered", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["content_binding"] = binding;
    fields["context_binding"] = contextBinding;
    fields["artifact_bytes"] = facts.retainedContent ?? null;

    const authorize = (snapshot: readonly AppliedEvent[]): string | null => {
      const folded = this.foldVerified(snapshot);
      const registration = folded.registrations.get(artifactIdentity);
      if (registration === undefined) {
        return "consumption without intake registration: the registry is two-phase and intake establishes the binding";
      }
      if (!registration.contentBinding.equals(binding)) {
        return "conflict-race";
      }
      if (folded.conflicts.has(artifactIdentity)) {
        return "the identity is conflict-blocked: consumption under a poisoned identity never commits";
      }
      const existing = folded.consumptions.get(artifactIdentity);
      if (existing !== undefined) {
        if (existing.contentBinding.equals(binding) && existing.contextBinding === contextBinding) {
          return "redelivery-race";
        }
        return "second consumption under one identity: conservation refuses at the serialized boundary";
      }
      if (registration.contextBinding !== null && registration.contextBinding !== contextBinding) {
        return "consumption context does not match the registration binding: transplant attempts fail on binding";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize, effect);
    return this.interpret(result, refusal, eventId, artifactIdentity, binding, contextBinding);
  }

  private recordConflict(params: {
    eventId: string;
    artifactIdentity: string;
    conflictingBinding: Buffer;
    proofs: Record<string, Buffer | null> | null;
    detail: string;
    retainedContent?: Buffer | null;
  }): FreshnessOutcome {
    const { eventId, artifactIdentity, conflictingBinding, proofs, detail, retainedContent = null } = params;
    const fields = this.baseFields("conflict-recorded", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["conflicting_content_binding"] = conflictingBinding;
    fields["detail"] = detail;
    fields["artifact_bytes"] = retainedContent;

    const authorize = (snapshot: readonly AppliedEvent[]): string | null => {
      const folded = foldFreshnessEvents(snapshot);
      if (folded.conflicts.has(artifactIdentity)) {
        return "redelivery-race";
      }
      const established = folded.registrations.get(artifactIdentity);
      let establishedBinding = established !== undefined ? established.contentBinding : null;
      const evidenceFacts = folded.evidence.get(artifactIdentity);
      if (establishedBinding === null && evidenceFacts !== undefined) {
        establishedBinding = evidenceFacts.contentBinding;
      }
      if (establishedBinding === null || establishedBinding.equals(conflictingBinding)) {
        return "conflict preconditions absent inside serialization";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize);
    if (result.committed) {
      return {
        committed: false, eventId, disposition: "conflict-refused",
        refusal: "authenticated conflicting content under one identity: the conflict is recorded, no authority effect commits, and the completed history is preserved exactly",
        position: result.position,
      };
    }
    if (refusal === "redelivery-race") {
      return { committed: false, eventId, disposition: "refused", refusal: "the identity is already conflict-blocked", position: result.position };
    }
    return { committed: false, eventId, disposition: "refused", refusal: refusal ?? "conflict evidence refused", position: result.position };
  }

  private interpret(
    result: TransactResult,
    refusal: string | null,
    eventId: string,
    artifactIdentity: string,
    binding: Buffer,
    contextBinding: string | null,
  ): FreshnessOutcome {
    if (result.committed) {
      return { committed: true, eventId, disposition: "effect-committed", refusal: null, position: result.position };
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery" || refusal === "group_redelivery") {
      const state = this.reconstruct();
      for (const table of [state.consumptions, state.registrations]) {
        const facts = table.get(artifactIdentity);
        if (facts !== undefined && facts.contentBinding.equals(binding) && (table === state.consumptions || facts.contextBinding === contextBinding)) {
          return { committed: false, eventId, disposition: "redelivery", refusal: null, position: facts.position };
        }
      }
      return { committed: false, eventId, disposition: "redelivery", refusal: null, position: result.position };
    }
    if (refusal === "conflict-race") {
      return {
        committed: false, eventId, disposition: "refused",
        refusal: "conflicting content committed under this identity during evaluation: the registry state is authoritative",
        position: result.position,
      };
    }
    return { committed: false, eventId, disposition: "refused", refusal: refusal ?? "refused", position: result.position };
  }

  admitEvidence(params: {
    eventId: string;
    evidenceBytes: Buffer;
    extractFacts: (bytes: Buffer) => ArtifactFacts;
    proofs?: Record<string, Buffer | null> | null;
  }): EvidenceAdmission {
    const { eventId, evidenceBytes, extractFacts, proofs = null } = params;
    const { facts, binding } = this.extract(evidenceBytes, extractFacts, { requireWindow: true });
    const evidenceIdentity = facts.artifactIdentity;

    const authRefusal = this.verifyDigest(binding, proofs);
    if (authRefusal !== null) {
      return {
        authentic: false, admitted: false, eligible: false,
        outcome: { committed: false, eventId, disposition: "refused", refusal: `unauthenticated presentation: ${authRefusal}`, position: this.store.headPosition() },
      };
    }

    // Every evaluation, including byte-identical re-presentation, goes
    // through the serialized boundary: redelivery mutates nothing but the
    // eligibility it reports is evaluated at the boundary instant inside
    // serialization exactly as a fresh admission is.
    const state = this.reconstruct();
    const prior = state.evidence.get(evidenceIdentity);
    if (prior !== undefined && !prior.contentBinding.equals(binding)) {
      const conflict = this.recordConflict({
        eventId, artifactIdentity: evidenceIdentity, conflictingBinding: binding, proofs,
        detail: "authenticated conflicting content presented as evidence under one identity",
        retainedContent: facts.retainedContent ?? null,
      });
      return { authentic: true, admitted: false, eligible: false, outcome: conflict };
    }

    const fields = this.baseFields("evidence-admitted", eventId);
    fields["artifact_identity"] = evidenceIdentity;
    fields["content_binding"] = binding;
    fields["opening_ms"] = facts.openingMs;
    fields["closing_ms"] = facts.closingMs;
    fields["artifact_bytes"] = facts.retainedContent ?? null;

    const capturedEligibility: boolean[] = [];
    const authorize = (snapshot: readonly AppliedEvent[], nowMs: number): string | null => {
      capturedEligibility.length = 0;
      capturedEligibility.push(evaluateWindow(facts.openingMs as number, facts.closingMs as number, nowMs) === "inside");
      const folded = foldFreshnessEvents(snapshot);
      const existing = folded.evidence.get(evidenceIdentity);
      if (existing !== undefined) {
        if (existing.contentBinding.equals(binding)) return "redelivery-race";
        return "conflict-race";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize);
    if (result.committed) {
      return {
        authentic: true, admitted: true, eligible: capturedEligibility.length > 0 ? capturedEligibility[0] : false,
        outcome: { committed: true, eventId, disposition: "effect-committed", refusal: null, position: result.position },
      };
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery" || refusal === "group_redelivery") {
      const nowState = this.reconstruct();
      const factsNow = nowState.evidence.get(evidenceIdentity);
      if (factsNow !== undefined) {
        const eligible = capturedEligibility.length > 0
          ? capturedEligibility[0]
          : evaluateWindow(factsNow.openingMs, factsNow.closingMs, this.clock()) === "inside";
        return { authentic: true, admitted: true, eligible, outcome: { committed: false, eventId, disposition: "redelivery", refusal: null, position: factsNow.position } };
      }
    }
    return {
      authentic: true, admitted: false, eligible: false,
      outcome: { committed: false, eventId, disposition: "refused", refusal: refusal ?? "evidence admission refused", position: result.position },
    };
  }

  mintChallenge(params: {
    eventId: string;
    verifierIdentity: string;
    purpose: string;
    validForMs: number;
  }): { outcome: FreshnessOutcome; artifactBytes: Buffer | null } {
    // The nonce is 256 bits from the host cryptographic source, never
    // parameterizable in this interface: deterministic generation is
    // confined to the underscore-private conformance module.
    return this.mintChallengeImpl({ ...params, randomness: (size: number) => randomBytes(size) });
  }

  mintChallengeImpl(params: {
    eventId: string;
    verifierIdentity: string;
    purpose: string;
    validForMs: number;
    randomness: (size: number) => Buffer;
  }): { outcome: FreshnessOutcome; artifactBytes: Buffer | null } {
    const { eventId, verifierIdentity, purpose, validForMs, randomness } = params;
    if (typeof verifierIdentity !== "string" || verifierIdentity.length === 0) {
      throw new FreshnessError("the verifier identity is required");
    }
    if (typeof purpose !== "string" || purpose.length === 0) {
      throw new FreshnessError("the purpose binding is required");
    }
    validateIntMs(validForMs, "challenge validity span");
    const nonce = randomness(CHALLENGE_NONCE_BYTES);
    if (!Buffer.isBuffer(nonce) || nonce.length !== CHALLENGE_NONCE_BYTES) {
      throw new FreshnessError(`the randomness source must return exactly ${CHALLENGE_NONCE_BYTES} bytes`);
    }
    const challengeIdentity = "ch_" + nonce.toString("hex");

    const opening = this.clock();
    validateTimeMs(opening);
    const closing = opening + validForMs;
    if (closing > MAX_TIME_MS) {
      throw new FreshnessError("the challenge window overflows the representable range: narrow the span or the instant");
    }
    validateWindow(opening, closing);
    const artifact = {
      challenge_identity: challengeIdentity,
      verifier_identity: verifierIdentity,
      purpose,
      opening_ms: opening,
      closing_ms: closing,
      nonce,
    };
    const artifactBytes = encodeArtifact(CHALLENGE_ARTIFACT_SCHEMA, artifact as never);
    const fields = this.baseFields("challenge-minted", eventId);
    fields["challenge_identity"] = challengeIdentity;
    fields["verifier_identity"] = verifierIdentity;
    fields["purpose"] = purpose;
    fields["opening_ms"] = opening;
    fields["closing_ms"] = closing;
    fields["content_binding"] = sha256(artifactBytes);

    const authorize = (snapshot: readonly AppliedEvent[], nowMs: number): string | null => {
      if (nowMs < opening) {
        return "trusted time at the boundary precedes the minting construction reading: clock regression inside the act fails closed";
      }
      const folded = foldFreshnessEvents(snapshot);
      if (folded.challenges.has(challengeIdentity)) {
        return "challenge identity collision: remint with fresh randomness";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, null, authorize);
    if (result.committed) {
      return { outcome: { committed: true, eventId, disposition: "effect-committed", refusal: null, position: result.position }, artifactBytes };
    }
    return { outcome: { committed: false, eventId, disposition: "refused", refusal: refusal ?? "minting refused", position: result.position }, artifactBytes: null };
  }

  consumeChallenge(params: {
    eventId: string;
    challengeBytes: Buffer;
    expectedVerifier: string;
    expectedPurpose: string;
    contextBinding: string;
    effect?: OwningEffect | null;
  }): FreshnessOutcome {
    const { eventId, challengeBytes, expectedVerifier, expectedPurpose, contextBinding, effect = null } = params;
    if (!Buffer.isBuffer(challengeBytes) || challengeBytes.length === 0) {
      throw new FreshnessError("the challenge artifact must be non-empty bytes");
    }
    if (typeof contextBinding !== "string" || contextBinding.length === 0) {
      throw new FreshnessError("challenge consumption requires a non-empty context binding");
    }
    let artifact: Record<string, unknown>;
    try {
      artifact = decodeArtifact(challengeBytes, new Map([["challenge-artifact\x001", CHALLENGE_ARTIFACT_SCHEMA]]))[1] as Record<string, unknown>;
    } catch (exc) {
      throw new FreshnessError(`the challenge artifact does not decode strictly: ${(exc as ArtifactError).message}`);
    }
    validateWindow(artifact["opening_ms"] as number, artifact["closing_ms"] as number);
    if (artifact["challenge_identity"] !== "ch_" + (artifact["nonce"] as Buffer).toString("hex")) {
      return { committed: false, eventId, disposition: "refused", refusal: "the challenge identity does not match its nonce: the self-certifying binding rejects before state evaluation", position: this.store.headPosition() };
    }
    const challengeIdentity = artifact["challenge_identity"] as string;
    const binding = sha256(challengeBytes);

    const state = this.reconstruct();
    const facts = state.challenges.get(challengeIdentity);
    if (facts !== undefined && facts.consumedPosition !== null) {
      if (facts.contentBinding.equals(binding) && facts.consumedContextBinding === contextBinding) {
        return { committed: false, eventId, disposition: "redelivery", refusal: null, position: facts.consumedPosition };
      }
      if (facts.contentBinding.equals(binding)) {
        return {
          committed: false, eventId, disposition: "refused",
          refusal: "byte-identical challenge re-presented in a different context: transplant attempts fail on binding",
          position: this.store.headPosition(),
        };
      }
    }

    const fields = this.baseFields("challenge-consumed", eventId);
    fields["challenge_identity"] = challengeIdentity;
    fields["context_binding"] = contextBinding;
    fields["content_binding"] = binding;

    const authorize = (snapshot: readonly AppliedEvent[], nowMs: number): string | null => {
      // The window evaluates here, at the boundary time inside
      // serialization: the instant that decides is the instant of the
      // authority act itself, never a time read before entry.
      const position = evaluateWindow(artifact["opening_ms"] as number, artifact["closing_ms"] as number, nowMs);
      if (position === "before") return "temporal-before-opening";
      if (position === "expired") return "temporal-expired";
      const folded = this.foldVerified(snapshot);
      const foldedFacts = folded.challenges.get(challengeIdentity);
      if (foldedFacts === undefined) {
        return "the challenge was never minted in this registry: presenter-supplied pre-formed challenges verify nothing";
      }
      if (!foldedFacts.contentBinding.equals(binding)) {
        return "the challenge content deviates from the minting record";
      }
      if (foldedFacts.verifierIdentity !== expectedVerifier) {
        return "the challenge is bound to a different verifier: a challenge outside its verifier binding verifies nothing";
      }
      if (foldedFacts.purpose !== expectedPurpose) {
        return "the challenge is bound to a different purpose";
      }
      if (foldedFacts.consumedPosition !== null) {
        return foldedFacts.contentBinding.equals(binding) ? "redelivery-race" : "challenge already consumed";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, null, authorize, effect);
    if (result.committed) {
      return { committed: true, eventId, disposition: "effect-committed", refusal: null, position: result.position };
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery") {
      return { committed: false, eventId, disposition: "redelivery", refusal: null, position: result.position };
    }
    if (refusal === "temporal-before-opening") {
      return { committed: false, eventId, disposition: "temporal-refusal", refusal: "the challenge has not reached its opening instant: a temporary stateless refusal that invalidates nothing", position: result.position };
    }
    if (refusal === "temporal-expired") {
      return { committed: false, eventId, disposition: "temporal-refusal", refusal: "the challenge is expired: an expired challenge verifies nothing", position: result.position };
    }
    return { committed: false, eventId, disposition: "refused", refusal: refusal ?? "challenge consumption refused", position: result.position };
  }

  maintainConsumption(params: {
    eventId: string;
    artifactBytes: Buffer;
    extractFacts: (bytes: Buffer) => ArtifactFacts;
    contextBinding: string;
    proofs?: Record<string, Buffer | null> | null;
  }): FreshnessOutcome {
    // Standalone registry maintenance: conservation state without
    // authority. No effect parameter exists, the record type is distinct
    // in history, and the outcome announces maintenance.
    const { eventId, artifactBytes, extractFacts, contextBinding, proofs = null } = params;
    const { facts, binding } = this.extract(artifactBytes, extractFacts);
    if (typeof contextBinding !== "string" || contextBinding.length === 0) {
      throw new FreshnessError("maintenance consumption requires a non-empty context binding");
    }
    const authRefusal = this.verifyDigest(binding, proofs);
    if (authRefusal !== null) {
      return { committed: false, eventId, disposition: "refused", refusal: `unauthenticated presentation: ${authRefusal}`, position: this.store.headPosition() };
    }
    const artifactIdentity = facts.artifactIdentity;

    const fields = this.baseFields("consumption-maintained", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["content_binding"] = binding;
    fields["context_binding"] = contextBinding;
    fields["artifact_bytes"] = facts.retainedContent ?? null;

    const authorize = (snapshot: readonly AppliedEvent[]): string | null => {
      const folded = foldFreshnessEvents(snapshot);
      const registration = folded.registrations.get(artifactIdentity);
      if (registration === undefined) {
        return "maintenance without intake registration: the registry is two-phase even in repair";
      }
      if (!registration.contentBinding.equals(binding)) {
        return "conflict-race";
      }
      if (folded.conflicts.has(artifactIdentity)) {
        return "the identity is conflict-blocked: maintenance never revives poisoned state";
      }
      const existing = folded.consumptions.get(artifactIdentity);
      if (existing !== undefined) {
        return existing.contentBinding.equals(binding) ? "redelivery-race" : "conservation violated: consumption state already exists";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize);
    if (result.committed) {
      return { committed: true, eventId, disposition: "maintenance-committed", refusal: null, position: result.position };
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery" || refusal === "group_redelivery") {
      return { committed: false, eventId, disposition: "redelivery", refusal: null, position: result.position };
    }
    return { committed: false, eventId, disposition: "refused", refusal: refusal ?? "maintenance refused", position: result.position };
  }

  maintainMark(params: {
    eventId: string;
    artifactBytes: Buffer;
    extractFacts: (bytes: Buffer) => ArtifactFacts;
    proofs?: Record<string, Buffer | null> | null;
  }): FreshnessOutcome {
    // Standalone mark maintenance: high-water state without transition
    // authority, distinctly recorded, never rewinding.
    const { eventId, artifactBytes, extractFacts, proofs = null } = params;
    const { facts, binding } = this.extract(artifactBytes, extractFacts, { requireMark: true });
    const authRefusal = this.verifyDigest(binding, proofs);
    if (authRefusal !== null) {
      return { committed: false, eventId, disposition: "refused", refusal: `unauthenticated presentation: ${authRefusal}`, position: this.store.headPosition() };
    }
    const markScope = facts.markScope as string;
    const orderingSignal = facts.orderingSignal as number;

    const state = this.reconstruct();
    const current = state.marks.get(markScope);
    if (current !== undefined && !strictlyExceeds(orderingSignal, current.signal)) {
      return { committed: false, eventId, disposition: "effectless", refusal: null, position: this.store.headPosition() };
    }

    const fields = this.baseFields("mark-maintained", eventId);
    fields["mark_scope"] = markScope;
    fields["ordering_signal"] = orderingSignal;
    fields["content_binding"] = binding;
    fields["artifact_bytes"] = facts.retainedContent ?? null;

    const authorize = (snapshot: readonly AppliedEvent[]): string | null => {
      const folded = foldFreshnessEvents(snapshot);
      const recorded = folded.marks.get(markScope);
      if (recorded !== undefined && !strictlyExceeds(orderingSignal, recorded.signal)) {
        return "stale-race";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize);
    if (result.committed) {
      return { committed: true, eventId, disposition: "maintenance-committed", refusal: null, position: result.position };
    }
    if (refusal === "stale-race" || refusal === "idempotent_redelivery" || refusal === "group_redelivery") {
      return { committed: false, eventId, disposition: "effectless", refusal: null, position: result.position };
    }
    return { committed: false, eventId, disposition: "refused", refusal: refusal ?? "maintenance refused", position: result.position };
  }

  advanceMark(params: {
    eventId: string;
    artifactBytes: Buffer;
    extractFacts: (bytes: Buffer) => ArtifactFacts;
    permissibility: (scope: string, signal: number, bytes: Buffer, nowMs: number) => string | null;
    proofs?: Record<string, Buffer | null> | null;
    effect?: OwningEffect | null;
  }): FreshnessOutcome {
    const { eventId, artifactBytes, extractFacts, permissibility, proofs = null, effect = null } = params;
    const { facts, binding } = this.extract(artifactBytes, extractFacts, { requireMark: true });
    this.requireEffect(effect, "monotonic advancement");
    if (typeof permissibility !== "function") {
      throw new FreshnessError("the permissibility composition is mandatory: ordering never grants transition authority by itself");
    }
    const authRefusal = this.verifyDigest(binding, proofs);
    if (authRefusal !== null) {
      return { committed: false, eventId, disposition: "refused", refusal: `unauthenticated presentation: ${authRefusal}`, position: this.store.headPosition() };
    }
    const markScope = facts.markScope as string;
    const orderingSignal = facts.orderingSignal as number;

    const state = this.reconstruct();
    const current = state.marks.get(markScope);
    if (current !== undefined && !strictlyExceeds(orderingSignal, current.signal)) {
      return { committed: false, eventId, disposition: "effectless", refusal: null, position: this.store.headPosition() };
    }

    const fields = this.baseFields("mark-advanced", eventId);
    fields["mark_scope"] = markScope;
    fields["ordering_signal"] = orderingSignal;
    fields["content_binding"] = binding;
    fields["artifact_bytes"] = facts.retainedContent ?? null;

    const authorize = (snapshot: readonly AppliedEvent[], nowMs: number): string | null => {
      const folded = this.foldVerified(snapshot);
      let refusal: string | null;
      try {
        refusal = permissibility(markScope, orderingSignal, artifactBytes, nowMs);
      } catch (exc) {
        return `the owning layer's permissibility evaluation is unavailable: ${(exc as Error).name}`;
      }
      if (refusal !== null) {
        return `the owning layer refuses the transition: ordering never overrides permissibility (${refusal})`;
      }
      const recorded = folded.marks.get(markScope);
      if (recorded !== undefined && !strictlyExceeds(orderingSignal, recorded.signal)) {
        return "stale-race";
      }
      return null;
    };

    const { result, refusal } = this.commit(fields, proofs, authorize, effect);
    if (result.committed) {
      return { committed: true, eventId, disposition: "effect-committed", refusal: null, position: result.position };
    }
    if (refusal === "stale-race" || refusal === "idempotent_redelivery") {
      return { committed: false, eventId, disposition: "effectless", refusal: null, position: result.position };
    }
    return { committed: false, eventId, disposition: "refused", refusal: refusal ?? "mark advance refused", position: result.position };
  }
}
