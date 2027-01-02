/**
 * P8 freshness and replay protection (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 */

import { createHash, randomBytes } from "node:crypto";

import { ArtifactError, decodeArtifact, encodeArtifact } from "./artifacts";
import { foldFreshnessEvents } from "./freshnessfold";
import { CHALLENGE_ARTIFACT_SCHEMA, FRESHNESS_EVENT_SCHEMA, RECORDS } from "./freshnessschemas";
import { MAX_TIME_MS, validateTimeMs } from "./store";

export const CHALLENGE_NONCE_BYTES = 32;

export class FreshnessError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FreshnessError";
  }
}

function validateIntMs(value: unknown, name: string): void {
  if (!Number.isInteger(value)) {
    throw new FreshnessError(`${name} must be an integer millisecond value`);
  }
  if ((value as number) < 0 || (value as number) > MAX_TIME_MS) {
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

export function evaluateWindow(openingMs: number, closingMs: number, nowMs: number): string {
  validateWindow(openingMs, closingMs);
  validateTimeMs(nowMs);
  if (nowMs < openingMs) return "before";
  if (nowMs >= closingMs) return "expired";
  return "inside";
}

export function evaluateIssuance(claimedIssuanceMs: number, nowMs: number): string {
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

export interface FreshnessOutcome {
  committed: boolean;
  eventId: string;
  disposition: string;
  refusal: string | null;
  position: number;
}

function outcome(committed: boolean, eventId: string, disposition: string, refusal: string | null, position: number): FreshnessOutcome {
  return { committed, eventId, disposition, refusal, position };
}

type StoreLike = {
  transact: (...args: unknown[]) => { committed: boolean; position: number; reason: string };
  eventsTo: (...args: unknown[]) => readonly never[];
  headPosition: () => number;
};

export type ArtifactVerifier = (artifactBytes: Buffer, proofs: Record<string, Buffer | null>) => boolean | string;

function contentBindingOf(artifactBytes: Buffer): Buffer {
  return createHash("sha256").update(artifactBytes).digest();
}

/** The three independent determinations of evidence intake, reported
 * separately because conflating any two is the inversion the contract
 * prohibits. authentic is the verifier composition's judgment; admitted
 * is whether the evidence record holds the artifact, unconditional for
 * authentic evidence whatever its temporal position; eligible is
 * whether the evidence is inside its freshness window at the evaluation
 * instant, the only determination expiry governs. Eligibility is always
 * present-tense: on byte-identical re-presentation the admission is
 * recorded history while eligibility is evaluated fresh, because no
 * recorded acceptance ever confers temporal eligibility. */
export interface EvidenceAdmission {
  authentic: boolean;
  admitted: boolean;
  eligible: boolean;
  outcome: FreshnessOutcome;
}

export class FreshnessService {
  private readonly store: any;
  private readonly domain: string;
  private readonly verifier: ArtifactVerifier | null;

  constructor(store: any, options: { trustDomain: string; artifactVerifier?: ArtifactVerifier | null }) {
    for (const method of ["transact", "eventsTo", "headPosition"]) {
      if (typeof store?.[method] !== "function") {
        throw new FreshnessError(`the freshness registry requires an authoritative store providing ${method}`);
      }
    }
    if (!options.trustDomain || typeof options.trustDomain !== "string") {
      throw new FreshnessError("the trust domain is required");
    }
    if (options.artifactVerifier != null && typeof options.artifactVerifier !== "function") {
      throw new FreshnessError("the artifact verifier must be callable when supplied");
    }
    this.store = store;
    this.domain = options.trustDomain;
    this.verifier = options.artifactVerifier ?? null;
  }

  reconstruct() {
    return foldFreshnessEvents(this.store.eventsTo());
  }

  private verifyArtifact(artifactBytes: Buffer, proofs: Record<string, Buffer | null> | null): string | null {
    if (this.verifier === null) {
      return "no artifact verification is configured: registry mutations fail closed";
    }
    let verdict: boolean | string;
    try {
      verdict = this.verifier(artifactBytes, proofs ?? {});
    } catch (exc) {
      return `artifact verification unavailable: ${(exc as Error).constructor?.name ?? "Error"}`;
    }
    if (verdict === true) return null;
    if (typeof verdict === "string") return verdict;
    return "artifact verification refused the presentation";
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
      expected_position: this.store.headPosition(),
    };
  }

  private commit(
    fields: Record<string, unknown>,
    proofs: Record<string, Buffer | null> | null,
    nowMs: number,
    authorize: (snapshot: readonly unknown[]) => string | null,
  ): [{ committed: boolean; position: number; reason: string }, string | null] {
    validateTimeMs(nowMs);
    const eventBytes = encodeArtifact(FRESHNESS_EVENT_SCHEMA, fields as never);
    const captured: string[] = [];
    const capturingAuthorize = (snapshot: readonly unknown[]): string | null => {
      const refusal = authorize(snapshot);
      if (refusal !== null) captured.push(refusal);
      return refusal;
    };
    const result = this.store.transact(
      fields["expected_position"] as number,
      fields["event_id"] as string,
      eventBytes,
      "freshness-event",
      nowMs,
      capturingAuthorize,
      proofs ?? {},
    );
    const refusal = captured.length > 0 ? captured[0] : result.committed ? null : result.reason;
    return [result, refusal];
  }

  private validatePresentation(
    artifactIdentity: unknown,
    artifactBytes: unknown,
    contextBinding: unknown,
    nowMs: number,
  ): Buffer {
    if (typeof artifactIdentity !== "string" || !artifactIdentity) {
      throw new FreshnessError("artifact identity must be a non-empty string");
    }
    if (!Buffer.isBuffer(artifactBytes) || artifactBytes.length === 0) {
      throw new FreshnessError("the artifact must be non-empty bytes");
    }
    if (contextBinding != null && (typeof contextBinding !== "string" || !contextBinding)) {
      throw new FreshnessError("the context binding, when present, must be a non-empty string");
    }
    validateTimeMs(nowMs);
    return contentBindingOf(artifactBytes as Buffer);
  }

  registerArtifact(params: {
    eventId: string;
    artifactIdentity: string;
    artifactBytes: Buffer;
    nowMs: number;
    contextBinding?: string | null;
    proofs?: Record<string, Buffer | null> | null;
  }): FreshnessOutcome {
    const { eventId, artifactIdentity, artifactBytes, nowMs, proofs = null } = params;
    const contextBinding = params.contextBinding ?? null;
    const binding = this.validatePresentation(artifactIdentity, artifactBytes, contextBinding, nowMs);
    const authRefusal = this.verifyArtifact(artifactBytes, proofs);
    if (authRefusal !== null) {
      return outcome(false, eventId, "refused", `unauthenticated presentation: ${authRefusal}`, this.store.headPosition());
    }

    const state = this.reconstruct();
    const prior = state.registrations.get(artifactIdentity);
    if (prior !== undefined) {
      if (prior.contentBinding.equals(binding) && prior.contextBinding === contextBinding) {
        return outcome(false, eventId, "redelivery", null, prior.position);
      }
      if (prior.contentBinding.equals(binding)) {
        return outcome(
          false, eventId, "refused",
          "byte-identical artifact re-registered in a different context: transplant attempts fail on binding, never on uniqueness",
          this.store.headPosition(),
        );
      }
      return this.recordConflict({
        eventId, artifactIdentity, conflictingBinding: binding, nowMs, proofs,
        detail: "authenticated conflicting content presented at intake before consumption",
      });
    }

    const fields = this.baseFields("artifact-registered", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["content_binding"] = binding;
    fields["context_binding"] = contextBinding;

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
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

    const [result, refusal] = this.commit(fields, proofs, nowMs, authorize);
    return this.interpret(result, refusal, eventId, artifactIdentity, binding, contextBinding);
  }

  consumeArtifact(params: {
    eventId: string;
    artifactIdentity: string;
    artifactBytes: Buffer;
    contextBinding: string;
    nowMs: number;
    proofs?: Record<string, Buffer | null> | null;
  }): FreshnessOutcome {
    const { eventId, artifactIdentity, artifactBytes, contextBinding, nowMs, proofs = null } = params;
    if (typeof contextBinding !== "string" || !contextBinding) {
      throw new FreshnessError("consumption requires a non-empty context binding");
    }
    const binding = this.validatePresentation(artifactIdentity, artifactBytes, contextBinding, nowMs);
    const authRefusal = this.verifyArtifact(artifactBytes, proofs);
    if (authRefusal !== null) {
      return outcome(false, eventId, "refused", `unauthenticated presentation: ${authRefusal}`, this.store.headPosition());
    }

    const state = this.reconstruct();
    const consumed = state.consumptions.get(artifactIdentity);
    if (consumed !== undefined) {
      if (consumed.contentBinding.equals(binding) && consumed.contextBinding === contextBinding) {
        return outcome(false, eventId, "redelivery", null, consumed.position);
      }
      if (consumed.contentBinding.equals(binding)) {
        return outcome(
          false, eventId, "refused",
          "byte-identical artifact presented in a different context: transplant attempts fail on binding, never on uniqueness",
          this.store.headPosition(),
        );
      }
      return this.recordConflict({
        eventId, artifactIdentity, conflictingBinding: binding, nowMs, proofs,
        detail: "authenticated conflicting content presented after consumption completed",
      });
    }
    const prior = state.registrations.get(artifactIdentity);
    if (prior !== undefined && !prior.contentBinding.equals(binding)) {
      return this.recordConflict({
        eventId, artifactIdentity, conflictingBinding: binding, nowMs, proofs,
        detail: "authenticated conflicting content presented at consumption before any effect",
      });
    }

    const fields = this.baseFields("consumption-registered", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["content_binding"] = binding;
    fields["context_binding"] = contextBinding;

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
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

    const [result, refusal] = this.commit(fields, proofs, nowMs, authorize);
    return this.interpret(result, refusal, eventId, artifactIdentity, binding, contextBinding);
  }

  private recordConflict(params: {
    eventId: string;
    artifactIdentity: string;
    conflictingBinding: Buffer;
    nowMs: number;
    proofs: Record<string, Buffer | null> | null;
    detail: string;
  }): FreshnessOutcome {
    const { eventId, artifactIdentity, conflictingBinding, nowMs, proofs, detail } = params;
    const fields = this.baseFields("conflict-recorded", eventId);
    fields["artifact_identity"] = artifactIdentity;
    fields["conflicting_content_binding"] = conflictingBinding;
    fields["detail"] = detail;

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
      if (folded.conflicts.has(artifactIdentity)) {
        return "redelivery-race";
      }
      // The established binding the conflict deviates from lives in
      // whichever table the identity's class registers into: intake
      // registrations for consumption-class artifacts, the evidence
      // record for attestations. One of them must hold a differing
      // binding or there is no conflict to record.
      const registration = folded.registrations.get(artifactIdentity);
      let establishedBinding = registration !== undefined ? registration.contentBinding : null;
      const evidenceFacts = folded.evidence.get(artifactIdentity);
      if (establishedBinding === null && evidenceFacts !== undefined) {
        establishedBinding = evidenceFacts.contentBinding;
      }
      if (establishedBinding === null || establishedBinding.equals(conflictingBinding)) {
        return "conflict preconditions absent inside serialization";
      }
      return null;
    };

    const [result, refusal] = this.commit(fields, proofs, nowMs, authorize);
    if (result.committed) {
      return outcome(
        false, eventId, "conflict-refused",
        "authenticated conflicting content under one identity: the conflict is recorded, no authority effect commits, and the completed history is preserved exactly",
        result.position,
      );
    }
    if (refusal === "redelivery-race") {
      return outcome(false, eventId, "refused", "the identity is already conflict-blocked", result.position);
    }
    return outcome(false, eventId, "refused", refusal ?? "conflict evidence refused", result.position);
  }

  private interpret(
    result: { committed: boolean; position: number; reason: string },
    refusal: string | null,
    eventId: string,
    artifactIdentity: string,
    binding: Buffer,
    contextBinding: string | null,
  ): FreshnessOutcome {
    if (result.committed) {
      return outcome(true, eventId, "effect-committed", null, result.position);
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery") {
      const state = this.reconstruct();
      const consumed = state.consumptions.get(artifactIdentity);
      if (consumed !== undefined && consumed.contentBinding.equals(binding)) {
        return outcome(false, eventId, "redelivery", null, consumed.position);
      }
      const registration = state.registrations.get(artifactIdentity);
      if (registration !== undefined && registration.contentBinding.equals(binding) && registration.contextBinding === contextBinding) {
        return outcome(false, eventId, "redelivery", null, registration.position);
      }
      return outcome(false, eventId, "redelivery", null, result.position);
    }
    if (refusal === "conflict-race") {
      return outcome(
        false, eventId, "refused",
        "conflicting content committed under this identity during evaluation: the registry state is authoritative",
        result.position,
      );
    }
    return outcome(false, eventId, "refused", refusal ?? "refused", result.position);
  }

  /** The evidence admission act, attestation intake as the contract
   * separates it. Three determinations, independent by construction:
   * authenticity is the verifier composition's; retention is
   * unconditional for authentic evidence, inside its window or outside
   * it, because expiry never erases established facts; eligibility is
   * window evaluation at the serialized instant, the single thing
   * expiry governs. Inauthentic evidence is rejected entirely: neither
   * admitted nor eligible, and nothing is recorded. Admission grants
   * nothing: the record is evidence, never authority. */
  admitEvidence(params: {
    eventId: string;
    evidenceIdentity: string;
    evidenceBytes: Buffer;
    openingMs: number;
    closingMs: number;
    nowMs: number;
    proofs?: Record<string, Buffer | null> | null;
  }): EvidenceAdmission {
    const { eventId, evidenceIdentity, evidenceBytes, openingMs, closingMs, nowMs, proofs = null } = params;
    const binding = this.validatePresentation(evidenceIdentity, evidenceBytes, null, nowMs);
    validateWindow(openingMs, closingMs);
    const position = evaluateWindow(openingMs, closingMs, nowMs);
    const eligible = position === "inside";

    const authRefusal = this.verifyArtifact(evidenceBytes, proofs);
    if (authRefusal !== null) {
      return {
        authentic: false,
        admitted: false,
        eligible: false,
        outcome: outcome(false, eventId, "refused", `unauthenticated presentation: ${authRefusal}`, this.store.headPosition()),
      };
    }

    const state = this.reconstruct();
    const prior = state.evidence.get(evidenceIdentity);
    if (prior !== undefined) {
      if (prior.contentBinding.equals(binding)) {
        // Redelivery of recorded evidence: the admission is historical
        // fact, nothing mutates, and eligibility is evaluated
        // present-tense because class W artifacts have no redelivery
        // semantics over temporal eligibility.
        return {
          authentic: true,
          admitted: true,
          eligible,
          outcome: outcome(false, eventId, "redelivery", null, prior.position),
        };
      }
      const conflict = this.recordConflict({
        eventId, artifactIdentity: evidenceIdentity, conflictingBinding: binding, nowMs, proofs,
        detail: "authenticated conflicting content presented as evidence under one identity",
      });
      return { authentic: true, admitted: false, eligible: false, outcome: conflict };
    }

    const fields = this.baseFields("evidence-admitted", eventId);
    fields["artifact_identity"] = evidenceIdentity;
    fields["content_binding"] = binding;
    fields["opening_ms"] = openingMs;
    fields["closing_ms"] = closingMs;

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
      const existing = folded.evidence.get(evidenceIdentity);
      if (existing !== undefined) {
        if (existing.contentBinding.equals(binding)) {
          return "redelivery-race";
        }
        return "conflict-race";
      }
      return null;
    };

    const [result, refusal] = this.commit(fields, proofs, nowMs, authorize);
    if (result.committed) {
      return {
        authentic: true,
        admitted: true,
        eligible,
        outcome: outcome(true, eventId, "effect-committed", null, result.position),
      };
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery") {
      const folded = this.reconstruct();
      const facts = folded.evidence.get(evidenceIdentity);
      return {
        authentic: true,
        admitted: true,
        eligible,
        outcome: outcome(false, eventId, "redelivery", null, facts !== undefined ? facts.position : result.position),
      };
    }
    return {
      authentic: true,
      admitted: false,
      eligible: false,
      outcome: outcome(false, eventId, "refused", refusal ?? "evidence admission refused", result.position),
    };
  }

  mintChallenge(params: {
    eventId: string;
    verifierIdentity: string;
    purpose: string;
    validForMs: number;
    nowMs: number;
    randomness?: (size: number) => Buffer;
  }): [FreshnessOutcome, Buffer | null] {
    const { eventId, verifierIdentity, purpose, validForMs, nowMs } = params;
    if (typeof verifierIdentity !== "string" || !verifierIdentity) {
      throw new FreshnessError("the verifier identity is required");
    }
    if (typeof purpose !== "string" || !purpose) {
      throw new FreshnessError("the purpose binding is required");
    }
    validateIntMs(validForMs, "challenge validity span");
    validateTimeMs(nowMs);
    const closing = nowMs + validForMs;
    if (closing > MAX_TIME_MS) {
      throw new FreshnessError("the challenge window overflows the representable range: narrow the span or the instant");
    }
    validateWindow(nowMs, closing);
    const source = params.randomness ?? ((size: number) => randomBytes(size));
    if (typeof source !== "function") {
      throw new FreshnessError("the randomness source must be callable");
    }
    const nonce = source(CHALLENGE_NONCE_BYTES);
    if (!Buffer.isBuffer(nonce) || nonce.length !== CHALLENGE_NONCE_BYTES) {
      throw new FreshnessError(`the randomness source must return exactly ${CHALLENGE_NONCE_BYTES} bytes`);
    }
    const challengeIdentity = "ch_" + nonce.toString("hex");
    const artifactBytes = encodeArtifact(CHALLENGE_ARTIFACT_SCHEMA, {
      challenge_identity: challengeIdentity,
      verifier_identity: verifierIdentity,
      purpose,
      opening_ms: nowMs,
      closing_ms: closing,
      nonce,
    } as never);
    const fields = this.baseFields("challenge-minted", eventId);
    fields["challenge_identity"] = challengeIdentity;
    fields["verifier_identity"] = verifierIdentity;
    fields["purpose"] = purpose;
    fields["opening_ms"] = nowMs;
    fields["closing_ms"] = closing;
    fields["content_binding"] = contentBindingOf(artifactBytes);

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
      if (folded.challenges.has(challengeIdentity)) {
        return "challenge identity collision: remint with fresh randomness";
      }
      return null;
    };

    const [result, refusal] = this.commit(fields, null, nowMs, authorize);
    if (result.committed) {
      return [outcome(true, eventId, "effect-committed", null, result.position), artifactBytes];
    }
    return [outcome(false, eventId, "refused", refusal ?? "minting refused", result.position), null];
  }

  consumeChallenge(params: {
    eventId: string;
    challengeBytes: Buffer;
    expectedVerifier: string;
    expectedPurpose: string;
    contextBinding: string;
    nowMs: number;
  }): FreshnessOutcome {
    const { eventId, challengeBytes, expectedVerifier, expectedPurpose, contextBinding, nowMs } = params;
    if (!Buffer.isBuffer(challengeBytes) || challengeBytes.length === 0) {
      throw new FreshnessError("the challenge artifact must be non-empty bytes");
    }
    validateTimeMs(nowMs);
    if (typeof contextBinding !== "string" || !contextBinding) {
      throw new FreshnessError("challenge consumption requires a non-empty context binding");
    }
    let artifact: Record<string, unknown>;
    try {
      artifact = decodeArtifact(Buffer.from(challengeBytes), new Map([["challenge-artifact\x001", CHALLENGE_ARTIFACT_SCHEMA]]))[1] as Record<string, unknown>;
    } catch (exc) {
      if (exc instanceof ArtifactError) {
        throw new FreshnessError(`the challenge artifact does not decode strictly: ${exc.message}`);
      }
      throw exc;
    }
    validateWindow(artifact["opening_ms"] as number, artifact["closing_ms"] as number);
    const nonce = artifact["nonce"] as Buffer;
    if (artifact["challenge_identity"] !== "ch_" + Buffer.from(nonce).toString("hex")) {
      return outcome(false, eventId, "refused", "the challenge identity does not match its nonce: the self-certifying binding rejects before state evaluation", this.store.headPosition());
    }
    const challengeIdentity = artifact["challenge_identity"] as string;
    const binding = contentBindingOf(challengeBytes);

    const state = this.reconstruct();
    const facts = state.challenges.get(challengeIdentity);
    if (facts !== undefined && facts.consumedPosition !== null) {
      if (facts.contentBinding.equals(binding) && facts.consumedContextBinding === contextBinding) {
        return outcome(false, eventId, "redelivery", null, facts.consumedPosition);
      }
      if (facts.contentBinding.equals(binding)) {
        return outcome(
          false, eventId, "refused",
          "byte-identical challenge re-presented in a different context: transplant attempts fail on binding",
          this.store.headPosition(),
        );
      }
    }

    const position = evaluateWindow(artifact["opening_ms"] as number, artifact["closing_ms"] as number, nowMs);
    if (position === "before") {
      return outcome(false, eventId, "temporal-refusal", "the challenge has not reached its opening instant: a temporary stateless refusal that invalidates nothing", this.store.headPosition());
    }
    if (position === "expired") {
      return outcome(false, eventId, "temporal-refusal", "the challenge is expired: an expired challenge verifies nothing", this.store.headPosition());
    }

    const fields = this.baseFields("challenge-consumed", eventId);
    fields["challenge_identity"] = challengeIdentity;
    fields["context_binding"] = contextBinding;
    fields["content_binding"] = binding;

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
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

    const [result, refusal] = this.commit(fields, null, nowMs, authorize);
    if (result.committed) {
      return outcome(true, eventId, "effect-committed", null, result.position);
    }
    if (refusal === "redelivery-race" || refusal === "idempotent_redelivery") {
      return outcome(false, eventId, "redelivery", null, result.position);
    }
    return outcome(false, eventId, "refused", refusal ?? "challenge consumption refused", result.position);
  }

  advanceMark(params: {
    eventId: string;
    markScope: string;
    orderingSignal: number;
    artifactBytes: Buffer;
    nowMs: number;
    permissibility: (scope: string, signal: number, artifactBytes: Buffer, nowMs: number) => string | null;
    proofs?: Record<string, Buffer | null> | null;
  }): FreshnessOutcome {
    const { eventId, markScope, orderingSignal, artifactBytes, nowMs, permissibility, proofs = null } = params;
    if (typeof markScope !== "string" || !markScope) {
      throw new FreshnessError("the mark scope is required");
    }
    if (!Number.isInteger(orderingSignal) || orderingSignal < 0 || orderingSignal > MAX_TIME_MS) {
      throw new FreshnessError("the ordering signal must be an integer within the representable range");
    }
    if (!Buffer.isBuffer(artifactBytes) || artifactBytes.length === 0) {
      throw new FreshnessError("the driving artifact must be non-empty bytes");
    }
    if (typeof permissibility !== "function") {
      throw new FreshnessError("the permissibility composition is mandatory: ordering never grants transition authority by itself");
    }
    validateTimeMs(nowMs);
    const authRefusal = this.verifyArtifact(artifactBytes, proofs);
    if (authRefusal !== null) {
      return outcome(false, eventId, "refused", `unauthenticated presentation: ${authRefusal}`, this.store.headPosition());
    }

    const state = this.reconstruct();
    const current = state.marks.get(markScope);
    if (current !== undefined && !strictlyExceeds(orderingSignal, current)) {
      return outcome(false, eventId, "effectless", null, this.store.headPosition());
    }

    const binding = contentBindingOf(artifactBytes);
    const fields = this.baseFields("mark-advanced", eventId);
    fields["mark_scope"] = markScope;
    fields["ordering_signal"] = orderingSignal;
    fields["content_binding"] = binding;

    const authorize = (snapshot: readonly unknown[]): string | null => {
      const folded = foldFreshnessEvents(snapshot as never);
      const refusal = permissibility(markScope, orderingSignal, artifactBytes, nowMs);
      if (refusal !== null && refusal !== undefined) {
        return typeof refusal === "string"
          ? `the owning layer refuses the transition: ordering never overrides permissibility (${refusal})`
          : "the owning layer refuses the transition: ordering never overrides permissibility";
      }
      const recorded = folded.marks.get(markScope);
      if (recorded !== undefined && !strictlyExceeds(orderingSignal, recorded)) {
        return "stale-race";
      }
      return null;
    };

    const [result, refusal] = this.commit(fields, proofs, nowMs, authorize);
    if (result.committed) {
      return outcome(true, eventId, "effect-committed", null, result.position);
    }
    if (refusal === "stale-race" || refusal === "idempotent_redelivery") {
      return outcome(false, eventId, "effectless", null, result.position);
    }
    return outcome(false, eventId, "refused", refusal ?? "mark advance refused", result.position);
  }
}
