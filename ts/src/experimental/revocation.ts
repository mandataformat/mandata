/**
 * P5: revocation and suspension state (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Acts bind their intended predecessor state by signature through
 * expected_position. The application boundary independently enforces the
 * closed act vocabulary and every target-shape requirement: the encoder is
 * not the security boundary, the receiving implementation is.
 */

import { decodeArtifact, encodeArtifact } from "./artifacts";
import { ACT_SCHEMA, ACTS, registryArtifactRegistry } from "./registryschemas";
import { PROFILE_HYBRID, verifyPayload } from "./signatures";
import { MAX_TIME_MS } from "./store";
import type { AuthoritativeStore, TransactResult } from "./store";
import { bindingKey, effectiveness, foldEvents, foldRegistration, latestVersion } from "./trustfold";
import type { TrustedRoleProfilePolicy } from "./rolepolicy";

const REGISTRIES = registryArtifactRegistry();

export const PURPOSE_REVOCATION = "revocation-act";
export const PURPOSE_SELF_REVOCATION = "self-revocation";

export class RevocationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RevocationError";
  }
}

export function validateActSemantics(afields: Record<string, unknown>): void {
  // The complete static validation of an effectiveness act, shared by the
  // encoder and the application boundary.
  const act = afields.act as string;
  if (!ACTS.includes(act)) {
    throw new RevocationError("unknown effectiveness act");
  }
  if (typeof afields.act_id !== "string" || (afields.act_id as string).length === 0) {
    throw new RevocationError("acts require a non-empty unique act identity");
  }
  if (typeof afields.identity !== "string" || (afields.identity as string).length === 0) {
    throw new RevocationError("acts require a non-empty target identity");
  }
  const kv = afields.key_version;
  if (act === "key-revocation") {
    if (!Number.isInteger(kv) || (kv as number) < 1) {
      throw new RevocationError("key revocation requires the exact target key version");
    }
  } else if (kv !== null) {
    throw new RevocationError("identity-level acts forbid a key version: the target is the identity");
  }
  const pos = afields.expected_position;
  if (!Number.isInteger(pos) || (pos as number) < 0) {
    throw new RevocationError("expected position must be a non-negative integer inside signed content");
  }
}

export function encodeAct(
  trustDomain: string,
  act: string,
  actId: string,
  identity: string,
  keyVersion: number | null,
  expectedPosition: number,
): Buffer {
  const candidate = {
    trust_domain: trustDomain,
    act,
    act_id: actId,
    identity,
    key_version: keyVersion,
    expected_position: expectedPosition,
  };
  validateActSemantics(candidate as never);
  return encodeArtifact(ACT_SCHEMA, candidate as never);
}

function verifyActSignature(
  fold: ReturnType<typeof foldEvents>,
  actFields: Record<string, unknown>,
  proofBytes: Buffer,
  actBytes: Buffer,
  nowMs: number,
  policy: TrustedRoleProfilePolicy | null,
): string | null {
  // Self-revocation is the one safe-direction exception to effectiveness
  // requirements. All other acts require a currently effective revoker.
  const { inspectHints } = require("./registry") as typeof import("./registry");
  const act = actFields.act as string;
  const target = actFields.identity as string;
  const kv = actFields.key_version as number | null;
  let hints;
  try {
    hints = inspectHints(proofBytes);
  } catch {
    return "act_signature_malformed";
  }

  const isSelf = act === "key-revocation" && hints.signer === target && hints.keyVersion === kv;
  const signerReg = foldRegistration(fold, hints.signer, hints.keyVersion);
  if (signerReg === undefined || signerReg.trustDomain !== actFields.trust_domain) {
    return "actor_unregistered";
  }

  let purpose: string;
  if (isSelf) {
    purpose = PURPOSE_SELF_REVOCATION;
  } else {
    if (signerReg.role !== "revoker") {
      return "actor_not_revoker";
    }
    if (signerReg.identityClass !== "principal-class") {
      return "actor_not_revoker";
    }
    const state = effectiveness(fold, signerReg.identity, signerReg.keyVersion, nowMs);
    if (state !== "active") {
      return "actor_not_effective";
    }
    // Registrar and revoker actions exercise authority over other
    // identities, so where the deployment imposes a profile requirement on
    // the revoker role, the acting key's registered profile must satisfy it
    // exactly. Self-revocation never reaches this check: it exercises no
    // authority over others, and delaying compromise response is the more
    // expensive failure.
    if (policy !== null) {
      const required = policy.requiredProfile("revoker");
      if (required !== undefined && signerReg.signatureProfile !== required) {
        return "actor_profile_policy_violation";
      }
    }
    purpose = PURPOSE_REVOCATION;
  }

  const decision = verifyPayload(signerReg.ed25519PublicKey.toString("hex"), proofBytes, {
    expectedProfile: signerReg.signatureProfile,
    purpose,
    payloadBytes: actBytes,
    pqVerifyKeyHex:
      signerReg.signatureProfile === PROFILE_HYBRID && signerReg.mldsa87PublicKey !== null
        ? signerReg.mldsa87PublicKey.toString("hex")
        : null,
    expectedSigner: hints.signer,
    expectedKeyVersion: hints.keyVersion,
  });
  if (!decision.valid) {
    return "act_signature_invalid";
  }
  return null;
}

export function applyAct(
  store: AuthoritativeStore,
  actBytes: Buffer,
  proofBytes: Buffer,
  nowMs: number,
): TransactResult {
  // Apply an effectiveness act atomically. The position the mutation claims
  // is the act's own signed expected_position: the revoker authorized this
  // act against a specific predecessor state, and it applies against exactly
  // that state or not at all. Byte-identical redelivery remains idempotent
  // because the store's idempotency check precedes position evaluation.
  if (!Buffer.isBuffer(actBytes) || !Buffer.isBuffer(proofBytes)) {
    throw new TypeError("act and proof must be Buffers");
  }
  const [aschema, af] = decodeArtifact(actBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  if (aschema !== ACT_SCHEMA) {
    throw new RevocationError("not an effectiveness-act of the supported version");
  }
  validateActSemantics(af);
  // The deployment's role profile requirements come from the store this act
  // commits against, bound when the store was constructed. They are never a
  // decision-time input to this function.
  const roleProfilePolicy = store.roleProfilePolicy;
  const act = af.act as string;
  const target = af.identity as string;
  const kv = af.key_version as number | null;

  const authorize = (history: readonly import("./store").AppliedEvent[]): string | null => {
    const fold = foldEvents(history);

    // Single-domain store: the first committed event pins the domain.
    if (fold.domain !== null && af.trust_domain !== fold.domain) {
      return "domain_violation";
    }

    // Target existence and transition validity.
    const latest = latestVersion(fold, target);
    if (latest === null) {
      return "entity_unknown";
    }
    if (act === "key-revocation") {
      if (foldRegistration(fold, target, kv as number) === undefined) {
        return "binding_unknown";
      }
      if (fold.bindingRevoked.has(bindingKey(target, kv as number))) {
        return "terminal_state_revoked";
      }
    } else if (act === "identity-suspension") {
      if (fold.identityRevoked.has(target)) {
        return "terminal_state_revoked";
      }
      if (fold.identitySuspended.has(target)) {
        return "invalid_transition";
      }
    } else if (act === "reinstatement") {
      if (fold.identityRevoked.has(target)) {
        return "terminal_state_revoked";
      }
      if (!fold.identitySuspended.has(target)) {
        return "invalid_transition";
      }
    } else if (act === "identity-revocation" && fold.identityRevoked.has(target)) {
      return "terminal_state_revoked";
    }

    const refusal = verifyActSignature(fold, af, proofBytes, actBytes, nowMs, roleProfilePolicy);
    if (refusal !== null) {
      return refusal;
    }
    return null;
  };

  return store.transact(af.expected_position as number, af.act_id as string, actBytes, "effectiveness-act", nowMs, authorize, {
    act_authorization: proofBytes,
  });
}

// --- queries -------------------------------------------------------------------

export interface Observation {
  // The entity binding is what prevents an observation of one identity
  // being presented as evidence about another.
  //
  // An observation is a point-in-time capture. It describes effectiveness
  // at the captured head and time exactly, and it establishes nothing
  // about effectiveness at any LATER commit point: an identity active
  // when observed may be suspended a position later. Authority-granting
  // operations must therefore re-evaluate effectiveness inside their own
  // authoritative transaction against the exact history they commit
  // against (evaluateInTransaction is the primitive), as P7 requires.
  state: string;
  headPosition: number;
  observedAtMs: number;
  trustDomain: string;
  identity: string;
  keyVersion: number;
}

export function observeEffectiveness(
  store: AuthoritativeStore,
  trustDomain: string,
  identity: string,
  keyVersion: number,
  nowMs: number,
): Observation {
  // Time and history captured atomically through the store's single
  // observation path. The observation's domain is established FROM the
  // authoritative store: the first committed event pins the domain, and
  // the observation binds that pinned domain, never the caller's claim.
  // The trustDomain parameter is an expectation; a mismatch is a contract
  // violation refused before any observation is constructed, and a store
  // with no pinned domain has no authoritative domain to observe.
  const events = store.observeHistory(nowMs);
  const fold = foldEvents(events);
  if (fold.domain === null) {
    throw new RevocationError(
      "the store has committed no events and pinned no trust domain: there is no authoritative domain to observe",
    );
  }
  if (trustDomain !== fold.domain) {
    throw new RevocationError(
      "the requested domain is not this store's pinned trust domain: domain mismatches refuse before observation",
    );
  }
  return {
    state: effectiveness(fold, identity, keyVersion, nowMs),
    headPosition: fold.position,
    observedAtMs: nowMs,
    trustDomain: fold.domain,
    identity,
    keyVersion,
  };
}

export const REQUIREMENT_CLASSES = ["presentation", "approval", "dispatch", "attestation"] as const;

function validateAssessTime(nowMs: number): void {
  if (!Number.isInteger(nowMs) || nowMs < 0 || nowMs > MAX_TIME_MS) {
    throw new RevocationError("assessment time must be a non-negative integer millisecond value");
  }
}

export class TrustedFreshnessPolicy {
  // The trusted deployment policy boundary for freshness enforcement,
  // constructed once and immutable thereafter. The enforcement method has
  // no parameter through which any limit or mapping can be supplied,
  // widened or substituted.
  //
  // Ownership discipline: deployment configuration constructs exactly one
  // instance per trust domain and consumers obtain THAT instance from
  // trusted configuration. Because enforcement is a method on the
  // instance rather than a function accepting a policy parameter, there is
  // no decision-time input through which a caller-selected policy can be
  // substituted: the only way to use a different policy is to hold a
  // different instance, and holding the instance is the trust decision.
  // Consumers must never construct their own instance from
  // caller-influenced limits; construction input is deployment
  // configuration, validated and frozen at construction.
  private readonly domain: string;
  private readonly limits: Readonly<Record<string, number>>;

  constructor(trustDomain: string, limits: Record<string, number>) {
    if (typeof trustDomain !== "string" || trustDomain.length === 0) {
      throw new RevocationError("the freshness policy binds exactly one trust domain");
    }
    for (const key of Object.keys(limits)) {
      if (!(REQUIREMENT_CLASSES as readonly string[]).includes(key)) {
        throw new RevocationError("freshness policy keys must be known requirement classes");
      }
    }
    const captured: Record<string, number> = {};
    for (const [klass, limit] of Object.entries(limits)) {
      if (!Number.isInteger(limit) || limit < 0) {
        throw new RevocationError("freshness policy limits must be non-negative integer milliseconds");
      }
      captured[klass] = limit;
    }
    this.domain = trustDomain;
    this.limits = Object.freeze(captured);
  }

  get trustDomain(): string {
    return this.domain;
  }

  assess(observation: Observation, nowMs: number, requirementClass: string, identity: string, keyVersion: number): boolean {
    // Authority-bearing enforcement of effectiveness AND freshness
    // together. Neither condition substitutes for the other: a fresh
    // observation of a revoked, suspended, retired, expired or
    // not-yet-valid binding is not authority, and a stale observation of
    // an active binding is not authority either. Fails closed on unknown
    // or uncovered requirement classes, domain mismatches, entity
    // mismatches, non-active observed state, and excessive age.
    validateAssessTime(nowMs);
    if (!(REQUIREMENT_CLASSES as readonly string[]).includes(requirementClass)) {
      return false;
    }
    const limit = this.limits[requirementClass];
    if (limit === undefined) {
      return false;
    }
    if (observation.trustDomain !== this.domain) {
      return false;
    }
    if (observation.identity !== identity || observation.keyVersion !== keyVersion) {
      return false;
    }
    if (observation.state !== "active") {
      return false;
    }
    return 0 <= nowMs - observation.observedAtMs && nowMs - observation.observedAtMs <= limit;
  }
}

export function assessFreshness(observation: Observation, nowMs: number, policyMaxAgeMs: number): boolean {
  // Low-level freshness arithmetic only, NOT an enforcement interface.
  if (policyMaxAgeMs < 0) {
    throw new RevocationError("freshness policy must be non-negative");
  }
  return 0 <= nowMs - observation.observedAtMs && nowMs - observation.observedAtMs <= policyMaxAgeMs;
}

export function eventStateAt(
  store: AuthoritativeStore,
  identity: string,
  keyVersion: number,
  position: number,
): Record<string, unknown> {
  // What the authoritative system had RECORDED at a sequence position,
  // independent of any evaluation time.
  const fold = foldEvents(store.eventsTo(position));
  const reg = foldRegistration(fold, identity, keyVersion);
  return {
    registered: reg !== undefined,
    identityRevoked: fold.identityRevoked.has(identity),
    identitySuspended: fold.identitySuspended.has(identity),
    bindingRevoked: fold.bindingRevoked.has(bindingKey(identity, keyVersion)),
    retired: reg !== undefined ? reg.retired : false,
    position: fold.position,
  };
}

export function effectivenessAt(
  store: AuthoritativeStore,
  identity: string,
  keyVersion: number,
  position: number,
  evalTimeMs: number,
): string {
  // Retrospective effectiveness: event state at a position combined with a
  // trusted evaluation time.
  const fold = foldEvents(store.eventsTo(position));
  return effectiveness(fold, identity, keyVersion, evalTimeMs);
}

export function evaluateInTransaction(
  history: readonly import("./store").AppliedEvent[],
  identity: string,
  keyVersion: number,
  evalTimeMs: number,
): string {
  // The linearization primitive for consumers: inside a store transact
  // callback, evaluate effectiveness against the exact event history the
  // mutation commits against.
  const fold = foldEvents(history);
  return effectiveness(fold, identity, keyVersion, evalTimeMs);
}
