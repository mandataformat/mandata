/**
 * P5: revocation and suspension state (EXPERIMENTAL). Mirrors the Python
 * module exactly; see it for the contract narrative.
 */

import { decodeArtifact, encodeArtifact } from "./artifacts";
import { inspectHints } from "./registry";
import { ACT_SCHEMA, ACTS, registryArtifactRegistry } from "./registryschemas";
import { PROFILE_HYBRID, verifyPayload } from "./signatures";
import type { AuthoritativeStore, AppliedEvent } from "./store";
import { effectiveness, foldEvents, foldRegistration, latestVersion } from "./trustfold";

const REGISTRIES = registryArtifactRegistry();

export const PURPOSE_REVOCATION = "revocation-act";
export const PURPOSE_SELF_REVOCATION = "self-revocation";

export class RevocationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RevocationError";
  }
}

export function encodeAct(
  trustDomain: string,
  act: string,
  actId: string,
  identity: string,
  keyVersion: number | null,
): Buffer {
  if (!ACTS.includes(act)) {
    throw new RevocationError("unknown effectiveness act");
  }
  if (act === "key-revocation" && (!Number.isInteger(keyVersion) || (keyVersion as number) < 1)) {
    throw new RevocationError("key revocation requires the exact target key version");
  }
  if (act !== "key-revocation" && keyVersion !== null) {
    throw new RevocationError("identity-level acts forbid a key version: the target is the identity");
  }
  return encodeArtifact(ACT_SCHEMA, {
    trust_domain: trustDomain,
    act,
    act_id: actId,
    identity,
    key_version: keyVersion,
  } as never);
}

function verifyActSignature(
  fold: ReturnType<typeof foldEvents>,
  actFields: Record<string, unknown>,
  proofBytes: Buffer,
  actBytes: Buffer,
  nowMs: number,
): string | null {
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
  if (signerReg === undefined || signerReg.trustDomain !== (actFields.trust_domain as string)) {
    return "actor_unregistered";
  }

  let purpose: string;
  if (isSelf) {
    purpose = PURPOSE_SELF_REVOCATION;
  } else {
    if (signerReg.role !== "revoker") return "actor_not_revoker";
    if (signerReg.identityClass !== "principal-class") return "actor_not_revoker";
    const state = effectiveness(fold, signerReg.identity, signerReg.keyVersion, nowMs);
    if (state !== "active") return "actor_not_effective";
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
  if (!decision.valid) return "act_signature_invalid";
  return null;
}

export function applyAct(store: AuthoritativeStore, actBytes: Buffer, proofBytes: Buffer, nowMs: number) {
  if (!Buffer.isBuffer(actBytes) || !Buffer.isBuffer(proofBytes)) {
    throw new TypeError("act and proof must be Buffers");
  }
  const [aschema, af] = decodeArtifact(actBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  if (aschema !== ACT_SCHEMA) {
    throw new RevocationError("not an effectiveness-act of the supported version");
  }

  const authorize = (history: readonly AppliedEvent[]): string | null => {
    const fold = foldEvents(history);
    const act = af.act as string;
    const target = af.identity as string;
    const kv = af.key_version as number | null;

    const latest = latestVersion(fold, target);
    if (latest === null) return "entity_unknown";
    if (act === "key-revocation") {
      if (foldRegistration(fold, target, kv as number) === undefined) return "binding_unknown";
      if (fold.bindingRevoked.has(`${target}\x00${kv}`)) return "terminal_state_revoked";
    } else if (act === "identity-suspension") {
      if (fold.identityRevoked.has(target)) return "terminal_state_revoked";
      if (fold.identitySuspended.has(target)) return "invalid_transition";
    } else if (act === "reinstatement") {
      if (fold.identityRevoked.has(target)) return "terminal_state_revoked";
      if (!fold.identitySuspended.has(target)) return "invalid_transition";
    } else if (act === "identity-revocation") {
      if (fold.identityRevoked.has(target)) return "terminal_state_revoked";
    }

    return verifyActSignature(fold, af, proofBytes, actBytes, nowMs);
  };

  return store.transact(store.headPosition(), af.act_id as string, actBytes, "effectiveness-act", nowMs, authorize);
}

export interface Observation {
  state: string;
  headPosition: number;
  observedAtMs: number;
}

export function observeEffectiveness(
  store: AuthoritativeStore,
  identity: string,
  keyVersion: number,
  nowMs: number,
): Observation {
  store.checkClock(nowMs);
  const fold = foldEvents(store.eventsTo());
  return {
    state: effectiveness(fold, identity, keyVersion, nowMs),
    headPosition: fold.position,
    observedAtMs: nowMs,
  };
}

export const REQUIREMENT_CLASSES = ["presentation", "approval", "dispatch", "attestation"] as const;

export function assessRequirement(
  observation: Observation,
  nowMs: number,
  requirementClass: string,
  freshnessPolicy: Readonly<Record<string, number>>,
): boolean {
  // The authoritative freshness enforcement interface. The freshness limit
  // comes ONLY from the trusted deployment policy mapping, keyed by
  // requirement class. There is deliberately no parameter through which a
  // caller can supply, widen or override the limit: an actor that can loosen
  // its own freshness constraint will. Unknown requirement classes and
  // classes the policy does not cover fail closed.
  const limit = freshnessPolicy[requirementClass];
  if (limit === undefined || limit === null) return false;
  if (!Number.isInteger(limit) || limit < 0) {
    throw new RevocationError("freshness policy limits must be non-negative integer milliseconds");
  }
  return assessFreshness(observation, nowMs, limit);
}

export function assessFreshness(observation: Observation, nowMs: number, policyMaxAgeMs: number): boolean {
  if (policyMaxAgeMs < 0) {
    throw new RevocationError("freshness policy must be non-negative");
  }
  const age = nowMs - observation.observedAtMs;
  return age >= 0 && age <= policyMaxAgeMs;
}

export function eventStateAt(
  store: AuthoritativeStore,
  identity: string,
  keyVersion: number,
  position: number,
): Record<string, unknown> {
  const fold = foldEvents(store.eventsTo(position));
  const reg = foldRegistration(fold, identity, keyVersion);
  return {
    registered: reg !== undefined,
    identityRevoked: fold.identityRevoked.has(identity),
    identitySuspended: fold.identitySuspended.has(identity),
    bindingRevoked: fold.bindingRevoked.has(`${identity}\x00${keyVersion}`),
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
  const fold = foldEvents(store.eventsTo(position));
  return effectiveness(fold, identity, keyVersion, evalTimeMs);
}

export function evaluateInTransaction(
  history: readonly AppliedEvent[],
  identity: string,
  keyVersion: number,
  evalTimeMs: number,
): string {
  const fold = foldEvents(history);
  return effectiveness(fold, identity, keyVersion, evalTimeMs);
}
