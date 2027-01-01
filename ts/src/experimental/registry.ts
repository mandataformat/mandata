/**
 * P4: trust and registration registry (EXPERIMENTAL). Mirrors the Python
 * module exactly; see it for the full contract narrative.
 *
 * The corrected pipeline: inspect untrusted hints, resolve the registered
 * keyset, verify against ONLY that keyset. Presenter-supplied key material
 * is never consulted.
 */

import { createHash } from "node:crypto";
import { ArtifactError, decodeArtifact, encodeArtifact } from "./artifacts";
import {
  CLASS_ROLE_MATRIX,
  EVENT_SCHEMA,
  EVENT_TYPES,
  PROFILES,
  REGISTRATION_SCHEMA,
  registryArtifactRegistry,
} from "./registryschemas";
import { ARTIFACT_SCHEMA, PROFILE_ED25519, PROFILE_HYBRID, verifyPayload } from "./signatures";
import type { AuthoritativeStore } from "./store";
import { effectiveness, foldEvents, foldRegistration, latestVersion, type RegistrationFacts } from "./trustfold";

const REGISTRIES = registryArtifactRegistry();

export const ED25519_PUBLIC_KEY_BYTES = 32;
export const MLDSA87_PUBLIC_KEY_BYTES = 2592;

export const PURPOSE_CONTROL = "registration-control";
export const PURPOSE_AUTHORIZATION = "registration-authorization";
export const PURPOSE_CONTINUITY = "registration-continuity";

export class RegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RegistryError";
  }
}

function validateRegistrationFields(fields: Record<string, unknown>): void {
  const profile = fields.signature_profile as string;
  if (!PROFILES.includes(profile)) {
    throw new RegistryError("registration signature profile must be one of the closed profile vocabulary");
  }
  const ed = fields.ed25519_public_key;
  const pq = fields.mldsa87_public_key;
  if (!Buffer.isBuffer(ed) || ed.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new RegistryError("ed25519 public key must be exactly 32 bytes");
  }
  if (profile === PROFILE_HYBRID) {
    if (!Buffer.isBuffer(pq) || (pq as Buffer).length !== MLDSA87_PUBLIC_KEY_BYTES) {
      throw new RegistryError("hybrid registrations require exactly 2592 bytes of ML-DSA-87 public key");
    }
  } else if (pq !== null) {
    throw new RegistryError("classical registrations forbid pq key material: composition is exact");
  }
  if (!(fields.identity_class as string in CLASS_ROLE_MATRIX)) {
    throw new RegistryError("identity class must be principal-class or agent-class");
  }
  const vf = fields.valid_from_ms as number;
  const vu = fields.valid_until_ms as number;
  if (!Number.isInteger(vf) || !Number.isInteger(vu) || vf < 0 || vf >= vu) {
    throw new RegistryError("validity window must be integer milliseconds with valid_from before valid_until");
  }
  const kv = fields.key_version as number;
  if (!Number.isInteger(kv) || kv < 1) {
    throw new RegistryError("key version must be a positive integer");
  }
  if (!["none", "rotation", "replacement", "succession"].includes(fields.predecessor_relationship as string)) {
    throw new RegistryError("unknown predecessor relationship");
  }
}

export function encodeRegistration(fields: Record<string, unknown>): Buffer {
  validateRegistrationFields(fields);
  return encodeArtifact(REGISTRATION_SCHEMA, fields as never);
}

export function validateRetirementFlag(eventType: string, retiresPredecessor: boolean): void {
  // Stage 1 key-overlap policy is deliberately narrow: one keyset supersedes
  // the previous keyset for the role. Rotation and replacement therefore
  // REQUIRE atomic explicit retirement of the predecessor, and first or
  // succession registrations must not carry retirement at all. Overlapping
  // validity may exist as a future independently authorized policy; it is
  // not an unrestricted ceremony option.
  if ((eventType === "rotation" || eventType === "replacement") && !retiresPredecessor) {
    throw new RegistryError(
      "continuity ceremonies must retire the predecessor atomically: overlapping key authority is not a stage 1 option",
    );
  }
  if ((eventType === "first-registration" || eventType === "succession-registration") && retiresPredecessor) {
    throw new RegistryError("first and succession registrations have no predecessor to retire");
  }
}

export function encodeEvent(
  trustDomain: string,
  eventType: string,
  eventId: string,
  registrationBytes: Buffer,
  retiresPredecessor: boolean,
  genesisConfigHash: Buffer | null = null,
): Buffer {
  if (!EVENT_TYPES.includes(eventType)) {
    throw new RegistryError("unknown registration event type");
  }
  if (genesisConfigHash !== null && genesisConfigHash.length !== 32) {
    throw new RegistryError("a genesis config commitment is exactly the sha256 of the configuration excerpt");
  }
  validateRetirementFlag(eventType, retiresPredecessor);
  return encodeArtifact(EVENT_SCHEMA, {
    trust_domain: trustDomain,
    event_type: eventType,
    event_id: eventId,
    registration: Buffer.from(registrationBytes),
    retires_predecessor: retiresPredecessor,
    genesis_config_hash: genesisConfigHash,
  } as never);
}

export interface Hints {
  signer: string;
  keyVersion: number;
  purpose: string;
  profile: string;
}

export function inspectHints(artifactBytes: Buffer): Hints {
  const registry = registryArtifactRegistry();
  const { ARTIFACT_SCHEMA } = require("./signatures") as typeof import("./signatures");
  const sigReg = new Map([["signature-artifact\x001", ARTIFACT_SCHEMA]]);
  const [, fields] = decodeArtifact(artifactBytes, sigReg) as [unknown, Record<string, unknown>];
  return {
    signer: fields.signer as string,
    keyVersion: fields.key_version as number,
    purpose: fields.purpose as string,
    profile: fields.profile as string,
  };
}

export interface VerifiedBinding {
  valid: boolean;
  reason: string;
  signer?: string;
  keyVersion?: number;
  role?: string;
  identityClass?: string;
}

export function resolveKeyset(
  store: AuthoritativeStore,
  trustDomain: string,
  identity: string,
  keyVersion: number,
): { found: boolean; reason: string; registration?: RegistrationFacts } {
  const fold = foldEvents(store.eventsTo());
  const reg = foldRegistration(fold, identity, keyVersion);
  if (reg === undefined) return { found: false, reason: "unregistered" };
  if (reg.trustDomain !== trustDomain) return { found: false, reason: "domain_mismatch" };
  return { found: true, reason: "resolved", registration: reg };
}

export function verifyRegisteredSignature(
  store: AuthoritativeStore,
  artifactBytes: Buffer,
  payloadBytes: Buffer,
  params: {
    expectedTrustDomain: string;
    expectedProfile: string;
    expectedPurpose: string;
    requiredRole: string;
  },
): VerifiedBinding {
  const hints = inspectHints(artifactBytes);
  const [, payloadFields] = decodeArtifact(payloadBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  if (payloadFields.trust_domain !== params.expectedTrustDomain) {
    return { valid: false, reason: "domain_mismatch" };
  }
  if (hints.profile !== params.expectedProfile) {
    return { valid: false, reason: "profile_mismatch" };
  }
  const resolution = resolveKeyset(store, params.expectedTrustDomain, hints.signer, hints.keyVersion);
  if (!resolution.found) {
    return { valid: false, reason: resolution.reason };
  }
  const reg = resolution.registration as RegistrationFacts;
  if (reg.role !== params.requiredRole) {
    return { valid: false, reason: "role_mismatch" };
  }
  if (reg.signatureProfile !== params.expectedProfile) {
    return { valid: false, reason: "profile_mismatch" };
  }
  const decision = verifyPayload(reg.ed25519PublicKey.toString("hex"), artifactBytes, {
    expectedProfile: params.expectedProfile,
    purpose: params.expectedPurpose,
    payloadBytes,
    pqVerifyKeyHex:
      params.expectedProfile === PROFILE_HYBRID && reg.mldsa87PublicKey !== null
        ? reg.mldsa87PublicKey.toString("hex")
        : null,
  });
  if (!decision.valid) {
    return { valid: false, reason: decision.reason };
  }
  return {
    valid: true,
    reason: "valid",
    signer: hints.signer,
    keyVersion: hints.keyVersion,
    role: reg.role,
    identityClass: reg.identityClass,
  };
}

interface RegFields {
  signature_profile: string;
  ed25519_public_key: Buffer;
  mldsa87_public_key: Buffer | null;
  identity: string;
  key_version: number;
  [k: string]: unknown;
}

function verifyProofAgainstKeyset(
  regFields: {
    signatureProfile: string;
    ed25519PublicKey: Buffer;
    mldsa87PublicKey: Buffer | null;
  },
  artifactBytes: Buffer,
  payloadBytes: Buffer,
  purpose: string,
  expectedSigner: string,
  expectedKv: number,
): boolean {
  const decision = verifyPayload(regFields.ed25519PublicKey.toString("hex"), artifactBytes, {
    expectedProfile: regFields.signatureProfile,
    purpose,
    payloadBytes,
    pqVerifyKeyHex:
      regFields.signatureProfile === PROFILE_HYBRID && regFields.mldsa87PublicKey !== null
        ? regFields.mldsa87PublicKey.toString("hex")
        : null,
    expectedSigner,
    expectedKeyVersion: expectedKv,
  });
  return decision.valid;
}

function verifyRegistrar(
  fold: ReturnType<typeof foldEvents>,
  registrarProof: Buffer,
  eventBytes: Buffer,
  domain: string,
  nowMs: number,
  subjectFields: RegFields,
): boolean {
  let hints: Hints;
  try {
    hints = inspectHints(registrarProof);
  } catch {
    return false;
  }
  if (hints.signer === (subjectFields.identity as string)) return false;
  const reg = foldRegistration(fold, hints.signer, hints.keyVersion);
  if (reg === undefined || reg.trustDomain !== domain) return false;
  if (reg.role !== "registrar") return false;
  if (reg.identityClass !== "principal-class") return false;
  if (reg.ed25519PublicKey.equals(Buffer.from(subjectFields.ed25519_public_key as Buffer))) return false;
  const state = effectiveness(fold, reg.identity, reg.keyVersion, nowMs);
  if (state !== "active") return false;
  return verifyProofAgainstKeyset(
    reg,
    registrarProof,
    eventBytes,
    PURPOSE_AUTHORIZATION,
    reg.identity,
    reg.keyVersion,
  );
}

export function applyRegistrationEvent(
  store: AuthoritativeStore,
  eventBytes: Buffer,
  controlProof: Buffer,
  registrarProof: Buffer,
  continuityProof: Buffer | null,
  nowMs: number,
) {
  if (!Buffer.isBuffer(eventBytes)) {
    throw new TypeError("event bytes must be a Buffer");
  }
  const [eschema, ef] = decodeArtifact(eventBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  if (eschema !== EVENT_SCHEMA) {
    throw new RegistryError("not a registration-event of the supported version");
  }
  const [rschema, rf] = decodeArtifact(Buffer.from(ef.registration as Buffer), REGISTRIES) as [
    unknown,
    Record<string, unknown>,
  ];
  if (rschema !== REGISTRATION_SCHEMA) {
    throw new RegistryError("event carries no valid identity-registration");
  }
  validateRegistrationFields(rf);
  if (ef.trust_domain !== rf.trust_domain) {
    throw new RegistryError("event and registration domains differ: domain binding must be unambiguous");
  }
  if (ef.genesis_config_hash !== null) {
    throw new RegistryError("config commitments belong to genesis events only: no other event may carry one");
  }
  validateRetirementFlag(ef.event_type as string, ef.retires_predecessor as boolean);
  const rfields = rf as unknown as RegFields;

  const authorize = (history: readonly import("./store").AppliedEvent[]): string | null => {
    const fold = foldEvents(history);
    const identity = rf.identity as string;
    const kv = rf.key_version as number;
    const eventType = ef.event_type as string;

    if (!CLASS_ROLE_MATRIX[rf.identity_class as string].includes(rf.role as string)) {
      return "class_role_violation";
    }
    for (const existing of fold.registrations.values()) {
      if (existing.ed25519PublicKey.equals(Buffer.from(rf.ed25519_public_key as Buffer))) {
        return "key_already_registered";
      }
      if (
        rf.mldsa87_public_key !== null &&
        existing.mldsa87PublicKey !== null &&
        existing.mldsa87PublicKey.equals(Buffer.from(rf.mldsa87_public_key as Buffer))
      ) {
        return "key_already_registered";
      }
    }

    const latest = latestVersion(fold, identity);
    if (eventType === "first-registration" || eventType === "succession-registration") {
      if (latest !== null && eventType === "first-registration") return "identity_already_registered";
      if (kv !== 1) return "version_violation";
      if (rf.predecessor_relationship === "none" && rf.predecessor !== "") return "predecessor_violation";
      if (eventType === "succession-registration") {
        if (rf.predecessor_relationship !== "succession") return "predecessor_violation";
        if (!fold.identityRevoked.has(rf.predecessor as string)) {
          return "succession_requires_revoked_predecessor";
        }
      }
    } else {
      if (latest === null || kv !== latest + 1) return "version_violation";
      if (rf.predecessor !== `${identity}:${latest}`) return "predecessor_violation";
      const expectedRel = eventType === "rotation" ? "rotation" : "replacement";
      if (rf.predecessor_relationship !== expectedRel) return "predecessor_violation";
      const predReg = foldRegistration(fold, identity, latest);
      if (predReg === undefined) return "predecessor_violation";
      if (predReg.identityClass !== rf.identity_class) return "class_mutation";
      if (predReg.role !== rf.role) return "role_mutation";
    }

    if (
      !verifyProofAgainstKeyset(
        {
          signatureProfile: rfields.signature_profile,
          ed25519PublicKey: Buffer.from(rfields.ed25519_public_key),
          mldsa87PublicKey:
            rfields.mldsa87_public_key === null ? null : Buffer.from(rfields.mldsa87_public_key as Buffer),
        },
        controlProof,
        eventBytes,
        PURPOSE_CONTROL,
        identity,
        kv,
      )
    ) {
      return "control_proof_invalid";
    }

    if (eventType === "rotation") {
      if (continuityProof === null) return "continuity_proof_required";
      const predReg = foldRegistration(fold, identity, latest as number);
      if (predReg === undefined) return "predecessor_violation";
      const predState = effectiveness(fold, identity, latest as number, nowMs);
      if (predState === "revoked") return "continuity_from_revoked_key";
      // Continuity is an authority-bearing ceremony: the predecessor must be
      // currently effective, not merely mathematically valid. Suspended,
      // expired, retired and not-yet-valid predecessors all refuse;
      // replacement is the recovery ceremony for those cases.
      if (predState !== "active") return "continuity_predecessor_not_effective";
      if (
        !verifyProofAgainstKeyset(predReg, continuityProof, eventBytes, PURPOSE_CONTINUITY, identity, latest as number)
      ) {
        return "continuity_proof_invalid";
      }
    }

    let registrarHints: Hints;
    try {
      registrarHints = inspectHints(registrarProof);
    } catch {
      return "registrar_unauthorized";
    }
    if (registrarHints.signer === identity) return "self_authorization";
    if (!verifyRegistrar(fold, registrarProof, eventBytes, ef.trust_domain as string, nowMs, rfields)) {
      return "registrar_unauthorized";
    }
    return null;
  };

  return store.transact(
    store.headPosition(),
    ef.event_id as string,
    eventBytes,
    "registration-event",
    nowMs,
    authorize,
  );
}

export function initializeGenesis(
  store: AuthoritativeStore,
  genesisConfigBytes: Buffer,
  eventBytes: Buffer,
  controlProof: Buffer,
  genesisProof: Buffer,
  genesisVerifyKeyHex: string,
  nowMs: number,
) {
  const [eschema, ef] = decodeArtifact(eventBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  if (eschema !== EVENT_SCHEMA || ef.event_type !== "first-registration") {
    throw new RegistryError("genesis must be a first-registration event");
  }
  const [, rf] = decodeArtifact(Buffer.from(ef.registration as Buffer), REGISTRIES) as [
    unknown,
    Record<string, unknown>,
  ];
  validateRegistrationFields(rf);
  if (rf.role !== "registrar" || rf.identity_class !== "principal-class" || rf.key_version !== 1) {
    throw new RegistryError("genesis must register a principal-class registrar at key version 1");
  }
  const commitment = createHash("sha256").update(Buffer.from(genesisConfigBytes)).digest();
  const recorded = ef.genesis_config_hash;
  if (!Buffer.isBuffer(recorded) || !recorded.equals(commitment)) {
    throw new RegistryError(
      "genesis event does not commit to this deployment's configuration: the event must record the sha256 of the exact configuration excerpt authorizing it",
    );
  }

  const authorize = (history: readonly import("./store").AppliedEvent[]): string | null => {
    if (history.length !== 0) return "genesis_requires_empty_store";
    if (
      !verifyProofAgainstKeyset(
        {
          signatureProfile: rf.signature_profile as string,
          ed25519PublicKey: Buffer.from(rf.ed25519_public_key as Buffer),
          mldsa87PublicKey: rf.mldsa87_public_key === null ? null : Buffer.from(rf.mldsa87_public_key as Buffer),
        },
        controlProof,
        eventBytes,
        PURPOSE_CONTROL,
        rf.identity as string,
        1,
      )
    ) {
      return "control_proof_invalid";
    }
    const decision = verifyPayload(genesisVerifyKeyHex, genesisProof, {
      expectedProfile: PROFILE_ED25519,
      purpose: PURPOSE_AUTHORIZATION,
      payloadBytes: eventBytes,
    });
    if (!decision.valid) return "genesis_proof_invalid";
    return null;
  };

  return store.transact(0, ef.event_id as string, eventBytes, "registration-event", nowMs, authorize);
}
