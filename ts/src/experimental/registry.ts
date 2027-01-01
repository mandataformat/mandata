/**
 * P4: trust and registration registry (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * The encoder is not the security boundary. The receiving implementation
 * is: every semantic invariant enforced at encode time is enforced again,
 * independently, at the application boundary. Registration events bind
 * their intended predecessor state by signature through expected_position.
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
  ROLES,
} from "./registryschemas";
import { PROFILE_ED25519, PROFILE_HYBRID, verifyPayload } from "./signatures";
import type { AuthoritativeStore, TransactResult } from "./store";
import { effectiveness, foldEvents, foldRegistration, latestVersion } from "./trustfold";
import type { RegistrationFacts } from "./trustfold";
import { publicKeyHex, privateKeyFromSeedHex } from "../ed25519";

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

export interface RegFields {
  identity: string;
  trust_domain: string;
  identity_class: string;
  role: string;
  signature_profile: string;
  ed25519_public_key: Buffer;
  mldsa87_public_key: Buffer | null;
  key_version: number;
  valid_from_ms: number;
  valid_until_ms: number;
  predecessor: string;
  predecessor_relationship: string;
}

export function encodeRegistration(fields: Record<string, unknown>): Buffer {
  validateRegistrationFields(fields);
  return encodeArtifact(REGISTRATION_SCHEMA, fields as never);
}

export function validateRegistrationFields(fields: Record<string, unknown>): void {
  const profile = fields.signature_profile;
  if (!PROFILES.includes(profile as string)) {
    throw new RegistryError("registration signature profile must be one of the closed profile vocabulary");
  }
  const ed = fields.ed25519_public_key;
  const pq = fields.mldsa87_public_key;
  if (!Buffer.isBuffer(ed) || ed.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new RegistryError("ed25519 public key must be exactly 32 bytes");
  }
  if (profile === PROFILE_HYBRID) {
    if (!Buffer.isBuffer(pq) || pq.length !== MLDSA87_PUBLIC_KEY_BYTES) {
      throw new RegistryError("hybrid registrations require exactly 2592 bytes of ML-DSA-87 public key");
    }
  } else if (pq !== null) {
    throw new RegistryError("classical registrations forbid pq key material: composition is exact");
  }
  if (CLASS_ROLE_MATRIX[fields.identity_class as string] === undefined) {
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
  const rel = fields.predecessor_relationship;
  if (!["none", "rotation", "replacement", "succession"].includes(rel as string)) {
    throw new RegistryError("unknown predecessor relationship");
  }
}

export function validateEventSemantics(efields: Record<string, unknown>, rfields: Record<string, unknown>): void {
  // The complete semantic validation of a registration event, shared by the
  // encoder, the application boundary and the genesis path. Static
  // properties only; anything state-dependent lives in the transaction.
  const eventType = efields.event_type as string;
  if (!EVENT_TYPES.includes(eventType)) {
    throw new RegistryError("unknown registration event type");
  }
  if (typeof efields.event_id !== "string" || (efields.event_id as string).length === 0) {
    throw new RegistryError("events require a non-empty unique event identity");
  }
  const pos = efields.expected_position;
  if (!Number.isInteger(pos) || (pos as number) < 0) {
    throw new RegistryError("expected position must be a non-negative integer inside signed content");
  }
  if (efields.trust_domain !== rfields.trust_domain) {
    throw new RegistryError("event and registration domains differ: domain binding must be unambiguous");
  }
  const commitment = efields.genesis_config_hash;
  if (commitment !== null && (commitment as Buffer).length !== 32) {
    throw new RegistryError("a genesis config commitment is exactly the sha256 of the configuration excerpt");
  }
  const retires = efields.retires_predecessor === true;
  if ((eventType === "rotation" || eventType === "replacement") && !retires) {
    throw new RegistryError(
      "continuity ceremonies must retire the predecessor atomically: overlapping key authority is not a stage 1 option",
    );
  }
  if ((eventType === "first-registration" || eventType === "succession-registration") && retires) {
    throw new RegistryError("first and succession registrations have no predecessor to retire");
  }
  const rel = rfields.predecessor_relationship as string;
  const expectedRel = {
    "first-registration": "none",
    rotation: "rotation",
    replacement: "replacement",
    "succession-registration": "succession",
  }[eventType] as string;
  if (rel !== expectedRel) {
    throw new RegistryError("predecessor relationship inconsistent with the ceremony type");
  }
  if (eventType === "first-registration" && rfields.predecessor !== "") {
    throw new RegistryError("first registrations have no predecessor");
  }
  if (
    (eventType === "rotation" || eventType === "replacement" || eventType === "succession-registration") &&
    !(rfields.predecessor as string)
  ) {
    throw new RegistryError("continuity and succession ceremonies require an exact predecessor reference");
  }
}

export function encodeEvent(
  trustDomain: string,
  eventType: string,
  eventId: string,
  registrationBytes: Buffer,
  retiresPredecessor: boolean,
  expectedPosition: number,
  genesisConfigHash: Buffer | null = null,
): Buffer {
  if (!Buffer.isBuffer(registrationBytes)) {
    throw new TypeError("registration must be canonical bytes");
  }
  const [, rf] = decodeArtifact(registrationBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  const candidate = {
    trust_domain: trustDomain,
    event_type: eventType,
    event_id: eventId,
    registration: Buffer.from(registrationBytes),
    retires_predecessor: retiresPredecessor,
    genesis_config_hash: genesisConfigHash,
    expected_position: expectedPosition,
  };
  validateEventSemantics(candidate as never, rf);
  return encodeArtifact(EVENT_SCHEMA, candidate as never);
}

export interface Hints {
  signer: string;
  keyVersion: number;
  purpose: string;
  profile: string;
}

export function inspectHints(artifactBytes: Buffer): Hints {
  // Everything returned is an UNTRUSTED lookup hint.
  const { ARTIFACT_SCHEMA } = require("./signatures") as typeof import("./signatures");
  const sigReg = new Map([["signature-artifact\x001", ARTIFACT_SCHEMA]]);
  const [, fields] = decodeArtifact(artifactBytes, sigReg as never) as [unknown, Record<string, unknown>];
  return {
    signer: fields.signer as string,
    keyVersion: fields.key_version as number,
    purpose: fields.purpose as string,
    profile: fields.profile as string,
  };
}

export interface KeysetResolution {
  found: boolean;
  reason: string;
  registration: RegistrationFacts | null;
}

export function resolveKeyset(
  store: AuthoritativeStore,
  trustDomain: string,
  identity: string,
  keyVersion: number,
): KeysetResolution {
  const fold = foldEvents(store.eventsTo());
  const reg = foldRegistration(fold, identity, keyVersion);
  if (reg === undefined) {
    return { found: false, reason: "unregistered", registration: null };
  }
  if (reg.trustDomain !== trustDomain) {
    return { found: false, reason: "domain_mismatch", registration: null };
  }
  return { found: true, reason: "resolved", registration: reg };
}

export interface VerifiedBinding {
  valid: boolean;
  reason: string;
  signer?: string;
  keyVersion?: number;
  role?: string;
  identityClass?: string;
}

export function verifyRegisteredSignature(
  store: AuthoritativeStore,
  artifactBytes: Buffer,
  payloadBytes: Buffer,
  opts: {
    expectedTrustDomain: string;
    expectedProfile: string;
    expectedPurpose: string;
    requiredRole: string;
  },
): VerifiedBinding {
  // The composed pipeline: inspect, resolve, verify. Presenter-supplied key
  // material is never consulted.
  const hints = inspectHints(artifactBytes);
  const [, payloadFields] = decodeArtifact(payloadBytes, REGISTRIES) as [unknown, Record<string, unknown>];
  if (payloadFields.trust_domain !== opts.expectedTrustDomain) {
    return { valid: false, reason: "domain_mismatch" };
  }
  if (hints.profile !== opts.expectedProfile) {
    return { valid: false, reason: "profile_mismatch" };
  }
  const resolution = resolveKeyset(store, opts.expectedTrustDomain, hints.signer, hints.keyVersion);
  if (!resolution.found) {
    return { valid: false, reason: resolution.reason };
  }
  const reg = resolution.registration as RegistrationFacts;
  if (reg.role !== opts.requiredRole) {
    return { valid: false, reason: "role_mismatch" };
  }
  if (reg.signatureProfile !== opts.expectedProfile) {
    return { valid: false, reason: "profile_mismatch" };
  }
  const decision = verifyPayload(publicKeyHexFromBuffer(reg.ed25519PublicKey), artifactBytes, {
    expectedProfile: opts.expectedProfile,
    purpose: opts.expectedPurpose,
    payloadBytes,
    pqVerifyKeyHex:
      opts.expectedProfile === PROFILE_HYBRID && reg.mldsa87PublicKey !== null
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

function publicKeyHexFromBuffer(buf: Buffer): string {
  return buf.toString("hex");
}

// --- registration ceremonies ---------------------------------------------------

function verifyProofAgainstKeyset(
  keyset: {
    signatureProfile: string;
    ed25519PublicKey: Buffer;
    mldsa87PublicKey: Buffer | null;
  },
  artifactBytes: Buffer,
  payloadBytes: Buffer,
  purpose: string,
  expectedSigner: string,
  expectedKeyVersion: number,
): boolean {
  // Proof-of-control and continuity verification: inherently self-referential
  // proofs verify against the key material the ceremony itself declares.
  // Proof of control establishes possession, never authority.
  const decision = verifyPayload(keyset.ed25519PublicKey.toString("hex"), artifactBytes, {
    expectedProfile: keyset.signatureProfile,
    purpose,
    payloadBytes,
    pqVerifyKeyHex:
      keyset.signatureProfile === PROFILE_HYBRID && keyset.mldsa87PublicKey !== null
        ? keyset.mldsa87PublicKey.toString("hex")
        : null,
    expectedSigner,
    expectedKeyVersion,
  });
  return decision.valid;
}

function decodeEvent(eventBytes: Buffer): [Record<string, unknown>, Record<string, unknown>] {
  // Strict structural decode plus complete static semantic validation.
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
  validateEventSemantics(ef, rf);
  return [ef, rf];
}

export interface TrustedRoleProfilePolicy {
  requiredProfile(role: string): string | undefined;
}

export function makeRoleProfilePolicy(requirements: Record<string, string>): TrustedRoleProfilePolicy {
  // The trusted deployment configuration boundary for cryptographic profile
  // requirements on authority-exercising roles.
  //
  // Registrations record binding facts independently of operational policy:
  // a registered key's profile establishes its binding, and whether that
  // binding satisfies deployment policy is a separate question answered
  // where authority is exercised. Registrar and revoker actions exercise
  // authority over other identities, so their authorization paths enforce
  // whatever requirement the deployment imposes through this object: the
  // acting key's registered profile must equal the required profile
  // exactly, in either direction, or the action refuses. Roles without an
  // entry carry no requirement, and a deployment imposing nothing passes
  // no policy object at all, which is how classical and mixed deployments
  // remain supported.
  //
  // Ownership discipline: deployment configuration constructs exactly one
  // instance, validated and frozen at construction. Ceremony drivers
  // obtain THAT instance from trusted configuration; there is no
  // decision-time input through which a requirement can be widened,
  // narrowed or substituted per-call. Construction input is deployment
  // configuration, never request-scoped data.
  //
  // Self-revocation is the documented exception: a key signing its own
  // revocation exercises no authority over others, so this policy does not
  // constrain it, and delaying compromise response is the more expensive
  // failure.
  const captured: Record<string, string> = {};
  for (const [role, profile] of Object.entries(requirements)) {
    if (!ROLES.includes(role)) {
      throw new RegistryError("role profile requirements must name known roles");
    }
    if (!PROFILES.includes(profile)) {
      throw new RegistryError("role profile requirements must be closed-vocabulary profiles");
    }
    captured[role] = profile;
  }
  const frozen = Object.freeze(captured);
  return Object.freeze({
    requiredProfile(role: string): string | undefined {
      return frozen[role];
    },
  });
}

export function applyRegistrationEvent(
  store: AuthoritativeStore,
  eventBytes: Buffer,
  controlProof: Buffer,
  registrarProof: Buffer,
  continuityProof: Buffer | null,
  nowMs: number,
  roleProfilePolicy: TrustedRoleProfilePolicy | null = null,
): TransactResult {
  // Apply a registration event atomically. The position the mutation claims
  // is the artifact's own signed expected_position, never a convenience read
  // of the current head.
  const [ef, rf] = decodeEvent(eventBytes);
  if (ef.genesis_config_hash !== null) {
    throw new RegistryError("config commitments belong to genesis events only: no other event may carry one");
  }
  const rfields = rf as unknown as RegFields;
  const identity = rfields.identity;
  const kv = rfields.key_version;
  const eventType = ef.event_type as string;

  const authorize = (history: readonly import("./store").AppliedEvent[]): string | null => {
    const fold = foldEvents(history);

    // Single-domain store: the first committed event pins the domain.
    if (fold.domain !== null && ef.trust_domain !== fold.domain) {
      return "domain_violation";
    }

    // Eligibility matrix.
    const matrixEntry = CLASS_ROLE_MATRIX[rfields.identity_class];
    if (matrixEntry === undefined || !matrixEntry.includes(rfields.role)) {
      return "class_role_violation";
    }

    // Key material is globally unique across every identity and role.
    for (const existing of fold.registrations.values()) {
      if (existing.ed25519PublicKey.equals(Buffer.from(rfields.ed25519_public_key))) {
        return "key_already_registered";
      }
      if (
        rfields.mldsa87_public_key !== null &&
        existing.mldsa87PublicKey !== null &&
        existing.mldsa87PublicKey.equals(Buffer.from(rfields.mldsa87_public_key))
      ) {
        return "key_already_registered";
      }
    }

    // Version and predecessor exactness.
    const latest = latestVersion(fold, identity);
    if (eventType === "first-registration" || eventType === "succession-registration") {
      // Both first registration and succession require a genuinely unused
      // identity: succession establishes a NEW identity, never writes to an
      // existing identity's immutable history.
      if (latest !== null) {
        return "identity_already_registered";
      }
      if (kv !== 1) {
        return "version_violation";
      }
      if (eventType === "succession-registration") {
        if (!fold.identityRevoked.has(rfields.predecessor)) {
          return "succession_requires_revoked_predecessor";
        }
      }
    } else {
      // rotation and replacement continue existing history exactly, and a
      // revoked identity admits neither: revocation is terminal.
      if (fold.identityRevoked.has(identity)) {
        return "terminal_state_revoked";
      }
      if (latest === null || kv !== latest + 1) {
        return "version_violation";
      }
      const expectedPred = `${identity}:${latest}`;
      if (rfields.predecessor !== expectedPred) {
        return "predecessor_violation";
      }
      const predReg = foldRegistration(fold, identity, latest) as RegistrationFacts;
      if (predReg.identityClass !== rfields.identity_class) {
        return "class_mutation";
      }
      if (predReg.role !== rfields.role) {
        return "role_mutation";
      }
    }

    // Proof of control of the new keyset, mandatory in every ceremony.
    if (
      !verifyProofAgainstKeyset(
        {
          signatureProfile: rfields.signature_profile,
          ed25519PublicKey: Buffer.from(rfields.ed25519_public_key),
          mldsa87PublicKey:
            rfields.mldsa87_public_key === null ? null : Buffer.from(rfields.mldsa87_public_key),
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

    // Continuity proof for rotation: the predecessor must be currently
    // effective, not merely mathematically valid. A failed rotation REJECTS:
    // it never downgrades to replacement.
    if (eventType === "rotation") {
      if (continuityProof === null) {
        return "continuity_proof_required";
      }
      const predReg = foldRegistration(fold, identity, latest as number) as RegistrationFacts;
      const predState = effectiveness(fold, identity, latest as number, nowMs);
      if (predState === "revoked") {
        return "continuity_from_revoked_key";
      }
      if (predState !== "active") {
        return "continuity_predecessor_not_effective";
      }
      if (
        !verifyProofAgainstKeyset(
          {
            signatureProfile: predReg.signatureProfile,
            ed25519PublicKey: predReg.ed25519PublicKey,
            mldsa87PublicKey: predReg.mldsa87PublicKey,
          },
          continuityProof,
          eventBytes,
          PURPOSE_CONTINUITY,
          identity,
          latest as number,
        )
      ) {
        return "continuity_proof_invalid";
      }
    }

    // Registrar authorization through the full corrected pipeline.
    let hints: Hints;
    try {
      hints = inspectHints(registrarProof);
    } catch {
      return "registrar_unauthorized";
    }
    if (hints.signer === identity) {
      return "self_authorization";
    }
    return verifyRegistrar(fold, registrarProof, eventBytes, ef.trust_domain as string, nowMs, rfields, roleProfilePolicy);
  };

  return store.transact(ef.expected_position as number, ef.event_id as string, eventBytes, "registration-event", nowMs, authorize, {
    control: controlProof,
    registrar_authorization: registrarProof,
    continuity: continuityProof,
  });
}

function verifyRegistrar(
  fold: ReturnType<typeof foldEvents>,
  registrarProof: Buffer,
  eventBytes: Buffer,
  domain: string,
  nowMs: number,
  subjectFields: RegFields,
  policy: TrustedRoleProfilePolicy | null,
): string | null {
  // The registrar must hold an active, correctly scoped registrar binding at
  // the transaction's own position, never the subject of the registration,
  // and where the deployment imposes a profile requirement on the registrar
  // role, registered under exactly the required profile. Returns null when
  // the authorization is valid, otherwise a machine-readable refusal reason.
  // Pre-existing failure modes collapse to registrar_unauthorized exactly as
  // before; the policy violation is distinct because it is a deployment
  // configuration outcome, not an artifact defect.
  let hints: Hints;
  try {
    hints = inspectHints(registrarProof);
  } catch {
    return "registrar_unauthorized";
  }
  const reg = foldRegistration(fold, hints.signer, hints.keyVersion);
  if (reg === undefined || reg.trustDomain !== domain) {
    return "registrar_unauthorized";
  }
  if (reg.role !== "registrar") {
    return "registrar_unauthorized";
  }
  if (reg.identityClass !== "principal-class") {
    return "registrar_unauthorized";
  }
  if (reg.ed25519PublicKey.equals(Buffer.from(subjectFields.ed25519_public_key))) {
    return "registrar_unauthorized";
  }
  const state = effectiveness(fold, reg.identity, reg.keyVersion, nowMs);
  if (state !== "active") {
    return "registrar_unauthorized";
  }
  if (policy !== null) {
    const required = policy.requiredProfile("registrar");
    if (required !== undefined && reg.signatureProfile !== required) {
      return "registrar_profile_policy_violation";
    }
  }
  const decision = verifyPayload(reg.ed25519PublicKey.toString("hex"), registrarProof, {
    expectedProfile: reg.signatureProfile,
    purpose: PURPOSE_AUTHORIZATION,
    payloadBytes: eventBytes,
    pqVerifyKeyHex:
      reg.signatureProfile === PROFILE_HYBRID && reg.mldsa87PublicKey !== null
        ? reg.mldsa87PublicKey.toString("hex")
        : null,
    expectedSigner: reg.identity,
    expectedKeyVersion: reg.keyVersion,
  });
  if (!decision.valid) {
    return "registrar_unauthorized";
  }
  return null;
}

export interface TrustedGenesisConfiguration {
  readonly configBytes: Buffer;
  readonly genesisVerifyKey: Buffer;
  readonly bootstrapProfile: string;
  readonly trustDomain: string;
}

export function makeGenesisConfiguration(
  configBytes: Buffer,
  genesisVerifyKey: Buffer,
  bootstrapProfile: string,
  trustDomain: string,
): TrustedGenesisConfiguration {
  // The independently trusted deployment configuration boundary for
  // bootstrap, validated and copied defensively at construction. The
  // domain is part of the boundary because genesis must establish exactly
  // the deployment's domain: the first committed event pins the store's
  // domain, and without a configured expectation the artifact itself
  // would be what determines it, which is backwards.
  if (!Buffer.isBuffer(genesisVerifyKey) || genesisVerifyKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new RegistryError("the genesis verification key must be exactly 32 bytes");
  }
  if (!PROFILES.includes(bootstrapProfile)) {
    throw new RegistryError("bootstrap profile must be one of the closed profile vocabulary");
  }
  if (typeof trustDomain !== "string" || trustDomain.length === 0) {
    throw new RegistryError("the genesis configuration must identify the permitted trust domain exactly");
  }
  return Object.freeze({
    configBytes: Buffer.from(configBytes),
    genesisVerifyKey: Buffer.from(genesisVerifyKey),
    bootstrapProfile,
    trustDomain,
  });
}

export function initializeGenesis(
  store: AuthoritativeStore,
  genesisConfig: TrustedGenesisConfiguration,
  eventBytes: Buffer,
  controlProof: Buffer,
  genesisProof: Buffer,
  nowMs: number,
): TransactResult {
  // Establish the first registrar of a trust domain against the trusted
  // configuration boundary. A hybrid-required deployment receives an
  // explicit refusal, never a silent classical fallback.
  if (genesisConfig.bootstrapProfile !== PROFILE_ED25519) {
    throw new RegistryError(
      "this implementation supports classical-only genesis bootstrap; " +
        "a hybrid-required deployment must refuse explicitly rather than fall back silently",
    );
  }
  const [ef, rf] = decodeEvent(eventBytes);
  if (ef.event_type !== "first-registration") {
    throw new RegistryError("genesis must be a first-registration event");
  }
  if (rf.role !== "registrar" || rf.identity_class !== "principal-class" || rf.key_version !== 1) {
    throw new RegistryError("genesis must register a principal-class registrar at key version 1");
  }
  if (ef.expected_position !== 0) {
    throw new RegistryError("genesis commits against the empty store: expected position must be exactly 0");
  }
  if (ef.trust_domain !== genesisConfig.trustDomain) {
    throw new RegistryError(
      "genesis event domain is not the deployment's permitted trust domain: the domain is " +
        "established by trusted configuration, never by the submitted artifact",
    );
  }
  const commitment = createHash("sha256").update(Buffer.from(genesisConfig.configBytes)).digest();
  const recorded = ef.genesis_config_hash;
  if (!Buffer.isBuffer(recorded) || !recorded.equals(commitment)) {
    throw new RegistryError(
      "genesis event does not commit to this deployment's configuration: the event must " +
        "record the sha256 of the exact configuration excerpt authorizing it",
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
    const decision = verifyPayload(genesisConfig.genesisVerifyKey.toString("hex"), genesisProof, {
      expectedProfile: PROFILE_ED25519,
      purpose: PURPOSE_AUTHORIZATION,
      payloadBytes: eventBytes,
    });
    if (!decision.valid) return "genesis_proof_invalid";
    return null;
  };

  return store.transact(ef.expected_position as number, ef.event_id as string, eventBytes, "registration-event", nowMs, authorize, {
    control: controlProof,
    genesis_authorization: genesisProof,
  });
}
