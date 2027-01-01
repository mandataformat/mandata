/**
 * P2: domain-separated artifact signatures (EXPERIMENTAL).
 *
 * Nothing here signs raw payload bytes. Signatures cover a signature
 * preimage, itself a P1 artifact, so everything the signature means is
 * inside the signed bytes: profile, purpose, signer, key_version and
 * payload. The transferable signature artifact is detached: it carries the
 * mirrored scalar fields and the payload HASH, never the payload, so
 * confidential content is not duplicated into public-facing artifacts and
 * verification reconstructs the preimage from independently supplied
 * canonical payload bytes.
 *
 * The separation of responsibilities, stated because everything depends on
 * it. P2 authenticates the signed identity and key reference: it
 * establishes that whoever signed controlled the private key and committed
 * to a specific signer identity and key version. P4 establishes whether
 * that identity and key are registered and authorized. P5 establishes
 * whether that authority remains valid. Successful P2 verification is
 * NEVER sufficient authorization by itself.
 *
 * Cryptographic validity, malformed input and policy refusal are three
 * distinct outcomes. Malformed bytes raise ArtifactError through P1
 * strictness. Unknown or mismatched profiles are policy refusals returned
 * as decisions, never exceptions. A mathematically invalid signature is a
 * decision, never an exception, because callers must not be able to
 * catch-and-continue past a rejection.
 *
 * No custom cryptographic arithmetic exists in this module. Composition
 * for hybrid profiles is two independent library-verified signatures over
 * one canonical preimage: Ed25519 and ML-DSA-87 both through node:crypto,
 * exactly as the pq machinery uses them, but inside the disjoint
 * experimental domain so production signatures never become valid
 * experimental signatures. Ed25519 non-malleability is conditional on
 * scalar validation in verification implementations (RFC 8032), so
 * conformance does not assume PyNaCl and node:crypto enforce identical
 * adversarial-input restrictions: the tests establish what each rejects.
 */

import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";

import {
  ArtifactError,
  ArtifactSchema,
  MAX_ARTIFACT_BYTES,
  decodeArtifact,
  encodeArtifact,
  makeSchema,
} from "./artifacts";
import { signHex, verifyHex } from "../ed25519";

export const PROFILE_ED25519 = "ed25519-v1";
export const PROFILE_HYBRID = "ed25519+mldsa87-hybrid-v1";
export const PROFILES: readonly string[] = [PROFILE_ED25519, PROFILE_HYBRID];

export const PREIMAGE_SCHEMA = makeSchema("signature-preimage", 1, [
  ["profile", "string"],
  ["purpose", "string"],
  ["signer", "string"],
  ["key_version", "int"],
  ["payload", "bytes"],
]);

export const ARTIFACT_SCHEMA = makeSchema("signature-artifact", 1, [
  ["profile", "string"],
  ["purpose", "string"],
  ["signer", "string"],
  ["key_version", "int"],
  ["payload_hash", "bytes"],
  ["signature", "bytes"],
  ["pq_signature", "bytes?"],
]);

const REGISTRY = new Map<string, ArtifactSchema>([
  ["signature-preimage\x001", PREIMAGE_SCHEMA],
  ["signature-artifact\x001", ARTIFACT_SCHEMA],
]);

/** ML-DSA context parameter binding experimental signatures to their domain. */
export const PQ_CONTEXT = Buffer.from("MMF-EXP-SIG-1");

/** Exact component sizes, validated before any backend invocation so
 * malformed cryptographic material is a controlled refusal rather than a
 * backend exception escaping the decision interface. Ed25519 per RFC 8032;
 * ML-DSA-87 per FIPS 204. */
export const ED25519_SIGNATURE_BYTES = 64;
export const MLDSA87_SIGNATURE_BYTES = 4627;
export const MLDSA87_PUBLIC_KEY_BYTES = 2592;

/** Signed payloads are canonical artifact bytes, so no legitimate payload
 * exceeds the P1 artifact bound. Enforced before any hashing or copying:
 * resource limits come before expensive processing, always. */
export const MAX_PAYLOAD_BYTES = MAX_ARTIFACT_BYTES;

function validatePayload(payloadBytes: unknown): Buffer {
  if (!Buffer.isBuffer(payloadBytes)) {
    throw new TypeError("signed payload must be a Buffer");
  }
  if (payloadBytes.length > MAX_PAYLOAD_BYTES) {
    throw new ArtifactError(
      "payload exceeds the canonical artifact size bound: payloads are canonical " +
        "artifact bytes and no legitimate artifact approaches this size",
    );
  }
  return Buffer.from(payloadBytes);
}

function validateIdentityMetadata(purpose: string, signer: string, keyVersion: number): void {
  if (typeof purpose !== "string" || purpose.length === 0) {
    throw new ArtifactError("signature purpose must be a non-empty string");
  }
  if (typeof signer !== "string" || signer.length === 0) {
    throw new ArtifactError("signer identity must be a non-empty string");
  }
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    throw new ArtifactError("key version must be a positive integer within the safe range");
  }
}

let mldsaProbe: boolean | null = null;

/** Whether this Node runtime can do ML-DSA-87 (Node >= 24.8, OpenSSL 3.5+). */
export function hasMldsa(): boolean {
  if (mldsaProbe === null) {
    try {
      generateKeyPairSync("ml-dsa-87");
      mldsaProbe = true;
    } catch {
      mldsaProbe = false;
    }
  }
  return mldsaProbe;
}

function requireMldsa(): void {
  if (!hasMldsa()) {
    throw new ArtifactError(
      `ML-DSA-87 unavailable in this runtime (node ${process.version}): hybrid operations fail closed`,
    );
  }
}

function sha256(data: Buffer): Buffer {
  return createHash("sha256").update(data).digest();
}

function preimageBytes(
  profile: string,
  purpose: string,
  signer: string,
  keyVersion: number,
  payload: Buffer,
): Buffer {
  return encodeArtifact(PREIMAGE_SCHEMA, {
    profile,
    purpose,
    signer,
    key_version: keyVersion,
    payload: Buffer.from(payload),
  });
}

export interface SignParams {
  profile: string;
  purpose: string;
  signer: string;
  keyVersion: number;
  payloadBytes: Buffer;
  pqSigningKey?: KeyObject | null;
}

/**
 * Sign canonical payload bytes, producing a detached signature artifact.
 * The payload buffer is copied at entry so later caller-side mutation
 * cannot alter what was signed. signer and keyVersion are inside the
 * signed preimage, so relabeling either invalidates the signature
 * mathematically. ed25519Key is a node:crypto private KeyObject.
 */
export function signPayload(ed25519Key: KeyObject, params: SignParams): Buffer {
  if (!PROFILES.includes(params.profile)) {
    throw new ArtifactError("unknown signature profile: profiles are a closed registry");
  }
  if (params.profile === PROFILE_HYBRID) {
    if (params.pqSigningKey == null) {
      throw new ArtifactError("hybrid profile requires the pq signing key explicitly");
    }
    requireMldsa();
  } else if (params.pqSigningKey != null) {
    throw new ArtifactError("classical profile forbids a pq signing key: composition is exact");
  }
  if ((ed25519Key as KeyObject).asymmetricKeyType !== "ed25519") {
    throw new ArtifactError("classical signing key must be an Ed25519 key: composition is exact");
  }
  if (
    params.profile === PROFILE_HYBRID &&
    (params.pqSigningKey as KeyObject).asymmetricKeyType !== "ml-dsa-87"
  ) {
    throw new ArtifactError(
      "hybrid profile requires an ML-DSA-87 signing key exactly: no other algorithm " +
        "or parameter set can produce an artifact labeled with this profile",
    );
  }
  validateIdentityMetadata(params.purpose, params.signer, params.keyVersion);
  const payload = validatePayload(params.payloadBytes);
  const preimage = preimageBytes(params.profile, params.purpose, params.signer, params.keyVersion, payload);
  const signature = Buffer.from(signHex(ed25519Key, preimage), "hex");
  let pqSignature: Buffer | null = null;
  if (params.profile === PROFILE_HYBRID) {
    pqSignature = cryptoSign(null, preimage, { key: params.pqSigningKey as KeyObject, context: PQ_CONTEXT });
  }
  return encodeArtifact(ARTIFACT_SCHEMA, {
    profile: params.profile,
    purpose: params.purpose,
    signer: params.signer,
    key_version: params.keyVersion,
    payload_hash: sha256(payload),
    signature,
    pq_signature: pqSignature,
  });
}

export interface VerifyDecision {
  valid: boolean;
  reason: string;
  signer?: string;
  keyVersion?: number;
}

export interface VerifyParams {
  expectedProfile: string;
  purpose: string;
  payloadBytes: Buffer;
  pqVerifyKeyHex?: string | null;
  expectedSigner?: string;
  expectedKeyVersion?: number;
}

/**
 * Verify a detached signature artifact against independently supplied
 * canonical payload bytes. ed25519VerifyKeyHex is the raw hex public key.
 * The payload buffer is copied at entry so caller-side mutation during
 * verification cannot alter the comparison.
 *
 * Decision order, each step fail-closed: strict decode; profile recognized;
 * presented profile equals expectedProfile (the artifact never selects the
 * security requirement); composition shape matches the profile exactly;
 * scalar mirror equality; payload hash binding; independent cryptographic
 * verification of each required component.
 *
 * signer and keyVersion appear in the decision ONLY after successful
 * cryptographic verification: they are the authenticated inputs P4
 * consumes, and returning them for failed verifications would let
 * unauthenticated claims flow into authorization decisions.
 */
export function verifyPayload(
  ed25519VerifyKeyHex: string,
  artifactBytes: Buffer,
  params: VerifyParams,
): VerifyDecision {
  if (!PROFILES.includes(params.expectedProfile)) {
    throw new ArtifactError("unknown expected profile: verification fails closed");
  }
  if (!/^[0-9a-fA-F]{64}$/.test(ed25519VerifyKeyHex)) {
    throw new ArtifactError("classical verify key must be a raw 32-byte Ed25519 key: composition is exact");
  }
  const decoded = decodeArtifact(artifactBytes, REGISTRY) as [ArtifactSchema, Record<string, unknown>];
  const [schema, rawFields] = decoded;
  if (schema.artifactType !== ARTIFACT_SCHEMA.artifactType || schema.version !== ARTIFACT_SCHEMA.version) {
    throw new ArtifactError("not a signature-artifact of the supported version");
  }
  const fields = rawFields as {
    profile: string;
    purpose: string;
    signer: string;
    key_version: number;
    payload_hash: Buffer;
    signature: Buffer;
    pq_signature: Buffer | null;
  };
  const reject = (reason: string): VerifyDecision => ({ valid: false, reason });

  if (!PROFILES.includes(fields.profile)) return reject("profile_unknown");
  if (fields.profile !== params.expectedProfile) return reject("profile_mismatch");
  if (fields.profile === PROFILE_ED25519 && fields.pq_signature !== null) return reject("composition_mismatch");
  if (fields.profile === PROFILE_HYBRID && fields.pq_signature === null) return reject("pq_missing");
  if (fields.purpose !== params.purpose) return reject("purpose_mismatch");
  if (params.expectedSigner !== undefined && fields.signer !== params.expectedSigner) {
    return reject("signer_mismatch");
  }
  if (params.expectedKeyVersion !== undefined && fields.key_version !== params.expectedKeyVersion) {
    return reject("key_version_mismatch");
  }
  validateIdentityMetadata(params.purpose, fields.signer, fields.key_version);
  const payload = validatePayload(params.payloadBytes);
  if (!sha256(payload).equals(fields.payload_hash)) return reject("payload_mismatch");
  const preimage = preimageBytes(fields.profile, params.purpose, fields.signer, fields.key_version, payload);
  // Component lengths are validated BEFORE backend invocation: backend
  // exceptions must never escape the decision interface, and malformed
  // components are a distinct controlled refusal from mathematically
  // invalid signatures in both languages.
  if (fields.signature.length !== ED25519_SIGNATURE_BYTES) return reject("signature_malformed");
  if (!verifyHex(ed25519VerifyKeyHex, preimage, fields.signature.toString("hex"))) {
    return reject("bad_signature");
  }
  if (fields.profile === PROFILE_HYBRID) {
    if (params.pqVerifyKeyHex == null) return reject("pq_key_required");
    // Controlled refusal, never a silent fallback to classical-only
    // verification: the hybrid requirement does not disappear when the
    // backend does.
    if (!hasMldsa()) return reject("pq_backend_unavailable");
    if ((fields.pq_signature as Buffer).length !== MLDSA87_SIGNATURE_BYTES) {
      return reject("pq_signature_malformed");
    }
    const pqKeyBytes = Buffer.from(params.pqVerifyKeyHex, "hex");
    if (pqKeyBytes.length !== MLDSA87_PUBLIC_KEY_BYTES) return reject("pq_key_malformed");
    try {
      const pub = createPublicKey({
        key: pqKeyBytes,
        format: "raw-public",
        asymmetricKeyType: "ml-dsa-87",
      } as never);
      const ok = cryptoVerify(
        null,
        preimage,
        { key: pub, context: PQ_CONTEXT } as never,
        fields.pq_signature as Buffer,
      );
      if (!ok) return reject("pq_invalid");
    } catch {
      return reject("pq_invalid");
    }
  }
  return { valid: true, reason: "valid", signer: fields.signer, keyVersion: fields.key_version };
}
