/**
 * EXPERIMENTAL — `MMF-PQ-HYBRID-1`: hybrid Ed25519 + ML-DSA-87 signing.
 *
 * Opt-in post-quantum signing profile, specified in
 * `spec/drafts/mmf-pq-profile-proposal.md`. Nothing here changes MMF v0.3.24
 * (frozen) or the 110-vector decision corpus; classical-only mandates behave
 * exactly as before. The main entry point never loads this module — it is
 * available only as the `@mandataformat/mandata/pq` subpath.
 *
 * ML-DSA-87 comes from `node:crypto` (Node >= 24.8 built with OpenSSL 3.5+),
 * so the package keeps zero required dependencies. Production signing is
 * hedged per draft §3.5 — `node:crypto` exposes no deterministic mode at all,
 * which is the strongest possible enforcement of the draft's rule that
 * deterministic signing is never used by a running gate.
 */

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";

import { lpFields, canonicalNumber } from "./canonical";
import { MAX_SAFE_MS, entry, msCeil, msFloor, vInt, vString } from "./canon";
import { CREDENTIAL_FORMAT, boundsHash, expiryMs, verifyCredential as verifyClassic } from "./credentials";
import type { Credential } from "./credentials";
import { privateKeyFromSeedHex, publicKeyHex as edPublicKeyHex, signHex, verifyHex } from "./ed25519";
import type { EvidenceRecord, Mandate } from "./models";

export const PROFILE_CLASSIC = "MMF-CLASSIC-1";
export const PROFILE_HYBRID = "MMF-PQ-HYBRID-1";
export const PQ_ALGORITHM = "ML-DSA-87";
export const CONTEXT_CREDENTIAL = Buffer.from("MMF-PQ-1/credential");
export const CONTEXT_CHECKPOINT = Buffer.from("MMF-PQ-1/checkpoint");

export const PROFILE_DOWNGRADE = "PROFILE_DOWNGRADE";

// Cadence defaults decided in draft §3.3: on anchor, and in any case at least
// every 1,000 records or every 24 hours, whichever comes first.
export const CHECKPOINT_MAX_RECORDS = 1000;
export const CHECKPOINT_MAX_SECONDS = 24 * 3600;

let mldsaAvailable: boolean | null = null;

/** Whether this Node runtime can do ML-DSA-87 (Node >= 24.8, OpenSSL 3.5+). */
export function hasMldsa(): boolean {
  if (mldsaAvailable === null) {
    try {
      generateKeyPairSync("ml-dsa-87");
      mldsaAvailable = true;
    } catch {
      mldsaAvailable = false;
    }
  }
  return mldsaAvailable;
}

function requireMldsa(): void {
  if (!hasMldsa()) {
    throw new Error(
      "@mandataformat/mandata/pq requires Node >= 24.8 built with OpenSSL 3.5+ " +
        `(this runtime: node ${process.version}, openssl ${process.versions.openssl ?? "unknown"})`,
    );
  }
}

// ---------------------------------------------------------------- keys

/** Generate a fresh ML-DSA-87 key pair (returns the private key object). */
export function generateKeypair(): KeyObject {
  requireMldsa();
  return generateKeyPairSync("ml-dsa-87").privateKey;
}

/**
 * Derive the deterministic ML-DSA-87 key pair from a 32-byte seed.
 *
 * Key derivation is deterministic per FIPS 204, so public keys are
 * byte-identical across implementations given the same seed.
 */
export function keypairFromSeed(seed: Buffer): KeyObject {
  requireMldsa();
  if (seed.length !== 32) throw new Error("ML-DSA-87 seed must be 32 bytes");
  return createPrivateKey({ key: seed, format: "raw-seed", asymmetricKeyType: "ml-dsa-87" });
}

/** Raw public key bytes, hex-encoded. */
export function publicKeyHex(key: KeyObject): string {
  const pub = key.asymmetricKeyType === "ml-dsa-87" && key.type === "private" ? createPublicKey(key) : key;
  return Buffer.from(pub.export({ format: "raw-public" })).toString("hex");
}

function publicKeyFromHex(hexKey: string): KeyObject {
  return createPublicKey({
    key: Buffer.from(hexKey, "hex"),
    format: "raw-public",
    asymmetricKeyType: "ml-dsa-87",
  });
}

/** Hedged ML-DSA-87 signature over payload with a domain-separation context. */
export function sign(payload: Buffer, key: KeyObject, context: Buffer): string {
  requireMldsa();
  return cryptoSign(null, payload, { key, context }).toString("hex");
}

/** Verify an ML-DSA-87 signature. Accepts hedged and deterministic signatures. */
export function verify(publicKeyHex_: string, payload: Buffer, signatureHex: string, context: Buffer): boolean {
  requireMldsa();
  try {
    return cryptoVerify(
      null,
      payload,
      { key: publicKeyFromHex(publicKeyHex_), context },
      Buffer.from(signatureHex, "hex"),
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- credentials

/**
 * Signed message under the hybrid profile (MMF v0.6 canonical form). The
 * profile identifier is the first canonical entry, so a signature from one
 * profile can never be replayed under the other (draft §3.2), and the
 * credential format constant follows it, so the hybrid signature commits to
 * the same authority representation version as the classic credential: the
 * signature mechanism and the canonical contract are orthogonal axes, and
 * both are inside the signed bytes.
 */
export function hybridPayload(mandateId: string, agent: string, bh: string, expiresAtMs: number): Buffer {
  return Buffer.concat([
    entry("profile", ...vString(PROFILE_HYBRID)),
    entry("credential_format", ...vString(CREDENTIAL_FORMAT)),
    entry("mandate_id", ...vString(mandateId)),
    entry("agent", ...vString(agent)),
    entry("bounds_hash", ...vString(bh)),
    entry("expires_at", ...vInt(expiresAtMs)),
  ]);
}

export interface PQCredentialInit {
  mandateId: string;
  agent: string;
  boundsHash: string;
  expiresAtMs: number;
  signature: string;
  publicKey: string;
  pqAlgorithm: string;
  pqPublicKey: string;
  pqSignature: string;
  profile?: string;
  credentialFormat?: string;
}

/**
 * A hybrid credential: additive PQ fields alongside the classic ones.
 *
 * `profile` is always `MMF-PQ-HYBRID-1` for instances of this class. Classic
 * credentials carry no profile field at all, which the verifier reads as
 * `MMF-CLASSIC-1`.
 */
export class PQCredential {
  mandateId: string;
  agent: string;
  boundsHash: string;
  expiresAtMs: number;
  signature: string; // hex — Ed25519 over the hybrid payload
  publicKey: string; // hex — principal's Ed25519 verify key
  pqAlgorithm: string;
  pqPublicKey: string; // hex — principal's ML-DSA-87 public key
  pqSignature: string; // hex — ML-DSA-87 over the hybrid payload
  profile: string;
  credentialFormat: string;

  constructor(init: PQCredentialInit) {
    this.mandateId = init.mandateId;
    this.agent = init.agent;
    this.boundsHash = init.boundsHash;
    this.expiresAtMs = init.expiresAtMs;
    this.signature = init.signature;
    this.publicKey = init.publicKey;
    this.pqAlgorithm = init.pqAlgorithm;
    this.pqPublicKey = init.pqPublicKey;
    this.pqSignature = init.pqSignature;
    this.profile = init.profile ?? PROFILE_HYBRID;
    this.credentialFormat = init.credentialFormat ?? CREDENTIAL_FORMAT;
  }

  payload(): Buffer {
    return hybridPayload(this.mandateId, this.agent, this.boundsHash, this.expiresAtMs);
  }
}

/**
 * Principal signs a hybrid credential: Ed25519 and ML-DSA-87 over the same
 * profile-prefixed payload. Production signing is hedged (draft §3.5).
 * `seedHex` is the principal's raw Ed25519 seed.
 */
export function issueCredential(mandate: Mandate, seedHex: string, pqKey: KeyObject): PQCredential {
  requireMldsa();
  const key = privateKeyFromSeedHex(seedHex);
  const bh = boundsHash(mandate);
  const expiresAtMs = expiryMs(mandate);
  const payload = hybridPayload(mandate.mandateId, mandate.agent, bh, expiresAtMs);
  return new PQCredential({
    mandateId: mandate.mandateId,
    agent: mandate.agent,
    boundsHash: bh,
    expiresAtMs,
    signature: signHex(key, payload),
    publicKey: edPublicKeyHex(key),
    pqAlgorithm: PQ_ALGORITHM,
    pqPublicKey: publicKeyHex(pqKey),
    pqSignature: sign(payload, pqKey, CONTEXT_CREDENTIAL),
  });
}

/**
 * Verify a hybrid credential. Verification is AND: both signatures must
 * verify (draft §3.2). Returns `[ok, reason]`.
 */
export function verifyCredential(
  credential: PQCredential,
  mandate: Mandate,
  expectedPublicKey: string,
  expectedPqPublicKey: string,
  at?: number,
): [boolean, string] {
  const now = at ?? Date.now() / 1000;

  if (credential.profile !== PROFILE_HYBRID) return [false, `unknown signing profile '${credential.profile}'`];
  if (credential.credentialFormat !== CREDENTIAL_FORMAT) return [false, "unsupported credential format"];
  if (credential.publicKey !== expectedPublicKey) return [false, "credential signed by unexpected key"];
  if (credential.pqPublicKey !== expectedPqPublicKey) return [false, "credential signed by unexpected pq key"];
  if (credential.mandateId !== mandate.mandateId) return [false, "credential is for a different mandate"];
  if (credential.agent !== mandate.agent) return [false, "credential is for a different agent"];
  if (credential.boundsHash !== boundsHash(mandate)) return [false, "bounds altered since credential issued"];
  if (
    typeof credential.expiresAtMs !== "number" ||
    !Number.isInteger(credential.expiresAtMs) ||
    credential.expiresAtMs < 0 ||
    credential.expiresAtMs > MAX_SAFE_MS
  ) {
    // Wire-format integer rule: identical outcomes across implementations
    // (see credentials.ts).
    return [false, "malformed credential expiry"];
  }
  // The verifier reconstructs the canonical payload from the fields rather
  // than trusting the artifact's own construction.
  const payload = hybridPayload(
    credential.mandateId, credential.agent, credential.boundsHash, credential.expiresAtMs,
  );
  try {
    if (!verifyHex(credential.publicKey, payload, credential.signature)) {
      return [false, "invalid ed25519 signature"];
    }
  } catch {
    return [false, "invalid ed25519 signature"];
  }
  if (!verify(credential.pqPublicKey, payload, credential.pqSignature, CONTEXT_CREDENTIAL)) {
    return [false, "invalid ml-dsa signature"];
  }
  // The identical validity window as the classic path: floored verification
  // clock, exclusive expiry, signed issuance as lower bound. Authenticity
  // precedes currency in both mechanisms so the two profiles can never
  // disagree about a credential's standing (MMF v0.6 timestamp rules).
  const nowMs = msFloor(now);
  if (nowMs < msCeil(mandate.issuedAt)) return [false, "credential not yet valid"];
  if (nowMs >= credential.expiresAtMs) return [false, "credential expired"];
  return [true, "credential valid"];
}

/**
 * Profile-aware verification entry point (draft §3.4).
 *
 * The verifier, not the artifact, decides the required profile. Under
 * `minProfile = MMF-PQ-HYBRID-1` a credential without a valid PQ component is
 * rejected with the distinct reason `PROFILE_DOWNGRADE` — whether it was
 * issued classic or had its PQ fields stripped. A hybrid credential is always
 * verified as hybrid; it cannot lower the requirement by declaring a weaker
 * profile because the profile is inside the signed message.
 */
export function verifyAnyCredential(
  credential: Credential | PQCredential,
  mandate: Mandate,
  expectedPublicKey: string,
  expectedPqPublicKey?: string,
  minProfile: string = PROFILE_CLASSIC,
  at?: number,
): [boolean, string] {
  const profile = (credential as PQCredential).profile;
  const isHybrid = credential instanceof PQCredential || profile === PROFILE_HYBRID;
  const pqSig = (credential as PQCredential).pqSignature;
  const pqPub = (credential as PQCredential).pqPublicKey;
  const hasPq = isHybrid && Boolean(pqSig) && Boolean(pqPub);

  if (minProfile === PROFILE_HYBRID && !hasPq) return [false, PROFILE_DOWNGRADE];
  if (isHybrid) {
    if (!hasPq) return [false, PROFILE_DOWNGRADE];
    if (expectedPqPublicKey === undefined) {
      throw new Error("hybrid verification requires expectedPqPublicKey");
    }
    return verifyCredential(credential as PQCredential, mandate, expectedPublicKey, expectedPqPublicKey, at);
  }
  return verifyClassic(credential, mandate, expectedPublicKey, at);
}

// ---------------------------------------------------------------- checkpoints

/** Signed message for an evidence checkpoint (draft §3.3). */
export function checkpointPayload(headHash: string, recordCount: number, timestamp: number): Buffer {
  return Buffer.from(
    lpFields(PROFILE_HYBRID, "checkpoint", headHash, String(recordCount), canonicalNumber(timestamp)),
    "utf8",
  );
}

/**
 * A PQ signature over the evidence chain head.
 *
 * Checkpoints are separate artifacts, not evidence records: the chain stays
 * byte-identical to the classic profile, and a forged classical key cannot
 * rewrite anything a checkpoint already covers (draft §3.3).
 */
export class Checkpoint {
  headHash: string;
  recordCount: number;
  timestamp: number;
  pqAlgorithm: string;
  pqPublicKey: string;
  pqSignature: string;
  profile: string;

  constructor(init: {
    headHash: string;
    recordCount: number;
    timestamp: number;
    pqAlgorithm: string;
    pqPublicKey: string;
    pqSignature: string;
    profile?: string;
  }) {
    this.headHash = init.headHash;
    this.recordCount = init.recordCount;
    this.timestamp = init.timestamp;
    this.pqAlgorithm = init.pqAlgorithm;
    this.pqPublicKey = init.pqPublicKey;
    this.pqSignature = init.pqSignature;
    this.profile = init.profile ?? PROFILE_HYBRID;
  }

  payload(): Buffer {
    return checkpointPayload(this.headHash, this.recordCount, this.timestamp);
  }
}

/**
 * The decided cadence (draft §3.3): on anchor, or at least every 1,000
 * records or 24 hours, whichever comes first. Cadence is an operator choice
 * and not a conformance requirement — verifiers MUST accept any cadence.
 */
export function checkpointDue(recordsSinceCheckpoint: number, secondsSinceCheckpoint: number, anchored = false): boolean {
  if (anchored) return true;
  return recordsSinceCheckpoint >= CHECKPOINT_MAX_RECORDS || secondsSinceCheckpoint >= CHECKPOINT_MAX_SECONDS;
}

/** Gate signs the chain head with the PQ component (hedged). */
export function signCheckpoint(headHash: string, recordCount: number, pqKey: KeyObject, timestamp?: number): Checkpoint {
  requireMldsa();
  const ts = timestamp ?? Date.now() / 1000;
  const payload = checkpointPayload(headHash, recordCount, ts);
  return new Checkpoint({
    headHash,
    recordCount,
    timestamp: ts,
    pqAlgorithm: PQ_ALGORITHM,
    pqPublicKey: publicKeyHex(pqKey),
    pqSignature: sign(payload, pqKey, CONTEXT_CHECKPOINT),
  });
}

/** Verify a checkpoint's PQ signature and key binding. Returns `[ok, reason]`. */
export function verifyCheckpoint(checkpoint: Checkpoint, expectedPqPublicKey: string): [boolean, string] {
  if (checkpoint.profile !== PROFILE_HYBRID) return [false, `unknown signing profile '${checkpoint.profile}'`];
  if (checkpoint.pqAlgorithm !== PQ_ALGORITHM) {
    // The algorithm field is outside the signed payload, so verification
    // must not silently accept or ignore an unrecognized identifier: fail
    // closed (MMF v0.6 spec section 11).
    return [false, `unsupported pq algorithm '${checkpoint.pqAlgorithm}'`];
  }
  if (checkpoint.pqPublicKey !== expectedPqPublicKey) return [false, "checkpoint signed by unexpected pq key"];
  if (!verify(checkpoint.pqPublicKey, checkpoint.payload(), checkpoint.pqSignature, CONTEXT_CHECKPOINT)) {
    return [false, "invalid ml-dsa signature"];
  }
  return [true, "checkpoint valid"];
}

/**
 * Recompute the hash chain over the first `recordCount` records and require
 * it to end at the checkpoint's head hash.
 *
 * This is what gives the checkpoint its anti-rewrite force: history up to the
 * checkpoint cannot be altered, truncated or reordered without breaking the
 * coverage check, regardless of what happens to later records.
 */
export function verifyCheckpointCoverage(checkpoint: Checkpoint, records: EvidenceRecord[]): boolean {
  if (records.length < checkpoint.recordCount) return false;
  let prev = "0".repeat(64);
  for (const record of records.slice(0, checkpoint.recordCount)) {
    // record.hash is recomputed from the canonical fields on every access,
    // so linkage alone proves the record bytes are untouched.
    if (record.prevHash !== prev) return false;
    prev = record.hash;
  }
  return prev === checkpoint.headHash;
}
