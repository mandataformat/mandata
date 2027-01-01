/**
 * Credential signing — bind a mandate cryptographically to an agent identity
 * under the MMF-CREDENTIAL-v1 canonical format (MMF v0.6).
 *
 * The credential format version is a cryptographic contract on its own
 * version axis, inside the signed payload so the version cannot be downgraded
 * without invalidating the signature. Verification is single-version:
 * missing, foreign, legacy or future formats reject before any cryptographic
 * material is examined, and there is no code path that retries verification
 * under an older format after failure.
 *
 * Timestamps are integer Unix milliseconds. The validity window is
 * `[signed issuance, signed expiry)` with a floored verification clock and
 * an exclusive expiry boundary: flooring the clock can never accept before
 * issuance or beyond the floored expiry, and every normalization direction
 * contracts authority rather than expanding it.
 */

import { createHash } from "node:crypto";

import { MAX_SAFE_MS, entry, expiryMsFrom, msCeil, msFloor, vInt, vString } from "./canon";
import { canonicalMandateBytes } from "./canonMandate";
import { privateKeyFromSeedHex, publicKeyFromHex, publicKeyHex, signHex, verifyHex } from "./ed25519";
import type { Mandate } from "./models";

export const CREDENTIAL_FORMAT = "MMF-CREDENTIAL-v1";

/** The credential expiry in integer milliseconds: exact issuance
 * milliseconds plus the integer window, floored once. Identical derivation
 * in signing, verification and enforcement. */
export function expiryMs(mandate: Mandate): number {
  return expiryMsFrom(mandate.issuedAt, mandate.bounds.expiresInDays);
}

/**
 * Canonical hash over the complete signed field set of the mandate: every
 * identity, authority and policy field in the classification registry, in
 * spec-fixed order, with null, empty, zero and false distinctly encoded.
 */
export function boundsHash(mandate: Mandate): string {
  return createHash("sha256").update(canonicalMandateBytes(mandate)).digest("hex");
}

/**
 * The signed bytes: canonical entries in spec-fixed order, the format
 * constant first so the version itself is inside the signature. The version
 * constant is verifier-side, not artifact-controlled: an artifact cannot
 * choose which format its signature is read under.
 */
export function credentialPayload(
  mandateId: string,
  agent: string,
  bh: string,
  expiresAtMs: number,
): Buffer {
  return Buffer.concat([
    entry("credential_format", ...vString(CREDENTIAL_FORMAT)),
    entry("mandate_id", ...vString(mandateId)),
    entry("agent", ...vString(agent)),
    entry("bounds_hash", ...vString(bh)),
    entry("expires_at", ...vInt(expiresAtMs)),
  ]);
}

/**
 * Digest of a full delegation chain's authority: SHA-256 over the
 * count-prefixed concatenation of each node's canonical encoding, in chain
 * order. Stored with every authorization so dispatch can verify that the
 * authority the decision was made under is the authority still presented —
 * a freshly issued credential for mutated authority must not legitimize an
 * existing authorization.
 */
export function chainDigest(chain: Mandate[]): string {
  // Digest of a full delegation chain's authority: SHA-256 over the
  // count-prefixed concatenation of each node's canonical encoding plus a
  // tagged entry carrying its effective expiry boundary, in chain order.
  // The expiry entry is required because canonical issuance rounds upward
  // (msCeil) while the effective expiry derives from the exact issuance
  // timestamp and rounds downward: two issuance timestamps inside the same
  // millisecond share canonical bytes yet can end authority one millisecond
  // apart. Binding the derived boundary makes the digest commit to the full
  // effective validity window, byte-identical to the Python implementation.
  const body = Buffer.concat([
    Buffer.from(String(chain.length) + ":", "ascii"),
    ...chain.map((node) =>
      Buffer.concat([
        canonicalMandateBytes(node),
        entry("effective_expiry_ms", ...vInt(node.expiresAtMs())),
      ]),
    ),
  ]);
  return createHash("sha256").update(body).digest("hex");
}

export interface CredentialInit {
  mandateId: string;
  agent: string;
  boundsHash: string;
  expiresAtMs: number;
  signature: string;
  publicKey: string;
  credentialFormat?: string;
}

/**
 * A signed binding: the principal's key vouches for (mandate, agent, bounds,
 * expiry). `expiresAtMs` is integer Unix milliseconds, floor-normalized.
 * `credentialFormat` identifies the cryptographic contract; it is not
 * optional metadata.
 */
export class Credential {
  mandateId: string;
  agent: string;
  boundsHash: string;
  expiresAtMs: number;
  signature: string; // hex
  publicKey: string; // hex — principal's verify key
  credentialFormat: string;

  constructor(init: CredentialInit) {
    this.mandateId = init.mandateId;
    this.agent = init.agent;
    this.boundsHash = init.boundsHash;
    this.expiresAtMs = init.expiresAtMs;
    this.signature = init.signature;
    this.publicKey = init.publicKey;
    this.credentialFormat = init.credentialFormat ?? CREDENTIAL_FORMAT;
  }

  payload(): Buffer {
    return credentialPayload(this.mandateId, this.agent, this.boundsHash, this.expiresAtMs);
  }
}

/** Principal signs a credential for a mandate + agent. `seedHex` is the
 * principal's raw Ed25519 seed. */
export function issueCredential(mandate: Mandate, seedHex: string): Credential {
  const key = privateKeyFromSeedHex(seedHex);
  const bh = boundsHash(mandate);
  const expires = expiryMs(mandate);
  return new Credential({
    mandateId: mandate.mandateId,
    agent: mandate.agent,
    boundsHash: bh,
    expiresAtMs: expires,
    signature: signHex(key, credentialPayload(mandate.mandateId, mandate.agent, bh, expires)),
    publicKey: publicKeyHex(key),
  });
}

/**
 * Verify a credential against a mandate and the principal's known public key.
 *
 * Single-version verification. The format check is first and unconditional:
 * a missing, foreign or legacy format rejects before any cryptographic
 * material is examined. Authenticity checks (format, key binding, canonical
 * hash, signature) precede the validity window: a credential is first
 * established as genuine, then evaluated for currency. Returns `[ok, reason]`.
 */
export function verifyCredential(
  credential: Credential,
  mandate: Mandate,
  expectedPublicKey: string,
  at?: number,
): [boolean, string] {
  const now = at ?? Date.now() / 1000;

  if (credential.credentialFormat !== CREDENTIAL_FORMAT) {
    return [false, "unsupported credential format"];
  }
  if (
    typeof credential.expiresAtMs !== "number" ||
    !Number.isInteger(credential.expiresAtMs) ||
    credential.expiresAtMs < 0 ||
    credential.expiresAtMs > MAX_SAFE_MS
  ) {
    // Wire-format integer rule (MMF v0.6): artifact integer fields must be
    // integer-valued AND inside the exact-integer range of IEEE-754 doubles.
    // A larger integer parses exactly in Python but rounds silently in
    // JavaScript, so accepting it in one implementation and not the other
    // would diverge verification outcomes across languages.
    return [false, "malformed credential expiry"];
  }
  if (credential.publicKey !== expectedPublicKey) {
    return [false, "credential signed by unexpected key"];
  }
  if (credential.mandateId !== mandate.mandateId) {
    return [false, "credential is for a different mandate"];
  }
  if (credential.agent !== mandate.agent) {
    return [false, "credential is for a different agent"];
  }
  if (credential.boundsHash !== boundsHash(mandate)) {
    return [false, "bounds altered since credential issued"];
  }
  try {
    // The verifier constructs the canonical payload from the fields rather
    // than trusting the artifact's own payload construction, so a foreign
    // or hybrid artifact type verifies against bytes its signer never made.
    if (
      !verifyHex(
        credential.publicKey,
        credentialPayload(
          credential.mandateId,
          credential.agent,
          credential.boundsHash,
          credential.expiresAtMs,
        ),
        credential.signature,
      )
    ) {
      return [false, "invalid signature"];
    }
  } catch {
    return [false, "invalid signature"];
  }
  // Validity window in integer milliseconds: signed issuance (ceiled) to
  // signed expiry (floored), verification instant floored, expiry exclusive.
  const nowMs = msFloor(now);
  if (nowMs < msCeil(mandate.issuedAt)) {
    return [false, "credential not yet valid"];
  }
  if (nowMs >= credential.expiresAtMs) {
    return [false, "credential expired"];
  }
  return [true, "credential valid"];
}

// re-export for consumers that only need key helpers
export { publicKeyFromHex };
