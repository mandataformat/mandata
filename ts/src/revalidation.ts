/**
 * Signed revalidation instructions (intent/CONFIRM draft §2.3.1).
 *
 * Revalidation extends effective spending authority — it restores decayed
 * confirmation thresholds and renews stale mandates — so it receives the same
 * security treatment as granting authority in the first place. The instruction
 * is an artifact signed by the principal; a bare caller reaching
 * `revalidate()` can do nothing without the principal's key.
 *
 * Replay protection is three independent mechanisms, each closing a different
 * reuse shape: freshness (the instruction is a short-lived delivery artifact),
 * monotonicity (an older signed instruction cannot rewind the clock once a
 * newer signal has landed), and uniqueness (the evidence chain is the replay
 * registry for instruction identifiers).
 *
 * Byte-for-byte port of src/mandata/revalidation.py: the same canonical
 * fields, the same digests, the same signatures, so an instruction signed
 * under either implementation verifies under the other.
 */

import { createHash } from "node:crypto";

import { canonicalNumber, lpFields } from "./canonical";
import { privateKeyFromSeedHex, signHex, verifyHex } from "./ed25519";

export const PROFILE_REVALIDATION = "MMF-REVALIDATION-1";

function sha256Hex(data: string): string {
  return createHash("sha256").update(data, "utf8").digest("hex");
}

/**
 * The content-addressed instruction identifier (draft §2.3.1): a digest of
 * everything the instruction asserts, so the evidence chain's hashed
 * `reference` field commits to the instruction's content — not to a random
 * nonce that says nothing about it. The signature is excluded from the
 * digest: the id identifies the authorised content, while a separate
 * artifact commitment binds the complete signed instruction — two distinct
 * properties, neither relying on signature uniqueness.
 */
export function revalidationIdFor(
  mandateId: string,
  principal: string,
  revalidatedAt: number,
  instructionExpiresAt: number,
): string {
  const digest = sha256Hex(
    lpFields(
      PROFILE_REVALIDATION,
      mandateId,
      principal,
      canonicalNumber(revalidatedAt),
      canonicalNumber(instructionExpiresAt),
    ),
  );
  return "rv_" + digest;
}

/**
 * Canonical signed message (draft §2.3.1): profile first, then the five
 * instruction fields, length-prefixed so no field boundary can shift.
 */
export function revalidationPayload(
  revalidationId: string,
  mandateId: string,
  principal: string,
  revalidatedAt: number,
  instructionExpiresAt: number,
): string {
  return lpFields(
    PROFILE_REVALIDATION,
    revalidationId,
    mandateId,
    principal,
    canonicalNumber(revalidatedAt),
    canonicalNumber(instructionExpiresAt),
  );
}

/**
 * A principal-signed renewal of the freshness signal on one mandate.
 *
 * Carries no public key: the verifier's trust input is the pinned principal
 * key from its own configuration, exactly as with credentials. An artifact
 * that arrives naming its own authority is accepted on nobody's terms.
 */
export class RevalidationInstruction {
  constructor(
    readonly revalidationId: string,
    readonly mandateId: string,
    readonly principal: string,
    readonly revalidatedAt: number,
    readonly instructionExpiresAt: number,
    /** hex — Ed25519 over revalidationPayload */
    readonly signature: string,
  ) {}

  payload(): string {
    return revalidationPayload(
      this.revalidationId,
      this.mandateId,
      this.principal,
      this.revalidatedAt,
      this.instructionExpiresAt,
    );
  }
}

/**
 * Principal-side: sign a revalidation instruction. `seedHex` is the
 * principal's raw 32-byte Ed25519 seed — the same key whose verify half the
 * verifier pins for this principal's credentials. The identifier is
 * content-addressed: callers neither choose nor influence it.
 */
export function signRevalidation(
  mandateId: string,
  principal: string,
  revalidatedAt: number,
  instructionExpiresAt: number,
  seedHex: string,
): RevalidationInstruction {
  const rid = revalidationIdFor(mandateId, principal, revalidatedAt, instructionExpiresAt);
  const payload = revalidationPayload(rid, mandateId, principal, revalidatedAt, instructionExpiresAt);
  const sig = signHex(privateKeyFromSeedHex(seedHex), payload);
  return new RevalidationInstruction(
    rid, mandateId, principal, revalidatedAt, instructionExpiresAt, sig,
  );
}

/**
 * Full SHA-256 commitment to the complete canonical signed instruction —
 * every content field plus the signature itself. This is the evidence
 * commitment carried in the REVALIDATED record's hashed payload. It does not
 * rely on any signature-uniqueness property: the chain commits byte-for-byte
 * to the artifact as presented, so replacing any bit of it — content or
 * signature — is detectable regardless of how the signature was produced.
 */
export function artifactDigestFor(instruction: RevalidationInstruction): string {
  return sha256Hex(
    lpFields(
      PROFILE_REVALIDATION,
      instruction.revalidationId,
      instruction.mandateId,
      instruction.principal,
      canonicalNumber(instruction.revalidatedAt),
      canonicalNumber(instruction.instructionExpiresAt),
      instruction.signature,
    ),
  );
}

/**
 * Python `json.dumps` with defaults (ensure_ascii=True): double-quoted,
 * control characters and every non-ASCII code point escaped as \uXXXX, with
 * astral characters emitted as surrogate pairs. The revalidation instruction
 * JSON is advisory evidence detail, but independent assessors reproduce it
 * byte-for-byte, so the serialization is exact rather than approximately
 * equivalent.
 */
export function pyJsonDumpsString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x22) out += '\\"';
    else if (code === 0x5c) out += "\\\\";
    else if (code === 0x08) out += "\\b";
    else if (code === 0x09) out += "\\t";
    else if (code === 0x0a) out += "\\n";
    else if (code === 0x0c) out += "\\f";
    else if (code === 0x0d) out += "\\r";
    else if (code < 0x20 || code > 0x7e) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else out += value[i];
  }
  return out + '"';
}

/**
 * The complete signed instruction as canonical JSON (sorted keys, numbers in
 * MMF canonical form) — the form embedded in the REVALIDATED evidence
 * record's advisory detail, so the chain itself carries the artifact an
 * assessor needs to verify the authorisation.
 */
export function instructionJson(instruction: RevalidationInstruction): string {
  const fields: Record<string, string> = {
    instruction_expires_at: canonicalNumber(instruction.instructionExpiresAt),
    mandate_id: pyJsonDumpsString(instruction.mandateId),
    principal: pyJsonDumpsString(instruction.principal),
    revalidated_at: canonicalNumber(instruction.revalidatedAt),
    revalidation_id: pyJsonDumpsString(instruction.revalidationId),
    signature: pyJsonDumpsString(instruction.signature),
  };
  return (
    "{" +
    Object.keys(fields)
      .sort()
      .map((k) => `"${k}":${fields[k]}`)
      .join(",") +
    "}"
  );
}

/**
 * Verify the instruction signature against the verifier-pinned principal
 * key — never against any key the instruction might carry. Any malformed
 * input (bad hex, bad key, bad signature) is a verification failure, never
 * an exception the caller could forget to handle.
 */
export function verifyRevalidationSignature(
  instruction: RevalidationInstruction,
  expectedPublicKeyHex: string,
): boolean {
  try {
    return verifyHex(expectedPublicKeyHex, instruction.payload(), instruction.signature);
  } catch {
    return false;
  }
}

/**
 * Reconstruct a signed instruction from its canonical JSON form (the shape
 * embedded in REVALIDATED evidence detail). Returns null when the JSON does
 * not carry the six required fields with the expected types — the caller
 * treats null as unauthenticatable evidence.
 */
export function instructionFromJson(json: string): RevalidationInstruction | null {
  let artifact: unknown;
  try {
    artifact = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof artifact !== "object" || artifact === null) return null;
  const a = artifact as Record<string, unknown>;
  if (
    typeof a.revalidation_id !== "string" ||
    typeof a.mandate_id !== "string" ||
    typeof a.principal !== "string" ||
    typeof a.revalidated_at !== "number" ||
    typeof a.instruction_expires_at !== "number" ||
    typeof a.signature !== "string"
  ) {
    return null;
  }
  return new RevalidationInstruction(
    a.revalidation_id,
    a.mandate_id,
    a.principal,
    a.revalidated_at,
    a.instruction_expires_at,
    a.signature,
  );
}
