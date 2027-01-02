/**
 * Provider-neutral anchoring medium interface (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * The medium never sees event content: it receives canonical
 * trust-anchor-context bytes only. Unavailability (MediumUnavailable) is a
 * distinct operational condition, never a validation outcome. InMemoryMedium
 * is the deterministic reference integration: fixed ed25519 key, injected
 * time source, idempotent deduplication, scriptable outages.
 */

import { canonicalBytes, entry, vBytes, vInt, vString } from "../canon";
import { privateKeyFromSeedHex, signHex, verifyHex, publicKeyHex } from "../ed25519";

export const RECEIPT_SEPARATOR = "MMF-TEST-MEDIUM-RECEIPT-v1";

export class MediumError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MediumError";
  }
}

export class MediumUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MediumUnavailable";
  }
}

export function receiptPreimage(mediumIdentity: string, commitment: Buffer, timestampMs: number): Buffer {
  return canonicalBytes([
    entry("separator", ...vString(RECEIPT_SEPARATOR)),
    entry("medium_identity", ...vString(mediumIdentity)),
    entry("commitment", ...vBytes(commitment)),
    entry("timestamp_ms", ...vInt(timestampMs)),
  ]);
}

export function encodeReceipt(mediumIdentity: string, commitment: Buffer, timestampMs: number, signature: Buffer): Buffer {
  return canonicalBytes([
    entry("separator", ...vString(RECEIPT_SEPARATOR)),
    entry("medium_identity", ...vString(mediumIdentity)),
    entry("commitment", ...vBytes(commitment)),
    entry("timestamp_ms", ...vInt(timestampMs)),
    entry("signature", ...vBytes(signature)),
  ]);
}

function parseLpFields(proof: Buffer): Map<string, Buffer> {
  // Strict internal parser for the reference integration's own receipts.
  const fields = new Map<string, Buffer>();
  const order: string[] = [];
  let pos = 0;
  const readLp = (): Buffer => {
    const colon = proof.indexOf(0x3a, pos);
    if (colon < 0) throw new MediumError("receipt structure malformed");
    const lenStr = proof.subarray(pos, colon).toString("ascii");
    if (!/^[0-9]+$/.test(lenStr)) throw new MediumError("receipt length malformed");
    const len = parseInt(lenStr, 10);
    const start = colon + 1;
    if (start + len > proof.length) throw new MediumError("receipt truncated");
    const out = proof.subarray(start, start + len);
    pos = start + len;
    return out;
  };
  while (pos < proof.length) {
    const name = readLp().toString("utf8");
    readLp(); // tag, structural only
    const value = readLp();
    order.push(name);
    fields.set(name, value);
  }
  const required = ["separator", "medium_identity", "commitment", "timestamp_ms", "signature"];
  if (order.length !== required.length || !required.every((n, i) => order[i] === n)) {
    throw new MediumError("receipt structure incomplete or out of order");
  }
  return fields;
}

export interface AnchorMedium {
  readonly identity: string;
  submit(commitment: Buffer): Buffer;
  retrieve(commitment: Buffer): Buffer | null;
  validateProof(commitment: Buffer, proof: Buffer): boolean;
}

export class InMemoryMedium implements AnchorMedium {
  readonly identity: string;
  private readonly privateKeyHex: string;
  private readonly verifyKeyHexValue: string;
  private readonly timeSource: () => number;
  private readonly retained: Map<string, Buffer> = new Map();
  private available = true;

  constructor(identity: string, seedHex: string, timeSource: () => number) {
    if (typeof identity !== "string" || identity.length === 0) {
      throw new MediumError("media require non-empty identities");
    }
    this.identity = identity;
    const privateKey = privateKeyFromSeedHex(seedHex);
    this.privateKeyHex = seedHex;
    this.verifyKeyHexValue = publicKeyHex(privateKey);
    this.timeSource = timeSource;
  }

  setAvailable(available: boolean): void {
    this.available = available;
  }

  submit(commitment: Buffer): Buffer {
    if (!this.available) {
      throw new MediumUnavailable("the anchoring medium is unreachable");
    }
    if (!Buffer.isBuffer(commitment) || commitment.length === 0) {
      throw new MediumError("commitments must be non-empty bytes");
    }
    const key = commitment.toString("hex");
    const prior = this.retained.get(key);
    if (prior !== undefined) {
      return Buffer.from(prior);
    }
    const stamp = this.timeSource();
    if (!Number.isInteger(stamp) || stamp < 0) {
      throw new MediumError("the medium's own time source must produce integer milliseconds");
    }
    const preimage = receiptPreimage(this.identity, commitment, stamp);
    const signature = Buffer.from(signHex(privateKeyFromSeedHex(this.privateKeyHex), preimage), "hex");
    const proof = encodeReceipt(this.identity, commitment, stamp, signature);
    this.retained.set(key, Buffer.from(proof));
    return proof;
  }

  retrieve(commitment: Buffer): Buffer | null {
    if (!this.available) {
      throw new MediumUnavailable("the anchoring medium is unreachable");
    }
    const prior = this.retained.get(commitment.toString("hex"));
    return prior === undefined ? null : Buffer.from(prior);
  }

  validateProof(commitment: Buffer, proof: Buffer): boolean {
    let fields: Map<string, Buffer>;
    try {
      fields = parseLpFields(proof);
    } catch (e) {
      if (e instanceof MediumError) return false;
      throw e;
    }
    if (!fields.get("separator")!.equals(Buffer.from(RECEIPT_SEPARATOR, "utf8"))) return false;
    if (!fields.get("medium_identity")!.equals(Buffer.from(this.identity, "utf8"))) return false;
    if (!fields.get("commitment")!.equals(commitment)) return false;
    const timestampMs = parseInt(fields.get("timestamp_ms")!.toString("ascii"), 10);
    if (!Number.isInteger(timestampMs)) return false;
    const preimage = receiptPreimage(this.identity, commitment, timestampMs);
    return verifyHex(this.verifyKeyHexValue, preimage, fields.get("signature")!.toString("hex"));
  }

  /** The authenticated timestamp carried by a proof, or null when the
   * proof is structurally unusable. Extraction helper for proofs ALREADY
   * validated through validateProof: performs no signature verification
   * itself. The value is integrity-protected because it sits inside the
   * medium-signed receipt bytes, so recording times derived from it cannot
   * be rewritten by the operator without invalidating the proof. */
  proofTimestampMs(commitment: Buffer, proof: Buffer): number | null {
    let fields: Map<string, Buffer>;
    try {
      fields = parseLpFields(proof);
    } catch {
      return null;
    }
    const commitmentField = fields.get("commitment");
    if (commitmentField === undefined || !commitmentField.equals(commitment)) return null;
    const timeField = fields.get("timestamp_ms");
    if (timeField === undefined) return null;
    const value = parseInt(timeField.toString("ascii"), 10);
    if (!Number.isInteger(value) || value < 0) return null;
    return value;
  }

  verifyKeyHex(): string {
    return this.verifyKeyHexValue;
  }
}
