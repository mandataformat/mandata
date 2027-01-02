/**
 * P6: trust-sequence integrity chain construction (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * A sequential hash chain over everything P4/P5 retains per committed
 * event: position, canonical event bytes, every retained proof byte string
 * under its role and the trusted application time, plus domain, sequence
 * identity, format version and predecessor hash. Byte-identical across
 * languages; verification is total; no Merkle construction by deliberate
 * decision of the approved contract.
 */

import { createHash } from "node:crypto";

import { canonicalBytes, entry, vBytes, vInt, vNull, vString } from "../canon";
import { MAX_TIME_MS } from "./store";

export const CHAIN_FORMAT_VERSION = 1;
export const LINK_SEPARATOR = "MMF-TRUSTCHAIN-LINK-v1";
export const SEQUENCE_ID_SEPARATOR = "MMF-TRUST-SEQUENCE-ID-v1";

// The empty predecessor of the first link: 32 zero bytes.
export const GENESIS_PREDECESSOR: Buffer = Buffer.alloc(32);

export class ChainError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ChainError";
  }
}

function sha256(data: Buffer): Buffer {
  // Buffer.from copies into independent ownership: 32-byte digests are
  // cheap, and shared backing storage is never acceptable at boundaries.
  return Buffer.from(createHash("sha256").update(data).digest());
}

function validateLinkInputs(
  trustDomain: unknown,
  sequenceIdentity: unknown,
  position: unknown,
  eventBytes: unknown,
  appliedAtMs: unknown,
  predecessorHash: unknown,
): void {
  if (typeof trustDomain !== "string" || trustDomain.length === 0) {
    throw new ChainError("trust domain must be a non-empty string");
  }
  if (!Buffer.isBuffer(sequenceIdentity) || (sequenceIdentity as Buffer).length !== 32) {
    throw new ChainError("sequence identity must be a 32-byte digest");
  }
  if (!Number.isInteger(position) || (position as number) < 1) {
    throw new ChainError("chain positions are positive integers");
  }
  if (!Buffer.isBuffer(eventBytes) || (eventBytes as Buffer).length === 0) {
    throw new ChainError("event bytes must be non-empty bytes");
  }
  if (!Number.isInteger(appliedAtMs)) {
    throw new ChainError("application time must be an integer millisecond value");
  }
  if ((appliedAtMs as number) < 0 || (appliedAtMs as number) > MAX_TIME_MS) {
    throw new ChainError("application time outside the representable integer millisecond range");
  }
  if (!Buffer.isBuffer(predecessorHash) || (predecessorHash as Buffer).length !== 32) {
    throw new ChainError("predecessor hash must be a 32-byte digest");
  }
}

export function encodeProofs(proofs: Readonly<Record<string, Buffer | null>>): Buffer {
  // Canonical encoding of the retained proof mapping: count-prefixed
  // concatenation of full canonical entries sorted byte-wise over the
  // encoded entry form. Buffer.compare ordering is byte ordering, matching
  // Python's bytes sort exactly; a UTF-16 string sort would diverge.
  const items: Buffer[] = [];
  for (const role of Object.keys(proofs)) {
    if (typeof role !== "string" || role.length === 0) {
      throw new ChainError("proof roles must be non-empty strings");
    }
    const proof = proofs[role];
    let pair: [Buffer, Buffer];
    if (proof === null || proof === undefined) {
      pair = vNull();
    } else if (Buffer.isBuffer(proof)) {
      pair = vBytes(Buffer.from(proof));
    } else {
      throw new ChainError("proofs must be bytes or explicit null");
    }
    items.push(entry(role, pair[0], pair[1]));
  }
  items.sort((a, b) => Buffer.compare(a, b));
  return Buffer.concat([Buffer.from(`${items.length}:`), ...items]);
}

export function encodeLinkPreimage(
  trustDomain: string,
  sequenceIdentity: Buffer,
  position: number,
  eventBytes: Buffer,
  proofs: Readonly<Record<string, Buffer | null>>,
  appliedAtMs: number,
  predecessorHash: Buffer,
): Buffer {
  validateLinkInputs(trustDomain, sequenceIdentity, position, eventBytes, appliedAtMs, predecessorHash);
  const proofBody = encodeProofs(proofs ?? {});
  return canonicalBytes([
    entry("separator", ...vString(LINK_SEPARATOR)),
    entry("chain_format_version", ...vInt(CHAIN_FORMAT_VERSION)),
    entry("trust_domain", ...vString(trustDomain)),
    entry("sequence_identity", ...vBytes(sequenceIdentity)),
    entry("position", ...vInt(position)),
    entry("event_bytes", ...vBytes(eventBytes)),
    entry("proofs", Buffer.from("y"), proofBody),
    entry("applied_at_ms", ...vInt(appliedAtMs)),
    entry("predecessor_hash", ...vBytes(predecessorHash)),
  ]);
}

export function computeLinkHash(
  trustDomain: string,
  sequenceIdentity: Buffer,
  position: number,
  eventBytes: Buffer,
  proofs: Readonly<Record<string, Buffer | null>>,
  appliedAtMs: number,
  predecessorHash: Buffer,
): Buffer {
  return sha256(
    encodeLinkPreimage(trustDomain, sequenceIdentity, position, eventBytes, proofs, appliedAtMs, predecessorHash),
  );
}

export function sequenceIdentityFor(trustDomain: string, genesisEventBytes: Buffer): Buffer {
  // The stable sequence identity: sha256 of a canonical binding of the
  // trust domain and the first event's canonical bytes. Derivation is
  // deterministic and content-bound; deployments do not choose identities.
  if (typeof trustDomain !== "string" || trustDomain.length === 0) {
    throw new ChainError("trust domain must be a non-empty string");
  }
  if (!Buffer.isBuffer(genesisEventBytes) || genesisEventBytes.length === 0) {
    throw new ChainError("genesis event bytes must be non-empty bytes");
  }
  const preimage = canonicalBytes([
    entry("separator", ...vString(SEQUENCE_ID_SEPARATOR)),
    entry("trust_domain", ...vString(trustDomain)),
    entry("genesis_event_bytes", ...vBytes(genesisEventBytes)),
  ]);
  return sha256(preimage);
}

export interface ChainEventLike {
  position: number;
  eventBytes: Buffer;
  proofs: Readonly<Record<string, Buffer | null>>;
  appliedAtMs: number;
}

export function chainHead(events: readonly ChainEventLike[], trustDomain: string, sequenceIdentity?: Buffer): Buffer {
  if (events.length === 0) {
    throw new ChainError("the empty sequence has no chain head: there is nothing to commit to");
  }
  const derived = sequenceIdentityFor(trustDomain, events[0].eventBytes);
  if (sequenceIdentity !== undefined && !sequenceIdentity.equals(derived)) {
    throw new ChainError("supplied sequence identity does not match the sequence's own derivation");
  }
  let predecessor: Buffer = Buffer.from(GENESIS_PREDECESSOR);
  let head: Buffer = Buffer.from(predecessor);
  for (let i = 0; i < events.length; i++) {
    const event = events[i];
    const expected = i + 1;
    if (event.position !== expected) {
      throw new ChainError(
        "positions must be the dense 1-based sequence with no gaps or duplicates: " +
          "a chain over a non-dense presentation would legitimize omission",
      );
    }
    head = computeLinkHash(
      trustDomain,
      derived,
      event.position,
      event.eventBytes,
      event.proofs,
      event.appliedAtMs,
      predecessor,
    );
    predecessor = head;
  }
  return head;
}

export function verifyExtension(
  events: readonly ChainEventLike[],
  trustDomain: string,
  earlierPosition: number,
  earlierHead: Buffer,
): boolean {
  if (!Number.isInteger(earlierPosition) || earlierPosition < 1) {
    throw new ChainError("earlier position must be a positive integer");
  }
  if (!Buffer.isBuffer(earlierHead) || earlierHead.length !== 32) {
    throw new ChainError("earlier head must be a 32-byte digest");
  }
  if (events.length < earlierPosition) {
    return false;
  }
  return chainHead(events.slice(0, earlierPosition), trustDomain).equals(earlierHead);
}
