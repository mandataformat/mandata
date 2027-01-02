/**
 * P3: randomized blinded confidential commitments (EXPERIMENTAL) — the
 * TypeScript implementation of the contract defined by the Python
 * mandata.experimental.commitments module. Byte-identical preimages,
 * byte-identical digests and identical accept/reject decisions are the
 * conformance requirement. See the Python module for the full design
 * rationale; the two truths it does not hide apply here identically:
 * possession of commitment plus factor enables candidate testing, and
 * recomputation consistency is not authority.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

import { ArtifactSchema, decodeArtifact, encodeArtifact, makeSchema, ArtifactValue } from "./artifacts";

/** The closed profile registry. Profiles are never silently upgraded;
 * expectedProfile is a mandatory parameter everywhere, so the presented
 * commitment never selects the security requirement. */
const PROFILE_HASHES: Record<string, string> = {
  "sha256-commitment-v1": "sha256",
  // SHA-384 is registered so rotation conformance is real; see the Python
  // module for the architectural rationale.
  "sha384-commitment-v1": "sha384",
};

export const FACTOR_BYTES = 32;

export const PREIMAGE_SCHEMA = makeSchema("commitment-preimage", 1, [
  ["profile", "string"],
  ["purpose", "string"],
  ["slot", "string"],
  ["context", "bytes"],
  ["content", "bytes"],
  ["factor", "bytes"],
]);

export const DISPATCH_CONTEXT_SCHEMA = makeSchema("dispatch-context", 1, [
  ["mandate_id", "string"],
  ["transaction_id", "string"],
  ["identity", "string"],
]);

/** Explicit mapping from purpose/slot to the context schema and version the
 * commitment requires. Unknown pairs fail closed: there is no default
 * context shape, because an inappropriate context silently accepted is a
 * binding that means nothing. */
/** P7 lifecycle composition: instruction version identifiers derive from
 * blinded commitments whose context binds the version to its lineage and
 * position, mirroring the Python registration exactly. */
export const VERSION_CONTEXT_SCHEMA = makeSchema("instruction-version-context", 1, [
  ["trust_domain", "string"],
  ["lineage", "string"],
  ["version_number", "int"],
]);

export const CONTEXT_REQUIREMENTS = new Map<string, ArtifactSchema>([
  ["dispatch-authorization\x00destination", DISPATCH_CONTEXT_SCHEMA],
  ["instruction-version-binding\x00complete-content", VERSION_CONTEXT_SCHEMA],
]);

const ARTIFACT_REGISTRY = new Map<string, ArtifactSchema>([
  ["commitment-preimage\x001", PREIMAGE_SCHEMA],
  ["dispatch-context\x001", DISPATCH_CONTEXT_SCHEMA],
  ["instruction-version-context\x001", VERSION_CONTEXT_SCHEMA],
]);

export class CommitmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CommitmentError";
  }
}

/** Canonical bytes of a purpose-specific commitment context. Structured
 * data, never a concatenated string: identity domains are typed fields. */
export function encodeContext(
  schema: ArtifactSchema,
  values: Record<string, ArtifactValue>,
): Buffer {
  return encodeArtifact(schema, values as Record<string, ArtifactValue>);
}

function validateContextBinding(purpose: string, slot: string, contextBytes: Buffer): void {
  // Exception hygiene mirrors the Python module: fixed messages that never
  // echo purpose, slot, parser detail or any supplied byte, because
  // malformed input can carry the very content this construction protects.
  const required = CONTEXT_REQUIREMENTS.get(`${purpose}\x00${slot}`);
  if (required === undefined) {
    throw new CommitmentError(
      "no context schema registered for this commitment purpose/slot: unknown pairs fail closed",
    );
  }
  let decoded: [ArtifactSchema, Record<string, never>];
  try {
    decoded = decodeArtifact(contextBytes, ARTIFACT_REGISTRY) as typeof decoded;
  } catch {
    throw new CommitmentError("commitment context is not valid canonical structure");
  }
  const [schema] = decoded;
  if (schema.artifactType !== required.artifactType || schema.version !== required.version) {
    throw new CommitmentError(
      "commitment context schema does not match the schema this purpose/slot requires",
    );
  }
}

function preimageBytes(
  profile: string,
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
  factor: Buffer,
): Buffer {
  // Independently owned copies at capture: mutation of caller buffers after
  // commitment creation must never alter the committed preimage.
  return encodeArtifact(PREIMAGE_SCHEMA, {
    profile,
    purpose,
    slot,
    context: Buffer.from(contextBytes),
    content: Buffer.from(contentBytes),
    factor: Buffer.from(factor),
  });
}

/**
 * The created commitment and its opening material. The factor is held
 * privately and exposed only through the explicit factor() accessor, so it
 * cannot leak through object spread, JSON serialization or inspection.
 * Redaction is defence in depth against accidental disclosure, NOT an
 * access-control boundary against arbitrary in-process code: authorized
 * confidential storage retrieves the factor explicitly, and the object
 * should then be dropped rather than carried in long-lived structures,
 * evidence exports, exception messages or logs.
 */
export class CommitmentOpening {
  readonly commitment: Buffer;
  readonly purpose: string;
  readonly slot: string;
  readonly profile: string;
  readonly #factor: Buffer;
  readonly #content: Buffer;
  readonly #context: Buffer;

  constructor(init: {
    commitment: Buffer;
    context: Buffer;
    content: Buffer;
    purpose: string;
    slot: string;
    profile: string;
    factor: Buffer;
  }) {
    this.commitment = init.commitment;
    this.purpose = init.purpose;
    this.slot = init.slot;
    this.profile = init.profile;
    this.#factor = init.factor;
    this.#content = init.content;
    this.#context = init.context;
  }

  /** Internal cryptographic access to the opening factor, for authorized
   * confidential storage and recomputation. Never serialized. */
  factor(): Buffer {
    return Buffer.from(this.#factor);
  }

  /** Internal access to the protected content, for authorized confidential
   * storage and recomputation. The content is confidential material exactly
   * as the factor is: concealing the factor while leaking the destination
   * would defeat the objective, so content lives behind an explicit
   * accessor with the same discipline — invisible to spread and
   * serialization, never in logs. */
  content(): Buffer {
    return Buffer.from(this.#content);
  }

  /** Internal access to the canonical context bytes, for authorized
   * storage and recomputation. */
  context(): Buffer {
    return Buffer.from(this.#context);
  }

  toJSON(): Record<string, unknown> {
    return {
      commitment: this.commitment.toString("hex").slice(0, 16) + "...",
      purpose: this.purpose,
      slot: this.slot,
      profile: this.profile,
      content: "<redacted>",
      factor: "<redacted>",
    };
  }
}

function validateInputs(
  profile: string,
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
  factor: Buffer,
): void {
  if (!(profile in PROFILE_HASHES)) {
    throw new CommitmentError(
      "unknown commitment profile: profiles are a closed registry and unknown profiles fail closed",
    );
  }
  if (!purpose || !slot) {
    throw new CommitmentError("commitment purpose and slot must be non-empty strings");
  }
  if (!Buffer.isBuffer(contextBytes) || !Buffer.isBuffer(contentBytes)) {
    throw new TypeError("commitment context and content must be Buffers");
  }
  if (!Buffer.isBuffer(factor) || factor.length !== FACTOR_BYTES) {
    throw new CommitmentError(`commitment factor must be exactly ${FACTOR_BYTES} bytes`);
  }
  validateContextBinding(purpose, slot, contextBytes);
}

/** INTERNAL conformance-tooling surface, NOT part of the public production
 * interface: deterministic factor injection exists only for shared
 * conformance vectors. This export is deliberately not re-exported through
 * the experimental package index, and its name is greppable so no
 * production-path usage can go unnoticed. Deterministic factors in
 * production would defeat the randomization the construction depends on. */
export function createWithFactor(
  profile: string,
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
  factor: Buffer,
): CommitmentOpening {
  validateInputs(profile, purpose, slot, contextBytes, contentBytes, factor);
  const digest = createHash(PROFILE_HASHES[profile])
    .update(preimageBytes(profile, purpose, slot, contextBytes, contentBytes, factor))
    .digest();
  return new CommitmentOpening({
    commitment: digest,
    context: Buffer.from(contextBytes),
    content: Buffer.from(contentBytes),
    purpose,
    slot,
    profile,
    factor: Buffer.from(factor),
  });
}

/** Create a randomized blinded commitment. The factor is generated inside
 * this function from the system CSPRNG and is never parameterizable in the
 * production interface: random generation makes accidental factor collision
 * negligible, not impossible, and nothing here pretends otherwise. */
export function createCommitment(
  profile: string,
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
): CommitmentOpening {
  return createWithFactor(
    profile,
    purpose,
    slot,
    contextBytes,
    contentBytes,
    randomBytes(FACTOR_BYTES),
  );
}

/** The raw opening-math primitive: what commitment does this opening
 * produce under the expected profile. This answers exactly one question and
 * does NOT establish authority: an untrusted claimant can produce a fresh
 * commitment for substituted content and present a matching opening whose
 * recomputation succeeds. Authority comes only from comparison against the
 * commitment the principal actually authorized. expectedProfile is
 * mandatory so the presented material never selects the security
 * requirement. */
export function recomputeCommitment(
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
  factor: Buffer,
  expectedProfile: string,
): Buffer {
  if (!(expectedProfile in PROFILE_HASHES)) {
    throw new CommitmentError("unknown commitment profile: verification fails closed");
  }
  validateInputs(expectedProfile, purpose, slot, contextBytes, contentBytes, factor);
  return createHash(PROFILE_HASHES[expectedProfile])
    .update(preimageBytes(expectedProfile, purpose, slot, contextBytes, contentBytes, factor))
    .digest();
}

export interface VerifyDecision {
  valid: boolean;
  reason: "match" | "commitment_mismatch";
}

/** Recompute the opening and compare against the TRUSTED commitment: the
 * one from the authorization record, never the one the claimant presents.
 * Copying a commitment for genuinely unchanged content and the correct
 * context is not inherently invalid; the failure condition is copied
 * commitment plus substitution. Comparison is constant-time. */
export function verifyDispatchCommitment(
  trustedCommitment: Buffer,
  purpose: string,
  slot: string,
  contextBytes: Buffer,
  contentBytes: Buffer,
  factor: Buffer,
  expectedProfile: string,
): VerifyDecision {
  if (!(expectedProfile in PROFILE_HASHES)) {
    throw new CommitmentError("unknown commitment profile: verification fails closed");
  }
  const expectedLen = createHash(PROFILE_HASHES[expectedProfile]).digest().length;
  if (!Buffer.isBuffer(trustedCommitment) || trustedCommitment.length !== expectedLen) {
    throw new CommitmentError(
      "trusted commitment malformed: wrong length for the expected profile. " +
        "A malformed trusted commitment indicates a corrupted authorization " +
        "record and fails loudly rather than silently mismatching",
    );
  }
  const recomputed = recomputeCommitment(
    purpose,
    slot,
    contextBytes,
    contentBytes,
    factor,
    expectedProfile,
  );
  if (timingSafeEqual(recomputed, trustedCommitment)) {
    return { valid: true, reason: "match" };
  }
  return { valid: false, reason: "commitment_mismatch" };
}
