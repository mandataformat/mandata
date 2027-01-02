/**
 * P6 assurance evaluation (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * The four-row assurance table and the pure in-transaction sufficiency
 * evaluation. Witness-shaped bytes establish nothing by presence; only
 * valid cosignatures from configured witnesses count toward quorum.
 */

import { canonicalBytes, entry, vBytes, vString } from "../canon";
import { verifyHex } from "../ed25519";
import { TrustedCadencePolicy, TrustedWitnessPolicy } from "./anchorpolicy";

export const WITNESS_SEPARATOR = "MMF-WITNESS-COSIGN-v1";

export const ROW_INDEPENDENT = "independent-consistency";
export const ROW_STRUCTURE = "verified-structure";
export const ROW_EXISTENCE = "existence";
export const ROW_INSUFFICIENT = "insufficient";

export class AssuranceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AssuranceError";
  }
}

export function witnessPreimage(witnessIdentity: string, commitment: Buffer): Buffer {
  return canonicalBytes([
    entry("separator", ...vString(WITNESS_SEPARATOR)),
    entry("witness_identity", ...vString(witnessIdentity)),
    entry("commitment", ...vBytes(commitment)),
  ]);
}

export function encodeWitnessMaterial(cosignatures: Readonly<Record<string, Buffer>>): Buffer {
  const items: Buffer[] = [];
  for (const [identity, signature] of Object.entries(cosignatures)) {
    if (typeof identity !== "string" || identity.length === 0) {
      throw new AssuranceError("witness identities must be non-empty strings");
    }
    if (!Buffer.isBuffer(signature) || signature.length === 0) {
      throw new AssuranceError("witness signatures must be non-empty bytes");
    }
    items.push(entry(identity, ...vBytes(signature)));
  }
  items.sort((a, b) => Buffer.compare(a, b));
  return Buffer.concat([Buffer.from(`${items.length}:`), ...items]);
}

export function parseWitnessMaterial(material: Buffer): Record<string, Buffer> {
  if (!Buffer.isBuffer(material) || material.length === 0) {
    throw new AssuranceError("witness material must be non-empty bytes");
  }
  const colon = material.indexOf(0x3a);
  if (colon < 0) throw new AssuranceError("witness material count prefix malformed");
  const countStr = material.subarray(0, colon).toString("ascii");
  if (!/^[0-9]+$/.test(countStr)) throw new AssuranceError("witness material count prefix malformed");
  const count = parseInt(countStr, 10);
  let pos = colon + 1;
  const readLp = (): Buffer => {
    const c = material.indexOf(0x3a, pos);
    if (c < 0) throw new AssuranceError("witness material structure malformed");
    const lenStr = material.subarray(pos, c).toString("ascii");
    if (!/^[0-9]+$/.test(lenStr)) throw new AssuranceError("witness material structure malformed");
    const len = parseInt(lenStr, 10);
    const start = c + 1;
    if (start + len > material.length) throw new AssuranceError("witness material truncated");
    const out = material.subarray(start, start + len);
    pos = start + len;
    return out;
  };
  const out: Record<string, Buffer> = {};
  const encodedForms: Buffer[] = [];
  for (let i = 0; i < count; i++) {
    const name = readLp().toString("utf8");
    const tag = readLp();
    const value = readLp();
    if (!tag.equals(Buffer.from("y"))) {
      throw new AssuranceError("witness entries must be byte values");
    }
    if (name in out) {
      throw new AssuranceError("duplicate witness entries are meaningless in a cosignature set");
    }
    const encoded = entry(name, ...vBytes(value));
    encodedForms.push(encoded);
    out[name] = Buffer.from(value);
  }
  if (pos !== material.length) {
    throw new AssuranceError("trailing bytes after witness material");
  }
  const sorted = [...encodedForms].sort((a, b) => Buffer.compare(a, b));
  for (let i = 0; i < encodedForms.length; i++) {
    if (!encodedForms[i].equals(sorted[i])) {
      throw new AssuranceError("witness material must be in canonical sorted order");
    }
  }
  return out;
}

export interface WitnessEvaluation {
  quorumSatisfied: boolean;
  validTrusted: readonly string[];
  invalidTrusted: readonly string[];
  unknown: readonly string[];
  detail: string;
}

export function evaluateWitnesses(
  material: Buffer | null,
  commitment: Buffer,
  policy: TrustedWitnessPolicy,
): WitnessEvaluation {
  if (!(policy instanceof TrustedWitnessPolicy)) {
    throw new AssuranceError("witness evaluation requires the trusted deployment policy object");
  }
  const none = (detail: string): WitnessEvaluation => ({
    quorumSatisfied: false,
    validTrusted: [],
    invalidTrusted: [],
    unknown: [],
    detail,
  });
  if (policy.requiredCount === 0) {
    return none("the empty witness policy establishes nothing, honestly");
  }
  if (material === null) {
    return none("no witness material present");
  }
  let cosignatures: Record<string, Buffer>;
  try {
    cosignatures = parseWitnessMaterial(material);
  } catch (e) {
    if (e instanceof AssuranceError) {
      return none(`witness material malformed: ${e.message}`);
    }
    throw e;
  }
  const valid: string[] = [];
  const invalid: string[] = [];
  const unknown: string[] = [];
  // Quorum counts distinct cryptographic authorities, not distinct
  // identifiers: construction enforces key uniqueness, and this is defence
  // in depth for policy objects assembled outside this implementation.
  const countedKeys = new Set<string>();
  for (const [identity, signature] of Object.entries(cosignatures)) {
    const key = policy.verifyKey(identity);
    if (key === null) {
      unknown.push(identity);
      continue;
    }
    if (!verifyHex(key.toString("hex"), witnessPreimage(identity, commitment), signature.toString("hex"))) {
      invalid.push(identity);
      continue;
    }
    const keyHex = key.toString("hex");
    if (countedKeys.has(keyHex)) {
      invalid.push(identity);
      continue;
    }
    countedKeys.add(keyHex);
    valid.push(identity);
  }
  valid.sort();
  invalid.sort();
  unknown.sort();
  const satisfied = valid.length >= policy.requiredCount;
  return {
    quorumSatisfied: satisfied,
    validTrusted: valid,
    invalidTrusted: invalid,
    unknown,
    detail: `${satisfied ? "" : "insufficient: "}${valid.length} valid trusted cosignatures against a quorum of ${policy.requiredCount}`,
  };
}

export interface AssuranceReport {
  existence: boolean;
  verifiedStructure: boolean;
  independentConsistency: boolean;
  outcome: string;
  detail: string;
}

export function assessAnchorAssurance(
  mediumProofValid: boolean,
  witnessEvaluation: WitnessEvaluation | null,
  mediumStructureValid = false,
): AssuranceReport {
  const existence = mediumProofValid;
  const structure = existence && mediumStructureValid;
  const independent = existence && witnessEvaluation !== null && witnessEvaluation.quorumSatisfied;
  if (independent) {
    return { existence, verifiedStructure: structure, independentConsistency: independent, outcome: ROW_INDEPENDENT, detail: "independent consistency assurance established under the witness policy" };
  }
  if (structure) {
    return { existence, verifiedStructure: structure, independentConsistency: independent, outcome: ROW_STRUCTURE, detail: "verified structure under medium trust assumptions" };
  }
  if (existence) {
    return { existence, verifiedStructure: structure, independentConsistency: independent, outcome: ROW_EXISTENCE, detail: "existence and anchored-prefix integrity" };
  }
  return { existence, verifiedStructure: structure, independentConsistency: independent, outcome: ROW_INSUFFICIENT, detail: "required assurance unavailable" };
}

export interface AssuranceEvaluation {
  availability: boolean;
  freshness: boolean;
  authenticity: boolean;
  consistency: boolean;
  sufficient: boolean;
  detail: string;
}

/** Time-provenance tiers for freshness assurance. An authentic anchor does
 * not necessarily establish authenticated freshness: the recording time's
 * provenance decides what the freshness property may claim. The tier is a
 * required input to evaluation, never a default, because documentation alone
 * does not substitute for the distinction in the decision outcome. */
export const TIME_MEDIUM_AUTHENTICATED = "medium-authenticated";
export const TIME_VERIFIER_TRUSTED = "verifier-trusted";
export const TIME_OPERATOR_UNAUTHENTICATED = "operator-unauthenticated";
export const TIME_ABSENT = "absent";

const TIME_PROVENANCES: readonly string[] = [
  TIME_MEDIUM_AUTHENTICATED,
  TIME_VERIFIER_TRUSTED,
  TIME_OPERATOR_UNAUTHENTICATED,
  TIME_ABSENT,
];
// Freshness arithmetic is permitted only for integrity-protected time.
const FRESHNESS_PERMITTED: readonly string[] = [TIME_MEDIUM_AUTHENTICATED, TIME_VERIFIER_TRUSTED];

export function evaluateAssurance(
  maxAnchoredPosition: number | null,
  anchorRecordedMs: number | null,
  currentHead: number,
  nowMs: number,
  policy: TrustedCadencePolicy,
  validationOk: boolean,
  consistencyOk: boolean,
  timeProvenance: string,
): AssuranceEvaluation {
  if (!Number.isInteger(nowMs) || nowMs < 0) {
    throw new AssuranceError("evaluation time must be a non-negative integer millisecond value");
  }
  if (!TIME_PROVENANCES.includes(timeProvenance)) {
    throw new AssuranceError(
      "time provenance must be declared explicitly as one of the four tiers: " +
        "the freshness property may never claim more than the recording time's provenance establishes",
    );
  }
  if (!(policy instanceof TrustedCadencePolicy)) {
    throw new AssuranceError("assurance evaluation requires the trusted cadence policy object");
  }
  if (!Number.isInteger(currentHead) || currentHead < 0) {
    throw new AssuranceError("current head must be a non-negative integer");
  }
  const insufficient = (detail: string): AssuranceEvaluation => ({
    availability: false,
    freshness: false,
    authenticity: false,
    consistency: false,
    sufficient: false,
    detail,
  });
  if (maxAnchoredPosition === null) {
    return insufficient("no validated anchor is retained: assurance absent");
  }
  if (!Number.isInteger(maxAnchoredPosition) || maxAnchoredPosition < 1) {
    throw new AssuranceError("max anchored position must be a positive integer");
  }
  if (!Number.isInteger(anchorRecordedMs) || (anchorRecordedMs as number) < 0) {
    throw new AssuranceError("anchor recording time must be a non-negative integer millisecond value");
  }
  if (maxAnchoredPosition > currentHead) {
    return {
      availability: true,
      freshness: false,
      authenticity: validationOk,
      consistency: consistencyOk,
      sufficient: false,
      detail: "anchored position exceeds the commit state: inconsistent inputs fail closed",
    };
  }
  const unanchoredCount = currentHead - maxAnchoredPosition;
  const unanchoredMs = nowMs - (anchorRecordedMs as number);
  if (unanchoredMs < 0) {
    // A recording time in the future of the evaluation clock is inconsistent
    // input, and negative elapsed time would otherwise satisfy every
    // freshness bound trivially: this is exactly how a forged or corrupted
    // timestamp manufactures freshness. Refused closed, and said plainly.
    return {
      availability: true,
      freshness: false,
      authenticity: validationOk,
      consistency: consistencyOk,
      sufficient: false,
      detail:
        `anchor recording time ${anchorRecordedMs}ms is future-dated relative to evaluation time ` +
        `${nowMs}ms: inconsistent, freshness refused`,
    };
  }
  if (!FRESHNESS_PERMITTED.includes(timeProvenance)) {
    // Unauthenticated or absent recording time: integrity verification
    // stands on its own, but freshness is unestablished as a matter of
    // evidence, not of arithmetic. Where the deployment's policy requires
    // freshness, insufficient time provenance must produce insufficient
    // assurance: the property reads false because it is unestablished, and
    // the detail says exactly why rather than borrowing the count or
    // elapsed-time vocabulary of a measurement never meaningfully taken.
    return {
      availability: true,
      freshness: false,
      authenticity: validationOk,
      consistency: consistencyOk,
      sufficient: false,
      detail: `time provenance '${timeProvenance}' is insufficient: freshness unestablished (integrity verification unaffected)`,
    };
  }
  const freshness = unanchoredCount <= policy.maxUnanchoredEvents && unanchoredMs <= policy.maxUnanchoredMs;
  const sufficient = freshness && validationOk && consistencyOk;
  return {
    availability: true,
    freshness,
    authenticity: validationOk,
    consistency: consistencyOk,
    sufficient,
    detail:
      `unanchored count ${unanchoredCount} against limit ${policy.maxUnanchoredEvents}, ` +
      `unanchored elapsed ${unanchoredMs}ms against limit ${policy.maxUnanchoredMs}ms`,
  };
}
