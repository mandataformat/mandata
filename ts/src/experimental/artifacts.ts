/**
 * P1: versioned canonical artifact serialization (EXPERIMENTAL) — the
 * TypeScript implementation of the contract defined by the Python
 * mandata.experimental.artifacts module. Byte-identical output and identical
 * accept/reject decisions are the conformance requirement; the shared
 * vectors pin both. See the Python module for the design rationale.
 */

import { entry, lp, vBool, vBytes, vCollection, vInt, vNull, vString, vTuple } from "../canon";

export const ARTIFACT_FORMAT = "MMF-EXP-ARTIFACT-v1";

/** Exact-integer range of IEEE-754 doubles; artifact integers are confined
 * to it in both implementations so accept/reject decisions cannot diverge. */
export const MAX_SAFE_INT = 2 ** 53 - 1;

/** Resource bounds, enforced identically in both implementations before any
 * allocation, iteration or conversion. Length validation precedes everything;
 * see the Python module for the rationale. */
export const MAX_ARTIFACT_BYTES = 1048576;
export const MAX_COLLECTION_ITEMS = 4096;
const MAX_LENGTH_DIGITS = String(MAX_ARTIFACT_BYTES).length;

export const KINDS = [
  "string",
  "string?",
  "int",
  "int?",
  "bool",
  "bool?",
  "bytes",
  "bytes?",
  "strings",
] as const;

export class ArtifactError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ArtifactError";
  }
}

export const MAX_INT_DIGITS = 16;

/** Parse a canonical decimal integer with strict grammar, magnitude bounded
 * before conversion: leading zeros, negative zero, non-digit content,
 * excessive digit counts and out-of-range magnitudes all reject. Mirrors
 * the Python primitive decision for decision. */
export function parseCanonicalInt(text: string, positive = false): number {
  if (typeof text !== "string" || text.length === 0) {
    throw new ArtifactError("integer is empty or not text");
  }
  const body = text.startsWith("-") ? text.slice(1) : text;
  if (body.length === 0 || !/^\d+$/.test(body)) {
    throw new ArtifactError("integer malformed: not decimal digits");
  }
  if (body.length > 1 && body[0] === "0") {
    throw new ArtifactError("integer has leading zeros: non-canonical");
  }
  if (text === "-0") {
    throw new ArtifactError("integer is negative zero: non-canonical");
  }
  if (body.length > MAX_INT_DIGITS) {
    throw new ArtifactError("integer digit count exceeds the safe-range maximum");
  }
  const parsed = Number(text);
  if (!Number.isInteger(parsed) || Math.abs(parsed) > MAX_SAFE_INT) {
    throw new ArtifactError("integer outside the cross-language safe range");
  }
  if (positive && parsed < 1) {
    throw new ArtifactError("integer must be positive");
  }
  return parsed;
}

export interface ArtifactSchema {
  readonly artifactType: string;
  readonly version: number;
  readonly fields: readonly (readonly [string, string])[];
}

export function makeSchema(
  artifactType: string,
  version: number,
  fields: readonly (readonly [string, string])[],
): ArtifactSchema {
  if (!artifactType || typeof artifactType !== "string") {
    throw new Error("artifact schema requires a non-empty type name");
  }
  if (!/^[A-Za-z0-9_-]+$/.test(artifactType)) {
    throw new Error(
      "artifact type names are a closed vocabulary: ASCII alphanumerics, " +
        "hyphen and underscore only, so registry keys cannot be ambiguous and " +
        "type names carry no control characters into canonical bytes",
    );
  }
  if (!Number.isInteger(version) || version < 1 || version > MAX_SAFE_INT) {
    throw new Error(
      "artifact schema version must be a positive integer within the cross-language safe range",
    );
  }
  const names = fields.map(([n]) => n);
  for (const n of names) {
    if (typeof n !== "string" || n.length === 0) {
      throw new Error("artifact schema field names must be non-empty strings");
    }
    // Lone surrogates are inadmissible: field names enter canonical bytes,
    // so a name that cannot encode as UTF-8 is rejected at construction
    // rather than at first use. Manual scan rather than isWellFormed for
    // runtime coverage.
    for (let i = 0; i < n.length; i++) {
      const cu = n.charCodeAt(i);
      if (cu >= 0xd800 && cu <= 0xdbff) {
        const next = i + 1 < n.length ? n.charCodeAt(i + 1) : 0;
        if (next < 0xdc00 || next > 0xdfff) {
          throw new Error(`artifact schema field name carries an unpaired surrogate`);
        }
        i++;
      } else if (cu >= 0xdc00 && cu <= 0xdfff) {
        throw new Error(`artifact schema field name carries an unpaired surrogate`);
      }
    }
  }
  if (new Set(names).size !== names.length) {
    throw new Error("artifact schema field names must be unique");
  }
  for (const [name, kind] of fields) {
    if (!(KINDS as readonly string[]).includes(kind)) {
      throw new Error(`unknown artifact field kind ${kind} for ${name}`);
    }
  }
  // Deep-frozen: Object.freeze is shallow, so the field entries and the
  // array itself are frozen explicitly, on copies, leaving the caller's
  // input untouched. A mutable schema is a moving verification target.
  const frozenFields = Object.freeze(
    fields.map(([n, k]) => Object.freeze([n, k] as [string, string])),
  );
  return Object.freeze({ artifactType, version, fields: frozenFields });
}

export type ArtifactValue = string | number | boolean | Buffer | string[] | null;

function encodeValuePair(
  kind: string,
  value: ArtifactValue,
  budget: number,
  name: string,
): [Buffer, Buffer] {
  const optional = kind.endsWith("?");
  const base = optional ? kind.slice(0, -1) : kind;
  if (value === null) {
    if (!optional) {
      throw new ArtifactError(`non-optional field of kind ${kind} may not be null`);
    }
    return vNull();
  }
  if (base === "string") {
    if (typeof value !== "string") {
      throw new TypeError(`artifact string field expected string, got ${typeof value}`);
    }
    if (value.length > MAX_ARTIFACT_BYTES) {
      throw new ArtifactError(
        "string field exceeds the maximum artifact size even at one byte per " +
          "character: rejected before encoding, so no allocation occurs",
      );
    }
    return vString(value);
  }
  if (base === "int") {
    if (typeof value !== "number" || !Number.isInteger(value)) {
      throw new TypeError(`artifact int field expected integer, got ${typeof value}`);
    }
    if (Math.abs(value) > MAX_SAFE_INT) {
      throw new ArtifactError(
        "artifact integer outside the exact-integer range of IEEE-754 doubles: " +
          "cross-language parity requires identical accept/reject decisions, so " +
          "artifact integers are bounded to the safe range in both implementations",
      );
    }
    return vInt(value);
  }
  if (base === "bool") return vBool(value);
  if (base === "bytes") {
    if (!Buffer.isBuffer(value)) {
      throw new TypeError(`artifact bytes field expected Buffer, got ${typeof value}`);
    }
    if (value.length > MAX_ARTIFACT_BYTES) {
      throw new ArtifactError(
        "bytes field exceeds the maximum artifact size: rejected before encoding",
      );
    }
    return vBytes(value);
  }
  if (base === "strings") {
    if (!Array.isArray(value)) {
      throw new TypeError(`artifact strings field expected array, got ${typeof value}`);
    }
    if (value.length > MAX_COLLECTION_ITEMS) {
      throw new ArtifactError("collection exceeds the maximum item count");
    }
    // Memberwise enforcement, all of it inside one loop, mirroring Python:
    // type validation, budget accounting and duplicate detection advance
    // together member by member, so nothing beyond the stopping point is
    // ever examined. A preliminary Set construction would visit every
    // member first, spending work the budget is meant to bound. Duplicates
    // are meaningless in a set yet would encode to distinct bytes, so
    // canonical uniqueness requires rejecting them.
    let collectionCost = String(value.length).length + 1; // count prefix
    const encodedItems: [Buffer, Buffer][] = [];
    const seen = new Set<string>();
    for (const member of value) {
      if (typeof member !== "string") {
        throw new TypeError(`collection member expected string, got ${typeof member}`);
      }
      if (member.length > budget - collectionCost) {
        throw new ArtifactError(
          `collection member of field ${name} exceeds the remaining artifact size ` +
            "budget even at one byte per character: rejected before encoding",
        );
      }
      const memberPair = vString(member);
      collectionCost += lpCost(memberPair[0].length) + lpCost(memberPair[1].length);
      if (collectionCost > budget) {
        throw new ArtifactError(
          `collection of field ${name} exceeds the remaining artifact size budget: ` +
            "stopped at the crossing member, before encoding the rest",
        );
      }
      if (seen.has(member)) {
        throw new ArtifactError(`duplicate element in set collection field ${name}`);
      }
      seen.add(member);
      encodedItems.push(memberPair);
    }
    return vCollection(encodedItems);
  }
  throw new ArtifactError(`unknown artifact field kind ${kind}`);
}

/** Byte cost of a length-prefixed payload of n bytes, computed
 * arithmetically: payload + decimal digit count + the colon. Measurement
 * never allocates the prefix it measures. */
function lpCost(n: number): number {
  return n + String(n).length + 1;
}

export function encodeArtifact(
  schema: ArtifactSchema,
  values: Record<string, ArtifactValue>,
): Buffer {
  const expected = schema.fields.map(([n]) => n).sort();
  const actual = Object.keys(values).sort();
  if (expected.length !== actual.length || expected.some((n, i) => n !== actual[i])) {
    throw new ArtifactError(
      `artifact ${schema.artifactType} fields must be exactly ${expected.join(",")}`,
    );
  }
  // Incremental budget, exact and arithmetic, mirroring the Python
  // implementation decision-for-decision: costs are computed from lengths
  // alone, never by allocating a length prefix to measure it. The complete
  // framing is accounted: envelope entries, the body entry's own lp
  // framing, the tuple count prefix, and the tuple length prefix whose
  // digit width is recomputed exactly at each step. The running total is a
  // strict lower bound of final size, so early rejection never refuses a
  // valid artifact; the final byte check remains authoritative.
  const envelopeCost =
    entry("format", ...vString(ARTIFACT_FORMAT)).length +
    entry("artifact_type", ...vString(schema.artifactType)).length +
    entry("artifact_version", ...vInt(schema.version)).length;
  const countPrefix = String(schema.fields.length).length + 1;
  const bodyEntryFixed = lpCost(4) + lpCost(1); // lp("body") + lp("t")
  const totalCost = (fieldsCost: number): number => {
    const tupleLen = countPrefix + fieldsCost;
    return envelopeCost + bodyEntryFixed + lpCost(tupleLen);
  };
  const bodyParts: [string, Buffer, Buffer][] = [];
  let fieldsCost = 0;
  for (const [name, kind] of schema.fields) {
    const remaining = MAX_ARTIFACT_BYTES - totalCost(fieldsCost);
    const [tag, value] = encodeValuePair(kind, values[name], remaining, name);
    const fieldCost =
      lpCost(Buffer.byteLength(name, "utf8")) + lpCost(tag.length) + lpCost(value.length);
    if (totalCost(fieldsCost + fieldCost) > MAX_ARTIFACT_BYTES) {
      throw new ArtifactError(
        `encoded cost exceeds the maximum artifact size at field ${name}: ` +
          "the budget is enforced incrementally as each field completes, " +
          "before subsequent fields are encoded",
      );
    }
    fieldsCost += fieldCost;
    bodyParts.push([name, tag, value]);
  }
  const body = vTuple(bodyParts);
  const out = Buffer.concat([
    entry("format", ...vString(ARTIFACT_FORMAT)),
    entry("artifact_type", ...vString(schema.artifactType)),
    entry("artifact_version", ...vInt(schema.version)),
    entry("body", ...body),
  ]);
  if (out.length > MAX_ARTIFACT_BYTES) {
    throw new ArtifactError(
      "encoded artifact exceeds the maximum artifact size: the size bound is " +
        "enforced at encode as well as decode so the two directions cannot disagree",
    );
  }
  return out;
}

// --- strict parsing -------------------------------------------------------------

function parseLp(data: Buffer, pos: number): [Buffer, number] {
  if (pos >= data.length) {
    throw new ArtifactError("truncated length prefix");
  }
  const end = data.indexOf(0x3a, pos); // ":"
  if (end === -1) {
    throw new ArtifactError("length prefix missing colon");
  }
  const digits = data.subarray(pos, end);
  // Digit-count rejection precedes both expansion and conversion: validation
  // before the resource consumption it guards.
  if (digits.length === 0) {
    throw new ArtifactError("length prefix is not decimal digits");
  }
  if (digits.length > MAX_LENGTH_DIGITS) {
    throw new ArtifactError("length prefix digit count exceeds the maximum encodable length");
  }
  if (![...digits].every((c) => c >= 48 && c <= 57)) {
    throw new ArtifactError("length prefix is not decimal digits");
  }
  if (digits.length > 1 && digits[0] === 48) {
    throw new ArtifactError("length prefix has a leading zero: non-canonical");
  }
  const length = Number(digits.toString("ascii"));
  const start = end + 1;
  if (start + length > data.length) {
    throw new ArtifactError("declared length exceeds remaining bytes");
  }
  return [data.subarray(start, start + length), start + length];
}

// ignoreBOM is load-bearing, not cosmetic: the WHATWG default strips a
// leading U+FEFF as a byte-order signature, while Python's utf-8 codec never
// does. Without this flag the two languages would decode the same canonical
// bytes to different strings, and the re-encode check would reject a valid
// artifact carrying a leading BOM. Canonicalization has no byte-order
// signatures: every byte is content.
const utf8Strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function strictUtf8(data: Buffer, what: string): string {
  try {
    return utf8Strict.decode(data);
  } catch {
    throw new ArtifactError(`${what} is not valid UTF-8`);
  }
}

function parseEntry(data: Buffer, pos: number): [[string, Buffer, Buffer], number] {
  const [nameB, p1] = parseLp(data, pos);
  const name = strictUtf8(nameB, "entry name");
  const [tag, p2] = parseLp(data, p1);
  const [value, p3] = parseLp(data, p2);
  return [[name, tag, value], p3];
}

function parseItems(data: Buffer, count: number): [Buffer, Buffer][] {
  // Parse exactly count items and require the input to end there: bytes
  // beyond the declared structure reject as trailing rather than consuming.
  const items: [Buffer, Buffer][] = [];
  let pos = 0;
  for (let i = 0; i < count; i++) {
    const [tag, p1] = parseLp(data, pos);
    const [value, p2] = parseLp(data, p1);
    items.push([tag, value]);
    pos = p2;
  }
  if (pos !== data.length) {
    throw new ArtifactError("trailing bytes after the declared collection items");
  }
  return items;
}

function parseTupleBody(data: Buffer, count: number): [string, Buffer, Buffer][] {
  const fields: [string, Buffer, Buffer][] = [];
  let pos = 0;
  for (let i = 0; i < count; i++) {
    const [field, p] = parseEntry(data, pos);
    fields.push(field);
    pos = p;
  }
  if (pos !== data.length) {
    throw new ArtifactError("trailing bytes after the declared tuple entries");
  }
  return fields;
}

function parseCounted(data: Buffer): [Buffer, number] {
  const end = data.indexOf(0x3a);
  if (end === -1) {
    throw new ArtifactError("container missing count colon");
  }
  const digits = data.subarray(0, end);
  if (digits.length === 0) {
    throw new ArtifactError("container count is not decimal digits");
  }
  if (digits.length > MAX_LENGTH_DIGITS) {
    throw new ArtifactError("container count digit count exceeds the maximum encodable length");
  }
  if (![...digits].every((c) => c >= 48 && c <= 57)) {
    throw new ArtifactError("container count is not decimal digits");
  }
  if (digits.length > 1 && digits[0] === 48) {
    throw new ArtifactError("container count has a leading zero: non-canonical");
  }
  return [data.subarray(end + 1), Number(digits.toString("ascii"))];
}

function decodeValue(kind: string, name: string, tag: Buffer, value: Buffer): ArtifactValue {
  const optional = kind.endsWith("?");
  const base = optional ? kind.slice(0, -1) : kind;
  if (tag.equals(Buffer.from("n"))) {
    if (!optional || value.length !== 0) {
      throw new ArtifactError(`null encoding invalid for field ${name}`);
    }
    return null;
  }
  if (base === "string") {
    if (!tag.equals(Buffer.from("s"))) {
      throw new ArtifactError(`field ${name} expected string tag`);
    }
    return strictUtf8(value, `field ${name} string`);
  }
  if (base === "int") {
    if (!tag.equals(Buffer.from("i"))) {
      throw new ArtifactError(`field ${name} expected integer tag`);
    }
    // Byte-level ASCII validation, not a TextDecoder: the WHATWG "ascii"
    // label resolves to windows-1252, which maps every byte and so never
    // rejects even with fatal:true, and Node's toString("ascii") masks the
    // high bit so 0xB1 becomes "1". Neither is strict. Validating the bytes
    // directly rejects malformed input rather than depending on the final
    // canonicality check to catch it.
    for (const byte of value) {
      if (byte > 0x7f) {
        throw new ArtifactError(`field ${name} integer is not ASCII`);
      }
    }
    try {
      return parseCanonicalInt(value.toString("ascii"));
    } catch (e) {
      throw new ArtifactError(`field ${name}: ${(e as Error).message}`);
    }
  }
  if (base === "bool") {
    const zero = Buffer.from("0");
    const one = Buffer.from("1");
    if (!tag.equals(Buffer.from("b")) || !(value.equals(zero) || value.equals(one))) {
      throw new ArtifactError(`field ${name} boolean malformed`);
    }
    return value.equals(one);
  }
  if (base === "bytes") {
    if (!tag.equals(Buffer.from("y"))) {
      throw new ArtifactError(`field ${name} expected bytes tag`);
    }
    // Independently owned copy, never the parse buffer: Buffer.subarray
    // shares storage with the input artifact bytes, so returning the parsed
    // slice would let mutation of either the input or the decoded value
    // corrupt the other. Ownership isolation is not immutability: the
    // returned Buffer is still mutable, but its storage belongs to the
    // decoded artifact alone. Signatures, keys and commitment factors pass
    // through this boundary in later primitives.
    return Buffer.from(value);
  }
  if (base === "strings") {
    if (!tag.equals(Buffer.from("l"))) {
      throw new ArtifactError(`field ${name} expected collection tag`);
    }
    const [bodyBytes, count] = parseCounted(value);
    if (count > MAX_COLLECTION_ITEMS) {
      throw new ArtifactError(`field ${name} collection exceeds the maximum item count`);
    }
    const items = parseItems(bodyBytes, count);
    const out: string[] = [];
    const encoded: Buffer[] = [];
    for (const [itag, ival] of items) {
      if (!itag.equals(Buffer.from("s"))) {
        throw new ArtifactError(`field ${name} collection item is not a string`);
      }
      const s = strictUtf8(ival, `field ${name} collection item`);
      out.push(s);
      encoded.push(Buffer.concat([lp(Buffer.from("s")), lp(Buffer.from(s, "utf8"))]));
    }
    const sortedArr = [...encoded].sort(Buffer.compare);
    for (let i = 0; i < encoded.length; i++) {
      if (!encoded[i].equals(sortedArr[i])) {
        throw new ArtifactError(`field ${name} collection is not in canonical sorted order`);
      }
    }
    if (new Set(out).size !== out.length) {
      throw new ArtifactError(
        `field ${name} collection carries duplicates, which no valid encoding contains`,
      );
    }
    return out;
  }
  throw new ArtifactError(`unknown artifact field kind ${kind}`);
}

/** Strictly decode canonical artifact bytes. The registry maps
 * `type\x00version` keys (NUL-separated, collision-free for any type name)
 * to schemas; unknown pairs fail closed. Mirrors the Python decoder, whose
 * registry is keyed by (type, version) tuples. */
export function decodeArtifact(
  data: Buffer,
  registry: Map<string, ArtifactSchema>,
): [ArtifactSchema, Record<string, ArtifactValue>] {
  if (!Buffer.isBuffer(data)) {
    throw new TypeError("decodeArtifact requires a Buffer");
  }
  if (data.length > MAX_ARTIFACT_BYTES) {
    throw new ArtifactError("artifact exceeds the maximum artifact size");
  }
  let pos = 0;
  const envelope: [string, Buffer, Buffer][] = [];
  while (pos < data.length && envelope.length < 4) {
    const [ent, p] = parseEntry(data, pos);
    envelope.push(ent);
    pos = p;
  }
  if (pos !== data.length) {
    throw new ArtifactError("trailing bytes after the fourth envelope entry");
  }
  if (envelope.length !== 4) {
    throw new ArtifactError("artifact envelope requires exactly four entries");
  }
  const names = envelope.map(([n]) => n);
  if (
    names[0] !== "format" ||
    names[1] !== "artifact_type" ||
    names[2] !== "artifact_version" ||
    names[3] !== "body"
  ) {
    throw new ArtifactError(`envelope entries out of order or misnamed: ${names}`);
  }
  const [fmtTag, fmtVal] = [envelope[0][1], envelope[0][2]];
  if (!fmtTag.equals(Buffer.from("s")) || !fmtVal.equals(Buffer.from(ARTIFACT_FORMAT))) {
    throw new ArtifactError("unsupported artifact format");
  }
  const [typeTag, typeVal] = [envelope[1][1], envelope[1][2]];
  const [verTag, verVal] = [envelope[2][1], envelope[2][2]];
  if (!typeTag.equals(Buffer.from("s")) || !verTag.equals(Buffer.from("i"))) {
    throw new ArtifactError("envelope type or version entry has wrong tag");
  }
  const artifactType = strictUtf8(typeVal, "envelope type");
  for (const byte of verVal) {
    if (byte > 0x7f) {
      throw new ArtifactError("envelope version is not ASCII");
    }
  }
  let version: number;
  try {
    version = parseCanonicalInt(verVal.toString("ascii"), true);
  } catch (e) {
    throw new ArtifactError(`envelope version: ${(e as Error).message}`);
  }
  const schema = registry.get(`${artifactType}\x00${version}`);
  if (schema === undefined) {
    throw new ArtifactError(`unsupported artifact type/version: ${artifactType} v${version}`);
  }
  const [bodyTag, bodyVal] = [envelope[3][1], envelope[3][2]];
  if (!bodyTag.equals(Buffer.from("t"))) {
    throw new ArtifactError("artifact body is not a tuple");
  }
  const [bodyBytes, count] = parseCounted(bodyVal);
  if (count !== schema.fields.length) {
    throw new ArtifactError("tuple count does not match the schema field count");
  }
  const fields = parseTupleBody(bodyBytes, count);
  const values: Record<string, ArtifactValue> = {};
  for (let i = 0; i < schema.fields.length; i++) {
    const [name, kind] = schema.fields[i];
    const [fname, ftag, fval] = fields[i];
    if (fname !== name) {
      throw new ArtifactError(`body field ${fname} out of schema order, expected ${name}`);
    }
    // defineProperty, never assignment: ordinary assignment to "__proto__"
    // invokes the inherited setter rather than creating an own property, so
    // a valid schema field of that name would silently vanish here while
    // Python's dict stores it without incident. Installing every field as
    // an own data property makes the result immune to the special-property
    // semantics of the language, which is the cross-language contract:
    // field names are arbitrary valid strings, and no name behaves
    // differently from any other in either implementation.
    Object.defineProperty(values, name, {
      value: decodeValue(kind, fname, ftag, fval),
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  if (!encodeArtifact(schema, values).equals(data)) {
    throw new ArtifactError("artifact bytes are not the canonical encoding of their content");
  }
  return [schema, values];
}
