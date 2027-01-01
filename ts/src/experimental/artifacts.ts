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
  if (!Number.isInteger(version) || version < 1) {
    throw new Error("artifact schema version must be a positive integer");
  }
  const names = fields.map(([n]) => n);
  if (new Set(names).size !== names.length) {
    throw new Error("artifact schema field names must be unique");
  }
  for (const [name, kind] of fields) {
    if (!(KINDS as readonly string[]).includes(kind)) {
      throw new Error(`unknown artifact field kind ${kind} for ${name}`);
    }
  }
  return Object.freeze({ artifactType, version, fields });
}

export type ArtifactValue = string | number | boolean | Buffer | string[] | null;

function encodeValuePair(kind: string, value: ArtifactValue): [Buffer, Buffer] {
  const optional = kind.endsWith("?");
  const base = optional ? kind.slice(0, -1) : kind;
  if (value === null) {
    if (!optional) {
      throw new ArtifactError(`non-optional field of kind ${kind} may not be null`);
    }
    return vNull();
  }
  if (base === "string") return vString(value);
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
  if (base === "bytes") return vBytes(value);
  if (base === "strings") {
    if (!Array.isArray(value)) {
      throw new TypeError(`artifact strings field expected array, got ${typeof value}`);
    }
    if (value.length > MAX_COLLECTION_ITEMS) {
      throw new ArtifactError("collection exceeds the maximum item count");
    }
    if (new Set(value).size !== value.length) {
      throw new ArtifactError(
        "duplicate elements in a set collection: duplicates are meaningless " +
          "in a set yet would encode to distinct bytes, so canonical uniqueness " +
          "requires rejecting them rather than encoding or silently deduplicating",
      );
    }
    return vCollection(value.map((v) => vString(v)));
  }
  throw new ArtifactError(`unknown artifact field kind ${kind}`);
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
  const body = vTuple(
    schema.fields.map(([name, kind]) => {
      const [tag, value] = encodeValuePair(kind, values[name]);
      return [name, tag, value] as [string, Buffer, Buffer];
    }),
  );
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
  if (digits.length === 0 || ![...digits].every((c) => c >= 48 && c <= 57)) {
    throw new ArtifactError("length prefix is not decimal digits");
  }
  if (digits.length > 1 && digits[0] === 48) {
    throw new ArtifactError("length prefix has a leading zero: non-canonical");
  }
  if (digits.length > MAX_LENGTH_DIGITS) {
    throw new ArtifactError("length prefix digit count exceeds the maximum encodable length");
  }
  const length = Number(digits.toString("ascii"));
  const start = end + 1;
  if (start + length > data.length) {
    throw new ArtifactError("declared length exceeds remaining bytes");
  }
  return [data.subarray(start, start + length), start + length];
}

const utf8Strict = new TextDecoder("utf-8", { fatal: true });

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

function parseItems(data: Buffer): [Buffer, Buffer][] {
  const items: [Buffer, Buffer][] = [];
  let pos = 0;
  while (pos < data.length) {
    const [tag, p1] = parseLp(data, pos);
    const [value, p2] = parseLp(data, p1);
    items.push([tag, value]);
    pos = p2;
  }
  return items;
}

function parseTupleBody(data: Buffer): [string, Buffer, Buffer][] {
  const fields: [string, Buffer, Buffer][] = [];
  let pos = 0;
  while (pos < data.length) {
    const [field, p] = parseEntry(data, pos);
    fields.push(field);
    pos = p;
  }
  return fields;
}

function parseCounted(data: Buffer): [Buffer, number] {
  const end = data.indexOf(0x3a);
  if (end === -1) {
    throw new ArtifactError("container missing count colon");
  }
  const digits = data.subarray(0, end);
  if (digits.length === 0 || ![...digits].every((c) => c >= 48 && c <= 57)) {
    throw new ArtifactError("container count is not decimal digits");
  }
  if (digits.length > 1 && digits[0] === 48) {
    throw new ArtifactError("container count has a leading zero: non-canonical");
  }
  if (digits.length > MAX_LENGTH_DIGITS) {
    throw new ArtifactError("container count digit count exceeds the maximum encodable length");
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
    let text: string;
    try {
      text = new TextDecoder("ascii", { fatal: true }).decode(value);
    } catch {
      throw new ArtifactError(`field ${name} integer is not ASCII`);
    }
    const bodyText = text.startsWith("-") ? text.slice(1) : text;
    if (!/^\d+$/.test(bodyText) || bodyText.length === 0) {
      throw new ArtifactError(`field ${name} integer malformed`);
    }
    if (bodyText.length > 1 && bodyText[0] === "0") {
      throw new ArtifactError(`field ${name} integer has leading zeros: non-canonical`);
    }
    if (text === "-0") {
      throw new ArtifactError(`field ${name} integer is negative zero: non-canonical`);
    }
    const parsed = Number(text);
    if (Math.abs(parsed) > MAX_SAFE_INT) {
      throw new ArtifactError(`field ${name} integer outside the cross-language safe range`);
    }
    return parsed;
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
    return value;
  }
  if (base === "strings") {
    if (!tag.equals(Buffer.from("l"))) {
      throw new ArtifactError(`field ${name} expected collection tag`);
    }
    const [bodyBytes, count] = parseCounted(value);
    if (count > MAX_COLLECTION_ITEMS) {
      throw new ArtifactError(`field ${name} collection exceeds the maximum item count`);
    }
    const items = parseItems(bodyBytes);
    if (items.length !== count) {
      throw new ArtifactError(`field ${name} collection count mismatch`);
    }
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
  const verText = verVal.toString("ascii");
  if (!/^-?\d+$/.test(verText)) {
    throw new ArtifactError("envelope type or version undecodable");
  }
  const version = Number(verText);
  const schema = registry.get(`${artifactType}\x00${version}`);
  if (schema === undefined) {
    throw new ArtifactError(`unsupported artifact type/version: ${artifactType} v${version}`);
  }
  const [bodyTag, bodyVal] = [envelope[3][1], envelope[3][2]];
  if (!bodyTag.equals(Buffer.from("t"))) {
    throw new ArtifactError("artifact body is not a tuple");
  }
  const [bodyBytes, count] = parseCounted(bodyVal);
  const fields = parseTupleBody(bodyBytes);
  if (fields.length !== count) {
    throw new ArtifactError("tuple count does not match its entry count");
  }
  if (fields.length !== schema.fields.length) {
    throw new ArtifactError("body field count does not match schema");
  }
  const values: Record<string, ArtifactValue> = {};
  for (let i = 0; i < schema.fields.length; i++) {
    const [name, kind] = schema.fields[i];
    const [fname, ftag, fval] = fields[i];
    if (fname !== name) {
      throw new ArtifactError(`body field ${fname} out of schema order, expected ${name}`);
    }
    values[name] = decodeValue(kind, fname, ftag, fval);
  }
  if (!encodeArtifact(schema, values).equals(data)) {
    throw new ArtifactError("artifact bytes are not the canonical encoding of their content");
  }
  return [schema, values];
}
