/**
 * MMF v0.6 canonical encoding primitives — the TypeScript implementation of
 * the cryptographic contract defined by the Python canon module. Byte-native
 * throughout: canonicalization security depends on byte lengths, and byte
 * lengths only exist honestly in bytes. The conformance vectors pin the exact
 * bytes of every construction here against the Python implementation.
 *
 * Exact timestamp arithmetic: the exact value of an IEEE-754 double is a
 * binary rational, so millisecond conversion is exact integer arithmetic in
 * BigInt after decomposition into mantissa and exponent. No floating-point
 * operation participates in canonical conversion, matching the Python
 * Fraction implementation bit for bit. There is no ambient state an
 * application can manipulate to alter the results.
 */

import { ValueError } from "./errors";

// --- primitives ---------------------------------------------------------------

/** Length-prefix: decimal byte length in base 10, a colon, then raw bytes. */
export function lp(data: Buffer): Buffer {
  return Buffer.concat([Buffer.from(String(data.length), "ascii"), Buffer.from(":"), data]);
}

/** One canonical entry: lp(field_name) lp(type_tag) lp(value). */
export function entry(name: string, tag: Buffer, value: Buffer): Buffer {
  return Buffer.concat([lp(Buffer.from(name, "utf8")), lp(tag), lp(value)]);
}

// --- typed value encoders -----------------------------------------------------

/** Byte-exact UTF-8, no normalization (tag "s"). Lone surrogates reject. */
export function vString(s: unknown): [Buffer, Buffer] {
  if (typeof s !== "string") {
    throw new TypeError(`canonical string expected string, got ${typeof s}`);
  }
  assertScalars("canonical string", s);
  return [Buffer.from("s"), Buffer.from(s, "utf8")];
}

/** Base-10 ASCII integer (tag "i"). Booleans and non-integers reject. */
export function vInt(i: unknown): [Buffer, Buffer] {
  if (typeof i === "boolean" || typeof i !== "number" || !Number.isInteger(i)) {
    throw new TypeError(`canonical integer expected integer, got ${typeof i}`);
  }
  return [Buffer.from("i"), Buffer.from(String(i), "ascii")];
}

/** Canonical boolean (tag "b"): exactly "1" or "0". */
export function vBool(b: unknown): [Buffer, Buffer] {
  if (typeof b !== "boolean") {
    throw new TypeError(`canonical boolean expected boolean, got ${typeof b}`);
  }
  return [Buffer.from("b"), Buffer.from(b ? "1" : "0")];
}

/** Explicit absence (tag "n"): present as an entry, empty as a value. */
export function vNull(): [Buffer, Buffer] {
  return [Buffer.from("n"), Buffer.alloc(0)];
}

/** Opaque binary (tag "y"; "b" is boolean). Keys, signatures and blinding
 * factors are bytes, not text: byte-exactness is the whole point. */
export function vBytes(data: unknown): [Buffer, Buffer] {
  if (!Buffer.isBuffer(data)) {
    throw new TypeError(`canonical bytes expected Buffer, got ${typeof data}`);
  }
  return [Buffer.from("y"), data];
}

/**
 * Count-prefixed concatenation of tagged entries (tag "l"). Set-like
 * collections (the default) sort byte-wise over the encoded items, so
 * insertion order never affects canonical bytes. Duplicates are preserved.
 */
export function vCollection(
  items: [Buffer, Buffer][],
  orderSignificant = false,
): [Buffer, Buffer] {
  const encoded = items.map(([tag, value]) => Buffer.concat([lp(tag), lp(value)]));
  if (!orderSignificant) {
    encoded.sort((a, b) => Buffer.compare(a, b));
  }
  const body = Buffer.concat([Buffer.from(String(encoded.length) + ":"), ...encoded]);
  return [Buffer.from("l"), body];
}

/**
 * A structured tuple (tag "t"): count-prefixed concatenation of its fields,
 * each recursively encoded as a full named entry. Field order within a tuple
 * is the order given, which the schema fixes.
 */
export function vTuple(fields: [string, Buffer, Buffer][]): [Buffer, Buffer] {
  const encoded = fields.map(([name, tag, value]) => entry(name, tag, value));
  const body = Buffer.concat([Buffer.from(String(encoded.length) + ":"), ...encoded]);
  return [Buffer.from("t"), body];
}

// --- Unicode scalar validation -------------------------------------------------

/** Refuse strings that are not Unicode scalar sequences: a lone surrogate
 * has no well-formed UTF-8 encoding and could never canonicalize honestly. */
export function assertScalars(name: string, value: string): void {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const low = value.charCodeAt(i + 1);
      if (!(low >= 0xdc00 && low <= 0xdfff)) {
        throw new ValueError(`${name} is not a Unicode scalar sequence`);
      }
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new ValueError(`${name} is not a Unicode scalar sequence`);
    }
  }
}

// --- exact canonical timestamps -------------------------------------------------

export const MAX_SAFE_MS = 2 ** 53 - 1;

interface Decomposed {
  negative: boolean;
  mantissa: bigint;
  exp2: number;
}

/** Decompose a double into sign, integer mantissa and power-of-two exponent:
 * value = ±mantissa × 2^exp2 exactly. Zero decomposes to mantissa 0. */
function decompose(x: number): Decomposed {
  const buf = new DataView(new ArrayBuffer(8));
  buf.setFloat64(0, x);
  const hi = buf.getUint32(0);
  const lo = buf.getUint32(4);
  const negative = (hi >>> 31) !== 0;
  const expBits = (hi >>> 20) & 0x7ff;
  const frac = (BigInt(hi & 0xfffff) << 32n) | BigInt(lo >>> 0);
  if (expBits === 0) {
    return { negative, mantissa: frac, exp2: -1074 }; // subnormal or zero
  }
  return { negative, mantissa: (1n << 52n) | frac, exp2: expBits - 1075 };
}

/**
 * Exact floor of x × 1000 as a BigInt. x × 1000 = ±mantissa × 125 × 2^(exp2+3)
 * exactly; the multiplication never rounds because it is integer arithmetic.
 */
function exactMsFloorBig(x: number): bigint {
  const { negative, mantissa, exp2 } = decompose(x);
  const num = mantissa * 125n;
  const shift = exp2 + 3;
  if (shift >= 0) {
    const v = num << BigInt(shift);
    return negative ? -v : v;
  }
  const divisor = 1n << BigInt(-shift);
  if (!negative) {
    return num / divisor; // truncation == floor for positive values
  }
  // floor(-a/b) = -ceil(a/b)
  return -((num + divisor - 1n) / divisor);
}

/** Exact ceiling of x × 1000 as a BigInt. */
function exactMsCeilBig(x: number): bigint {
  const { negative, mantissa, exp2 } = decompose(x);
  const num = mantissa * 125n;
  const shift = exp2 + 3;
  if (shift >= 0) {
    const v = num << BigInt(shift);
    return negative ? -v : v;
  }
  const divisor = 1n << BigInt(-shift);
  if (!negative) {
    return (num + divisor - 1n) / divisor; // ceil for positive values
  }
  // ceil(-a/b) = -floor(a/b)
  return -(num / divisor);
}

function checkTimestampInput(x: unknown): asserts x is number {
  if (typeof x !== "number") {
    throw new TypeError(`canonical timestamp must be numeric, got ${typeof x}`);
  }
  if (!Number.isFinite(x)) {
    throw new ValueError("canonical timestamp must be finite");
  }
}

function toSafeRange(ms: bigint, what: string): number {
  if (ms < 0n || ms > BigInt(MAX_SAFE_MS)) {
    throw new ValueError(`${what} ${ms} outside safe integer millisecond range`);
  }
  return Number(ms);
}

/** Exact ceiling of a seconds timestamp in integer milliseconds. */
export function msCeil(seconds: number): number {
  checkTimestampInput(seconds);
  return toSafeRange(exactMsCeilBig(seconds), "canonical timestamp");
}

/** Exact floor of a seconds timestamp in integer milliseconds. */
export function msFloor(seconds: number): number {
  checkTimestampInput(seconds);
  return toSafeRange(exactMsFloorBig(seconds), "canonical timestamp");
}

/**
 * The expiry boundary in canonical integer milliseconds, computed once in
 * exact arithmetic: exact issuance milliseconds plus the integer window,
 * floored. floor(a + W) = floor(a) + W for integer W, so the computation is
 * exact end to end. One definition shared by signing, verification and
 * enforcement, identical to the Python implementation bit for bit.
 */
export function expiryMsFrom(issuedAtSeconds: number, expiresInDays: number): number {
  checkTimestampInput(issuedAtSeconds);
  if (!Number.isInteger(expiresInDays)) {
    throw new TypeError("expires_in_days must be an integer");
  }
  const window = BigInt(expiresInDays) * 86_400_000n;
  const floored = exactMsFloorBig(issuedAtSeconds) + window;
  return toSafeRange(floored, "expiry timestamp");
}

// --- composition -----------------------------------------------------------------

/** Concatenate entries in caller-specified order. Ordering is a schema
 * property fixed by the canonical field list, never derived at runtime. */
export function canonicalBytes(entries: Buffer[]): Buffer {
  return Buffer.concat(entries);
}
