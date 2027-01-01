/**
 * Amounts as integers in minor units (MMF-v0.3 §3.1).
 *
 * The gate compares and sums integers only: no binary floating point ever
 * reaches an authorization decision. Conversion from decimal major-unit
 * values happens at the edge (adapters), here, and refuses — never rounds —
 * values with more precision than the currency's minor unit.
 *
 * The input-type contract is explicit runtime validation, not coercion:
 * canonical decimal strings, integer-valued numbers and bigint are accepted
 * subject to exactness and range checks; fractional numbers, booleans,
 * arrays, objects and null are rejected. One representational caveat matters
 * for security: JavaScript cannot distinguish 100.0 from 100 after parsing,
 * and a fractional JSON number can round to an integer during parsing, so
 * Number.isInteger() can never prove the original wire value was an exact
 * integer. For untrusted monetary input, integrations should pass the
 * canonical decimal string from the rail, or validate the original numeric
 * representation through lossless parsing, rather than trusting a parsed
 * number's type or integrality.
 */

import { ValueError } from "./errors";

/** ISO 4217 minor-unit exponents that differ from the default of 2. */
const EXPONENTS: Record<string, number> = {
  // exponent 0
  BIF: 0, CLP: 0, DJF: 0, GNF: 0, ISK: 0, JPY: 0, KMF: 0, KRW: 0, PYG: 0,
  RWF: 0, UGX: 0, UYI: 0, VND: 0, VUV: 0, XAF: 0, XOF: 0, XPF: 0,
  // exponent 3
  BHD: 3, IQD: 3, JOD: 3, KWD: 3, LYD: 3, OMR: 3, TND: 3,
  CLF: 4, UYW: 4,
};
export const DEFAULT_EXPONENT = 2;

/**
 * Largest amount every implementation can represent exactly (IEEE-754 double
 * safe-integer limit), so a JavaScript gate and a Python gate never disagree.
 */
export const MAX_AMOUNT = 2 ** 53 - 1;

/** Declare the minor-unit exponent of a non-ISO currency (e.g. "USDC" = 6). */
export function registerCurrency(code: string, exp: number): void {
  if (!Number.isInteger(exp) || exp < 0 || exp > 18) {
    throw new ValueError("exponent must be an integer in [0, 18]");
  }
  EXPONENTS[code.toUpperCase()] = exp;
}

/** Number of decimal places in one major unit of `currency`. */
export function exponent(currency: string): number {
  if (typeof currency !== "string" || !currency) {
    throw new ValueError(`currency must be a non-empty string, got ${currency}`);
  }
  return EXPONENTS[currency.toUpperCase()] ?? DEFAULT_EXPONENT;
}

/** True for a valid wire amount: a safe integer in [1, 2^53 - 1]. */
export function isMinorAmount(x: unknown): x is number {
  return typeof x === "number" && Number.isSafeInteger(x) && x > 0 && x <= MAX_AMOUNT;
}

const DEC_RE = /^([+-]?)(?:(\d+)(?:\.(\d*))?|\.(\d+))(?:[eE]([+-]?\d+))?$/;

// Longest accepted text representation, mirroring src/mandata/money.py.
// Legitimate amounts need at most a few dozen characters; the bound keeps
// every downstream integer construction small whatever exponent or digit
// count an adversarial input carries. Whitespace is rejected rather than
// trimmed: trimming is silent normalisation, and Python and JavaScript
// disagree about which characters are whitespace.
const MAX_INPUT_LENGTH = 1000;

/**
 * Convert a major-unit decimal (`"49.99"`) to minor units (`4999`).
 *
 * Non-integer numbers are refused: pass the original decimal string from the
 * rail. Values with more decimals than the currency allows throw rather than
 * being rounded, so a conversion can never change an amount.
 */
export function toMinor(value: string | number | bigint, currency: string): number {
  // Explicit runtime type validation before any string conversion: without
  // this guard String(value) coerces unsupported types into valid monetary
  // strings (String([1]) is "1"), smuggling malformed input past the grammar.
  if (typeof value === "number" && !Number.isInteger(value)) {
    throw new TypeError("pass amounts as decimal strings, ints or Decimal — never float");
  }
  if (typeof value !== "string" && typeof value !== "number" && typeof value !== "bigint") {
    throw new TypeError(`amounts must be decimal strings, ints or Decimal, got ${typeof value}`);
  }
  const text = String(value);
  if (text.length > MAX_INPUT_LENGTH) {
    throw new ValueError(`amount representation exceeds ${MAX_INPUT_LENGTH} characters`);
  }
  const m = DEC_RE.exec(text);
  if (!m) throw new ValueError(`not a decimal amount: ${value}`);
  // Groups: m[2]/m[3] are the integer/fraction of the leading-digit form,
  // m[4] is the fraction of the leading-dot form (".5"); the alternatives
  // are exclusive. m[5] is the scientific exponent.
  const intPart = m[2] ?? "0";
  const fracPart = m[3] ?? m[4] ?? "";
  const digits = intPart + fracPart;
  const shift = exponent(currency) + (m[5] ? Number(m[5]) : 0) - fracPart.length;
  // Exact digit arithmetic, mirroring src/mandata/money.py. Magnitude is
  // checked before any power of ten is constructed, so hostile scientific
  // exponents cannot force enormous intermediate integers.
  const significant = digits.replace(/^0+/, "") || "0";
  const isZero = /^0*$/.test(digits);
  if (isZero) {
    // Zero times any magnitude is zero, and building the power of ten first
    // would turn a trivial input into unbounded work.
    return 0;
  }
  let resultDigits: string;
  if (shift < 0) {
    // Exactness requires enough trailing zeros to divide by 10^-shift.
    const trailingZeros = digits.length - digits.replace(/0+$/, "").length;
    if (-shift > digits.length || trailingZeros < -shift) {
      throw new ValueError(`${value} has more precision than ${currency} allows`);
    }
    resultDigits = significant.slice(0, Math.max(significant.length + shift, 0)) || "0";
  } else {
    // digit count of the result is len(significant) + shift; beyond 17 the
    // value certainly overflows, so refuse before constructing it
    if (shift + significant.length > 17) {
      throw new ValueError(`${value} exceeds the maximum representable amount`);
    }
    resultDigits = significant + "0".repeat(shift);
  }
  const scaled = BigInt((m[1] === "-" ? "-" : "") + resultDigits);
  if (scaled > BigInt(MAX_AMOUNT) || scaled < BigInt(-MAX_AMOUNT)) {
    // Beyond the shared safe-integer ceiling a JavaScript number cannot
    // represent the value exactly, so conversion must refuse rather than
    // round the amount silently.
    throw new ValueError(`${value} exceeds the maximum representable amount`);
  }
  return Number(scaled);
}

/** Render minor units as a major-unit decimal string (`4999` -> `"49.99"`). */
export function fromMinor(amount: number, currency: string): string {
  const e = exponent(currency);
  const neg = amount < 0;
  const digits = String(Math.abs(amount)).padStart(e + 1, "0");
  const head = digits.slice(0, digits.length - e) || "0";
  const tail = e ? "." + digits.slice(-e) : "";
  return (neg ? "-" : "") + head + tail;
}
