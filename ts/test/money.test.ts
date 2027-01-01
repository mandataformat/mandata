/**
 * Money conformance - spec/drafts/vectors/money-exponents.json.
 *
 * Mirrors tests/test_money_vectors.py: same file, same verdicts. Divergence
 * in either direction fails one side or the other, which is the point.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import { fromMinor, isMinorAmount, toMinor } from "../src/money";

interface Vector {
  id: string;
  op: "to_minor" | "from_minor" | "is_minor_amount";
  input: string | number;
  currency?: string;
  expect: { minor?: number; render?: string; valid?: boolean; error?: string };
  note: string;
}

const VECTORS: Vector[] = JSON.parse(
  readFileSync(
    path.resolve(__dirname, "../../../spec/drafts/vectors/money-exponents.json"),
    "utf8",
  ),
);

function errorKind(err: unknown): string {
  const msg = String(err);
  if (msg.includes("more precision")) return "precision";
  if (msg.includes("maximum representable")) return "overflow";
  return "not_decimal";
}

test("vector file is non-trivial", () => {
  assert.ok(VECTORS.length >= 40);
  const ops = new Set(VECTORS.map((v) => v.op));
  assert.deepEqual([...ops].sort(), ["from_minor", "is_minor_amount", "to_minor"]);
});

for (const v of VECTORS.filter((x) => x.op === "to_minor")) {
  test(`${v.id}: to_minor(${v.input}, ${v.currency})`, () => {
    if (v.expect.minor !== undefined) {
      const got = toMinor(v.input as string, v.currency!);
      assert.equal(got, v.expect.minor, v.note);
    } else {
      let kind: string | null = null;
      try {
        toMinor(v.input as string, v.currency!);
      } catch (err) {
        kind = errorKind(err);
      }
      assert.equal(kind, v.expect.error, v.note);
    }
  });
}

for (const v of VECTORS.filter((x) => x.op === "from_minor")) {
  test(`${v.id}: from_minor(${v.input}, ${v.currency})`, () => {
    assert.equal(fromMinor(v.input as number, v.currency!), v.expect.render, v.note);
  });
}

for (const v of VECTORS.filter((x) => x.op === "is_minor_amount")) {
  test(`${v.id}: is_minor_amount(${JSON.stringify(v.input)})`, () => {
    // Raw input, never coerced: the whole point of wire-type validation is
    // that a string, boolean, null or non-integer must reach the validator
    // as itself and be rejected there, not converted into something valid
    // by the test harness first.
    assert.equal(isMinorAmount(v.input), v.expect.valid, v.note);
  });
}

for (const v of VECTORS.filter((x) => x.op === "to_minor" && x.expect.minor !== undefined)) {
  test(`${v.id} round trip`, () => {
    const minor = toMinor(v.input as string, v.currency!);
    const rendered = fromMinor(minor, v.currency!);
    assert.equal(toMinor(rendered, v.currency!), minor, "round trip changed the amount");
  });
}

test("non-integer number input refused at conversion", () => {
  assert.throws(() => toMinor(49.99, "GBP"), TypeError);
});

// Resource-exhaustion and validation-ordering regression tests, mirroring
// tests/test_money_resource.py (issue #103 review requirements).
test("zero mantissa does not bypass currency validation", () => {
  assert.throws(() => toMinor("0e999999999", ""), /currency/);
  assert.throws(() => toMinor("0e999999999", null as unknown as string), /currency/);
});

test("zero mantissa does not bypass syntax validation", () => {
  for (const malformed of ["0e", "0e+", "0x0", "00e1.5", "zero"]) {
    assert.throws(() => toMinor(malformed, "GBP"));
  }
});

test("zero conversion is never a valid wire amount", () => {
  assert.equal(toMinor("0e999999999", "GBP"), 0);
  assert.equal(isMinorAmount(0), false);
  assert.equal(isMinorAmount(toMinor("0e999999999", "JPY")), false);
});

test("hostile exponents and lengths decide in bounded time", () => {
  const hostiles = [
    "0e999999999",
    "1e999999999",
    "1e-999999999",
    "9".repeat(999),
    "9".repeat(1001),
    "0." + "0".repeat(499) + "1e499",
    "1e" + "9".repeat(50),
    "2.5e" + "1".repeat(60),
    "5e-999999999999999999",
  ];
  const start = performance.now();
  for (let i = 0; i < 50; i++) {
    for (const h of hostiles) {
      try {
        toMinor(h, "GBP");
      } catch {
        // rejections are expected outcomes here, not failures
      }
    }
  }
  const elapsed = performance.now() - start;
  assert.ok(elapsed < 5000, `hostile conversions took ${elapsed}ms — unbounded construction regression`);
});

test("compensating exponent exactness", () => {
  assert.equal(toMinor("0." + "0".repeat(499) + "1e499", "GBP"), 10);
  assert.equal(toMinor("1" + "0".repeat(499) + "e-490", "JPY"), 1000000000);
});
