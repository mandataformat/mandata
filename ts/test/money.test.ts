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
      const got = toMinor(String(v.input), v.currency!);
      assert.equal(got, v.expect.minor, v.note);
    } else {
      let kind: string | null = null;
      try {
        toMinor(String(v.input), v.currency!);
      } catch (err) {
        kind = errorKind(err);
      }
      assert.equal(kind, v.expect.error, v.note);
    }
  });
}

for (const v of VECTORS.filter((x) => x.op === "from_minor")) {
  test(`${v.id}: from_minor(${v.input}, ${v.currency})`, () => {
    assert.equal(fromMinor(Number(v.input), v.currency!), v.expect.render, v.note);
  });
}

for (const v of VECTORS.filter((x) => x.op === "is_minor_amount")) {
  test(`${v.id}: is_minor_amount(${v.input})`, () => {
    assert.equal(isMinorAmount(Number(v.input)), v.expect.valid, v.note);
  });
}

for (const v of VECTORS.filter((x) => x.op === "to_minor" && x.expect.minor !== undefined)) {
  test(`${v.id} round trip`, () => {
    const minor = toMinor(String(v.input), v.currency!);
    const rendered = fromMinor(minor, v.currency!);
    assert.equal(toMinor(rendered, v.currency!), minor, "round trip changed the amount");
  });
}

test("non-integer number input refused at conversion", () => {
  assert.throws(() => toMinor(49.99, "GBP"), TypeError);
});
