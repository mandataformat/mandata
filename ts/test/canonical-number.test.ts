/**
 * Canonical-number conformance — spec/drafts/vectors/canonical-number.json.
 * Mirrors tests/test_canonical_number.py: same file, same verdicts.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import { canonicalNumber } from "../src/canonical";

const VECTORS = JSON.parse(
  readFileSync(
    path.resolve(__dirname, "../../../spec/drafts/vectors/canonical-number.json"),
    "utf8",
  ),
);

test("vector file is non-trivial", () => {
  assert.ok(VECTORS.length >= 20);
});

test("every vector matches", () => {
  for (const v of VECTORS) {
    const got = canonicalNumber(parseFloat(v.input));
    assert.equal(
      got,
      v.expected,
      `${v.id}: canonicalNumber(${v.input}) = ${JSON.stringify(got)}, ` +
        `expected ${JSON.stringify(v.expected)} — ${v.note}`,
    );
  }
});

test("rendering preserves value", () => {
  for (const v of VECTORS) {
    // numeric equality (===), not Object.is: the canonical form deliberately
    // renders negative zero as "0" — the sign bit of zero is not meaningful
    // in any canonicalized quantity, so -0 and +0 are canonically identical
    assert.ok(
      parseFloat(v.expected) === parseFloat(v.input),
      `${v.id}: ${v.expected} does not round-trip to ${v.input}`,
    );
  }
});

test("mutation: exponent form is caught", () => {
  assert.notEqual(canonicalNumber(1e-7), "1e-7");
  assert.notEqual(canonicalNumber(1e21), "1e+21");
});

test("mutation: trailing zeros are caught", () => {
  assert.notEqual(canonicalNumber(100.0), "100.0");
  assert.notEqual(canonicalNumber(0.5), "0.50");
});
