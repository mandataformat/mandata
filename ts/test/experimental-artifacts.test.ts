/** P1 artifact serialization conformance (EXPERIMENTAL) — TypeScript suite.
 * Runs the identical shared vectors as the Python suite: positive vectors
 * must encode to the exact pinned bytes and round-trip; negatives must
 * reject. Byte-identity against Python is the property under test. */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import path from "node:path";

import {
  ArtifactError,
  decodeArtifact,
  encodeArtifact,
  makeSchema,
  type ArtifactSchema,
  type ArtifactValue,
} from "../src/experimental/artifacts";

const VECTORS = JSON.parse(
  readFileSync(path.resolve(__dirname, "../../../spec/vectors/experimental-artifacts.json"), "utf8"),
);

function schema(i: number): ArtifactSchema {
  const s = VECTORS.schemas[i];
  return makeSchema(s.artifact_type, s.version, s.fields);
}

const REGISTRY = new Map<string, ArtifactSchema>(
  VECTORS.schemas.map((s: { artifact_type: string; version: number }, i: number) => [
    `${s.artifact_type}\x00${s.version}`,
    schema(i),
  ]),
);

type Tagged = { t: string; v?: unknown };

function untagged(spec: Tagged): ArtifactValue {
  switch (spec.t) {
    case "n":
      return null;
    case "y":
      return Buffer.from(spec.v as string, "hex");
    default:
      return spec.v as ArtifactValue;
  }
}

function valuesOf(p: { values: Record<string, Tagged> }): Record<string, ArtifactValue> {
  const out: Record<string, ArtifactValue> = {};
  for (const [k, v] of Object.entries(p.values)) {
    out[k] = untagged(v);
  }
  return out;
}

for (const [i, p] of VECTORS.positive.entries()) {
  test(`positive-${i}: exact canonical bytes and round-trip`, () => {
    const vals = valuesOf(p);
    const encoded = encodeArtifact(schema(p.schema), vals);
    assert.equal(encoded.toString("hex"), p.canonical_hex);
    const [, back] = decodeArtifact(encoded, REGISTRY);
    for (const [k, v] of Object.entries(vals)) {
      const got = back[k];
      if (Buffer.isBuffer(v)) {
        assert.ok(Buffer.isBuffer(got) && (got as Buffer).equals(v), `field ${k} bytes differ`);
      } else {
        assert.deepEqual(got, v, `field ${k} differs`);
      }
    }
  });
}

for (const n of VECTORS.negative) {
  test(`negative rejects: ${n.description}`, () => {
    assert.throws(() => decodeArtifact(Buffer.from(n.hex, "hex"), REGISTRY), ArtifactError);
  });
}

test("encode rejects out-of-safe-range integers, boundary accepted", () => {
  const vals = valuesOf(VECTORS.positive[0]);
  vals.key_version = 2 ** 53;
  assert.throws(() => encodeArtifact(schema(0), vals), ArtifactError);
  vals.key_version = -(2 ** 53);
  assert.throws(() => encodeArtifact(schema(0), vals), ArtifactError);
  vals.key_version = 2 ** 53 - 1;
  encodeArtifact(schema(0), vals);
});

test("encode requires the exact field set", () => {
  const vals = valuesOf(VECTORS.positive[0]);
  delete vals.key_version;
  assert.throws(() => encodeArtifact(schema(0), vals), ArtifactError);
  const extra = { ...valuesOf(VECTORS.positive[0]), extra: "nope" };
  assert.throws(() => encodeArtifact(schema(0), extra), ArtifactError);
});

test("determinism: repeated encoding identical", () => {
  const vals = valuesOf(VECTORS.positive[0]);
  assert.ok(encodeArtifact(schema(0), vals).equals(encodeArtifact(schema(0), vals)));
});
