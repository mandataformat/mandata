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

const allPositive = [...VECTORS.positive, ...VECTORS.corpus];
for (const [i, p] of allPositive.entries()) {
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

test("encode rejects lone surrogates rather than corrupting them", () => {
  // JavaScript TextEncoder silently rewrites lone surrogates to U+FFFD;
  // the scalar validation in vString exists precisely so two distinct
  // runtime inputs can never share one canonical encoding.
  const vals = valuesOf(VECTORS.positive[2]);
  vals.identity = "lone\ud800surrogate";
  assert.throws(() => encodeArtifact(schema(1), vals));
  vals.identity = "lone\udcfflow";
  assert.throws(() => encodeArtifact(schema(1), vals));
});

test("encode rejects oversize output; decode rejects oversize input", () => {
  const vals = valuesOf(VECTORS.positive[2]);
  vals.identity = "x".repeat(1024 * 1024);
  assert.throws(() => encodeArtifact(schema(1), vals), ArtifactError);
  assert.throws(
    () => decodeArtifact(Buffer.alloc(1024 * 1024 + 1, 0x39), REGISTRY),
    ArtifactError,
  );
});

test("encode rejects oversized collections and duplicates", () => {
  const vals = valuesOf(VECTORS.positive[0]);
  vals.roles = Array.from({ length: 4097 }, (_, i) => `role-${i}`);
  assert.throws(() => encodeArtifact(schema(0), vals), ArtifactError);
  const dup = valuesOf(VECTORS.positive[0]);
  dup.roles = ["a", "a"];
  assert.throws(() => encodeArtifact(schema(0), dup), ArtifactError);
});

test("composed and decomposed unicode are distinct and preserved exactly", () => {
  const composed = { identity: "caf\u00e9", revoked_at_ms: 1, reason: null };
  const decomposed = { identity: "cafe\u0301", revoked_at_ms: 1, reason: null };
  const cb = encodeArtifact(schema(1), composed);
  const db = encodeArtifact(schema(1), decomposed);
  assert.ok(!cb.equals(db));
  const [, backC] = decodeArtifact(cb, REGISTRY);
  const [, backD] = decodeArtifact(db, REGISTRY);
  assert.equal(backC.identity, "caf\u00e9");
  assert.equal(backD.identity, "cafe\u0301");
});

test("mutation invariant, seeded and deterministic", () => {
  // For seeded mutations of valid artifacts, decode either rejects or the
  // accepted bytes are their own canonical re-encoding. A decoder that
  // silently repairs non-canonical input fails this test.
  let state = 777;
  const rand = (n: number) => {
    state = (state * 1103515245 + 12345) % 2147483648;
    return state % n;
  };
  for (const p of [...VECTORS.positive, ...VECTORS.corpus.slice(0, 20)]) {
    const data = Buffer.from(p.canonical_hex, "hex");
    let rejected = 0;
    for (let m = 0; m < 8; m++) {
      const blob = Buffer.from(data);
      blob[rand(blob.length)] = rand(256);
      try {
        const [schemaOut, vals] = decodeArtifact(blob, REGISTRY);
        assert.ok(
          encodeArtifact(schemaOut, vals).equals(blob),
          "accepted mutation is not its own canonical re-encoding: the decoder silently repaired something",
        );
      } catch (e) {
        assert.ok(e instanceof ArtifactError, `wrong exception type: ${e}`);
        rejected++;
      }
    }
    assert.ok(rejected > 0);
  }
});

test("round-trip both directions across positive and corpus", () => {
  for (const p of [...VECTORS.positive, ...VECTORS.corpus]) {
    const vals = valuesOf(p);
    const encoded = encodeArtifact(schema(p.schema), vals);
    const [schemaOut, back] = decodeArtifact(encoded, REGISTRY);
    assert.ok(encodeArtifact(schemaOut, back).equals(encoded));
  }
});
