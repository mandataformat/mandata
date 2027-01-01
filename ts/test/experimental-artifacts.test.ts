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
  MAX_ARTIFACT_BYTES,
  MAX_COLLECTION_ITEMS,
  decodeArtifact,
  encodeArtifact,
  makeSchema,
  parseCanonicalInt,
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

/** Hand-framed artifact bytes, mirroring the Python test helper exactly. */
function frameArtifact(
  typeName: string,
  version: number,
  fields: [string, Buffer, Buffer][],
): Buffer {
  const lpOf = (b: Buffer) => Buffer.concat([Buffer.from(String(b.length) + ":"), b]);
  const body = Buffer.concat(
    fields.map(([name, tag, val]) =>
      Buffer.concat([lpOf(Buffer.from(name, "utf8")), lpOf(tag), lpOf(val)]),
    ),
  );
  const tup = Buffer.concat([Buffer.from(String(fields.length) + ":"), body]);
  const ent = (n: string, tag: string, v: Buffer) =>
    Buffer.concat([lpOf(Buffer.from(n)), lpOf(Buffer.from(tag)), lpOf(v)]);
  return Buffer.concat([
    ent("format", "s", Buffer.from("MMF-EXP-ARTIFACT-v1")),
    ent("artifact_type", "s", Buffer.from(typeName)),
    ent("artifact_version", "i", Buffer.from(String(version))),
    ent("body", "t", tup),
  ]);
}

test("collection exactly at the maximum accepted, one beyond rejected", () => {
  const s = makeSchema("capped", 1, [["roles", "strings"]]);
  const atMax = {
    roles: Array.from({ length: MAX_COLLECTION_ITEMS }, (_, i) => "r" + String(i).padStart(4, "0")),
  };
  const enc = encodeArtifact(s, atMax);
  const [, back] = decodeArtifact(enc, new Map([["capped\x001", s]]));
  assert.deepEqual(back, atMax);
  const beyond = { roles: [...atMax.roles, "extra"] };
  assert.throws(() => encodeArtifact(s, beyond), ArtifactError);
});

test("oversized individual string and bytes fields rejected before encoding", () => {
  const ss = makeSchema("bigstr", 1, [["note", "string"]]);
  assert.throws(
    () => encodeArtifact(ss, { note: "x".repeat(MAX_ARTIFACT_BYTES + 1) }),
    ArtifactError,
  );
  const sb = makeSchema("bigbin", 1, [["blob", "bytes"]]);
  assert.throws(
    () => encodeArtifact(sb, { blob: Buffer.alloc(MAX_ARTIFACT_BYTES + 1) }),
    ArtifactError,
  );
});

test("individually valid fields combining past the budget reject incrementally", () => {
  const s = makeSchema("combo", 1, [["a", "string"], ["b", "string"], ["c", "string"]]);
  const third = Math.floor(MAX_ARTIFACT_BYTES / 3);
  assert.throws(
    () => encodeArtifact(s, { a: "x".repeat(third), b: "y".repeat(third), c: "z".repeat(third) }),
    ArtifactError,
  );
});

test("artifact integer of five thousand digits rejects unconverted", () => {
  const s = makeSchema("bigint", 1, [["n", "int"]]);
  const env = frameArtifact("bigint", 1, [["n", Buffer.from("i"), Buffer.from("9".repeat(5000))]]);
  assert.throws(() => decodeArtifact(env, new Map([["bigint\x001", s]])), ArtifactError);
});

test("parseCanonicalInt bounds digits before conversion and matches python decisions", () => {
  assert.equal(parseCanonicalInt("42"), 42);
  assert.equal(parseCanonicalInt("-42"), -42);
  assert.throws(() => parseCanonicalInt("9".repeat(700)), ArtifactError);
  assert.throws(() => parseCanonicalInt(String(2 ** 53)), ArtifactError);
  assert.equal(parseCanonicalInt(String(2 ** 53 - 1)), 2 ** 53 - 1);
  assert.throws(() => parseCanonicalInt("007"), ArtifactError);
  assert.throws(() => parseCanonicalInt("-0"), ArtifactError);
  assert.throws(() => parseCanonicalInt(""), ArtifactError);
  assert.throws(() => parseCanonicalInt("0", true), ArtifactError);
  assert.equal(parseCanonicalInt("1", true), 1);
});

test("unsafe schema versions rejected at construction", () => {
  assert.throws(() => makeSchema("vertest", 2 ** 53, [["n", "int"]]));
  assert.throws(() => makeSchema("vertest", 2 ** 53 + 1000000, [["n", "int"]]));
  const ok = makeSchema("vertest", 2 ** 53 - 1, [["n", "int"]]);
  assert.equal(ok.version, 2 ** 53 - 1);
});

test("collection supplied as string, object or buffer rejects at runtime", () => {
  const s = makeSchema("colltest", 1, [["roles", "strings"]]);
  assert.throws(() => encodeArtifact(s, { roles: "ab" as unknown as ArtifactValue }), TypeError);
  assert.throws(
    () => encodeArtifact(s, { roles: { a: 1 } as unknown as ArtifactValue }),
    TypeError,
  );
  assert.throws(
    () => encodeArtifact(s, { roles: Buffer.from("ab") as unknown as ArtifactValue }),
    TypeError,
  );
});

test("collection declaring one item carrying more rejects", () => {
  const s = makeSchema("collx", 1, [["roles", "strings"]]);
  const item = Buffer.from("1:s4:role");
  const coll = Buffer.concat([Buffer.from("1:"), item, item]);
  const env = frameArtifact("collx", 1, [["roles", Buffer.from("l"), coll]]);
  assert.throws(() => decodeArtifact(env, new Map([["collx\x001", s]])), ArtifactError);
});

test("body declaring field count inconsistent with schema rejects", () => {
  const s = makeSchema("twofield", 1, [["a", "string"], ["b", "string"]]);
  const env = frameArtifact("twofield", 1, [["a", Buffer.from("s"), Buffer.from("x")]]);
  assert.throws(() => decodeArtifact(env, new Map([["twofield\x001", s]])), ArtifactError);
});

test("artifact exactly at maximum size accepted, one byte beyond rejected", () => {
  const s = makeSchema("maxsz", 1, [["pad", "bytes"]]);
  const trySize = (n: number): number | null => {
    try {
      return encodeArtifact(s, { pad: Buffer.alloc(n) }).length;
    } catch {
      return null;
    }
  };
  let lo = 0;
  let hi = MAX_ARTIFACT_BYTES;
  while (lo < hi) {
    const mid = Math.floor((lo + hi + 1) / 2);
    const r = trySize(mid);
    if (r !== null && r <= MAX_ARTIFACT_BYTES) lo = mid;
    else hi = mid - 1;
  }
  const vals = { pad: Buffer.alloc(lo) };
  const enc = encodeArtifact(s, vals);
  assert.equal(enc.length, MAX_ARTIFACT_BYTES);
  const [, back] = decodeArtifact(enc, new Map([["maxsz\x001", s]]));
  assert.deepEqual(back, vals);
  assert.throws(
    () => decodeArtifact(Buffer.concat([enc, Buffer.from([0])]), new Map([["maxsz\x001", s]])),
    ArtifactError,
  );
  const bigger = trySize(lo + 1);
  assert.ok(bigger === null || bigger > MAX_ARTIFACT_BYTES);
});

test("leading unicode BOM preserved byte-exactly", () => {
  const s = makeSchema("bomt", 1, [["note", "string"]]);
  const vals = { note: "\ufeffleading-bom" };
  const enc = encodeArtifact(s, vals);
  assert.ok(enc.includes(Buffer.from([0xef, 0xbb, 0xbf])));
  const [, back] = decodeArtifact(enc, new Map([["bomt\x001", s]]));
  assert.deepEqual(back, vals);
});

// --- final acceptance battery -------------------------------------------------

test("oversized individual collection member rejected early", () => {
  const s = makeSchema("memberbig", 1, [["roles", "strings"]]);
  assert.throws(
    () => encodeArtifact(s, { roles: ["x".repeat(MAX_ARTIFACT_BYTES)] }),
    ArtifactError,
  );
});

test("collection aggregate budget crossing rejected", () => {
  const s = makeSchema("aggtest", 1, [["roles", "strings"]]);
  const members = Array.from({ length: MAX_COLLECTION_ITEMS }, (_, i) =>
    ("m" + String(i).padStart(4, "0")).padEnd(1024, "x"),
  );
  assert.equal(new Set(members).size, members.length);
  assert.throws(() => encodeArtifact(s, { roles: members }), ArtifactError);
});

test("collection processing stops at budget before invalid member", () => {
  // Ordering proof without instrumentation: the invalid trailing member
  // would raise TypeError if reached; ArtifactError can only surface when
  // processing stopped at the budget-crossing member.
  const s = makeSchema("ordtest", 1, [["roles", "strings"]]);
  const vals = {
    roles: [
      "f".repeat(Math.floor(MAX_ARTIFACT_BYTES / 2)),
      "g".repeat(Math.floor(MAX_ARTIFACT_BYTES / 2)),
      42 as unknown as string,
    ],
  };
  assert.throws(() => encodeArtifact(s, vals), ArtifactError);
});

test("special property field names round-trip identically", () => {
  const s = makeSchema("special-names", 1, [
    ["__proto__", "string"],
    ["constructor", "string"],
    ["toString", "string"],
  ]);
  // fixture via JSON.parse: object literals cannot carry an own __proto__
  const vals = JSON.parse('{"__proto__":"p","constructor":"c","toString":"t"}');
  const enc = encodeArtifact(s, vals);
  const [, back] = decodeArtifact(enc, new Map([["special-names\x001", s]]));
  assert.equal(Object.prototype.hasOwnProperty.call(back, "__proto__"), true);
  assert.equal(Object.prototype.hasOwnProperty.call(back, "constructor"), true);
  assert.equal(Object.prototype.hasOwnProperty.call(back, "toString"), true);
  assert.equal((back as Record<string, string>)["__proto__"], "p");
  assert.equal((back as Record<string, string>)["constructor"], "c");
  assert.equal((back as Record<string, string>)["toString"], "t");
  // the prototype itself is untouched
  assert.equal(Object.getPrototypeOf(back), Object.prototype);
});

test("decoded binary is isolated from input mutation in both directions", () => {
  const s = makeSchema("isotest", 1, [["key", "bytes"]]);
  const original = Buffer.from([1, 2, 3, 4]);
  const enc = encodeArtifact(s, { key: original });
  const inputCopy = Buffer.from(enc);
  const [, back] = decodeArtifact(inputCopy, new Map([["isotest\x001", s]]));
  const decoded = (back as Record<string, Buffer>)["key"];
  // mutating the input artifact bytes does not change the decoded value
  inputCopy.fill(0);
  assert.deepEqual(decoded, Buffer.from([1, 2, 3, 4]));
  // mutating the decoded value does not change the input bytes
  const before = Buffer.from(inputCopy);
  decoded.fill(0xff);
  assert.ok(inputCopy.equals(before));
});

test("non-ascii integer and version bytes rejected directly", () => {
  const s = makeSchema("asciitest", 1, [["n", "int"]]);
  const env = frameArtifact("asciitest", 1, [["n", Buffer.from("i"), Buffer.from([0xb1])]]);
  assert.throws(() => decodeArtifact(env, new Map([["asciitest\x001", s]])), ArtifactError);
  const sv = makeSchema("vertest2", 1, [["n", "int"]]);
  const good = frameArtifact("vertest2", 1, [["n", Buffer.from("i"), Buffer.from("1")]]);
  const bad = Buffer.from(good);
  const idx = good.indexOf(Buffer.from("artifact_version"));
  const verByte = idx + "artifact_version".length + "1:i1:".length;
  assert.equal(bad[verByte], 0x31); // sanity: the version digit position
  bad[verByte] = 0xb1;
  assert.throws(() => decodeArtifact(bad, new Map([["vertest2\x001", sv]])), ArtifactError);
});

test("unhashable-equivalent trailing member never processed", () => {
  // mirrors the python unhashable-member probe: a non-string trailing
  // member behind a budget crossing must never be reached
  const s = makeSchema("unhashtest", 1, [["roles", "strings"]]);
  const vals = {
    roles: [
      "f".repeat(Math.floor(MAX_ARTIFACT_BYTES / 2)),
      "g".repeat(Math.floor(MAX_ARTIFACT_BYTES / 2)),
      [] as unknown as string,
    ],
  };
  assert.throws(() => encodeArtifact(s, vals), ArtifactError);
});

test("non-string member inside budget is a type error", () => {
  const s = makeSchema("unhash2", 1, [["roles", "strings"]]);
  assert.throws(
    () => encodeArtifact(s, { roles: ["fine", [] as unknown as string] }),
    TypeError,
  );
});

test("duplicate detection inside the memberwise loop", () => {
  const s = makeSchema("duptest", 1, [["roles", "strings"]]);
  assert.throws(() => encodeArtifact(s, { roles: ["a", "b", "a"] }), /duplicate/);
});

test("schema immutable against original container mutation", () => {
  const fields: [string, string][] = [["identity", "string"]];
  const s = makeSchema("example", 1, fields);
  fields[0][1] = "int";
  assert.equal(s.fields[0][1], "string");
  fields.push(["extra", "string"]);
  assert.equal(s.fields.length, 1);
  assert.throws(() => {
    (s.fields[0] as unknown as [string, string])[1] = "int";
  }, TypeError);
  assert.throws(() => {
    (s as { fields: unknown }).fields = [];
  }, TypeError);
});

test("schema rejects invalid field names", () => {
  assert.throws(() => makeSchema("nametest", 1, [["", "string"]]));
  assert.throws(() => makeSchema("nametest", 1, [["lone\ud800surrogate", "string"]]));
  assert.throws(() => makeSchema("nametest", 1, [[42 as unknown as string, "string"]]));
  const ok = makeSchema("nametest", 1, [["valid-\u{1d518}", "string"]]);
  assert.equal(ok.fields[0][0], "valid-\u{1d518}");
});
