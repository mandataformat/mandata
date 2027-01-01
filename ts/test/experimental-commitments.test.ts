/** P3 confidential commitment conformance (EXPERIMENTAL) — TypeScript suite.
 * Runs the identical shared vectors and security cases as the Python suite;
 * byte-exact reproduction and identical decisions verify cross-language. */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import path from "node:path";

import {
  CommitmentError,
  createCommitment,
  encodeContext,
  recomputeCommitment,
  verifyDispatchCommitment,
  DISPATCH_CONTEXT_SCHEMA,
  FACTOR_BYTES,
  PREIMAGE_SCHEMA,
} from "../src/experimental/commitments";
import { createCommitmentForVectors } from "../src/experimental/conformance";
import { encodeArtifact } from "../src/experimental/artifacts";

const VECTORS = JSON.parse(
  readFileSync(
    path.resolve(__dirname, "../../../spec/vectors/experimental-commitments.json"),
    "utf8",
  ),
);

const PROFILE = "sha256-commitment-v1";
const PURPOSE = "dispatch-authorization";
const SLOT = "destination";

function ctx(): Buffer {
  return Buffer.from(VECTORS.positive[0].context_hex, "hex");
}

for (const [i, p] of VECTORS.positive.entries()) {
  test(`positive-${i}: exact byte reproduction of pinned commitments`, () => {
    const opening = createCommitmentForVectors(
      p.profile,
      p.purpose,
      p.slot,
      Buffer.from(p.context_hex, "hex"),
      Buffer.from(p.content_hex, "hex"),
      Buffer.from(p.factor_hex, "hex"),
    );
    assert.equal(opening.commitment.toString("hex"), p.commitment_hex);
    const recomputed = recomputeCommitment(
      p.purpose,
      p.slot,
      Buffer.from(p.context_hex, "hex"),
      Buffer.from(p.content_hex, "hex"),
      Buffer.from(p.factor_hex, "hex"),
      p.profile,
    );
    assert.equal(recomputed.toString("hex"), p.commitment_hex);
  });
}

test("preimage bytes pinned exactly", () => {
  const p = VECTORS.positive[0];
  const pre = encodeArtifact(PREIMAGE_SCHEMA, {
    profile: p.profile,
    purpose: p.purpose,
    slot: p.slot,
    context: Buffer.from(p.context_hex, "hex"),
    content: Buffer.from(p.content_hex, "hex"),
    factor: Buffer.from(p.factor_hex, "hex"),
  });
  assert.equal(pre.toString("hex"), p.preimage_hex);
});

test("1: independent blinding produces distinct commitments", () => {
  const [a, b] = VECTORS.independent_blinding_commitments;
  assert.notEqual(a, b);
  const one = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("same-content"));
  const two = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("same-content"));
  assert.notEqual(one.commitment.toString("hex"), two.commitment.toString("hex"));
  assert.notEqual(one.factor().toString("hex"), two.factor().toString("hex"));
});

test("2: disclosed factor gives no capability against other purposes", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("content-x"));
  const otherCtx = encodeContext(DISPATCH_CONTEXT_SCHEMA, VECTORS.other_values);
  const cases: [string, string, Buffer][] = [
    ["other-purpose", SLOT, ctx()],
    [PURPOSE, "other-slot", ctx()],
    [PURPOSE, SLOT, otherCtx],
  ];
  for (const [purpose, slot, c] of cases) {
    try {
      const recomputed = recomputeCommitment(
        purpose, slot, c, Buffer.from("content-x"), opening.factor(), PROFILE,
      );
      assert.notEqual(recomputed.toString("hex"), opening.commitment.toString("hex"));
    } catch (e) {
      assert.ok(e instanceof CommitmentError);
    }
  }
});

test("3: wrong preimage or factor fails verification", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("content-y"));
  const wrongFactor = Buffer.from(opening.factor());
  wrongFactor[0] ^= 1;
  for (const [content, factor] of [
    [Buffer.from("wrong-content"), opening.factor()],
    [Buffer.from("content-y"), wrongFactor],
  ] as const) {
    const d = verifyDispatchCommitment(
      opening.commitment, PURPOSE, SLOT, ctx(), content, factor, PROFILE,
    );
    assert.equal(d.valid, false);
    assert.equal(d.reason, "commitment_mismatch");
  }
});

test("4: cross-context transplantation fails", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("content-z"));
  const otherCtx = Buffer.from(VECTORS.transplantation.other_context_hex, "hex");
  const d = verifyDispatchCommitment(
    opening.commitment, PURPOSE, SLOT, otherCtx, Buffer.from("content-z"), opening.factor(), PROFILE,
  );
  assert.equal(d.valid, false);
});

test("authority composition: the three defining cases", () => {
  const content = Buffer.from("payee:example");
  const authorized = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), content);
  const trusted = authorized.commitment;
  assert.equal(
    verifyDispatchCommitment(trusted, PURPOSE, SLOT, ctx(), content, authorized.factor(), PROFILE).valid,
    true,
  );
  assert.equal(
    verifyDispatchCommitment(
      trusted, PURPOSE, SLOT, ctx(), Buffer.from("payee:attacker"), authorized.factor(), PROFILE,
    ).valid,
    false,
  );
  const attacker = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("payee:attacker"));
  assert.notEqual(attacker.commitment.toString("hex"), trusted.toString("hex"));
  assert.equal(
    verifyDispatchCommitment(
      attacker.commitment, PURPOSE, SLOT, ctx(), Buffer.from("payee:attacker"), attacker.factor(), PROFILE,
    ).valid,
    true,
  );
  assert.equal(
    verifyDispatchCommitment(
      trusted, PURPOSE, SLOT, ctx(), Buffer.from("payee:attacker"), attacker.factor(), PROFILE,
    ).valid,
    false,
  );
});

test("9: rotation keeps historical commitments verifiable under original profile", () => {
  const pair = VECTORS.positive.filter((p: { rotation_pair?: boolean }) => p.rotation_pair);
  assert.equal(pair.length, 2);
  assert.notEqual(pair[0].commitment_hex, pair[1].commitment_hex);
  for (const p of pair) {
    const recomputed = recomputeCommitment(
      p.purpose, p.slot, Buffer.from(p.context_hex, "hex"),
      Buffer.from(p.content_hex, "hex"), Buffer.from(p.factor_hex, "hex"), p.profile,
    );
    assert.equal(recomputed.toString("hex"), p.commitment_hex);
  }
});

test("unknown profiles fail closed everywhere", () => {
  assert.throws(() => createCommitment("md5-v0", PURPOSE, SLOT, ctx(), Buffer.from("x")), CommitmentError);
  assert.throws(
    () => recomputeCommitment(PURPOSE, SLOT, ctx(), Buffer.from("x"), Buffer.alloc(32), "unknown"),
    CommitmentError,
  );
  assert.throws(
    () => createCommitmentForVectors("unknown", PURPOSE, SLOT, ctx(), Buffer.from("x"), Buffer.alloc(32)),
    CommitmentError,
  );
});

test("factor length enforced", () => {
  for (const bad of [Buffer.alloc(31), Buffer.alloc(33), Buffer.alloc(0)]) {
    assert.throws(
      () => createCommitmentForVectors(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("x"), bad),
      CommitmentError,
    );
    assert.throws(
      () => recomputeCommitment(PURPOSE, SLOT, ctx(), Buffer.from("x"), bad, PROFILE),
      CommitmentError,
    );
  }
});

test("unknown purpose/slot pairs fail closed", () => {
  assert.throws(() => createCommitment(PROFILE, "unregistered", SLOT, ctx(), Buffer.from("x")), CommitmentError);
  assert.throws(() => createCommitment(PROFILE, PURPOSE, "unregistered", ctx(), Buffer.from("x")), CommitmentError);
});

test("context must decode against the required schema", () => {
  assert.throws(() => createCommitment(PROFILE, PURPOSE, SLOT, Buffer.from("not-canonical"), Buffer.from("x")), CommitmentError);
});

test("factor redaction: serialization never carries opening material", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("redact-me"));
  const json = JSON.stringify(opening);
  assert.ok(!json.includes(opening.factor().toString("hex")));
  assert.ok(json.includes("<redacted>"));
  const spread = JSON.stringify({ ...opening });
  assert.ok(!spread.includes(opening.factor().toString("hex")));
});

test("ownership isolation: caller buffer mutation cannot alter captured material", () => {
  const mutableContent = Buffer.from("mutable-content");
  const mutableCtx = Buffer.from(ctx());
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, mutableCtx, mutableContent);
  const before = opening.commitment.toString("hex");
  mutableContent.fill(0);
  mutableCtx.fill(0);
  assert.equal(opening.commitment.toString("hex"), before);
});

test("randomness quality: factors independent across creations", () => {
  const factors = new Set<string>();
  for (let i = 0; i < 64; i++) {
    factors.add(createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("q")).factor().toString("hex"));
  }
  assert.equal(factors.size, 64);
});

test("content redaction covers protected material", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("the-secret-destination"));
  const json = JSON.stringify(opening);
  assert.ok(!json.includes("the-secret-destination"));
  assert.ok(json.includes("content\": \"<redacted>\"") || json.includes("<redacted>"));
  const spread = JSON.stringify({ ...opening });
  assert.ok(!spread.includes("the-secret-destination"));
  assert.ok(!spread.includes(Buffer.from("the-secret-destination").toString("hex")));
  assert.deepEqual(opening.content(), Buffer.from("the-secret-destination"));
});

test("malformed trusted commitment lengths fail loudly", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("len-test"));
  const args = [PURPOSE, SLOT, ctx(), Buffer.from("len-test"), opening.factor()] as const;
  for (const bad of [
    Buffer.alloc(0),
    opening.commitment.subarray(0, 16),
    Buffer.concat([opening.commitment, Buffer.from([0])]),
  ]) {
    assert.throws(() => verifyDispatchCommitment(bad, ...args, PROFILE), CommitmentError);
  }
  assert.throws(
    () => verifyDispatchCommitment(opening.commitment, ...args, "sha384-commitment-v1"),
    CommitmentError,
  );
});

test("profile migration is not a downgrade path", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("migration-test"));
  assert.equal(
    verifyDispatchCommitment(
      opening.commitment, PURPOSE, SLOT, ctx(), Buffer.from("migration-test"), opening.factor(), PROFILE,
    ).valid,
    true,
  );
  const opening384 = createCommitment("sha384-commitment-v1", PURPOSE, SLOT, ctx(), Buffer.from("migration-test"));
  assert.equal(
    verifyDispatchCommitment(
      opening384.commitment, PURPOSE, SLOT, ctx(), Buffer.from("migration-test"), opening.factor(),
      "sha384-commitment-v1",
    ).valid,
    false,
  );
});

test("malformed context discloses nothing in exception output", () => {
  const marker = "CONFIDENTIAL-MARKER-x9z7";
  const evil = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(" garbage "), Buffer.from(marker)]);
  assert.throws(() => createCommitment(PROFILE, PURPOSE, SLOT, evil, Buffer.from("x")), (e: Error) => {
    assert.ok(!e.message.includes(marker), "marker leaked into exception message");
    assert.ok(!(e.stack ?? "").includes(marker), "marker leaked into stack trace");
    return true;
  });
});

test("error messages do not echo supplied values", () => {
  const probe = "sensitive-probe-value-qzx";
  for (const call of [
    () => createCommitment(probe, PURPOSE, SLOT, ctx(), Buffer.from("x")),
    () => createCommitment(PROFILE, probe, SLOT, ctx(), Buffer.from("x")),
    () => createCommitment(PROFILE, PURPOSE, probe, ctx(), Buffer.from("x")),
  ]) {
    try {
      call();
      assert.fail("must reject");
    } catch (e) {
      assert.ok(!(e as Error).message.includes(probe));
    }
  }
});

test("opening material absent from all serialization paths", () => {
  const opening = createCommitment(PROFILE, PURPOSE, SLOT, ctx(), Buffer.from("ser-probe"));
  const forms = [
    JSON.stringify(opening),
    JSON.stringify({ ...opening }),
    String(opening),
    Object.keys(opening).join(","),
  ];
  for (const form of forms) {
    assert.ok(!form.includes("ser-probe"));
    assert.ok(!form.includes(opening.factor().toString("hex")));
  }
  assert.ok(!Object.keys(opening).includes("factor"));
  assert.ok(!Object.keys(opening).includes("content"));
});
