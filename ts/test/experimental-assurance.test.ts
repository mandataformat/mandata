/** P6 policy and assurance tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { PolicyError, TrustedCadencePolicy, TrustedWitnessPolicy } from "../src/experimental/anchorpolicy";
import {
  TIME_ABSENT,
  TIME_MEDIUM_AUTHENTICATED,
  TIME_OPERATOR_UNAUTHENTICATED,
  TIME_VERIFIER_TRUSTED,
  ROW_EXISTENCE,
  ROW_INDEPENDENT,
  ROW_INSUFFICIENT,
  ROW_STRUCTURE,
  AssuranceError,
  assessAnchorAssurance,
  encodeWitnessMaterial,
  evaluateAssurance,
  evaluateWitnesses,
  parseWitnessMaterial,
  witnessPreimage,
} from "../src/experimental/assurance";
import { privateKeyFromSeedHex, publicKeyHex, signHex } from "../src/ed25519";

const COMMITMENT = Buffer.from("the-anchor-context-bytes");

function seed(byte: number): string {
  return Buffer.alloc(32, byte).toString("hex");
}
const W1 = seed(101);
const W2 = seed(102);
const W3 = seed(103);

function witnessId(seedHex: string): string {
  return publicKeyHex(privateKeyFromSeedHex(seedHex)).slice(0, 16);
}

function cosign(seedHex: string, commitment = COMMITMENT): [string, Buffer] {
  const id = witnessId(seedHex);
  const sig = Buffer.from(signHex(privateKeyFromSeedHex(seedHex), witnessPreimage(id, commitment)), "hex");
  return [id, sig];
}

function policyFor(seeds: string[], quorum: number, assumptions = ["independent operators"]): TrustedWitnessPolicy {
  const map: Record<string, Buffer> = {};
  for (const s of seeds) {
    map[witnessId(s)] = Buffer.from(publicKeyHex(privateKeyFromSeedHex(s)), "hex");
  }
  return new TrustedWitnessPolicy(map, quorum, assumptions);
}

describe("cadence policy", () => {
  test("construction validation", () => {
    assert.throws(() => new TrustedCadencePolicy(-1, 1000), PolicyError);
    assert.throws(() => new TrustedCadencePolicy(5, -1), PolicyError);
    assert.throws(() => new TrustedCadencePolicy(1.5, 1000), PolicyError);
    assert.throws(() => new TrustedCadencePolicy(0, 0), PolicyError);
    new TrustedCadencePolicy(0, 1000);
    new TrustedCadencePolicy(5, 0);
  });
});

describe("witness policy", () => {
  test("construction validation", () => {
    assert.throws(() => new TrustedWitnessPolicy({ w: Buffer.alloc(5) }, 1, ["a"]), PolicyError);
    assert.throws(() => new TrustedWitnessPolicy({ w: Buffer.alloc(32) }, 0, ["a"]), PolicyError);
    assert.throws(() => new TrustedWitnessPolicy({ w: Buffer.alloc(32) }, 2, ["a"]), PolicyError);
    assert.throws(() => new TrustedWitnessPolicy({ w: Buffer.alloc(32) }, 1, []), PolicyError);
    assert.throws(() => new TrustedWitnessPolicy({}, 1, []), PolicyError);
    new TrustedWitnessPolicy({}, 0, []);
  });

  test("verify keys copied at construction and at read", () => {
    const key = Buffer.from(publicKeyHex(privateKeyFromSeedHex(W1)), "hex");
    const original = Buffer.from(key);
    const policy = new TrustedWitnessPolicy({ w1: key }, 1, ["independent"]);
    key.fill(0);
    assert.ok(policy.verifyKey("w1")!.equals(original));
    const read = policy.verifyKey("w1")!;
    read.fill(0);
    assert.ok(policy.verifyKey("w1")!.equals(original));
  });
});

describe("witness material", () => {
  test("round trip", () => {
    const [id1, sig1] = cosign(W1);
    const [id2, sig2] = cosign(W2);
    const parsed = parseWitnessMaterial(encodeWitnessMaterial({ [id1]: sig1, [id2]: sig2 }));
    assert.ok(parsed[id1].equals(sig1));
    assert.ok(parsed[id2].equals(sig2));
  });

  test("malformed material refuses", () => {
    assert.throws(() => parseWitnessMaterial(Buffer.from("garbage")), AssuranceError);
    const [id1, sig1] = cosign(W1);
    const material = encodeWitnessMaterial({ [id1]: sig1 });
    assert.throws(() => parseWitnessMaterial(Buffer.concat([material, Buffer.from("x")])), AssuranceError);
  });

  test("quorum satisfied and failure", () => {
    const [id1, sig1] = cosign(W1);
    const [id2, sig2] = cosign(W2);
    const policy = policyFor([W1, W2], 2);
    assert.equal(evaluateWitnesses(encodeWitnessMaterial({ [id1]: sig1, [id2]: sig2 }), COMMITMENT, policy).quorumSatisfied, true);
    assert.equal(evaluateWitnesses(encodeWitnessMaterial({ [id1]: sig1 }), COMMITMENT, policy).quorumSatisfied, false);
  });

  test("untrusted witness contributes nothing", () => {
    const [id3, sig3] = cosign(W3);
    const result = evaluateWitnesses(encodeWitnessMaterial({ [id3]: sig3 }), COMMITMENT, policyFor([W1, W2], 1));
    assert.equal(result.quorumSatisfied, false);
    assert.deepEqual(result.unknown, [id3]);
  });

  test("invalid signature noted distinctly, transplant refuses", () => {
    const [id1] = cosign(W1);
    const bad = evaluateWitnesses(encodeWitnessMaterial({ [id1]: Buffer.from("forged") }), COMMITMENT, policyFor([W1], 1));
    assert.equal(bad.quorumSatisfied, false);
    assert.deepEqual(bad.invalidTrusted, [id1]);
    const [id1b, sig1Foreign] = cosign(W1, Buffer.from("other-commitment"));
    assert.equal(evaluateWitnesses(encodeWitnessMaterial({ [id1b]: sig1Foreign }), COMMITMENT, policyFor([W1], 1)).quorumSatisfied, false);
  });

  test("empty policy establishes nothing", () => {
    assert.equal(evaluateWitnesses(Buffer.from("anything"), COMMITMENT, new TrustedWitnessPolicy({}, 0, [])).quorumSatisfied, false);
  });
});

describe("assurance rows", () => {
  test("four rows demonstrated independently", () => {
    const policy = policyFor([W1], 1);
    const [id1, sig1] = cosign(W1);
    const satisfied = evaluateWitnesses(encodeWitnessMaterial({ [id1]: sig1 }), COMMITMENT, policy);
    const insufficientEval = evaluateWitnesses(null, COMMITMENT, policy);
    assert.equal(assessAnchorAssurance(true, satisfied, true).outcome, ROW_INDEPENDENT);
    assert.equal(assessAnchorAssurance(true, insufficientEval, true).outcome, ROW_STRUCTURE);
    assert.equal(assessAnchorAssurance(true, insufficientEval, false).outcome, ROW_EXISTENCE);
    assert.equal(assessAnchorAssurance(false, satisfied, true).outcome, ROW_INSUFFICIENT);
    const untrusted = evaluateWitnesses(encodeWitnessMaterial({ [id1]: sig1 }), COMMITMENT, policyFor([W2], 1));
    assert.equal(assessAnchorAssurance(true, untrusted).outcome, ROW_EXISTENCE);
  });

  test("independent requires existence", () => {
    const policy = policyFor([W1], 1);
    const [id1, sig1] = cosign(W1);
    const satisfied = evaluateWitnesses(encodeWitnessMaterial({ [id1]: sig1 }), COMMITMENT, policy);
    const report = assessAnchorAssurance(false, satisfied);
    assert.equal(report.outcome, ROW_INSUFFICIENT);
    assert.equal(report.independentConsistency, false);
  });
});

describe("assurance evaluation", () => {
  function evaluate(
    anchored: number | null = 5,
    recorded: number | null = 1_700_000_000_000,
    head = 5,
    now = 1_700_000_000_000,
    eventsLimit = 3,
    msLimit = 60000,
    valid = true,
    consistent = true,
  ) {
    return evaluateAssurance(anchored, recorded, head, now, new TrustedCadencePolicy(eventsLimit, msLimit), valid, consistent, TIME_MEDIUM_AUTHENTICATED);
  }

  test("all four properties independent", () => {
    assert.equal(evaluate().sufficient, true);
    const staleCount = evaluate(5, 1_700_000_000_000, 9);
    assert.equal(staleCount.freshness, false);
    assert.equal(staleCount.availability, true);
    const staleTime = evaluate(5, 1_700_000_000_000, 5, 1_700_000_060_001);
    assert.equal(staleTime.freshness, false);
    assert.equal(evaluate(5, 1_700_000_000_000, 5, 1_700_000_000_000, 3, 60000, false).sufficient, false);
    assert.equal(evaluate(5, 1_700_000_000_000, 5, 1_700_000_000_000, 3, 60000, true, false).sufficient, false);
  });

  test("absent anchor is absent assurance", () => {
    const result = evaluate(null, null, 5);
    assert.equal(result.availability, false);
    assert.equal(result.sufficient, false);
  });

  test("strict inputs", () => {
    assert.throws(() => evaluateAssurance(5, 1_700_000_000_000, -1, 1_700_000_000_000, new TrustedCadencePolicy(3, 60000), true, true, TIME_MEDIUM_AUTHENTICATED), AssuranceError);
    assert.throws(() => evaluateAssurance(5, 1_700_000_000_000, 5, 1_700_000_000_000, "not-a-policy" as never, true, true, TIME_MEDIUM_AUTHENTICATED), AssuranceError);
  });

  test("zero count limit requires exact coverage", () => {
    const policy = new TrustedCadencePolicy(0, 60000);
    assert.equal(evaluateAssurance(5, 1_700_000_000_000, 5, 1_700_000_000_000, policy, true, true, TIME_MEDIUM_AUTHENTICATED).sufficient, true);
    assert.equal(evaluateAssurance(4, 1_700_000_000_000, 5, 1_700_000_000_000, policy, true, true, TIME_MEDIUM_AUTHENTICATED).freshness, false);
  });
});

describe("policy immutability and key separation", () => {
  test("cadence policy mechanically immutable", () => {
    const policy = new TrustedCadencePolicy(3, 60000);
    assert.throws(() => {
      (policy as never as Record<string, unknown>).maxEvents = 999;
    }, TypeError);
    assert.equal(policy.maxUnanchoredEvents, 3);
  });

  test("witness policy mechanically immutable", () => {
    const key = Buffer.from(publicKeyHex(privateKeyFromSeedHex(W1)), "hex");
    const policy = new TrustedWitnessPolicy({ w1: key }, 1, ["independent operators"]);
    assert.throws(() => {
      (policy as never as Record<string, unknown>).quorum = 0;
    }, TypeError);
    assert.equal(policy.requiredCount, 1);
  });

  test("shared verify key refused at construction", () => {
    const key = Buffer.from(publicKeyHex(privateKeyFromSeedHex(W1)), "hex");
    assert.throws(
      () => new TrustedWitnessPolicy({ w1: key, w2: key }, 2, ["independent"]),
      /one cryptographic authority/,
    );
  });

  test("one authority cannot satisfy a two-of-two quorum", () => {
    // the mechanical consequence of key separation: a quorum of two distinct
    // cryptographic authorities is never satisfied by cosignatures from one
    const policy = policyFor([W1, W2], 2);
    const [id1, sig1] = cosign(W1);
    const result = evaluateWitnesses(encodeWitnessMaterial({ [id1]: sig1 }), COMMITMENT, policy);
    assert.equal(result.quorumSatisfied, false);
    assert.equal(result.validTrusted.length, 1);
  });
});

describe("frozen witness lookup", () => {
  test("lookup object itself is frozen", () => {
    const key = Buffer.from(publicKeyHex(privateKeyFromSeedHex(W1)), "hex");
    const policy = new TrustedWitnessPolicy({ w1: key }, 1, ["independent operators"]);
    const lookup = (policy as never as { witnesses: Record<string, Buffer> }).witnesses;
    assert.equal(Object.isFrozen(lookup), true);
    assert.throws(() => {
      lookup.w1 = Buffer.alloc(32);
    }, TypeError);
    assert.throws(() => {
      delete lookup.w1;
    }, TypeError);
    assert.deepEqual(policy.verifyKey("w1"), key);
  });

  test("verify keys copied out: mutating the returned buffer never reaches configuration", () => {
    const key = Buffer.from(publicKeyHex(privateKeyFromSeedHex(W1)), "hex");
    const policy = new TrustedWitnessPolicy({ w1: key }, 1, ["independent operators"]);
    const out = policy.verifyKey("w1");
    out!.fill(0);
    assert.deepEqual(policy.verifyKey("w1"), key);
  });
});

describe("time provenance tiers", () => {
  const tierBase = 1_700_000_000_000;

  function evaluateTier(provenance: string, recorded = tierBase + 5000, now = tierBase + 6000) {
    return evaluateAssurance(2, recorded, 2, now, new TrustedCadencePolicy(3, 60000), true, true, provenance);
  }

  test("medium authenticated permits freshness", () => {
    const evaluation = evaluateTier(TIME_MEDIUM_AUTHENTICATED);
    assert.equal(evaluation.freshness, true);
    assert.equal(evaluation.sufficient, true);
  });

  test("verifier trusted permits freshness under assumptions", () => {
    const evaluation = evaluateTier(TIME_VERIFIER_TRUSTED);
    assert.equal(evaluation.freshness, true);
    assert.equal(evaluation.sufficient, true);
  });

  test("operator unauthenticated leaves freshness unestablished", () => {
    // integrity verification stands; freshness is unestablished as a matter
    // of evidence even though the arithmetic would pass
    const evaluation = evaluateTier(TIME_OPERATOR_UNAUTHENTICATED);
    assert.equal(evaluation.authenticity, true);
    assert.equal(evaluation.consistency, true);
    assert.equal(evaluation.freshness, false);
    assert.equal(evaluation.sufficient, false);
    assert.ok(evaluation.detail.includes("unestablished"));
    assert.equal(evaluation.detail.includes("count"), false);
  });

  test("absent time leaves freshness unestablished", () => {
    const evaluation = evaluateTier(TIME_ABSENT);
    assert.equal(evaluation.freshness, false);
    assert.equal(evaluation.sufficient, false);
    assert.ok(evaluation.detail.includes("unestablished"));
  });

  test("future-dated refused even with authentication", () => {
    const evaluation = evaluateAssurance(
      2, tierBase + 90000, 2, tierBase + 5000, new TrustedCadencePolicy(3, 60000), true, true, TIME_MEDIUM_AUTHENTICATED,
    );
    assert.equal(evaluation.freshness, false);
    assert.ok(evaluation.detail.includes("future-dated"));
  });

  test("provenance is required not defaulted", () => {
    // an unknown tier refuses at the boundary; TypeScript makes omission a
    // compile error, the runtime check is the second line of defence
    assert.throws(
      () => evaluateAssurance(2, tierBase, 2, tierBase + 1000, new TrustedCadencePolicy(3, 60000), true, true, "trust-me"),
      /provenance/,
    );
  });
});
