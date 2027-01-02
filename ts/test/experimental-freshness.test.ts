/** Conformance coverage for P8 freshness and replay protection. */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { decodeArtifact, encodeArtifact } from "../src/experimental/artifacts";
import {
  CHALLENGE_NONCE_BYTES,
  FreshnessError,
  FreshnessService,
  evaluateIssuance,
  evaluateWindow,
  strictlyExceeds,
  validateWindow,
} from "../src/experimental/freshness";
import { foldFreshnessEvents } from "../src/experimental/freshnessfold";
import { CHALLENGE_ARTIFACT_SCHEMA } from "../src/experimental/freshnessschemas";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { AuthoritativeStore, MAX_TIME_MS } from "../src/experimental/store";
import { mkdtempSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const DOMAIN = "test-domain";

function acceptingVerifier(): boolean {
  return true;
}

function refusingVerifier(): string {
  return "test refusal";
}

function makeService(store?: InstanceType<typeof AuthoritativeStore>, verifier?: unknown) {
  const s = store ?? new AuthoritativeStore();
  const svc = new FreshnessService(s, { trustDomain: DOMAIN, artifactVerifier: (verifier ?? acceptingVerifier) as never });
  return { svc, store: s };
}

describe("canonical window arithmetic", () => {
  it("valid strictly before closing", () => assert.equal(evaluateWindow(1000, 2000, 1999), "inside"));
  it("expired at exact closing", () => assert.equal(evaluateWindow(1000, 2000, 2000), "expired"));
  it("expired after closing", () => assert.equal(evaluateWindow(1000, 2000, 2001), "expired"));
  it("opening instant inclusive", () => assert.equal(evaluateWindow(1000, 2000, 1000), "inside"));
  it("before opening", () => assert.equal(evaluateWindow(1000, 2000, 999), "before"));

  it("reversed endpoints malformed", () => assert.throws(() => validateWindow(2000, 1000), FreshnessError));
  it("equal endpoints malformed", () => assert.throws(() => validateWindow(1000, 1000), FreshnessError));

  it("invalid representations rejected", () => {
    for (const bad of [true, false, 1.5, NaN, "1000", null, undefined]) {
      assert.throws(() => validateWindow(bad as never, 2000), FreshnessError, `must reject ${String(bad)}`);
    }
  });

  it("range boundary representable", () => {
    assert.equal(evaluateWindow(MAX_TIME_MS - 1, MAX_TIME_MS, MAX_TIME_MS - 1), "inside");
    assert.equal(evaluateWindow(MAX_TIME_MS - 1, MAX_TIME_MS, MAX_TIME_MS), "expired");
  });

  it("out of range rejected", () => assert.throws(() => validateWindow(0, MAX_TIME_MS + 1), FreshnessError));
  it("negative rejected", () => assert.throws(() => validateWindow(-1, 1000), FreshnessError));
});

describe("post-dating", () => {
  it("claimed future issuance post-dated", () => assert.equal(evaluateIssuance(1500, 1000), "post-dated"));
  it("issuance at now consistent", () => assert.equal(evaluateIssuance(1000, 1000), "consistent"));
  it("issuance before now consistent", () => assert.equal(evaluateIssuance(999, 1000), "consistent"));

  it("post-dating is temporal not permanent", () => {
    assert.equal(evaluateIssuance(1500, 1499), "post-dated");
    assert.equal(evaluateIssuance(1500, 1500), "consistent");
  });
});

describe("ordering comparison", () => {
  it("strictly exceeds", () => {
    assert.equal(strictlyExceeds(6, 5), true);
    assert.equal(strictlyExceeds(5, 5), false);
    assert.equal(strictlyExceeds(4, 5), false);
  });
});

describe("two-phase registry", () => {
  it("registration commits without effect", () => {
    const { svc } = makeService();
    const out = svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000 });
    assert.equal(out.committed, true);
    assert.equal(out.disposition, "effect-committed");
    const state = svc.reconstruct();
    assert.equal(state.registrations.has("a1"), true);
    assert.equal(state.consumptions.has("a1"), false);
  });

  it("consumption requires registration", () => {
    const { svc } = makeService();
    const out = svc.consumeArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), contextBinding: "x", nowMs: 1000 });
    assert.equal(out.committed, false);
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /two-phase/);
  });

  it("redelivery returns recorded outcome without mutation", () => {
    const { svc, store } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000 });
    svc.consumeArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), contextBinding: "x", nowMs: 1001 });
    const headBefore = store.headPosition();
    const out = svc.consumeArtifact({ eventId: "e3", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), contextBinding: "x", nowMs: 1002 });
    assert.equal(out.disposition, "redelivery");
    assert.equal(out.committed, false);
    assert.equal(store.headPosition(), headBefore);
  });

  it("byte-identical re-registration is redelivery", () => {
    const { svc, store } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000, contextBinding: "x" });
    const headBefore = store.headPosition();
    const out = svc.registerArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1001, contextBinding: "x" });
    assert.equal(out.disposition, "redelivery");
    assert.equal(store.headPosition(), headBefore);
  });

  it("transplant cross-context refused at registration", () => {
    const { svc } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000, contextBinding: "x" });
    const out = svc.registerArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1001, contextBinding: "y" });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /transplant/);
  });

  it("transplant cross-context refused at consumption", () => {
    const { svc } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000, contextBinding: "x" });
    const out = svc.consumeArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), contextBinding: "y", nowMs: 1001 });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /transplant/);
  });

  it("unauthenticated presentation influences nothing", () => {
    const { svc, store } = makeService(undefined, refusingVerifier);
    const out = svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000 });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /unauthenticated/);
    assert.equal(store.headPosition(), 0);
  });

  it("no verifier fails closed", () => {
    const store = new AuthoritativeStore();
    const svc = new FreshnessService(store, { trustDomain: DOMAIN });
    const out = svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1000 });
    assert.equal(out.disposition, "refused");
    assert.equal(store.headPosition(), 0);
  });
});

describe("conflict matrix", () => {
  it("authenticated conflict before consumption blocks both effects", () => {
    const { svc } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), nowMs: 1000 });
    const out = svc.registerArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("content-B"), nowMs: 1001 });
    assert.equal(out.disposition, "conflict-refused");
    assert.equal(out.committed, false);
    const state = svc.reconstruct();
    assert.equal(state.conflicts.has("a1"), true);
    assert.equal(state.conflicts.get("a1")?.consumptionPreceded, false);
    const blocked = svc.consumeArtifact({ eventId: "e3", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), contextBinding: "x", nowMs: 1002 });
    assert.equal(blocked.committed, false);
    assert.match(blocked.refusal ?? "", /conflict-blocked/);
  });

  it("authenticated conflict after consumption preserves original effect", () => {
    const { svc } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), nowMs: 1000 });
    svc.consumeArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), contextBinding: "x", nowMs: 1001 });
    const consumptionPosition = svc.reconstruct().consumptions.get("a1")?.position;
    const out = svc.consumeArtifact({ eventId: "e3", artifactIdentity: "a1", artifactBytes: Buffer.from("content-B"), contextBinding: "x", nowMs: 1002 });
    assert.equal(out.disposition, "conflict-refused");
    const state = svc.reconstruct();
    assert.equal(state.consumptions.get("a1")?.position, consumptionPosition);
    assert.equal(state.conflicts.get("a1")?.consumptionPreceded, true);
  });

  it("unauthenticated conflict presentation poisons nothing", () => {
    const store = new AuthoritativeStore();
    const selective = (artifactBytes: Buffer): boolean | string => {
      if (artifactBytes.equals(Buffer.from("content-A"))) return true;
      return "bad signature";
    };
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: selective });
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), nowMs: 1000 });
    const out = svc.registerArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("content-B"), nowMs: 1001 });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /unauthenticated/);
    assert.equal(svc.reconstruct().conflicts.has("a1"), false);
    const ok = svc.consumeArtifact({ eventId: "e3", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), contextBinding: "x", nowMs: 1002 });
    assert.equal(ok.committed, true);
  });

  it("conflict disposition survives restart", () => {
    const dir = mkdtempSync(join(tmpdir(), "freshness-test-"));
    const path = join(dir, "store.db");
    const store = new SqliteAuthoritativeStore(path);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: acceptingVerifier });
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), nowMs: 1000 });
    svc.registerArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes: Buffer.from("content-B"), nowMs: 1001 });
    store.close();
    const store2 = new SqliteAuthoritativeStore(path);
    const state = foldFreshnessEvents(store2.eventsTo());
    assert.equal(state.conflicts.has("a1"), true);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: acceptingVerifier });
    const out = svc2.consumeArtifact({ eventId: "e3", artifactIdentity: "a1", artifactBytes: Buffer.from("content-A"), contextBinding: "x", nowMs: 1002 });
    assert.equal(out.committed, false);
    store2.close();
  });
});

function mintAndService(nowMs = 10_000, validForMs = 5000) {
  const { svc, store } = makeService();
  let calls = 0;
  const seeded = (size: number): Buffer => {
    calls += 1;
    return Buffer.alloc(size, 0x42);
  };
  const [out, artifactBytes] = svc.mintChallenge({
    eventId: "m1", verifierIdentity: "verifier-1", purpose: "presentation", validForMs, nowMs, randomness: seeded,
  });
  assert.equal(out.committed, true);
  assert.ok(artifactBytes);
  return { svc, store, artifactBytes: artifactBytes as Buffer, nowMs, validForMs };
}

describe("challenge lifecycle", () => {
  it("mint produces canonical artifact", () => {
    const { artifactBytes, nowMs, validForMs } = mintAndService();
    const artifact = decodeArtifact(Buffer.from(artifactBytes), new Map([["challenge-artifact\x001", CHALLENGE_ARTIFACT_SCHEMA]]))[1];
    assert.equal(artifact["opening_ms"], nowMs);
    assert.equal(artifact["closing_ms"], nowMs + validForMs);
    assert.equal(artifact["challenge_identity"], "ch_" + (artifact["nonce"] as Buffer).toString("hex"));
    assert.equal((artifact["nonce"] as Buffer).length, CHALLENGE_NONCE_BYTES);
  });

  it("single-use conservation", () => {
    const { svc, artifactBytes, nowMs } = mintAndService();
    const first = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + 100,
    });
    assert.equal(first.committed, true);
    const second = svc.consumeChallenge({
      eventId: "c2", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + 101,
    });
    assert.equal(second.disposition, "redelivery");
    assert.equal(second.committed, false);
  });

  it("expired at exact closing verifies nothing", () => {
    const { svc, artifactBytes, nowMs, validForMs } = mintAndService();
    const out = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + validForMs,
    });
    assert.equal(out.disposition, "temporal-refusal");
    assert.match(out.refusal ?? "", /expired/);
  });

  it("valid at instant before closing", () => {
    const { svc, artifactBytes, nowMs, validForMs } = mintAndService();
    const out = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + validForMs - 1,
    });
    assert.equal(out.committed, true);
  });

  it("never minted verifies nothing", () => {
    const { artifactBytes, nowMs } = mintAndService();
    const { svc: svc2 } = makeService();
    const out = svc2.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + 100,
    });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /never minted/);
  });

  it("wrong verifier binding verifies nothing", () => {
    const { svc, artifactBytes, nowMs } = mintAndService();
    const out = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-2",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + 100,
    });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /verifier/);
  });

  it("wrong purpose verifies nothing", () => {
    const { svc, artifactBytes, nowMs } = mintAndService();
    const out = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "other-purpose", contextBinding: "proof-1", nowMs: nowMs + 100,
    });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /purpose/);
  });

  it("nonce identity mismatch rejected before state", () => {
    const { svc, artifactBytes, nowMs } = mintAndService();
    const artifact = decodeArtifact(Buffer.from(artifactBytes), new Map([["challenge-artifact\x001", CHALLENGE_ARTIFACT_SCHEMA]]))[1];
    const forged = { ...artifact, nonce: Buffer.alloc(CHALLENGE_NONCE_BYTES, 0x99) };
    const forgedBytes = encodeArtifact(CHALLENGE_ARTIFACT_SCHEMA, forged as never);
    const out = svc.consumeChallenge({
      eventId: "c1", challengeBytes: forgedBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + 100,
    });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /nonce/);
  });

  it("consumption state survives restart", () => {
    const dir = mkdtempSync(join(tmpdir(), "freshness-test-"));
    const path = join(dir, "store.db");
    const store = new SqliteAuthoritativeStore(path);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: acceptingVerifier });
    const [mintOut, artifactBytes] = svc.mintChallenge({
      eventId: "m1", verifierIdentity: "verifier-1", purpose: "presentation", validForMs: 5000, nowMs: 10_000,
    });
    assert.equal(mintOut.committed, true);
    svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes as Buffer, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: 10_100,
    });
    store.close();
    const store2 = new SqliteAuthoritativeStore(path);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: acceptingVerifier });
    const again = svc2.consumeChallenge({
      eventId: "c2", challengeBytes: artifactBytes as Buffer, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: 10_200,
    });
    assert.equal(again.disposition, "redelivery");
    assert.equal(again.committed, false);
    store2.close();
  });
});

describe("monotonic marks", () => {
  it("advance commits and persists", () => {
    const { svc } = makeService();
    const out = svc.advanceMark({
      eventId: "m1", markScope: "revalidation:mandate-1", orderingSignal: 100,
      artifactBytes: Buffer.from("signal-artifact"), nowMs: 1000, permissibility: () => null,
    });
    assert.equal(out.committed, true);
    assert.equal(svc.reconstruct().marks.get("revalidation:mandate-1"), 100);
  });

  it("stale signal effectless no mutation", () => {
    const { svc, store } = makeService();
    svc.advanceMark({ eventId: "m1", markScope: "s", orderingSignal: 100, artifactBytes: Buffer.from("a"), nowMs: 1000, permissibility: () => null });
    const headBefore = store.headPosition();
    const out = svc.advanceMark({ eventId: "m2", markScope: "s", orderingSignal: 50, artifactBytes: Buffer.from("b"), nowMs: 1001, permissibility: () => null });
    assert.equal(out.disposition, "effectless");
    assert.equal(out.committed, false);
    assert.equal(store.headPosition(), headBefore);
    assert.equal(svc.reconstruct().marks.get("s"), 100);
  });

  it("exactly at mark effectless", () => {
    const { svc } = makeService();
    svc.advanceMark({ eventId: "m1", markScope: "s", orderingSignal: 100, artifactBytes: Buffer.from("a"), nowMs: 1000, permissibility: () => null });
    const out = svc.advanceMark({ eventId: "m2", markScope: "s", orderingSignal: 100, artifactBytes: Buffer.from("b"), nowMs: 1001, permissibility: () => null });
    assert.equal(out.disposition, "effectless");
  });

  it("permissibility refusal despite greater signal", () => {
    const { svc, store } = makeService();
    const out = svc.advanceMark({
      eventId: "m1", markScope: "revocation-final", orderingSignal: 999,
      artifactBytes: Buffer.from("reinstatement-attempt"), nowMs: 1000,
      permissibility: () => "the transition is irreversible in this state",
    });
    assert.equal(out.committed, false);
    assert.match(out.refusal ?? "", /ordering never overrides/);
    assert.equal(store.headPosition(), 0);
    assert.equal(svc.reconstruct().marks.has("revocation-final"), false);
  });

  it("mark survives restart", () => {
    const dir = mkdtempSync(join(tmpdir(), "freshness-test-"));
    const path = join(dir, "store.db");
    const store = new SqliteAuthoritativeStore(path);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: acceptingVerifier });
    svc.advanceMark({ eventId: "m1", markScope: "s", orderingSignal: 100, artifactBytes: Buffer.from("a"), nowMs: 1000, permissibility: () => null });
    store.close();
    const store2 = new SqliteAuthoritativeStore(path);
    assert.equal(foldFreshnessEvents(store2.eventsTo()).marks.get("s"), 100);
    store2.close();
  });

  it("unauthenticated signal influences nothing", () => {
    const { svc, store } = makeService(undefined, refusingVerifier);
    const out = svc.advanceMark({ eventId: "m1", markScope: "s", orderingSignal: 100, artifactBytes: Buffer.from("a"), nowMs: 1000, permissibility: () => null });
    assert.equal(out.disposition, "refused");
    assert.equal(store.headPosition(), 0);
  });
});

describe("retention guarantees", () => {
  it("no pruning interface exists", () => {
    const { svc, store } = makeService();
    for (const obj of [svc, store]) {
      for (const name of Object.getOwnPropertyNames(Object.getPrototypeOf(obj)).concat(Object.keys(obj))) {
        const lower = name.toLowerCase();
        assert.ok(!lower.includes("prune") && !lower.includes("delete") && !lower.includes("remove"), `removal interface ${name} must never exist`);
      }
    }
  });
});

describe("temporal distinctions", () => {
  it("temporal refusal is not permanent", () => {
    const { svc, artifactBytes, nowMs } = mintAndService();
    const early = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof", nowMs: nowMs - 1,
    });
    assert.equal(early.disposition, "temporal-refusal");
    const later = svc.consumeChallenge({
      eventId: "c2", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof", nowMs: nowMs + 100,
    });
    assert.equal(later.committed, true);
  });

  it("redelivery returns outcome at exact closing and after expiry", () => {
    const { svc, artifactBytes, nowMs, validForMs } = mintAndService();
    svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof", nowMs: nowMs + 100,
    });
    for (const moment of [nowMs + validForMs, nowMs + validForMs + 1, 999_000_000]) {
      const again = svc.consumeChallenge({
        eventId: `c-again-${moment}`, challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
        expectedPurpose: "presentation", contextBinding: "proof", nowMs: moment,
      });
      assert.equal(again.disposition, "redelivery", `recorded outcome must return at ${moment}`);
    }
  });

  it("consumed challenge cross-context is transplant", () => {
    const { svc, artifactBytes, nowMs } = mintAndService();
    svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-1", nowMs: nowMs + 100,
    });
    const out = svc.consumeChallenge({
      eventId: "c2", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof-2", nowMs: nowMs + 101,
    });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /transplant/);
  });

  it("zero effect conservation", () => {
    const { svc, artifactBytes, nowMs } = mintAndService(10_000, 100);
    const state = svc.reconstruct();
    const first = [...state.challenges.values()][0];
    assert.equal(first.consumedPosition, null);
    const late = svc.consumeChallenge({
      eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1",
      expectedPurpose: "presentation", contextBinding: "proof", nowMs: nowMs + 1000,
    });
    assert.equal(late.disposition, "temporal-refusal");
    assert.equal(late.committed, false);
  });
});

describe("time discipline", () => {
  it("clock regression fails closed", () => {
    const { svc } = makeService();
    svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 2000 });
    const out = svc.registerArtifact({ eventId: "e2", artifactIdentity: "a2", artifactBytes: Buffer.from("c"), nowMs: 1000 });
    assert.equal(out.committed, false);
  });

  it("malformed times rejected", () => {
    const { svc } = makeService();
    assert.throws(() => svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes: Buffer.from("c"), nowMs: 1.5 }));
  });
});

describe("evidence admission", () => {
  it("authentic inside window admitted and eligible", () => {
    const { svc } = makeService();
    const out = svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("settlement-observation"),
      openingMs: 1000, closingMs: 2000, nowMs: 1500,
    });
    assert.equal(out.authentic, true);
    assert.equal(out.admitted, true);
    assert.equal(out.eligible, true);
    assert.equal(out.outcome.committed, true);
    assert.equal(svc.reconstruct().evidence.has("ev-1"), true);
  });

  it("authentic expired admitted but never eligible", () => {
    // The core Finding-1 pin: expiry suppresses authority-granting
    // influence and never history.
    const { svc } = makeService();
    const out = svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("late-settlement"),
      openingMs: 1000, closingMs: 2000, nowMs: 5000,
    });
    assert.equal(out.authentic, true);
    assert.equal(out.admitted, true);
    assert.equal(out.eligible, false);
    assert.equal(out.outcome.committed, true);
  });

  it("suppression of authentic stale evidence is the inversion", () => {
    const { svc } = makeService();
    for (const moment of [2000, 2001, 999000000]) {
      const out = svc.admitEvidence({
        eventId: `e-${moment}`, evidenceIdentity: `ev-${moment}`, evidenceBytes: Buffer.from(`evidence-${moment}`),
        openingMs: 1000, closingMs: 2000, nowMs: moment,
      });
      assert.equal(out.admitted, true, `authentic evidence suppressed at ${moment}: the concealment inversion`);
    }
    assert.equal(svc.reconstruct().evidence.size, 3);
  });

  it("inauthentic rejected entirely", () => {
    const { svc, store } = makeService(undefined, refusingVerifier);
    const out = svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("forged"),
      openingMs: 1000, closingMs: 2000, nowMs: 1500,
    });
    assert.equal(out.authentic, false);
    assert.equal(out.admitted, false);
    assert.equal(out.eligible, false);
    assert.equal(store.headPosition(), 0);
  });

  it("admission grants nothing", () => {
    const { svc } = makeService();
    const out = svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("evidence"),
      openingMs: 1000, closingMs: 2000, nowMs: 1500,
    });
    assert.equal(out.admitted, true);
    const state = svc.reconstruct();
    assert.equal(state.consumptions.size, 0);
    assert.equal(state.marks.size, 0);
    assert.equal(state.challenges.size, 0);
  });

  it("redelivery present-tense eligibility", () => {
    const { svc, store } = makeService();
    svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("evidence"),
      openingMs: 1000, closingMs: 2000, nowMs: 1500,
    });
    const headBefore = store.headPosition();
    const again = svc.admitEvidence({
      eventId: "e2", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("evidence"),
      openingMs: 1000, closingMs: 2000, nowMs: 5000,
    });
    assert.equal(again.outcome.disposition, "redelivery");
    assert.equal(again.admitted, true);
    assert.equal(again.eligible, false);
    assert.equal(store.headPosition(), headBefore);
  });

  it("conflicting evidence content follows the matrix", () => {
    const { svc } = makeService();
    svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("content-A"),
      openingMs: 1000, closingMs: 2000, nowMs: 1500,
    });
    const conflict = svc.admitEvidence({
      eventId: "e2", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("content-B"),
      openingMs: 1000, closingMs: 2000, nowMs: 1501,
    });
    assert.equal(conflict.outcome.disposition, "conflict-refused");
    assert.equal(conflict.admitted, false);
    assert.equal(svc.reconstruct().conflicts.has("ev-1"), true);
  });

  it("evidence record survives restart", () => {
    const dir = mkdtempSync(join(tmpdir(), "freshness-test-"));
    const path = join(dir, "store.db");
    const store = new SqliteAuthoritativeStore(path);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: acceptingVerifier });
    svc.admitEvidence({
      eventId: "e1", evidenceIdentity: "ev-1", evidenceBytes: Buffer.from("evidence"),
      openingMs: 1000, closingMs: 2000, nowMs: 1500,
    });
    store.close();
    const store2 = new SqliteAuthoritativeStore(path);
    const state = foldFreshnessEvents(store2.eventsTo());
    assert.equal(state.evidence.has("ev-1"), true);
    assert.equal(state.evidence.get("ev-1")?.closingMs, 2000);
    store2.close();
  });
});

describe("c2 independent layers", () => {
  it("advancing one scope changes nothing in others", () => {
    const { svc } = makeService();
    svc.advanceMark({ eventId: "m1", markScope: "credential-revalidation", orderingSignal: 100, artifactBytes: Buffer.from("sig-1"), nowMs: 1000, permissibility: () => null });
    svc.advanceMark({ eventId: "m2", markScope: "dispatch-revalidation", orderingSignal: 50, artifactBytes: Buffer.from("sig-2"), nowMs: 1001, permissibility: () => null });
    svc.advanceMark({ eventId: "m3", markScope: "credential-revalidation", orderingSignal: 200, artifactBytes: Buffer.from("sig-3"), nowMs: 1002, permissibility: () => null });
    const marks = svc.reconstruct().marks;
    assert.equal(marks.get("credential-revalidation"), 200);
    assert.equal(marks.get("dispatch-revalidation"), 50);
    const state = svc.reconstruct();
    assert.equal(state.registrations.size, 0);
    assert.equal(state.consumptions.size, 0);
    assert.equal(state.challenges.size, 0);
    assert.equal(state.evidence.size, 0);
  });
});

describe("construction audits", () => {
  it("no tolerance parameter exists", () => {
    // No clock tolerance participates in any authority-path evaluation,
    // pinned by construction audit of the module source.
    const source = readFileSync(join(__dirname, "../../src/experimental/freshness.ts"), "utf8").toLowerCase();
    for (const forbidden of ["tolerance", "skew", "leeway", "grace_period", "clock_slack"]) {
      assert.equal(source.includes(forbidden), false, `forbidden tolerance machinery present: ${forbidden}`);
    }
  });

  it("default minting uses host cryptographic randomness", () => {
    const { svc } = makeService();
    const [, first] = svc.mintChallenge({ eventId: "m1", verifierIdentity: "v", purpose: "p", validForMs: 5000, nowMs: 10000 });
    const [, second] = svc.mintChallenge({ eventId: "m2", verifierIdentity: "v", purpose: "p", validForMs: 5000, nowMs: 10001 });
    assert.notDeepEqual(first, second, "independent mintings must never collide: host randomness is the default");
    const source = readFileSync(join(__dirname, "../../src/experimental/freshness.ts"), "utf8");
    assert.match(source, /randomBytes/);
  });

  it("evaluation time is the committed time", () => {
    const { svc, store } = makeService();
    const [, artifactBytes] = svc.mintChallenge({ eventId: "x1", verifierIdentity: "v", purpose: "p", validForMs: 1000, nowMs: 10000 });
    const accepted = svc.consumeChallenge({
      eventId: "x2", challengeBytes: artifactBytes as Buffer, expectedVerifier: "v",
      expectedPurpose: "p", contextBinding: "proof", nowMs: 10999,
    });
    assert.equal(accepted.committed, true);
    const events = store.eventsTo();
    assert.equal(events[events.length - 1].appliedAtMs, 10999);
  });
});

describe("p2 composition", () => {
  it("cross-purpose replay refused at domain separation", async () => {
    const { PROFILE_ED25519, signPayload, verifyPayload } = await import("../src/experimental/signatures");
    const { privateKeyFromSeedHex, publicKeyHex } = await import("../src/ed25519");
    const key = privateKeyFromSeedHex("0b".repeat(32));
    const vkHex = publicKeyHex(key);
    const artifactBytes = Buffer.from("cross-type-replay-target");
    const foreignProof = signPayload(key, {
      profile: PROFILE_ED25519, purpose: "lifecycle-act", signer: "test-authority", keyVersion: 1, payloadBytes: artifactBytes,
    });
    const freshnessVerifier = (bytes: Buffer, proofs: Record<string, Buffer | null>): true | string => {
      const proof = (proofs ?? {})["authority"];
      if (proof == null) return "no proof";
      const decision = verifyPayload(vkHex, proof, {
        expectedProfile: PROFILE_ED25519, purpose: "freshness-artifact", payloadBytes: bytes, expectedSigner: "test-authority",
      });
      return decision.valid ? true : `signature invalid: ${decision.reason}`;
    };
    const store = new AuthoritativeStore();
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: freshnessVerifier });
    const out = svc.registerArtifact({
      eventId: "e1", artifactIdentity: "a1", artifactBytes, nowMs: 1000, proofs: { authority: foreignProof },
    });
    assert.equal(out.disposition, "refused");
    assert.match(out.refusal ?? "", /unauthenticated/);
    assert.equal(store.headPosition(), 0);
  });

  it("p8 uniqueness independent of p2 authentication", async () => {
    const { PROFILE_ED25519, signPayload, verifyPayload } = await import("../src/experimental/signatures");
    const { privateKeyFromSeedHex, publicKeyHex } = await import("../src/ed25519");
    const key = privateKeyFromSeedHex("0c".repeat(32));
    const vkHex = publicKeyHex(key);
    const verifier = (bytes: Buffer, proofs: Record<string, Buffer | null>): true | string => {
      const proof = (proofs ?? {})["authority"];
      if (proof == null) return "no proof";
      const decision = verifyPayload(vkHex, proof, {
        expectedProfile: PROFILE_ED25519, purpose: "freshness-artifact", payloadBytes: bytes, expectedSigner: "test-authority",
      });
      return decision.valid ? true : `signature invalid: ${decision.reason}`;
    };
    const svc = new FreshnessService(new AuthoritativeStore(), { trustDomain: DOMAIN, artifactVerifier: verifier });
    const artifactBytes = Buffer.from("properly-authenticated");
    const proofs = {
      authority: signPayload(key, {
        profile: PROFILE_ED25519, purpose: "freshness-artifact", signer: "test-authority", keyVersion: 1, payloadBytes: artifactBytes,
      }),
    };
    const first = svc.registerArtifact({ eventId: "e1", artifactIdentity: "a1", artifactBytes, nowMs: 1000, proofs });
    assert.equal(first.committed, true);
    const second = svc.registerArtifact({ eventId: "e2", artifactIdentity: "a1", artifactBytes, nowMs: 1001, proofs });
    assert.equal(second.disposition, "redelivery");
  });
});
