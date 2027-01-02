/**
 * Conformance coverage for P8 freshness and replay protection, mirroring
 * the Python suite. The harness composition mirrors the corrected
 * architecture: trusted time construction-bound through a settable test
 * clock, artifact metadata entering through strict extraction over the
 * exact presented bytes, digest-based ed25519 authentication with
 * detached proofs retained for verified reconstruction.
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import * as os from "os";
import * as path from "path";
import * as fs from "fs";
import { FreshnessService, FreshnessError, AuthenticationHistoryError, ArtifactFacts, evaluateWindow, evaluateIssuance, validateWindow, strictlyExceeds, OwningEffect, CHALLENGE_NONCE_BYTES } from "../src/experimental/freshness";
import { foldFreshnessEvents } from "../src/experimental/freshnessfold";
import { CHALLENGE_ARTIFACT_SCHEMA, FRESHNESS_EVENT_SCHEMA } from "../src/experimental/freshnessschemas";
import { decodeArtifact } from "../src/experimental/artifacts";
import { AuthoritativeStore, MAX_TIME_MS } from "../src/experimental/store";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { mintChallengeForVectors } from "../src/experimental/_conformancefreshness";

// A minimal expect shim over node assert, confined to this harness:
// keeps the mirrored suite structurally identical to the Python original.
function expect(actual: unknown) {
  return {
    toBe(expected: unknown) {
      assert.strictEqual(actual, expected);
    },
    toEqual(expected: unknown) {
      assert.deepStrictEqual(actual, expected);
    },
    toContain(fragment: string) {
      assert.ok(typeof actual === "string" && actual.includes(fragment), `expected ${JSON.stringify(actual)} to contain ${fragment}`);
    },
    toBeUndefined() {
      assert.strictEqual(actual, undefined);
    },
    toBeFalse() {
      assert.strictEqual(actual, false);
    },
    get not() {
      return {
        toContain(fragment: string) {
          assert.ok(typeof actual === "string" && !actual.includes(fragment), `expected ${JSON.stringify(actual)} not to contain ${fragment}`);
        },
        toBe(expected: unknown) {
          assert.notStrictEqual(actual, expected);
        },
      };
    },
    toThrow(errorType?: new (...args: never[]) => Error) {
      if (errorType !== undefined) {
        assert.throws(actual as () => void, errorType as never);
      } else {
        assert.throws(actual as () => void);
      }
    },
  };
}

const DOMAIN = "test-domain";
const AUTHORITY_SEED = Buffer.alloc(32, 7);

// Deterministic ed25519 key material from the fixed seed: the RFC 8032
// seed embedded in PKCS8 DER, matching the Python harness exactly so
// cross-language vectors share one authority key.
function seedKeypair(): { privateKey: KeyObject; publicKeyHex: string } {
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), AUTHORITY_SEED]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKeyHex = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { privateKey, publicKeyHex };
}

class TestClock {
  now: number;
  constructor(start = 1_000_000) {
    this.now = start;
  }
  read = (): number => this.now;
  set(nowMs: number): void {
    this.now = nowMs;
  }
}

function digestOf(artifactBytes: Buffer): Buffer {
  return createHash("sha256").update(artifactBytes).digest();
}

function signingVerifier() {
  const { publicKeyHex } = seedKeypair();
  return (binding: Buffer, proofs: Record<string, Buffer | null>): true | string => {
    const proof = (proofs ?? {})["authority"];
    if (proof == null) return "no authority proof presented";
    const decision = verifyPayload(publicKeyHex, proof, {
      expectedProfile: PROFILE_ED25519,
      purpose: "freshness-artifact",
      payloadBytes: binding,
      expectedSigner: "test-authority",
    });
    return decision.valid ? true : `signature invalid: ${decision.reason}`;
  };
}

function signDigest(binding: Buffer): Record<string, Buffer> {
  const { privateKey } = seedKeypair();
  return {
    authority: signPayload(privateKey, {
      profile: PROFILE_ED25519,
      purpose: "freshness-artifact",
      signer: "test-authority",
      keyVersion: 1,
      payloadBytes: binding,
    }),
  };
}

function proofsFor(artifactBytes: Buffer): Record<string, Buffer> {
  return signDigest(digestOf(artifactBytes));
}

function fx(eventId: string): OwningEffect {
  return {
    eventId,
    eventBytes: Buffer.from("owning-transition-" + eventId),
    kind: "lifecycle-event",
    authorize: () => null,
    proofs: null,
  };
}

function makeArtifact(identity: string, opts: { ctx?: string; opening?: number; closing?: number; scope?: string; signal?: number } = {}): Buffer {
  const parts = [`id:${identity}`];
  if (opts.ctx !== undefined) parts.push(`ctx:${opts.ctx}`);
  if (opts.opening !== undefined) parts.push(`open:${opts.opening}`);
  if (opts.closing !== undefined) parts.push(`close:${opts.closing}`);
  if (opts.scope !== undefined) parts.push(`scope:${opts.scope}`);
  if (opts.signal !== undefined) parts.push(`sig:${opts.signal}`);
  return Buffer.from(parts.join("|"));
}

function extractor(artifactBytes: Buffer): ArtifactFacts {
  const parts: Record<string, string> = {};
  for (const segment of artifactBytes.toString().split("|")) {
    const idx = segment.indexOf(":");
    parts[segment.slice(0, idx)] = segment.slice(idx + 1);
  }
  if (!parts["id"]) throw new FreshnessError("malformed test artifact: missing identity");
  return {
    artifactIdentity: parts["id"],
    contextBinding: parts["ctx"] || null,
    openingMs: parts["open"] ? parseInt(parts["open"], 10) : null,
    closingMs: parts["close"] ? parseInt(parts["close"], 10) : null,
    markScope: parts["scope"] || null,
    orderingSignal: parts["sig"] ? parseInt(parts["sig"], 10) : null,
    retainedContent: artifactBytes,
  };
}

function makeService(opts: { store?: AuthoritativeStore; clock?: TestClock; verifier?: (binding: Buffer, proofs: Record<string, Buffer | null>) => true | string } = {}) {
  const clock = opts.clock ?? new TestClock();
  const store = opts.store ?? new AuthoritativeStore();
  const svc = new FreshnessService(store, {
    trustDomain: DOMAIN,
    artifactVerifier: opts.verifier ?? signingVerifier(),
    trustedClock: clock.read,
  });
  return { svc, store, clock };
}

function refusingVerifier(): true | string {
  return "test refusal";
}

describe("canonical window arithmetic", () => {
  test("valid strictly before closing", () => expect(evaluateWindow(1000, 2000, 1999)).toBe("inside"));
  test("expired at exact closing", () => expect(evaluateWindow(1000, 2000, 2000)).toBe("expired"));
  test("opening instant inclusive", () => expect(evaluateWindow(1000, 2000, 1000)).toBe("inside"));
  test("before opening", () => expect(evaluateWindow(1000, 2000, 999)).toBe("before"));
  test("reversed endpoints malformed", () => expect(() => validateWindow(2000, 1000)).toThrow(FreshnessError));
  test("equal endpoints malformed", () => expect(() => validateWindow(1000, 1000)).toThrow(FreshnessError));
  test("invalid representations rejected", () => {
    for (const bad of [1.5, NaN, "1000" as never, null as never]) {
      expect(() => validateWindow(bad as number, 2000)).toThrow();
    }
  });
  test("range boundary representable", () => {
    expect(evaluateWindow(MAX_TIME_MS - 1, MAX_TIME_MS, MAX_TIME_MS - 1)).toBe("inside");
    expect(evaluateWindow(MAX_TIME_MS - 1, MAX_TIME_MS, MAX_TIME_MS)).toBe("expired");
  });
});

describe("post-dating", () => {
  test("claimed future issuance post-dated", () => expect(evaluateIssuance(1500, 1000)).toBe("post-dated"));
  test("issuance at now consistent", () => expect(evaluateIssuance(1000, 1000)).toBe("consistent"));
  test("strictly exceeds semantics", () => {
    expect(strictlyExceeds(6, 5)).toBe(true);
    expect(strictlyExceeds(5, 5)).toBe(false);
  });
});

describe("trusted time mechanics", () => {
  test("clock is mandatory construction", () => {
    expect(() => new FreshnessService(new AuthoritativeStore(), { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: undefined as never })).toThrow(FreshnessError);
  });
  test("evaluation time is the boundary sample", () => {
    const { svc, store, clock } = makeService();
    clock.set(5_000_000);
    const artifact = makeArtifact("a1");
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    expect(out.committed).toBe(true);
    const events = store.eventsTo();
    expect(events[events.length - 1].appliedAtMs).toBe(5_000_000);
  });
  test("clock regression inside the act fails closed", () => {
    const { svc, clock } = makeService();
    clock.set(2_000_000);
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_000);
    const artifact2 = makeArtifact("a2");
    const out = svc.registerArtifact({ eventId: "e2", artifactBytes: artifact2, extractFacts: extractor, proofs: proofsFor(artifact2) });
    expect(out.committed).toBe(false);
    expect(out.refusal).toContain("rollback");
  });
  test("clock continuity across restart", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-ts-"));
    const dbPath = path.join(tmp, "store.db");
    const clock = new TestClock(3_000_000);
    const store = new SqliteAuthoritativeStore(dbPath);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    store.close();
    const store2 = new SqliteAuthoritativeStore(dbPath);
    const clock2 = new TestClock(1_000_000);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock2.read });
    const artifact2 = makeArtifact("a2");
    const out = svc2.registerArtifact({ eventId: "e2", artifactBytes: artifact2, extractFacts: extractor, proofs: proofsFor(artifact2) });
    expect(out.committed).toBe(false);
    expect(out.refusal).toContain("rollback");
    store2.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe("extraction boundary", () => {
  test("extraction composition is mandatory", () => {
    const { svc } = makeService();
    const artifact = makeArtifact("a1");
    expect(() => svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: null as never, proofs: proofsFor(artifact) })).toThrow(FreshnessError);
  });
  test("facts are functions of content not caller claims", () => {
    const { svc } = makeService();
    const a1 = makeArtifact("a1");
    const a2 = makeArtifact("a2");
    svc.registerArtifact({ eventId: "e1", artifactBytes: a1, extractFacts: extractor, proofs: proofsFor(a1) });
    expect(svc.reconstruct().registrations.has("a1")).toBe(true);
    expect(svc.reconstruct().registrations.has("a2")).toBe(false);
  });
  test("missing window facts rejected for evidence", () => {
    const { svc } = makeService();
    const artifact = makeArtifact("ev");
    expect(() => svc.admitEvidence({ eventId: "e1", evidenceBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) })).toThrow(FreshnessError);
  });
  test("missing mark facts rejected for marks", () => {
    const { svc } = makeService();
    const artifact = makeArtifact("sig-artifact");
    expect(() => svc.advanceMark({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(artifact) , effect: fx("fx-e1") })).toThrow(FreshnessError);
  });
});

describe("two-phase registry", () => {
  test("registration commits without effect", () => {
    const { svc } = makeService();
    const artifact = makeArtifact("a1");
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    expect(out.committed).toBe(true);
    expect(svc.reconstruct().registrations.has("a1")).toBe(true);
    expect(svc.reconstruct().consumptions.has("a1")).toBe(false);
  });
  test("consumption requires registration", () => {
    const { svc } = makeService();
    const artifact = makeArtifact("a1");
    const out = svc.consumeArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) , effect: fx("fx-e1") });
    expect(out.committed).toBe(false);
    expect(out.refusal).toContain("two-phase");
  });
  test("consumption commits once then redelivery", () => {
    const { svc, clock } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_100);
    const first = svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) , effect: fx("fx-e2") });
    expect(first.committed).toBe(true);
    clock.set(1_000_200);
    const second = svc.consumeArtifact({ eventId: "e3", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) , effect: fx("fx-e3") });
    expect(second.disposition).toBe("redelivery");
    expect(second.committed).toBe(false);
  });
  test("transplant cross context refused at consumption", () => {
    const { svc, clock } = makeService();
    const artifact = makeArtifact("a1", { ctx: "x" });
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_100);
    const out = svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "y", proofs: proofsFor(artifact) , effect: fx("fx-e2") });
    expect(out.disposition).toBe("refused");
    expect(out.refusal).toContain("transplant");
  });
  test("unauthenticated presentation influences nothing", () => {
    const { svc, store } = makeService({ verifier: refusingVerifier });
    const artifact = makeArtifact("a1");
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: { authority: Buffer.from("bad") } });
    expect(out.disposition).toBe("refused");
    expect(out.refusal).toContain("unauthenticated");
    expect(store.headPosition()).toBe(0);
  });
  test("proofless presentation refused", () => {
    const { svc, store } = makeService();
    const artifact = makeArtifact("a1");
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: null });
    expect(out.disposition).toBe("refused");
    expect(out.refusal).toContain("evidence");
    expect(store.headPosition()).toBe(0);
  });
  test("no verifier fails closed", () => {
    const store = new AuthoritativeStore();
    const clock = new TestClock();
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, trustedClock: clock.read });
    const artifact = makeArtifact("a1");
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    expect(out.disposition).toBe("refused");
    expect(store.headPosition()).toBe(0);
  });
});

describe("conflict matrix", () => {
  test("authenticated conflict before consumption blocks effects", () => {
    const { svc, clock } = makeService();
    const artifactA = makeArtifact("a1");
    const artifactB = Buffer.concat([artifactA, Buffer.from("|extra:different")]);
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifactA, extractFacts: extractor, proofs: proofsFor(artifactA) });
    clock.set(1_000_100);
    const out = svc.registerArtifact({ eventId: "e2", artifactBytes: artifactB, extractFacts: extractor, proofs: proofsFor(artifactB) });
    expect(out.disposition).toBe("conflict-refused");
    expect(out.committed).toBe(false);
    const state = svc.reconstruct();
    expect(state.conflicts.has("a1")).toBe(true);
    expect(state.conflicts.get("a1")!.consumptionPreceded).toBe(false);
    clock.set(1_000_200);
    const blocked = svc.consumeArtifact({ eventId: "e3", artifactBytes: artifactA, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifactA) , effect: fx("fx-e3") });
    expect(blocked.committed).toBe(false);
    expect(blocked.refusal).toContain("conflict-blocked");
  });
  test("authenticated conflict after consumption preserves original effect", () => {
    const { svc, clock } = makeService();
    const artifactA = makeArtifact("a1");
    const artifactB = Buffer.concat([artifactA, Buffer.from("|extra:different")]);
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifactA, extractFacts: extractor, proofs: proofsFor(artifactA) });
    clock.set(1_000_100);
    svc.consumeArtifact({ eventId: "e2", artifactBytes: artifactA, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifactA) , effect: fx("fx-e2") });
    const position = svc.reconstruct().consumptions.get("a1")!.position;
    clock.set(1_000_200);
    const out = svc.consumeArtifact({ eventId: "e3", artifactBytes: artifactB, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifactB) , effect: fx("fx-e3") });
    expect(out.disposition).toBe("conflict-refused");
    const state = svc.reconstruct();
    expect(state.consumptions.get("a1")!.position).toBe(position);
    expect(state.conflicts.get("a1")!.consumptionPreceded).toBe(true);
  });
  test("unauthenticated conflict presentation poisons nothing", () => {
    const { svc, clock } = makeService();
    const artifactA = makeArtifact("a1");
    const artifactB = Buffer.concat([artifactA, Buffer.from("|extra:different")]);
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifactA, extractFacts: extractor, proofs: proofsFor(artifactA) });
    clock.set(1_000_100);
    const out = svc.registerArtifact({ eventId: "e2", artifactBytes: artifactB, extractFacts: extractor, proofs: { authority: Buffer.from("garbage") } });
    expect(out.disposition).toBe("refused");
    expect(svc.reconstruct().conflicts.has("a1")).toBe(false);
    clock.set(1_000_200);
    const ok = svc.consumeArtifact({ eventId: "e3", artifactBytes: artifactA, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifactA) , effect: fx("fx-e3") });
    expect(ok.committed).toBe(true);
  });
});

function mintAndService(nowMs = 10_000_000, validForMs = 5000) {
  const harness = makeService();
  harness.clock.set(nowMs);
  const { outcome, artifactBytes } = harness.svc.mintChallenge({ eventId: "m1", verifierIdentity: "verifier-1", purpose: "presentation", validForMs });
  expect(outcome.committed).toBe(true);
  return { ...harness, artifactBytes: artifactBytes!, nowMs, validForMs };
}

describe("challenge lifecycle", () => {
  test("mint produces canonical artifact", () => {
    const { artifactBytes, nowMs, validForMs } = mintAndService();
    const artifact = decodeArtifact(artifactBytes, new Map([["challenge-artifact\x001", CHALLENGE_ARTIFACT_SCHEMA]]))[1] as Record<string, never>;
    expect(artifact["opening_ms"]).toBe(nowMs);
    expect(artifact["closing_ms"]).toBe(nowMs + validForMs);
    expect((artifact["nonce"] as Buffer).length).toBe(CHALLENGE_NONCE_BYTES);
  });
  test("single-use conservation", () => {
    const { svc, clock, artifactBytes, nowMs } = mintAndService();
    clock.set(nowMs + 100);
    const first = svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(first.committed).toBe(true);
    clock.set(nowMs + 101);
    const second = svc.consumeChallenge({ eventId: "c2", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(second.disposition).toBe("redelivery");
  });
  test("expired at exact closing verifies nothing", () => {
    const { svc, clock, artifactBytes, nowMs, validForMs } = mintAndService();
    clock.set(nowMs + validForMs);
    const out = svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(out.disposition).toBe("temporal-refusal");
  });
  test("valid at instant before closing", () => {
    const { svc, clock, artifactBytes, nowMs, validForMs } = mintAndService();
    clock.set(nowMs + validForMs - 1);
    const out = svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(out.committed).toBe(true);
  });
  test("never minted verifies nothing", () => {
    const { artifactBytes, nowMs } = mintAndService();
    const other = makeService();
    other.clock.set(nowMs + 100);
    const out = other.svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(out.disposition).toBe("refused");
    expect(out.refusal).toContain("never minted");
  });
  test("wrong verifier verifies nothing", () => {
    const { svc, clock, artifactBytes, nowMs } = mintAndService();
    clock.set(nowMs + 100);
    const out = svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-2", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(out.disposition).toBe("refused");
  });
  test("temporal refusal registers nothing", () => {
    const { svc, store, clock, artifactBytes, nowMs, validForMs } = mintAndService();
    const headBefore = store.headPosition();
    clock.set(nowMs + validForMs + 1);
    const out = svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof" });
    expect(out.disposition).toBe("temporal-refusal");
    expect(store.headPosition()).toBe(headBefore);
  });
  test("redelivery returns outcome after expiry", () => {
    const { svc, clock, artifactBytes, nowMs, validForMs } = mintAndService();
    clock.set(nowMs + 100);
    svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof" });
    for (const moment of [nowMs + validForMs, nowMs + validForMs + 1]) {
      clock.set(moment);
      const again = svc.consumeChallenge({ eventId: `c-again-${moment}`, challengeBytes: artifactBytes, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof" });
      expect(again.disposition).toBe("redelivery");
    }
  });
});

describe("monotonic marks", () => {
  test("advance commits and persists", () => {
    const { svc } = makeService();
    const artifact = makeArtifact("s1", { scope: "revalidation:mandate-1", signal: 100 });
    const out = svc.advanceMark({ eventId: "m1", artifactBytes: artifact, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(artifact) , effect: fx("fx-m1") });
    expect(out.committed).toBe(true);
    expect(svc.reconstruct().marks.get("revalidation:mandate-1")!.signal).toBe(100);
  });
  test("stale signal effectless no mutation", () => {
    const { svc, store, clock } = makeService();
    const a100 = makeArtifact("s100", { scope: "s", signal: 100 });
    const a50 = makeArtifact("s50", { scope: "s", signal: 50 });
    svc.advanceMark({ eventId: "m1", artifactBytes: a100, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(a100) , effect: fx("fx-m1") });
    const headBefore = store.headPosition();
    clock.set(1_000_100);
    const out = svc.advanceMark({ eventId: "m2", artifactBytes: a50, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(a50) , effect: fx("fx-m2") });
    expect(out.disposition).toBe("effectless");
    expect(store.headPosition()).toBe(headBefore);
  });
  test("permissibility refusal despite greater signal", () => {
    const { svc, store } = makeService();
    const artifact = makeArtifact("s999", { scope: "revocation-final", signal: 999 });
    const out = svc.advanceMark({
      eventId: "m1", artifactBytes: artifact, extractFacts: extractor,
      permissibility: () => "the transition is irreversible in this state",
      proofs: proofsFor(artifact), effect: fx("fx-m1") });
    expect(out.committed).toBe(false);
    expect(out.refusal).toContain("ordering never overrides");
    expect(store.headPosition()).toBe(0);
  });
});

describe("atomic composition", () => {
  function makeEffect(eventId = "fx1", refuse: string | null = null) {
    const calls: number[] = [];
    const effect: OwningEffect = {
      eventId,
      eventBytes: Buffer.from("owning-transition"),
      kind: "lifecycle-event",
      authorize: (_snapshot, nowMs) => {
        calls.push(nowMs);
        return refuse;
      },
      proofs: null,
    };
    return { effect, calls };
  }

  test("consumption and effect commit atomically", () => {
    const { svc, store, clock } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    const { effect, calls } = makeEffect();
    clock.set(1_000_100);
    const out = svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact), effect });
    expect(out.committed).toBe(true);
    const events = store.eventsTo();
    const kinds = events.slice(-2).map((e) => e.kind);
    expect(kinds).toEqual(["freshness-event", "lifecycle-event"]);
    expect(events[events.length - 1].appliedAtMs).toBe(events[events.length - 2].appliedAtMs);
    expect(calls).toEqual([1_000_100]);
  });
  test("effect refusal aborts the freshness half", () => {
    const { svc, store, clock } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    const { effect } = makeEffect("fx1", "the owning layer refuses dispatch");
    clock.set(1_000_100);
    const out = svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact), effect });
    expect(out.committed).toBe(false);
    expect(svc.reconstruct().consumptions.has("a1")).toBe(false);
    expect(store.eventsTo().some((e) => e.kind === "lifecycle-event")).toBe(false);
  });
  test("freshness refusal aborts the effect half", () => {
    const { svc, store } = makeService();
    const artifact = makeArtifact("a1");
    const { effect, calls } = makeEffect();
    const out = svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact), effect });
    expect(out.committed).toBe(false);
    expect(calls.length).toBe(0);
    expect(store.eventsTo().length).toBe(0);
  });
  test("mark and owning transition conserve", () => {
    const { svc, store } = makeService();
    const artifact = makeArtifact("sig", { scope: "s", signal: 100 });
    const { effect } = makeEffect();
    const out = svc.advanceMark({ eventId: "m1", artifactBytes: artifact, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(artifact), effect });
    expect(out.committed).toBe(true);
    expect(store.eventsTo().map((e) => e.kind)).toEqual(["freshness-event", "lifecycle-event"]);
  });
});

describe("verified reconstruction", () => {
  function populated() {
    const harness = makeService();
    const artifact = makeArtifact("a1");
    harness.svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    harness.clock.set(1_000_100);
    harness.svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) , effect: fx("fx-e2") });
    return { ...harness, artifact };
  }

  test("verified reconstruction succeeds on honest history", () => {
    const { svc } = populated();
    expect(svc.reconstructVerified().consumptions.has("a1")).toBe(true);
  });
  test("tampered proof evidence fails closed", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-ts-"));
    const dbPath = path.join(tmp, "store.db");
    const clock = new TestClock();
    const store = new SqliteAuthoritativeStore(dbPath);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    store.close();
    const { DatabaseSync } = require("node:sqlite");
    const conn = new DatabaseSync(dbPath);
    conn.prepare("UPDATE mmf_store_proofs SET proof=? WHERE position=1 AND role='authority'").run(new Uint8Array(Buffer.from("tampered")));
    conn.close();
    const store2 = new SqliteAuthoritativeStore(dbPath);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    expect(() => svc2.reconstructVerified()).toThrow(AuthenticationHistoryError);
    store2.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  test("missing proof evidence fails closed", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-ts-"));
    const dbPath = path.join(tmp, "store.db");
    const clock = new TestClock();
    const store = new SqliteAuthoritativeStore(dbPath);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    store.close();
    const { DatabaseSync } = require("node:sqlite");
    const conn = new DatabaseSync(dbPath);
    conn.prepare("DELETE FROM mmf_store_proofs WHERE position=1").run();
    conn.close();
    const store2 = new SqliteAuthoritativeStore(dbPath);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    expect(() => svc2.reconstructVerified()).toThrow(AuthenticationHistoryError);
    store2.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe("evidence admission", () => {
  test("authentic inside window admitted and eligible", () => {
    const { svc, clock } = makeService();
    const artifact = makeArtifact("ev-1", { opening: clock.now - 100, closing: clock.now + 1000 });
    const out = svc.admitEvidence({ eventId: "e1", evidenceBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    expect(out.authentic).toBe(true);
    expect(out.admitted).toBe(true);
    expect(out.eligible).toBe(true);
    expect(out.outcome.committed).toBe(true);
  });
  test("authentic expired admitted but never eligible", () => {
    const { svc, clock } = makeService();
    clock.set(5_000_000);
    const artifact = makeArtifact("ev-1", { opening: 1000, closing: 2000 });
    const out = svc.admitEvidence({ eventId: "e1", evidenceBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    expect(out.authentic).toBe(true);
    expect(out.admitted).toBe(true);
    expect(out.eligible).toBe(false);
    expect(out.outcome.committed).toBe(true);
  });
  test("inauthentic rejected entirely", () => {
    const { svc, store } = makeService({ verifier: refusingVerifier });
    const artifact = makeArtifact("ev-1", { opening: 1000, closing: 999999999 });
    const out = svc.admitEvidence({ eventId: "e1", evidenceBytes: artifact, extractFacts: extractor, proofs: { authority: Buffer.from("bad") } });
    expect(out.authentic).toBe(false);
    expect(out.admitted).toBe(false);
    expect(store.headPosition()).toBe(0);
  });
  test("admission grants nothing", () => {
    const { svc, clock } = makeService();
    const artifact = makeArtifact("ev-1", { opening: clock.now - 100, closing: clock.now + 1000 });
    svc.admitEvidence({ eventId: "e1", evidenceBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    const state = svc.reconstruct();
    expect(state.consumptions.size).toBe(0);
    expect(state.marks.size).toBe(0);
    expect(state.challenges.size).toBe(0);
  });
  test("redelivery present-tense eligibility", () => {
    const { svc, store, clock } = makeService();
    const artifact = makeArtifact("ev-1", { opening: clock.now - 100, closing: clock.now + 1000 });
    svc.admitEvidence({ eventId: "e1", evidenceBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    const headBefore = store.headPosition();
    clock.set(clock.now + 5000);
    const again = svc.admitEvidence({ eventId: "e2", evidenceBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    expect(again.outcome.disposition).toBe("redelivery");
    expect(again.admitted).toBe(true);
    expect(again.eligible).toBe(false);
    expect(store.headPosition()).toBe(headBefore);
  });
  test("conflicting evidence content follows the matrix", () => {
    const { svc, clock } = makeService();
    const artifactA = makeArtifact("ev-1", { opening: 1000, closing: 999999999 });
    const artifactB = Buffer.concat([artifactA, Buffer.from("|extra:different")]);
    svc.admitEvidence({ eventId: "e1", evidenceBytes: artifactA, extractFacts: extractor, proofs: proofsFor(artifactA) });
    clock.set(1_000_100);
    const conflict = svc.admitEvidence({ eventId: "e2", evidenceBytes: artifactB, extractFacts: extractor, proofs: proofsFor(artifactB) });
    expect(conflict.outcome.disposition).toBe("conflict-refused");
    expect(conflict.admitted).toBe(false);
    expect(svc.reconstruct().conflicts.has("ev-1")).toBe(true);
  });
});

describe("C2 independent layers", () => {
  test("advancing one scope changes nothing in others", () => {
    const { svc, clock } = makeService();
    const a1 = makeArtifact("s1", { scope: "credential-revalidation", signal: 100 });
    const a2 = makeArtifact("s2", { scope: "dispatch-revalidation", signal: 50 });
    const a3 = makeArtifact("s3", { scope: "credential-revalidation", signal: 200 });
    svc.advanceMark({ eventId: "m1", artifactBytes: a1, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(a1) , effect: fx("fx-m1") });
    clock.set(1_000_100);
    svc.advanceMark({ eventId: "m2", artifactBytes: a2, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(a2) , effect: fx("fx-m2") });
    clock.set(1_000_200);
    svc.advanceMark({ eventId: "m3", artifactBytes: a3, extractFacts: extractor, permissibility: () => null, proofs: proofsFor(a3) , effect: fx("fx-m3") });
    const state = svc.reconstruct();
    expect(state.marks.get("credential-revalidation")!.signal).toBe(200);
    expect(state.marks.get("dispatch-revalidation")!.signal).toBe(50);
    expect(state.registrations.size).toBe(0);
    expect(state.challenges.size).toBe(0);
  });
});

describe("construction audits", () => {
  test("public minting has no randomness parameter", () => {
    const source = fs.readFileSync(path.join(__dirname, "..", "..", "src", "experimental", "freshness.ts"), "utf8");
    // The public parameter type carries no injection surface; the body
    // wires the host cryptographic source into the shared internal path.
    const paramsType = source.slice(source.indexOf("mintChallenge(params"), source.indexOf("}):"));
    expect(paramsType).not.toContain("randomness");
    const mintBody = source.slice(source.indexOf("mintChallenge(params"), source.indexOf("mintChallengeImpl(params"));
    expect(mintBody).toContain("randomBytes");
  });
  test("deterministic minting confined to private module", () => {
    expect((FreshnessService.prototype as never)["mintChallengeForVectors"]).toBeUndefined();
    expect(typeof mintChallengeForVectors).toBe("function");
  });
  test("default minting produces distinct nonces", () => {
    const { svc, clock } = makeService();
    const first = svc.mintChallenge({ eventId: "m1", verifierIdentity: "v", purpose: "p", validForMs: 5000 });
    clock.set(1_000_100);
    const second = svc.mintChallenge({ eventId: "m2", verifierIdentity: "v", purpose: "p", validForMs: 5000 });
    expect(first.artifactBytes!.equals(second.artifactBytes!)).toBe(false);
  });
  test("no tolerance machinery exists", () => {
    const source = fs.readFileSync(path.join(__dirname, "..", "..", "src", "experimental", "freshness.ts"), "utf8").toLowerCase();
    for (const forbidden of ["tolerance", "skew", "leeway", "grace_period", "clock_slack"]) {
      expect(source).not.toContain(forbidden);
    }
  });
});

describe("P2 composition", () => {
  test("cross-purpose replay refused at domain separation", () => {
    const { privateKey } = seedKeypair();
    const artifact = makeArtifact("a1");
    const binding = digestOf(artifact);
    const foreignProof = signPayload(privateKey, { profile: PROFILE_ED25519, purpose: "lifecycle-act", signer: "test-authority", keyVersion: 1, payloadBytes: binding });
    const { svc, store } = makeService();
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: { authority: foreignProof } });
    expect(out.disposition).toBe("refused");
    expect(out.refusal).toContain("unauthenticated");
    expect(store.headPosition()).toBe(0);
  });
});

describe("confidentiality retention", () => {
  test("non-confidential retention enables independent recovery", () => {
    const { svc, store } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    const events = store.eventsTo();
    const ev = decodeArtifact(events[events.length - 1].eventBytes, new Map([["freshness-event\x001", FRESHNESS_EVENT_SCHEMA]]))[1] as Record<string, unknown>;
    expect((ev["artifact_bytes"] as Buffer).equals(artifact)).toBe(true);
  });
  test("confidential extraction retains nothing and still verifies", () => {
    const confidentialExtractor = (artifactBytes: Buffer): ArtifactFacts => {
      const facts = extractor(artifactBytes);
      return { ...facts, retainedContent: null };
    };
    const { svc, store } = makeService();
    const artifact = makeArtifact("confidential-1");
    const out = svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: confidentialExtractor, proofs: proofsFor(artifact) });
    expect(out.committed).toBe(true);
    const events = store.eventsTo();
    const ev = decodeArtifact(events[events.length - 1].eventBytes, new Map([["freshness-event\x001", FRESHNESS_EVENT_SCHEMA]]))[1] as Record<string, unknown>;
    expect(ev["artifact_bytes"] === null || ev["artifact_bytes"] === undefined).toBe(true);
    svc.reconstructVerified();
  });
  test("partial retention rejected", () => {
    const partialExtractor = (artifactBytes: Buffer): ArtifactFacts => {
      const facts = extractor(artifactBytes);
      return { ...facts, retainedContent: artifactBytes.subarray(0, artifactBytes.length - 1) };
    };
    const { svc } = makeService();
    const artifact = makeArtifact("a1");
    expect(() => svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: partialExtractor, proofs: proofsFor(artifact) })).toThrow(FreshnessError);
  });
});

describe("group identity binding", () => {
  test("consumption event carries the effect digest", () => {
    const { svc, store, clock } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_100);
    svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact), effect: fx("fx-e2") });
    const events = store.eventsTo();
    const consumptionEvent = events[events.length - 2];
    const effectEvent = events[events.length - 1];
    const ev = decodeArtifact(consumptionEvent.eventBytes, new Map([["freshness-event\x001", FRESHNESS_EVENT_SCHEMA]]))[1] as Record<string, unknown>;
    const expected = createHash("sha256").update(effectEvent.eventBytes).digest();
    expect((ev["paired_effect_binding"] as Buffer).equals(expected)).toBe(true);
  });
  test("wrong effect digest fails reconstruction even with positions aligned", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-ts-"));
    const dbPath = path.join(tmp, "store.db");
    const clock = new TestClock();
    const store = new SqliteAuthoritativeStore(dbPath);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_100);
    svc.consumeArtifact({ eventId: "e2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact), effect: fx("fx-e2") });
    store.close();
    const { DatabaseSync } = require("node:sqlite");
    const conn = new DatabaseSync(dbPath);
    conn.prepare("UPDATE mmf_store_events SET event_bytes=? WHERE position=3").run(new Uint8Array(Buffer.from("substituted-effect")));
    conn.close();
    const store2 = new SqliteAuthoritativeStore(dbPath);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    let raised: Error | null = null;
    try {
      svc2.reconstruct();
    } catch (exc) {
      raised = exc as Error;
    }
    expect(raised !== null && raised.message.includes("unpaired")).toBe(true);
    store2.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe("maintenance invariants", () => {
  test("maintenance distinct in history and outcome", () => {
    const { svc, store, clock } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_100);
    const out = svc.maintainConsumption({ eventId: "m1", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) });
    expect(out.committed).toBe(true);
    expect(out.disposition).toBe("maintenance-committed");
    expect(svc.reconstruct().consumptions.get("a1")!.authorityBearing).toBe(false);
    expect(store.eventsTo().some((e) => e.kind === "lifecycle-event")).toBe(false);
  });
  test("maintenance never revives conflicted identity", () => {
    const { svc, clock } = makeService();
    const artifactA = makeArtifact("a1");
    const artifactB = Buffer.concat([artifactA, Buffer.from("|extra:different")]);
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifactA, extractFacts: extractor, proofs: proofsFor(artifactA) });
    clock.set(1_000_100);
    svc.registerArtifact({ eventId: "e2", artifactBytes: artifactB, extractFacts: extractor, proofs: proofsFor(artifactB) });
    clock.set(1_000_200);
    const out = svc.maintainConsumption({ eventId: "m1", artifactBytes: artifactA, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifactA) });
    expect(out.committed).toBe(false);
    expect(out.refusal).toContain("conflict-blocked");
  });
  test("maintenance never double-consumes and authority cannot follow it", () => {
    const { svc, clock } = makeService();
    const artifact = makeArtifact("a1");
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
    clock.set(1_000_100);
    svc.maintainConsumption({ eventId: "m1", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) });
    clock.set(1_000_200);
    const again = svc.maintainConsumption({ eventId: "m2", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact) });
    expect(again.committed).toBe(false);
    clock.set(1_000_300);
    const authoritative = svc.consumeArtifact({ eventId: "m3", artifactBytes: artifact, extractFacts: extractor, contextBinding: "x", proofs: proofsFor(artifact), effect: fx("fx-m3") });
    expect(["redelivery", "refused"].includes(authoritative.disposition)).toBe(true);
  });
  test("maintenance marks never rewind", () => {
    const { svc, clock } = makeService();
    const a100 = makeArtifact("s100", { scope: "s", signal: 100 });
    const a50 = makeArtifact("s50", { scope: "s", signal: 50 });
    svc.maintainMark({ eventId: "m1", artifactBytes: a100, extractFacts: extractor, proofs: proofsFor(a100) });
    clock.set(1_000_100);
    const out = svc.maintainMark({ eventId: "m2", artifactBytes: a50, extractFacts: extractor, proofs: proofsFor(a50) });
    expect(out.disposition).toBe("effectless");
    expect(svc.reconstruct().marks.get("s")!.signal).toBe(100);
    expect(svc.reconstruct().marks.get("s")!.authorityBearing).toBe(false);
  });
});

describe("retention guarantees", () => {
  test("no pruning interface exists", () => {
    const { svc, store } = makeService();
    for (const obj of [svc, store] as object[]) {
      for (const name of Object.getOwnPropertyNames(Object.getPrototypeOf(obj))) {
        const lower = name.toLowerCase();
        expect(lower.includes("prune") || lower.includes("delete") || lower.includes("remove")).toBe(false);
      }
    }
  });
});

describe("restart durability", () => {
  test("consumption state survives restart", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-ts-"));
    const dbPath = path.join(tmp, "store.db");
    const clock = new TestClock(10_000_000);
    const store = new SqliteAuthoritativeStore(dbPath);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    const { artifactBytes } = svc.mintChallenge({ eventId: "m1", verifierIdentity: "verifier-1", purpose: "presentation", validForMs: 5000 });
    clock.set(10_000_100);
    svc.consumeChallenge({ eventId: "c1", challengeBytes: artifactBytes!, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    store.close();
    const store2 = new SqliteAuthoritativeStore(dbPath);
    const svc2 = new FreshnessService(store2, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    clock.set(10_000_200);
    const again = svc2.consumeChallenge({ eventId: "c2", challengeBytes: artifactBytes!, expectedVerifier: "verifier-1", expectedPurpose: "presentation", contextBinding: "proof-1" });
    expect(again.disposition).toBe("redelivery");
    store2.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  test("conflict disposition survives restart", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-ts-"));
    const dbPath = path.join(tmp, "store.db");
    const clock = new TestClock();
    const store = new SqliteAuthoritativeStore(dbPath);
    const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: signingVerifier(), trustedClock: clock.read });
    const artifactA = makeArtifact("a1");
    const artifactB = Buffer.concat([artifactA, Buffer.from("|extra:different")]);
    svc.registerArtifact({ eventId: "e1", artifactBytes: artifactA, extractFacts: extractor, proofs: proofsFor(artifactA) });
    clock.set(1_000_100);
    svc.registerArtifact({ eventId: "e2", artifactBytes: artifactB, extractFacts: extractor, proofs: proofsFor(artifactB) });
    store.close();
    const store2 = new SqliteAuthoritativeStore(dbPath);
    const state = foldFreshnessEvents(store2.eventsTo());
    expect(state.conflicts.has("a1")).toBe(true);
    store2.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
