/** P7 property-tested conservation under adversarial interleavings
 * (EXPERIMENTAL), mirroring the Python campaign. Every test runs
 * randomized campaigns with deterministic seeds, and the invariants are
 * stated universally over outcomes whatever order the machine saw. The
 * four dimensions are tested independently because they fail
 * independently. The PRNG differs from Python's by design: the invariants
 * are universal over interleavings, not over one specific sequence, so
 * each language sweeping its own distinct campaign space is strictly
 * stronger than both sweeping the same one. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";

import { encodeArtifact } from "../src/experimental/artifacts";
import { FactorCustody, LifecycleService } from "../src/experimental/lifecycle";
import { foldLifecycleEvents } from "../src/experimental/lifecyclefold";
import { APPROVAL_ARTIFACT_SCHEMA } from "../src/experimental/lifecycleschemas";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { AuthoritativeStore } from "../src/experimental/store";
import { publicKeyHex } from "../src/ed25519";

const NOW = 1_700_000_000_000;
const DOMAIN = "lifecycle-test";

function content(seed: string): Buffer {
  return Buffer.from(`canonical-instruction:${seed}`, "utf8");
}

function sha256(data: Buffer | string): Buffer {
  return createHash("sha256").update(data).digest();
}

/** mulberry32: a small deterministic seeded PRNG. Campaign reproducibility
 * is the requirement; cryptographic quality is irrelevant here because
 * the adversary in these campaigns is chance, not computation. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

class Rng {
  private readonly next: () => number;
  constructor(seed: number) {
    this.next = mulberry32(seed);
  }
  randint(lo: number, hi: number): number {
    return lo + Math.floor(this.next() * (hi - lo + 1));
  }
  choice<T>(items: readonly T[]): T {
    return items[this.randint(0, items.length - 1)];
  }
}

class Harness {
  readonly store = new AuthoritativeStore();
  readonly custody = new FactorCustody();
  readonly customerKey: KeyObject;
  readonly customerVkHex: string;
  reconKey!: KeyObject;
  reconciliationVerifier!: (input: { transaction: string; outcome: string; evidence: Buffer; state: unknown }) => true | string;
  clock = NOW;
  counter = 0;
  readonly service: LifecycleService;

  constructor() {
    const pair = generateKeyPairSync("ed25519");
    this.customerKey = pair.privateKey;
    this.customerVkHex = publicKeyHex(pair.privateKey);
    const vk = this.customerVkHex;
    const verifier = (actBytes: Buffer, proofs: Record<string, Buffer | null>): true | string => {
      const proof = (proofs ?? {})["authority"];
      if (proof == null) {
        return "no authority proof presented";
      }
      const decision = verifyPayload(vk, proof, {
        expectedProfile: PROFILE_ED25519,
        purpose: "lifecycle-act",
        payloadBytes: actBytes,
        expectedSigner: "customer-authority",
      });
      return decision.valid ? true : `signature invalid: ${decision.reason}`;
    };
    const reconPair = generateKeyPairSync("ed25519");
    this.reconKey = reconPair.privateKey;
    const reconVk = publicKeyHex(reconPair.privateKey);
    this.reconciliationVerifier = ({ transaction, outcome, evidence }) => {
      const payload = Buffer.from(`${transaction}:${outcome}`);
      const decision = verifyPayload(reconVk, evidence, {
        expectedProfile: PROFILE_ED25519,
        purpose: "reconciliation-outcome",
        payloadBytes: payload,
        expectedSigner: "reconciliation-authority",
      });
      return decision.valid ? true : `evidence invalid: ${decision.reason}`;
    };
    this.service = new LifecycleService(this.store, this.custody, {
      trustDomain: DOMAIN,
      authorityVerifier: verifier,
      presentTense: {
        mandateValidity: () => true,
        revocationEffectiveness: () => true,
        anchoringAssurance: () => true,
      },
      reconciliationVerifier: this.reconciliationVerifier,
    });
  }

  reconciliation(transaction: string, outcome: string): Buffer {
    return signPayload(this.reconKey, {
      profile: PROFILE_ED25519,
      purpose: "reconciliation-outcome",
      signer: "reconciliation-authority",
      keyVersion: 1,
      payloadBytes: Buffer.from(`${transaction}:${outcome}`),
    });
  }

  eid(prefix: string): string {
    this.counter += 1;
    return `${prefix}-${this.counter}`;
  }

  signAsCustomer = (actBytes: Buffer): Record<string, Buffer | null> => ({
    authority: signPayload(this.customerKey, {
      profile: PROFILE_ED25519,
      purpose: "lifecycle-act",
      signer: "customer-authority",
      keyVersion: 1,
      payloadBytes: actBytes,
    }),
  });

  correct(seed: string) {
    return this.service.correct({
      eventId: this.eid("ver"),
      lineage: "lineage-1",
      contentBytes: content(seed),
      proofs: null,
      nowMs: this.clock,
      sign: this.signAsCustomer,
    });
  }

  approval(version: Buffer, approvalId = "approval-1"): Buffer {
    return encodeArtifact(APPROVAL_ARTIFACT_SCHEMA, {
      approval_identity: approvalId,
      trust_domain: DOMAIN,
      version_binding: version,
      approving_authority: "customer-authority",
      valid_until_ms: NOW + 10 ** 9,
      occurrence_binding: null,
    } as never);
  }
}

function setupAuthorized(h: Harness): void {
  const commitment = sha256(content("original"));
  const reg = h.service.registerOrigination({
    eventId: h.eid("reg"),
    principalIdentity: "principal-1",
    originationAuthority: "authority-1",
    instructionIdentifier: "instruction-1",
    originalContentCommitment: commitment,
    recurrenceAuthorization: false,
    entitlementIdentity: "lineage-1",
    authenticated: true,
    proofs: null,
    nowMs: h.clock,
    sign: h.signAsCustomer,
  });
  assert.ok(reg.accepted, reg.refusal ?? "");
  assert.ok(
    h.service.registerLineage({
      eventId: h.eid("lin"),
      lineage: "lineage-1",
      principalIdentity: "principal-1",
      originationAuthority: "authority-1",
      instructionIdentifier: "instruction-1",
      recurring: false,
      proofs: null,
      nowMs: h.clock,
    }).accepted,
  );
  assert.ok(h.correct("v1").accepted);
  const state = foldLifecycleEvents(h.store.eventsTo());
  const version = state.lineages.get("lineage-1")!.headVersion!;
  const intake = h.service.intakeApproval({
    eventId: h.eid("appr"),
    approvalBytes: h.approval(version),
    proofs: null,
    nowMs: h.clock,
    sign: h.signAsCustomer,
  });
  assert.ok(intake.accepted, intake.refusal ?? "");
  const authz = h.service.authorize({
    eventId: h.eid("authz"),
    transaction: "tx-1",
    lineage: "lineage-1",
    version,
    approvalIdentity: "approval-1",
    authorizationIdentity: "authz-tx-1",
    nowMs: h.clock,
  });
  assert.ok(authz.accepted, authz.refusal ?? "");
}

function driveCampaign(seed: number, steps = 120): Harness {
  const h = new Harness();
  setupAuthorized(h);
  const rng = new Rng(seed);
  for (let i = 0; i < steps; i++) {
    h.clock += rng.randint(0, 500);
    const choice = rng.randint(0, 9);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const tx = `tx-r${rng.randint(1, 4)}`;
    try {
      if (choice === 0) {
        h.correct(`rc-${rng.randint(0, 999)}`);
      } else if (choice === 1) {
        h.service.authorize({
          eventId: h.eid("authz"),
          transaction: tx,
          lineage: "lineage-1",
          version,
          approvalIdentity: null,
          authorizationIdentity: `authz-${tx}`,
          nowMs: h.clock,
        });
      } else if (choice === 2) {
        h.service.claim({ eventId: h.eid("claim"), transaction: tx, claimant: `d${rng.randint(1, 3)}`, nowMs: h.clock });
      } else if (choice === 3) {
        h.service.applyExecution({ eventId: h.eid("exec"), transaction: tx, reconciliationEvidence: h.reconciliation(tx, "execution"), nowMs: h.clock });
      } else if (choice === 4) {
        h.service.applyNonExecution({ eventId: h.eid("ne"), transaction: tx, reconciliationEvidence: h.reconciliation(tx, "non-execution"), nowMs: h.clock });
      } else if (choice === 5) {
        h.service.recordObservation({
          eventId: h.eid("obs"),
          transaction: tx,
          outcome: rng.choice(["execution", "non-execution", "partial-execution", "discrepancy"] as const),
          evidenceCommitment: null,
          nowMs: h.clock,
        });
      } else if (choice === 6) {
        h.service.void({
          eventId: h.eid("void"),
          transaction: tx,
          cause: rng.choice(["supersession", "policy"] as const),
          nowMs: h.clock,
        });
      } else if (choice === 7) {
        h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "random halt", nowMs: h.clock });
      } else if (choice === 8) {
        h.service.applyReversal({ eventId: h.eid("rev"), transaction: tx, reconciliationEvidence: h.reconciliation(tx, "reversal"), nowMs: h.clock });
      } else {
        h.service.expire({ eventId: h.eid("exp"), lineage: "lineage-1", nowMs: h.clock });
      }
    } catch {
      // Contract violations from random nonsense input are programming
      // errors the random driver commits deliberately; acceptance refusals
      // are outcomes, exceptions are noise here.
    }
  }
  return h;
}

describe("TestConservationProperties", () => {
  test("approval dimension conserved under adversarial interleavings", () => {
    for (let seed = 0; seed < 5; seed++) {
      const h = driveCampaign(seed);
      const state = foldLifecycleEvents(h.store.eventsTo());
      for (const approval of state.approvals.values()) {
        if (approval.consumed) {
          assert.ok(approval.consumingAuthorization !== null);
          const consumers = [...state.attempts.values()].filter(
            (a) => a.consumedApproval !== null && a.authorizationIdentity === approval.consumingAuthorization,
          );
          assert.ok(consumers.length > 0, `seed ${seed}: consumed approval without consuming authorization`);
        }
      }
    }
  });

  test("entitlement dimension conserved under adversarial interleavings", () => {
    for (let seed = 0; seed < 5; seed++) {
      const h = driveCampaign(seed);
      const state = foldLifecycleEvents(h.store.eventsTo());
      const lin = state.lineages.get("lineage-1")!;
      if (lin.entitlement === "reserved" || lin.entitlement === "blocked") {
        assert.ok(lin.entitlementHolder !== null);
        const holder = state.attempts.get(lin.entitlementHolder!);
        assert.ok(holder !== undefined, `seed ${seed}: entitlement held by unknown attempt`);
      }
      if (lin.state === "executed") {
        assert.ok(
          lin.entitlement === "consumed" || lin.entitlement === "terminated",
          `seed ${seed}: executed lineage with ${lin.entitlement} entitlement`,
        );
      }
    }
  });

  test("dispatch dimension conserved under adversarial interleavings", () => {
    for (let seed = 0; seed < 5; seed++) {
      const h = driveCampaign(seed);
      const state = foldLifecycleEvents(h.store.eventsTo());
      for (const att of state.attempts.values()) {
        if (att.state === "claimed") {
          assert.ok(att.claimant !== null);
        }
        if (att.claimant !== null) {
          assert.ok(
            att.state === "claimed" || att.state === "resolved",
            `seed ${seed}: claimant on state ${att.state}`,
          );
        }
      }
    }
  });

  test("settlement dimension only accumulates", () => {
    for (let seed = 0; seed < 5; seed++) {
      const h = driveCampaign(seed, 80);
      const state = foldLifecycleEvents(h.store.eventsTo());
      const positions = state.observations.map((o) => o.position);
      const sorted = [...positions].sort((a, b) => a - b);
      assert.deepEqual(positions, sorted, `seed ${seed}: observation positions not monotonic`);
    }
  });

  test("version chain never breaks under interleavings", () => {
    for (let seed = 0; seed < 5; seed++) {
      const h = driveCampaign(seed);
      const state = foldLifecycleEvents(h.store.eventsTo());
      const lineageVersions = [...state.versions.values()]
        .filter((v) => v.lineage === "lineage-1")
        .sort((a, b) => a.versionNumber - b.versionNumber);
      const numbers = lineageVersions.map((v) => v.versionNumber);
      assert.deepEqual(
        numbers,
        numbers.map((_, i) => i + 1),
        `seed ${seed}: chain discontinuity ${numbers}`,
      );
      const unretired = lineageVersions.filter((v) => !v.retired);
      assert.equal(unretired.length, 1);
      assert.equal(unretired[0].versionNumber, Math.max(...numbers));
    }
  });
});

describe("TestConfidentialityConformance", () => {
  test("no event content is candidate testable", () => {
    // The P3 discipline end to end: events carry blinded commitment
    // digests, and an adversary holding every committed event byte cannot
    // test candidate instruction content against them.
    const h = new Harness();
    setupAuthorized(h);
    h.correct("secret-payee-acme");
    const events = h.store.eventsTo();
    const candidates = [content("secret-payee-acme"), content("secret-payee-other")];
    for (const event of events) {
      const blob = event.eventBytes;
      for (const candidate of candidates) {
        const bare = sha256(candidate);
        assert.ok(
          !blob.includes(bare),
          "bare content hash present in event bytes: candidate testing possible",
        );
        assert.ok(
          !blob.includes(candidate),
          "instruction content present in cleartext in the sequence",
        );
      }
    }
  });

  test("custody verification is the only verification path", () => {
    const h = new Harness();
    setupAuthorized(h);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    assert.ok(h.service.verifyVersionContent(version, content("v1")));
    assert.ok(!h.service.verifyVersionContent(version, content("v1-plus-epsilon")));
    const fresh = new FactorCustody();
    assert.ok(!fresh.verifyContent(version, content("v1")));
  });
});
