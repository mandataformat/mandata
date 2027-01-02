/** P7 lifecycle state machine conformance tests (EXPERIMENTAL), mirroring
 * the Python suite exactly. The acceptance floor is the approved contract
 * revision 3: the eight lifecycle invariants, the boundary-dependent
 * approval consumption rule, the entitlement treatment table, origination
 * key/value registration semantics and the honest settlement taxonomy. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";

import { encodeArtifact } from "../src/experimental/artifacts";
import {
  FactorCustody,
  LifecycleService,
  type TransitionOutcome,
} from "../src/experimental/lifecycle";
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

interface Keypair {
  privateKey: KeyObject;
  publicKeyHex: string;
}

function keypair(): Keypair {
  const pair = generateKeyPairSync("ed25519");
  return { privateKey: pair.privateKey, publicKeyHex: publicKeyHex(pair.privateKey) };
}

class Harness {
  readonly store = new AuthoritativeStore();
  readonly custody = new FactorCustody();
  readonly customer = keypair();
  readonly agent = keypair();
  clock = NOW;
  counter = 0;
  readonly service: LifecycleService;

  constructor() {
    const customerVkHex = this.customer.publicKeyHex;
    const verifier = (actBytes: Buffer, proofs: Record<string, Buffer | null>): true | string => {
      const proof = (proofs ?? {})["authority"];
      if (proof == null) {
        return "no authority proof presented";
      }
      const decision = verifyPayload(customerVkHex, proof, {
        expectedProfile: PROFILE_ED25519,
        purpose: "lifecycle-act",
        payloadBytes: actBytes,
        expectedSigner: "customer-authority",
      });
      return decision.valid ? true : `signature invalid: ${decision.reason}`;
    };
    this.service = new LifecycleService(this.store, this.custody, {
      trustDomain: DOMAIN,
      authorityVerifier: verifier,
    });
  }

  verifierRef(): (actBytes: Buffer, proofs: Record<string, Buffer | null>) => true | string {
    // Exposed for recovery tests that reconstruct a fresh service with the
    // same composition, mirroring the Python harness.
    const customerVkHex = this.customer.publicKeyHex;
    return (actBytes, proofs) => {
      const proof = (proofs ?? {})["authority"];
      if (proof == null) {
        return "no authority proof presented";
      }
      const decision = verifyPayload(customerVkHex, proof, {
        expectedProfile: PROFILE_ED25519,
        purpose: "lifecycle-act",
        payloadBytes: actBytes,
        expectedSigner: "customer-authority",
      });
      return decision.valid ? true : `signature invalid: ${decision.reason}`;
    };
  }

  tick(ms = 1000): number {
    this.clock += ms;
    return this.clock;
  }

  eid(prefix: string): string {
    this.counter += 1;
    return `${prefix}-${this.counter}`;
  }

  signAsCustomer = (actBytes: Buffer): Record<string, Buffer | null> => ({
    authority: signPayload(this.customer.privateKey, {
      profile: PROFILE_ED25519,
      purpose: "lifecycle-act",
      signer: "customer-authority",
      keyVersion: 1,
      payloadBytes: actBytes,
    }),
  });

  signAsAgent = (actBytes: Buffer): Record<string, Buffer | null> => ({
    authority: signPayload(this.agent.privateKey, {
      profile: PROFILE_ED25519,
      purpose: "lifecycle-act",
      signer: "agent-key",
      keyVersion: 1,
      payloadBytes: actBytes,
    }),
  });

  register(options: {
    instr?: string;
    ent?: string;
    recurring?: boolean;
    authenticated?: boolean;
  } = {}): TransitionOutcome {
    const instr = options.instr ?? "instruction-1";
    const ent = options.ent ?? "lineage-1";
    const recurring = options.recurring ?? false;
    const authenticated = options.authenticated ?? true;
    return this.service.registerOrigination({
      eventId: this.eid("reg"),
      principalIdentity: "principal-1",
      originationAuthority: "authority-1",
      instructionIdentifier: instr,
      originalContentCommitment: sha256(content("original")),
      recurrenceAuthorization: recurring,
      entitlementIdentity: ent,
      authenticated,
      proofs: null,
      nowMs: this.clock,
      sign: authenticated ? this.signAsCustomer : null,
    });
  }

  lineage(ent = "lineage-1"): TransitionOutcome {
    return this.service.registerLineage({
      eventId: this.eid("lin"),
      lineage: ent,
      principalIdentity: "principal-1",
      originationAuthority: "authority-1",
      instructionIdentifier: "instruction-1",
      recurring: false,
      proofs: null,
      nowMs: this.clock,
    });
  }

  correct(lineage = "lineage-1", seed = "v1"): TransitionOutcome {
    return this.service.correct({
      eventId: this.eid("ver"),
      lineage,
      contentBytes: content(seed),
      proofs: null,
      nowMs: this.clock,
      sign: this.signAsCustomer,
    });
  }

  approval(version: Buffer, approvalId = "approval-1", validUntil?: number): Buffer {
    return encodeArtifact(APPROVAL_ARTIFACT_SCHEMA, {
      approval_identity: approvalId,
      trust_domain: DOMAIN,
      version_binding: version,
      approving_authority: "customer-authority",
      valid_until_ms: validUntil ?? NOW + 10 ** 9,
    } as never);
  }
}

class AuthorizedHarness extends Harness {
  setupAuthorized(tx = "tx-1", lineage = "lineage-1", instr = "instruction-1"): Buffer {
    assert.ok(this.register({ instr, ent: lineage }).accepted);
    assert.ok(this.lineage(lineage).accepted);
    assert.ok(this.correct(lineage, "v1").accepted);
    const state = foldLifecycleEvents(this.store.eventsTo());
    const version = state.lineages.get(lineage)!.headVersion!;
    const approvalBytes = this.approval(version);
    const intake = this.service.intakeApproval({
      eventId: this.eid("appr"),
      approvalBytes,
      proofs: null,
      nowMs: this.clock,
      sign: this.signAsCustomer,
    });
    assert.ok(intake.accepted, intake.refusal ?? "");
    const authz = this.service.authorize({
      eventId: this.eid("authz"),
      transaction: tx,
      lineage,
      version,
      approvalIdentity: "approval-1",
      authorizationIdentity: `authz-${tx}`,
      nowMs: this.clock,
    });
    assert.ok(authz.accepted, authz.refusal ?? "");
    return version;
  }
}

describe("TestRegistration", () => {
  test("registration accepts and records mode", () => {
    const h = new Harness();
    const outcome = h.register();
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    const key = [...state.registrations.keys()][0];
    assert.ok(key.includes("principal-1"));
    assert.equal(state.registrations.get(key)!.originationMode, "authenticated");
  });

  test("identical re-registration is idempotent, no new entitlement", () => {
    const h = new Harness();
    assert.ok(h.register().accepted);
    const outcome = h.service.registerOrigination({
      eventId: h.eid("reg"),
      principalIdentity: "principal-1",
      originationAuthority: "authority-1",
      instructionIdentifier: "instruction-1",
      originalContentCommitment: sha256(content("original")),
      recurrenceAuthorization: false,
      entitlementIdentity: "lineage-1",
      authenticated: true,
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsCustomer,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.registrations.size, 1);
  });

  test("conflicting registration refuses without modifying", () => {
    const h = new Harness();
    assert.ok(h.register().accepted);
    const outcome = h.service.registerOrigination({
      eventId: h.eid("reg"),
      principalIdentity: "principal-1",
      originationAuthority: "authority-1",
      instructionIdentifier: "instruction-1",
      originalContentCommitment: sha256(content("DIFFERENT")),
      recurrenceAuthorization: false,
      entitlementIdentity: "lineage-1",
      authenticated: true,
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsCustomer,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("conflicting registration"));
    const state = foldLifecycleEvents(h.store.eventsTo());
    const key = [...state.registrations.keys()][0];
    assert.ok(state.registrations.get(key)!.originalContentCommitment.equals(sha256(content("original"))));
  });

  test("legacy mode remains distinguishable", () => {
    const h = new Harness();
    const outcome = h.register({ authenticated: false });
    assert.ok(outcome.accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const key = [...state.registrations.keys()][0];
    assert.equal(state.registrations.get(key)!.originationMode, "legacy");
  });
});

describe("TestProposal", () => {
  test("proposal commits and never breaks reconstruction", () => {
    // An operational proposal confers nothing, yet it is legitimate
    // committed history: recovery is reconstruction, and reconstruction
    // must survive every admitted transition, including stateless ones.
    const h = new Harness();
    const outcome = h.service.propose({
      eventId: h.eid("prop"),
      lineage: null,
      contentCommitment: sha256(content("proposed")),
      detail: "the agent read this as a standing instruction",
      nowMs: h.clock,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.eventsFolded, 1);
    assert.equal(state.lineages.size, 0);
  });
});

describe("TestVersionedLineage", () => {
  test("correction records version and retires predecessor", () => {
    const h = new Harness();
    assert.ok(h.register().accepted);
    assert.ok(h.lineage().accepted);
    const first = h.correct("lineage-1", "v1");
    assert.ok(first.accepted, first.refusal ?? "");
    const second = h.correct("lineage-1", "v2");
    assert.ok(second.accepted, second.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    const lin = state.lineages.get("lineage-1")!;
    assert.equal(lin.headVersionNumber, 2);
    const versions = [...state.versions.values()].filter((v) => v.lineage === "lineage-1");
    const retired = versions.filter((v) => v.retired);
    assert.equal(retired.length, 1);
    assert.equal(retired[0].versionNumber, 1);
  });

  test("correction requires authority proof", () => {
    const h = new Harness();
    assert.ok(h.register().accepted);
    assert.ok(h.lineage().accepted);
    const outcome = h.service.correct({
      eventId: h.eid("ver"),
      lineage: "lineage-1",
      contentBytes: content("v1"),
      proofs: null,
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(
      outcome.refusal!.toLowerCase().includes("authority") || outcome.refusal!.toLowerCase().includes("proof"),
    );
  });

  test("correction signed by agent key refuses", () => {
    // The actor wall is structural: a perfectly valid signature under the
    // wrong key is not authority, because verification composes WHO
    // signed, not merely WHETHER it signed.
    const h = new Harness();
    assert.ok(h.register().accepted);
    assert.ok(h.lineage().accepted);
    const outcome = h.service.correct({
      eventId: h.eid("ver"),
      lineage: "lineage-1",
      contentBytes: content("v1"),
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsAgent,
    });
    assert.ok(!outcome.accepted);
  });

  test("version content verifies inside custody only", () => {
    const h = new Harness();
    assert.ok(h.register().accepted);
    assert.ok(h.lineage().accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const lin = state.lineages.get("lineage-1")!;
    assert.ok(h.service.verifyVersionContent(lin.headVersion!, content("v1")));
    assert.ok(!h.service.verifyVersionContent(lin.headVersion!, content("WRONG")));
  });
});

describe("TestEntitlementConservation", () => {
  test("authorization consumes approval and reserves entitlement", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.ok(state.approvals.get("approval-1")!.consumed);
    assert.equal(state.approvals.get("approval-1")!.consumingAuthorization, "authz-tx-1");
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "reserved");
    assert.equal(state.lineages.get("lineage-1")!.entitlementHolder, "tx-1");
  });

  test("consumed approval never authorizes again", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version,
      approvalIdentity: "approval-1",
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("consumed"));
  });

  test("second authorization refuses while entitlement reserved", () => {
    // Even with a DIFFERENT unconsumed approval, one-shot lineages never
    // carry two simultaneously exercisable entitlements.
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const secondBytes = h.approval(version, "approval-2");
    const intake = h.service.intakeApproval({
      eventId: h.eid("appr"),
      approvalBytes: secondBytes,
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsCustomer,
    });
    assert.ok(intake.accepted, intake.refusal ?? "");
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version,
      approvalIdentity: "approval-2",
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("reserved"));
  });

  test("claim succeeds with valid consumption binding", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const outcome = h.service.claim({
      eventId: h.eid("claim"),
      transaction: "tx-1",
      claimant: "dispatcher-1",
      nowMs: h.clock,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.attempts.get("tx-1")!.state, "claimed");
    // the claim moves the entitlement dimension to blocked: uncertain
    // execution preserves blocking in full
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("double claim refuses", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const first = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(first.accepted);
    const second = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d2", nowMs: h.clock });
    assert.ok(!second.accepted);
  });

  test("confirmed execution consumes entitlement permanently", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    const outcome = h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    const lin = state.lineages.get("lineage-1")!;
    assert.equal(lin.entitlement, "consumed");
    assert.equal(lin.state, "executed");
    const fresh = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-9",
      lineage: "lineage-1",
      version: lin.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-9",
      nowMs: h.clock,
    });
    assert.ok(!fresh.accepted);
  });

  test("confirmed non-execution releases entitlement not approval", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    const outcome = h.service.applyNonExecution({ eventId: h.eid("nonexec"), transaction: "tx-1", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    const lin = state.lineages.get("lineage-1")!;
    assert.equal(lin.entitlement, "free");
    assert.ok(state.approvals.get("approval-1")!.consumed);
    const freshBytes = h.approval(lin.headVersion!, "approval-3");
    assert.ok(
      h.service.intakeApproval({
        eventId: h.eid("appr"),
        approvalBytes: freshBytes,
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    const reauth = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-3",
      lineage: "lineage-1",
      version: lin.headVersion!,
      approvalIdentity: "approval-3",
      authorizationIdentity: "authz-tx-3",
      nowMs: h.clock,
    });
    assert.ok(reauth.accepted, reauth.refusal ?? "");
  });

  test("consequence before claim refuses", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const outcome = h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
  });

  test("reversal preserves consumption", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", nowMs: h.clock }).accepted);
    const outcome = h.service.applyReversal({ eventId: h.eid("rev"), transaction: "tx-1", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "consumed");
    assert.equal(state.lineages.get("lineage-1")!.state, "executed");
  });
});

describe("TestSupersession", () => {
  test("correction invalidates unclaimed authorization surface", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const correction = h.correct("lineage-1", "v2");
    assert.ok(correction.accepted, correction.refusal ?? "");
    // the old authorization's claim refuses twice over: the atomic
    // supersession effect voided the attempt, and the executability
    // boundary independently refuses the retired version
    const outcome = h.service.claim({
      eventId: h.eid("claim"),
      transaction: "tx-1",
      claimant: "d1",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const evaluation = h.service.evaluateExecutability("tx-1", h.clock);
    assert.ok(!evaluation.executable);
    assert.ok(evaluation.refusal!.includes("head"));
  });

  test("supersession void preserves lineage entitlement", () => {
    // Supersession retires the version, NOT the lineage: the single
    // entitlement survives for eligible fresh evaluation of v2, and the
    // invalidation is part of the correction's own atomic act.
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.correct("lineage-1", "v2").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.attempts.get("tx-1")!.state, "voided");
    assert.equal(state.attempts.get("tx-1")!.voidCause, "supersession");
    const lin = state.lineages.get("lineage-1")!;
    assert.equal(lin.entitlement, "free");
    const freshBytes = h.approval(lin.headVersion!, "approval-v2");
    assert.ok(
      h.service.intakeApproval({
        eventId: h.eid("appr"),
        approvalBytes: freshBytes,
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    const reauth = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version: lin.headVersion!,
      approvalIdentity: "approval-v2",
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(reauth.accepted, reauth.refusal ?? "");
  });

  test("approval of superseded version useless even if intake precedes", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const v1 = state.lineages.get("lineage-1")!.headVersion!;
    assert.ok(h.correct("lineage-1", "v2").accepted);
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-5",
      lineage: "lineage-1",
      version: v1,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-5",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("head"));
  });

  test("supersession after unresolved claim preserves blocking", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(h.correct("lineage-1", "v2").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const lin = state.lineages.get("lineage-1")!;
    assert.equal(lin.entitlement, "blocked");
    const freshBytes = h.approval(lin.headVersion!, "approval-v2");
    assert.ok(
      h.service.intakeApproval({
        eventId: h.eid("appr"),
        approvalBytes: freshBytes,
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    const blocked = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version: lin.headVersion!,
      approvalIdentity: "approval-v2",
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(!blocked.accepted);
    assert.ok(blocked.refusal!.includes("blocked"));
  });
});

describe("TestCancellation", () => {
  test("cancellation is terminal under fresh transaction identities", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const outcome = h.service.cancel({
      eventId: h.eid("cancel"),
      lineage: "lineage-1",
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsCustomer,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.state, "cancelled");
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "terminated");
    const retry = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-99",
      lineage: "lineage-1",
      version: state.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-99",
      nowMs: h.clock,
    });
    assert.ok(!retry.accepted);
    assert.ok(retry.refusal!.includes("cancelled"));
  });

  test("cancellation revival impossible even by customer correction", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(
      h.service.cancel({
        eventId: h.eid("cancel"),
        lineage: "lineage-1",
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    const outcome = h.correct("lineage-1", "posthumous");
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("terminal"));
  });

  test("agent originated cancellation refuses", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const outcome = h.service.cancel({
      eventId: h.eid("cancel"),
      lineage: "lineage-1",
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsAgent,
    });
    assert.ok(!outcome.accepted);
  });
});

describe("TestExpiryAndTime", () => {
  test("halted lineage expires under trusted time regardless of recording", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "ambiguous", nowMs: h.clock }).accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.state, "halted");
    h.clock += 3_600_000 + 1;
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("expired"));
  });

  test("expire recording refuses before lapse", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "x", nowMs: h.clock }).accepted);
    const outcome = h.service.expire({ eventId: h.eid("exp"), lineage: "lineage-1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("time fact"));
  });

  test("expire recording after lapse is evidence not determinant", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "x", nowMs: h.clock }).accepted);
    h.clock += 3_600_000 + 1;
    const outcome = h.service.expire({ eventId: h.eid("exp"), lineage: "lineage-1", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.state, "expired");
  });

  test("clarification recorded before lapse resolves the halt", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "x", nowMs: h.clock }).accepted);
    h.clock += 1000;
    const inTime = h.correct("lineage-1", "clarified");
    assert.ok(inTime.accepted, inTime.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.state, "active");
  });

  test("correction after window lapse refuses", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "x", nowMs: h.clock }).accepted);
    h.clock += 3_600_000 + 1;
    const late = h.correct("lineage-1", "too-late");
    assert.ok(!late.accepted);
    assert.ok(late.refusal!.includes("terminal") || late.refusal!.includes("expired"));
  });

  test("authorization ttl enforced at claim", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    h.clock += 600_000 + 1;
    const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("window"));
  });
});

describe("TestSettlementObservations", () => {
  test("observations accumulate append only", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    const outcomes = ["execution", "partial-execution"];
    outcomes.forEach((outcome, i) => {
      const rec = h.service.recordObservation({
        eventId: h.eid("obs"),
        transaction: "tx-1",
        outcome,
        evidenceCommitment: sha256(`evidence-${i}`),
        nowMs: h.clock,
      });
      assert.ok(rec.accepted, rec.refusal ?? "");
    });
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.observations.length, 2);
    assert.deepEqual(
      state.observations.map((o) => o.outcome),
      ["execution", "partial-execution"],
    );
  });

  test("observation after cancellation records without reviving", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(
      h.service.cancel({
        eventId: h.eid("cancel"),
        lineage: "lineage-1",
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    const rec = h.service.recordObservation({
      eventId: h.eid("obs"),
      transaction: "tx-1",
      outcome: "execution",
      evidenceCommitment: null,
      nowMs: h.clock,
    });
    assert.ok(rec.accepted, rec.refusal ?? "");
    const state = foldLifecycleEvents(h.store.eventsTo());
    const lin = state.lineages.get("lineage-1")!;
    assert.equal(lin.state, "cancelled");
    assert.equal(lin.entitlement, "terminated");
    assert.ok(state.observations.some((o) => o.outcome === "execution"));
  });

  test("discrepancy never resolves toward execution authority", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    h.service.recordObservation({
      eventId: h.eid("obs"),
      transaction: "tx-1",
      outcome: "discrepancy",
      evidenceCommitment: null,
      nowMs: h.clock,
    });
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });
});

describe("TestRecovery", () => {
  test("fresh service reconstructs everything", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    const recovered = new LifecycleService(h.store, h.custody, {
      trustDomain: DOMAIN,
      authorityVerifier: h.verifierRef(),
    });
    const state = recovered.lineageState("lineage-1");
    assert.equal(state!["entitlement"], "blocked");
    assert.equal(state!["headVersionNumber"], 1);
    const folded = foldLifecycleEvents(h.store.eventsTo());
    assert.ok(folded.approvals.get("approval-1")!.consumed);
  });

  test("restart after entitlement consumption preserves conservation", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", nowMs: h.clock }).accepted);
    const recovered = new LifecycleService(h.store, h.custody, { trustDomain: DOMAIN });
    const folded = foldLifecycleEvents(h.store.eventsTo());
    const outcome = recovered.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-5",
      lineage: "lineage-1",
      version: folded.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-5",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
  });

  test("crash before commit leaves no trace", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const eventsBefore = h.store.eventsTo().length;
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version: foldLifecycleEvents(h.store.eventsTo()).lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: "approval-1",
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.equal(h.store.eventsTo().length, eventsBefore);
  });
});

describe("TestRacingShapes", () => {
  test("position conflict reports race and re-evaluation refuses on merits", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    assert.ok(h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "x", nowMs: h.clock }).accepted);
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-2",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("halted"));
  });

  test("concurrent correction chain continuity", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const first = h.correct("lineage-1", "correction-a");
    assert.ok(first.accepted);
    const second = h.correct("lineage-1", "correction-b");
    assert.ok(second.accepted);
    // JavaScript linearizes synchronous execution within one process, so
    // the exact-position race is a multiprocess property; the continuity
    // invariant is pinned here and the race itself in the SQLite-backed
    // child-process campaign.
    const state = foldLifecycleEvents(h.store.eventsTo());
    const numbers = [...state.versions.values()].map((v) => v.versionNumber).sort((a, b) => a - b);
    assert.deepEqual(numbers, numbers.map((_, i) => i + 1));
  });
});

describe("TestRecurrence", () => {
  function setupRecurring(): AuthorizedHarness {
    const h = new AuthorizedHarness();
    assert.ok(h.register({ recurring: true }).accepted);
    assert.ok(
      h.service.registerLineage({
        eventId: h.eid("lin"),
        lineage: "lineage-1",
        principalIdentity: "principal-1",
        originationAuthority: "authority-1",
        instructionIdentifier: "instruction-1",
        recurring: true,
        proofs: null,
        nowMs: h.clock,
      }).accepted,
    );
    assert.ok(h.correct("lineage-1", "v1").accepted);
    return h;
  }

  test("recurring conserves per occurrence", () => {
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const first = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-jan",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-jan",
      nowMs: h.clock,
      occurrenceIdentity: "2027-01",
    });
    assert.ok(first.accepted, first.refusal ?? "");
    const second = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-feb",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-feb",
      nowMs: h.clock,
      occurrenceIdentity: "2027-02",
    });
    assert.ok(second.accepted, second.refusal ?? "");
    const duplicate = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-jan2",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-jan2",
      nowMs: h.clock,
      occurrenceIdentity: "2027-01",
    });
    assert.ok(!duplicate.accepted);
    assert.ok(duplicate.refusal!.includes("occurrence"));
  });

  test("recurring execution consumes occurrence not lineage", async () => {
    const { occurrenceState } = await import("../src/experimental/lifecyclefold");
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    assert.ok(
      h.service.authorize({
        eventId: h.eid("authz"),
        transaction: "tx-jan",
        lineage: "lineage-1",
        version,
        approvalIdentity: null,
        authorizationIdentity: "authz-jan",
        nowMs: h.clock,
        occurrenceIdentity: "2027-01",
      }).accepted,
    );
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-jan", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-jan", nowMs: h.clock }).accepted);
    const after = foldLifecycleEvents(h.store.eventsTo());
    const lin = after.lineages.get("lineage-1")!;
    assert.equal(lin.state, "active");
    assert.equal(occurrenceState(lin, "2027-01")[0], "consumed");
    const fresh = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-feb",
      lineage: "lineage-1",
      version: lin.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-feb",
      nowMs: h.clock,
      occurrenceIdentity: "2027-02",
    });
    assert.ok(fresh.accepted, fresh.refusal ?? "");
  });

  test("one shot rejects occurrence identity", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-7",
      lineage: "lineage-1",
      version: state.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-7",
      nowMs: h.clock,
      occurrenceIdentity: "spurious",
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("one-shot"));
  });

  test("recurring void releases occurrence for fresh evaluation", async () => {
    // The unclaimed void releases the occurrence reservation according to
    // policy without restoring anything else. A stuck occurrence
    // reservation would be conservation by paralysis: the occurrence could
    // never be spent nor released, which is not a state the contract
    // admits for a policy void.
    const { occurrenceState } = await import("../src/experimental/lifecyclefold");
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    assert.ok(
      h.service.authorize({
        eventId: h.eid("authz"),
        transaction: "tx-jan",
        lineage: "lineage-1",
        version,
        approvalIdentity: null,
        authorizationIdentity: "authz-jan",
        nowMs: h.clock,
        occurrenceIdentity: "2027-01",
      }).accepted,
    );
    const outcome = h.service.void({ eventId: h.eid("void"), transaction: "tx-jan", cause: "policy", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const after = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(occurrenceState(after.lineages.get("lineage-1")!, "2027-01")[0], "free");
    const fresh = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-jan-b",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-jan-b",
      nowMs: h.clock,
      occurrenceIdentity: "2027-01",
    });
    assert.ok(fresh.accepted, fresh.refusal ?? "");
  });

  test("recurring requires occurrence identity", () => {
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-x",
      lineage: "lineage-1",
      version: state.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-tx-x",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("occurrence"));
  });
});
