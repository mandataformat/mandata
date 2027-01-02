/** P7 lifecycle state machine conformance tests (EXPERIMENTAL), mirroring
 * the Python suite exactly. The acceptance floor is the approved contract
 * revision 3: the eight lifecycle invariants, the boundary-dependent
 * approval consumption rule, the entitlement treatment table, origination
 * key/value registration semantics and the honest settlement taxonomy. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";

import { decodeArtifact, encodeArtifact } from "../src/experimental/artifacts";
import { CommitmentOpening } from "../src/experimental/commitments";
import {
  FactorCustody,
  LifecycleService,
  SqliteFactorPersistence,
  type CustodyPersistence,
  type TransitionOutcome,
} from "../src/experimental/lifecycle";
import { foldLifecycleEvents } from "../src/experimental/lifecyclefold";
import { APPROVAL_ARTIFACT_SCHEMA, LIFECYCLE_EVENT_SCHEMA } from "../src/experimental/lifecycleschemas";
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

class PassingPresentTense {
  /** The harness composition of the section 4.7 inputs. Each method records
   * its invocations so tests can prove the determinations are actively
   * consumed at the serialized boundary rather than assumed. */
  readonly calls: Array<[string, string, string]> = [];

  mandateValidity(input: { lineage: string; transaction: string }): true {
    this.calls.push(["mandateValidity", input.lineage, input.transaction]);
    return true;
  }

  revocationEffectiveness(input: { lineage: string; transaction: string }): true {
    this.calls.push(["revocationEffectiveness", input.lineage, input.transaction]);
    return true;
  }

  anchoringAssurance(input: { lineage: string; transaction: string }): true {
    this.calls.push(["anchoringAssurance", input.lineage, input.transaction]);
    return true;
  }
}

class Harness {
  readonly store = new AuthoritativeStore();
  readonly custody = new FactorCustody();
  readonly customer = keypair();
  readonly agent = keypair();
  readonly recon = keypair();
  clock = NOW;
  counter = 0;
  readonly presentTense = new PassingPresentTense();
  readonly reconciliationVerifier: (input: {
    transaction: string;
    outcome: string;
    evidence: Buffer;
    state: unknown;
  }) => true | string;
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
    const reconVkHex = this.recon.publicKeyHex;
    this.reconciliationVerifier = ({ transaction, outcome, evidence }) => {
      // The harness composition of the attestation layer's determination:
      // the evidence must be the reconciliation authority's valid signature
      // over the transaction-bound outcome payload.
      const payload = Buffer.from(`${transaction}:${outcome}`);
      const decision = verifyPayload(reconVkHex, evidence, {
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
      presentTense: this.presentTense,
      reconciliationVerifier: this.reconciliationVerifier,
    });
  }

  reconciliation(transaction: string, outcome: string): Buffer {
    /** Authenticated reconciliation evidence for one outcome on one
     * transaction, signed by the harness reconciliation authority. */
    return signPayload(this.recon.privateKey, {
      profile: PROFILE_ED25519,
      purpose: "reconciliation-outcome",
      signer: "reconciliation-authority",
      keyVersion: 1,
      payloadBytes: Buffer.from(`${transaction}:${outcome}`),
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

  approval(version: Buffer, approvalId = "approval-1", validUntil?: number, occurrence?: string | null): Buffer {
    return encodeArtifact(APPROVAL_ARTIFACT_SCHEMA, {
      approval_identity: approvalId,
      trust_domain: DOMAIN,
      version_binding: version,
      approving_authority: "customer-authority",
      valid_until_ms: validUntil ?? NOW + 10 ** 9,
      occurrence_binding: occurrence ?? null,
    } as never);
  }

  authorizeRecurring(args: { tx: string; occurrence: string; version: Buffer; lineage?: string }) {
    /** One recurring authorization under the corrected authority shape: a
     * fresh occurrence-bound approval intaken and consumed per execution,
     * because the occurrence identifier alone carries no authority. */
    const lineage = args.lineage ?? "lineage-1";
    const approvalId = `appr-${args.tx}`;
    const artifact = this.approval(args.version, approvalId, undefined, args.occurrence);
    const intake = this.service.intakeApproval({
      eventId: this.eid("appr"),
      approvalBytes: artifact,
      proofs: null,
      nowMs: this.clock,
      sign: this.signAsCustomer,
    });
    assert.ok(intake.accepted, intake.refusal ?? "");
    return this.service.authorize({
      eventId: this.eid("authz"),
      transaction: args.tx,
      lineage,
      version: args.version,
      approvalIdentity: approvalId,
      authorizationIdentity: `authz-${args.tx}`,
      occurrenceIdentity: args.occurrence,
      nowMs: this.clock,
    });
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
    const outcome = h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", reconciliationEvidence: h.reconciliation("tx-1", "execution"), nowMs: h.clock });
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
    const outcome = h.service.applyNonExecution({ eventId: h.eid("ne"), transaction: "tx-1", reconciliationEvidence: h.reconciliation("tx-1", "non-execution"), nowMs: h.clock });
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
    const outcome = h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", reconciliationEvidence: h.reconciliation("tx-1", "execution"), nowMs: h.clock });
    assert.ok(!outcome.accepted);
  });

  test("reversal preserves consumption", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", reconciliationEvidence: h.reconciliation("tx-1", "execution"), nowMs: h.clock }).accepted);
    const outcome = h.service.applyReversal({ eventId: h.eid("rev"), transaction: "tx-1", reconciliationEvidence: h.reconciliation("tx-1", "reversal"), nowMs: h.clock });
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
      presentTense: h.presentTense,
      reconciliationVerifier: h.reconciliationVerifier,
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
    assert.ok(h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-1", reconciliationEvidence: h.reconciliation("tx-1", "execution"), nowMs: h.clock }).accepted);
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

describe("TestRecurrence", () => {

  test("recurring conserves per occurrence", () => {
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const first = h.authorizeRecurring({ tx: "tx-jan", occurrence: "2027-01", version });
    assert.ok(first.accepted, first.refusal ?? "");
    const second = h.authorizeRecurring({ tx: "tx-feb", occurrence: "2027-02", version });
    assert.ok(second.accepted, second.refusal ?? "");
    // the SAME occurrence cannot be spent twice, even presenting a fresh
    // valid approval binding it: conservation holds per occurrence
    const duplicate = h.authorizeRecurring({ tx: "tx-jan2", occurrence: "2027-01", version });
    assert.ok(!duplicate.accepted);
    assert.ok(duplicate.refusal!.includes("occurrence"));
  });

  test("recurring execution consumes occurrence not lineage", async () => {
    const { occurrenceState } = await import("../src/experimental/lifecyclefold");
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    assert.ok(h.authorizeRecurring({ tx: "tx-jan", occurrence: "2027-01", version }).accepted);
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-jan", claimant: "d1", nowMs: h.clock }).accepted);
    assert.ok(h.service.applyExecution({ eventId: h.eid("exec"), transaction: "tx-jan", reconciliationEvidence: h.reconciliation("tx-jan", "execution"), nowMs: h.clock }).accepted);
    const after = foldLifecycleEvents(h.store.eventsTo());
    const lin = after.lineages.get("lineage-1")!;
    assert.equal(lin.state, "active");
    assert.equal(occurrenceState(lin, "2027-01")[0], "consumed");
    const fresh = h.authorizeRecurring({ tx: "tx-feb", occurrence: "2027-02", version: lin.headVersion! });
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
    assert.ok(h.authorizeRecurring({ tx: "tx-jan", occurrence: "2027-01", version }).accepted);
    const outcome = h.service.void({ eventId: h.eid("void"), transaction: "tx-jan", cause: "policy", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const after = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(occurrenceState(after.lineages.get("lineage-1")!, "2027-01")[0], "free");
    const fresh = h.authorizeRecurring({ tx: "tx-jan-b", occurrence: "2027-01", version });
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

class DictPersistence implements CustodyPersistence {
  /** In-memory persistence backend with fault injection, for ordering
   * and recovery-consistency tests. */
  readonly rows = new Map<string, Parameters<CustodyPersistence["persist"]>[1]>();
  failWrites = false;

  persist(commitment: Buffer, opening: Parameters<CustodyPersistence["persist"]>[1]): void {
    if (this.failWrites) {
      throw new Error("injected confidential-store write failure");
    }
    this.rows.set(commitment.toString("hex"), opening);
  }

  loadAll(): readonly [Buffer, Parameters<CustodyPersistence["persist"]>[1]][] {
    return [...this.rows.entries()].map(([hex, opening]) => [Buffer.from(hex, "hex"), opening]);
  }
}

describe("TestPresentTenseComposition", () => {
  // Section 4.7 conformance: the boundary consumes mandate validity,
  // revocation effectiveness and anchoring assurance actively, inside the
  // serialization, failing closed. Each input is exercised failing closed
  // independently.

  test("authorization consumes all three inputs at the boundary", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const kinds = new Set(h.presentTense.calls.map((c) => c[0]));
    assert.deepEqual(kinds, new Set(["mandateValidity", "revocationEffectiveness", "anchoringAssurance"]));
  });

  test("authorization refuses without composition configured", () => {
    const h = new AuthorizedHarness();
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    (h.service as unknown as { presentTense: unknown }).presentTense = null;
    const state = foldLifecycleEvents(h.store.eventsTo());
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-1",
      lineage: "lineage-1",
      version: state.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-1",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("present-tense"));
  });

  test("each input fails closed independently at authorization", () => {
    for (const inputName of ["mandateValidity", "revocationEffectiveness", "anchoringAssurance"] as const) {
      const h = new AuthorizedHarness();
      assert.ok(h.register({}).accepted);
      assert.ok(h.lineage("lineage-1").accepted);
      assert.ok(h.correct("lineage-1", "v1").accepted);
      const state = foldLifecycleEvents(h.store.eventsTo());
      const version = state.lineages.get("lineage-1")!.headVersion!;
      (h.presentTense as unknown as Record<string, unknown>)[inputName] = () => "the owning layer's determination is negative";
      const outcome = h.service.authorize({
        eventId: h.eid("authz"),
        transaction: "tx-1",
        lineage: "lineage-1",
        version,
        approvalIdentity: null,
        authorizationIdentity: "authz-1",
        nowMs: h.clock,
      });
      assert.ok(!outcome.accepted, `${inputName} failure must refuse authorization`);
      assert.ok(outcome.refusal!.includes(inputName));
    }
  });

  test("erroring input fails closed rather than passing", () => {
    const h = new AuthorizedHarness();
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    (h.presentTense as unknown as Record<string, unknown>)["revocationEffectiveness"] = () => {
      throw new Error("revocation infrastructure unavailable");
    };
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-1",
      lineage: "lineage-1",
      version,
      approvalIdentity: null,
      authorizationIdentity: "authz-1",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("revocationEffectiveness"));
  });

  test("claim reconsumes inputs independently of authorization", () => {
    // Authorization passing says nothing about claim-time validity: the
    // present-tense inputs are consumed again at claim.
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    (h.presentTense as unknown as Record<string, unknown>)["revocationEffectiveness"] = () =>
      "revoked between authorization and claim";
    const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("revocationEffectiveness"));
  });
});

describe("TestReconciliationAuthentication", () => {
  // Settlement consequence authentication conformance: verified,
  // transaction-bound reconciliation is the mandatory prerequisite, and
  // uncertainty, missing evidence and conflicting observations preserve
  // execution blocking.

  function setupBlocked(): AuthorizedHarness {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    return h;
  }

  test("missing or garbage evidence preserves blocking", () => {
    const h = setupBlocked();
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: Buffer.from("not-a-signed-anything"),
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("empty evidence is rejected before evaluation", () => {
    const h = setupBlocked();
    assert.throws(() =>
      h.service.applyExecution({
        eventId: h.eid("exec"),
        transaction: "tx-1",
        reconciliationEvidence: Buffer.alloc(0),
        nowMs: h.clock,
      }),
    );
  });

  test("evidence for the wrong transaction refuses", () => {
    // Transaction binding is the conservation-critical property: valid
    // evidence establishing execution of tx-OTHER must never consume
    // tx-1's entitlement.
    const h = setupBlocked();
    const foreign = h.reconciliation("tx-OTHER", "execution");
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: foreign,
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("evidence for the wrong outcome refuses", () => {
    const h = setupBlocked();
    const wrong = h.reconciliation("tx-1", "non-execution");
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: wrong,
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("unconfigured verifier fails closed", () => {
    const h = setupBlocked();
    (h.service as unknown as { reconciliationVerifier: unknown }).reconciliationVerifier = null;
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: h.reconciliation("tx-1", "execution"),
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("reconciliation"));
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("conflicting observations preserve blocking in composition", () => {
    // The composition shape the contract requires: reconciliation owning
    // conflict detection, the machine consuming its verdict. The verifier
    // composition here inspects the recorded observations and cannot
    // establish an outcome while they conflict.
    const h = setupBlocked();
    assert.ok(
      h.service.recordObservation({
        eventId: h.eid("obs"),
        transaction: "tx-1",
        outcome: "execution",
        evidenceCommitment: null,
        nowMs: h.clock,
      }).accepted,
    );
    assert.ok(
      h.service.recordObservation({
        eventId: h.eid("obs"),
        transaction: "tx-1",
        outcome: "non-execution",
        evidenceCommitment: null,
        nowMs: h.clock,
      }).accepted,
    );
    const realVerifier = h.reconciliationVerifier;
    const conflictAware = (input: { transaction: string; outcome: string; evidence: Buffer; state: unknown }): true | string => {
      const state = input.state as ReturnType<typeof foldLifecycleEvents>;
      const observed = new Set(
        state.observations.filter((obs) => obs.transaction === input.transaction).map((obs) => obs.outcome),
      );
      if (observed.has("execution") && observed.has("non-execution")) {
        return "observations conflict: reconciliation cannot establish an outcome";
      }
      return realVerifier(input);
    };
    (h.service as unknown as { reconciliationVerifier: unknown }).reconciliationVerifier = conflictAware;
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: h.reconciliation("tx-1", "execution"),
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("non execution release is equally gated", () => {
    // The laundering direction: an unverified release restores entitlement,
    // which is exactly the fabrication channel.
    const h = setupBlocked();
    const outcome = h.service.applyNonExecution({
      eventId: h.eid("ne"),
      transaction: "tx-1",
      reconciliationEvidence: Buffer.from("fabricated"),
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "blocked");
  });

  test("consequence record binds the evidence it consumed", () => {
    // The consequence record binds what powered the entitlement transition:
    // the exact digest of the verified reconciliation evidence, while the
    // evidence bytes themselves never enter the sequence.
    const h = setupBlocked();
    const evidence = h.reconciliation("tx-1", "execution");
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: evidence,
      nowMs: h.clock,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const events = h.store.eventsTo();
    const consequence = events[events.length - 1];
    const [, fields] = decodeArtifact(
      consequence.eventBytes,
      new Map([["lifecycle-event\x001", LIFECYCLE_EVENT_SCHEMA]]),
    ) as [unknown, Record<string, unknown>];
    assert.equal(fields["transition"], "execution-consequence");
    assert.deepEqual(
      fields["reconciliation_evidence_commitment"],
      createHash("sha256").update(evidence).digest(),
    );
    assert.ok(!consequence.eventBytes.includes(evidence));
  });
});

describe("TestTerminationReconciliationAccounting", () => {
  // The four independently representable facts: permanently cancelled,
  // ineligible for further execution, awaiting reconciliation of an
  // earlier attempt, subsequently associated with authenticated evidence.

  function setupCancelledWithClaim(cause: "cancel" | "expire" = "cancel"): AuthorizedHarness {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    if (cause === "cancel") {
      const outcome = h.service.cancel({
        eventId: h.eid("cancel"),
        lineage: "lineage-1",
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      });
      assert.ok(outcome.accepted, outcome.refusal ?? "");
    } else {
      assert.ok(
        h.service.halt({ eventId: h.eid("halt"), lineage: "lineage-1", detail: "clarification required", nowMs: h.clock })
          .accepted,
      );
      h.clock += 3_600_000 + 1;
      const outcome = h.service.expire({ eventId: h.eid("exp"), lineage: "lineage-1", nowMs: h.clock });
      assert.ok(outcome.accepted, outcome.refusal ?? "");
    }
    return h;
  }

  test("cancellation preserves awaiting reconciliation", () => {
    const h = setupCancelledWithClaim();
    const facts = h.service.lineageState("lineage-1")!;
    assert.equal(facts["state"], "cancelled");
    assert.equal(facts["entitlement"], "terminated");
    assert.ok((facts["awaitingReconciliation"] as readonly string[]).includes("tx-1"));
  });

  test("verified resolution after cancellation completes without revival", () => {
    // The exact scenario the review requires: cancelled, ineligible,
    // awaiting reconciliation, then authenticated evidence arrives.
    const h = setupCancelledWithClaim();
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: h.reconciliation("tx-1", "execution"),
      nowMs: h.clock,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const facts = h.service.lineageState("lineage-1")!;
    assert.equal(facts["state"], "cancelled");
    assert.equal(facts["entitlement"], "terminated");
    assert.deepEqual(facts["awaitingReconciliation"], []);
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.attempts.get("tx-1")!.state, "resolved");
    const refusal = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-2",
      lineage: "lineage-1",
      version: state.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-2",
      nowMs: h.clock,
    });
    assert.ok(!refusal.accepted);
  });

  test("unverified resolution after cancellation refuses", () => {
    const h = setupCancelledWithClaim();
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: Buffer.from("fabricated"),
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    const facts = h.service.lineageState("lineage-1")!;
    assert.ok((facts["awaitingReconciliation"] as readonly string[]).includes("tx-1"));
  });

  test("expiry preserves the same accounting", () => {
    const h = setupCancelledWithClaim("expire");
    const facts = h.service.lineageState("lineage-1")!;
    assert.equal(facts["state"], "expired");
    assert.ok((facts["awaitingReconciliation"] as readonly string[]).includes("tx-1"));
    const outcome = h.service.applyNonExecution({
      eventId: h.eid("ne"),
      transaction: "tx-1",
      reconciliationEvidence: h.reconciliation("tx-1", "non-execution"),
      nowMs: h.clock,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    const after = h.service.lineageState("lineage-1")!;
    assert.equal(after["state"], "expired");
    assert.equal(after["entitlement"], "terminated");
    assert.deepEqual(after["awaitingReconciliation"], []);
  });

  test("reconciliation completion survives restart", () => {
    const h = setupCancelledWithClaim();
    const replayed = foldLifecycleEvents(h.store.eventsTo());
    const lin = replayed.lineages.get("lineage-1")!;
    assert.equal(lin.state, "cancelled");
    assert.ok(lin.awaitingReconciliation.includes("tx-1"));
    h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: h.reconciliation("tx-1", "execution"),
      nowMs: h.clock,
    });
    const after = foldLifecycleEvents(h.store.eventsTo());
    const linAfter = after.lineages.get("lineage-1")!;
    assert.equal(linAfter.state, "cancelled");
    assert.equal(linAfter.entitlement, "terminated");
    assert.deepEqual([...linAfter.awaitingReconciliation], []);
    assert.equal(after.attempts.get("tx-1")!.state, "resolved");
  });
});

describe("TestCustodyDurability", () => {
  // The custody ordering contract: confidential material persists before
  // the authority transition that depends on it, never after; a failed
  // confidential-store write refuses the transition with nothing committed;
  // recovery consistency is demonstrable across restart.

  test("persistence failure refuses correction with nothing committed", () => {
    const persistence = new DictPersistence();
    const h = new AuthorizedHarness();
    const custody = new FactorCustody(persistence);
    (h as { custody: FactorCustody }).custody = custody;
    (h.service as unknown as { custody: FactorCustody }).custody = custody;
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    persistence.failWrites = true;
    assert.throws(() => h.correct("lineage-1", "v1"));
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.versions.size, 0);
  });

  test("restart recovers verification capability from persistence", () => {
    const { mkdtempSync, rmSync } = require("node:fs") as typeof import("node:fs");
    const { join } = require("node:path") as typeof import("node:path");
    const { tmpdir } = require("node:os") as typeof import("node:os");
    const dir = mkdtempSync(join(tmpdir(), "custody-test-"));
    try {
      const db = join(dir, "custody.sqlite");
      const persistence = new SqliteFactorPersistence(db);
      const custody = new FactorCustody(persistence);
      const h = new AuthorizedHarness();
      (h as { custody: FactorCustody }).custody = custody;
      (h.service as unknown as { custody: FactorCustody }).custody = custody;
      h.setupAuthorized();
      const state = foldLifecycleEvents(h.store.eventsTo());
      const version = state.lineages.get("lineage-1")!.headVersion!;
      assert.ok(h.service.verifyVersionContent(version, content("v1")));
      persistence.close();

      // Simulated restart: a fresh custody boundary over the same durable
      // backend recovers the material, and verification capability with it.
      const reloaded = new FactorCustody(new SqliteFactorPersistence(db));
      assert.ok(reloaded.verifyContent(version, content("v1")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("consistency report detects missing custody", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const report = h.service.custodyConsistencyReport();
    assert.ok(report.consistent);
    assert.ok(report.committedVersions >= 1);
    // Wipe the custody boundary: the committed versions remain, the
    // material does not, and the inconsistency is detected.
    (h.custody as unknown as { factors: Map<string, unknown> }).factors.clear();
    const degraded = h.service.custodyConsistencyReport();
    assert.ok(!degraded.consistent);
    assert.ok(degraded.missingCustody.length >= 1);
  });

  test("ordering persists before commit", () => {
    // The ordering is observable: at the moment the transition commits, the
    // material must already be durable. The version event is NOT yet
    // committed when the write happens.
    const persistence = new DictPersistence();
    const h = new AuthorizedHarness();
    const custody = new FactorCustody(persistence);
    (h as { custody: FactorCustody }).custody = custody;
    (h.service as unknown as { custody: FactorCustody }).custody = custody;
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    let versionsAtWrite = -1;
    const realPersist = persistence.persist.bind(persistence);
    persistence.persist = (commitment, opening) => {
      versionsAtWrite = foldLifecycleEvents(h.store.eventsTo()).versions.size;
      return realPersist(commitment, opening);
    };
    assert.ok(h.correct("lineage-1", "v1").accepted);
    assert.equal(versionsAtWrite, 0);
  });
});

describe("TestCustodyDispatchEnforcement", () => {
  // The custody architecture's dispatch rule, enforced rather than
  // inspected: before dispatch, unavailable or inconsistent mandatory
  // opening material refuses dispatch; after dispatch, material loss is
  // an accountability limitation that never invalidates what executed.

  function corruptCustody(h: AuthorizedHarness, version: Buffer): void {
    const opening = h.custody.openingFor(version)!;
    const corrupted = new CommitmentOpening({
      commitment: version,
      purpose: opening.purpose,
      slot: opening.slot,
      profile: opening.profile,
      context: opening.context(),
      content: opening.content(),
      factor: Buffer.alloc(32),
    });
    (h.custody as unknown as { factors: Map<string, unknown> }).factors.set(version.toString("hex"), corrupted);
  }

  test("claim refuses when custody material unavailable", () => {
    // Simulated restart with ephemeral custody: the committed version
    // stands, the material is gone, and dispatch must refuse.
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    (h.custody as unknown as { factors: Map<string, unknown> }).factors.clear();
    const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
    assert.ok((outcome.refusal ?? "").includes("custody"));
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.attempts.get("tx-1")!.state, "authorized");
  });

  test("claim refuses when custody material inconsistent", () => {
    // Presence is not availability: material that does not recompute the
    // commitment it is held under is corruption, not availability.
    const h = new AuthorizedHarness();
    const version = h.setupAuthorized();
    corruptCustody(h, version);
    const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
    assert.ok((outcome.refusal ?? "").includes("inconsistent"));
  });

  test("claim proceeds with present consistent material", () => {
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
  });

  test("durability classes are explicit", () => {
    const { mkdtempSync, rmSync } = require("node:fs") as typeof import("node:fs");
    const { join } = require("node:path") as typeof import("node:path");
    const { tmpdir } = require("node:os") as typeof import("node:os");
    assert.equal(new FactorCustody().durability, "ephemeral");
    const dir = mkdtempSync(join(tmpdir(), "custody-test-"));
    try {
      const durable = new FactorCustody(new SqliteFactorPersistence(join(dir, "c.sqlite")));
      assert.equal(durable.durability, "durable");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("durable custody supports dispatch across restart", () => {
    // The production-shaped composition: correct() persists before commit,
    // a fresh process-lifetime's custody recovers the material from the
    // durable backend, and dispatch proceeds, which ephemeral custody can
    // never honestly offer.
    const { mkdtempSync, rmSync } = require("node:fs") as typeof import("node:fs");
    const { join } = require("node:path") as typeof import("node:path");
    const { tmpdir } = require("node:os") as typeof import("node:os");
    const dir = mkdtempSync(join(tmpdir(), "custody-test-"));
    try {
      const db = join(dir, "custody.sqlite");
      const h = new AuthorizedHarness();
      const custody = new FactorCustody(new SqliteFactorPersistence(db));
      (h as { custody: FactorCustody }).custody = custody;
      (h.service as unknown as { custody: FactorCustody }).custody = custody;
      h.setupAuthorized();
      const reloaded = new FactorCustody(new SqliteFactorPersistence(db));
      (h.service as unknown as { custody: FactorCustody }).custody = reloaded;
      const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
      assert.ok(outcome.accepted, outcome.refusal ?? "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("report carries durability and detects inconsistency", () => {
    const h = new AuthorizedHarness();
    const version = h.setupAuthorized();
    const report = h.service.custodyConsistencyReport();
    assert.equal(report.custodyDurability, "ephemeral");
    assert.ok(report.consistent);
    assert.deepEqual(report.inconsistentCustody, []);
    corruptCustody(h, version);
    const degraded = h.service.custodyConsistencyReport();
    assert.ok(!degraded.consistent);
    assert.deepEqual(degraded.missingCustody, []);
    assert.equal(degraded.inconsistentCustody.length, 1);
  });

  test("established execution never invalidated by custody loss", () => {
    // The temporal table's third row: loss AFTER dispatch is an
    // accountability limitation and nothing more. Execution is
    // established, every trace of custody material vanishes, and
    // reconstruction still carries the execution and the consumption.
    const h = new AuthorizedHarness();
    h.setupAuthorized();
    assert.ok(h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock }).accepted);
    const outcome = h.service.applyExecution({
      eventId: h.eid("exec"),
      transaction: "tx-1",
      reconciliationEvidence: h.reconciliation("tx-1", "execution"),
      nowMs: h.clock,
    });
    assert.ok(outcome.accepted, outcome.refusal ?? "");
    (h.custody as unknown as { factors: Map<string, unknown> }).factors.clear();
    const state = foldLifecycleEvents(h.store.eventsTo());
    assert.equal(state.lineages.get("lineage-1")!.state, "executed");
    assert.equal(state.lineages.get("lineage-1")!.entitlement, "consumed");
    assert.equal(state.attempts.get("tx-1")!.state, "resolved");
  });
});

describe("TestExclusiveExpiryBoundaries", () => {
  // One validity convention across every boundary, pinned at the exact
  // instant: the MMF exclusive-expiry rule is valid_from <= now <
  // valid_until, so the exact instant valid_until is already expired.
  // Each boundary is exercised at the instant before, the exact instant
  // and the instant after. The delta is valid_until - now at evaluation:
  // +1 is the last valid instant, 0 the exact expiry instant, -1 after.

  function plantVersion(h: AuthorizedHarness): Buffer {
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    return foldLifecycleEvents(h.store.eventsTo()).lineages.get("lineage-1")!.headVersion!;
  }

  const cases: [number, boolean][] = [[1, true], [0, false], [-1, false]];

  test("intake exact instant", () => {
    for (const [delta, expected] of cases) {
      const h = new AuthorizedHarness();
      const version = plantVersion(h);
      const artifact = h.approval(version, "approval-1", h.clock + delta);
      const outcome = h.service.intakeApproval({
        eventId: h.eid("appr"), approvalBytes: artifact, proofs: null,
        nowMs: h.clock, sign: h.signAsCustomer,
      });
      assert.equal(outcome.accepted, expected, `intake at valid_until ${delta >= 0 ? "+" : ""}${delta}: ${outcome.refusal}`);
      if (!expected) {
        assert.ok((outcome.refusal ?? "").includes("expired"));
      }
    }
  });

  test("authorization exact instant", () => {
    for (const [delta, expected] of cases) {
      const h = new AuthorizedHarness();
      const version = plantVersion(h);
      const artifact = h.approval(version, "approval-1", h.clock + 100 + delta);
      assert.ok(h.service.intakeApproval({
        eventId: h.eid("appr"), approvalBytes: artifact, proofs: null,
        nowMs: h.clock, sign: h.signAsCustomer,
      }).accepted);
      h.clock += 100;
      const outcome = h.service.authorize({
        eventId: h.eid("authz"), transaction: "tx-1", lineage: "lineage-1",
        version, approvalIdentity: "approval-1",
        authorizationIdentity: "authz-1", nowMs: h.clock,
      });
      assert.equal(outcome.accepted, expected, `authorization at valid_until ${delta >= 0 ? "+" : ""}${delta}: ${outcome.refusal}`);
      if (!expected) {
        assert.ok((outcome.refusal ?? "").includes("validity"));
      }
    }
  });

  test("claim exact instant", () => {
    for (const [delta, expected] of cases) {
      const h = new AuthorizedHarness();
      const version = plantVersion(h);
      const artifact = h.approval(version, "approval-1", h.clock + 100 + delta);
      assert.ok(h.service.intakeApproval({
        eventId: h.eid("appr"), approvalBytes: artifact, proofs: null,
        nowMs: h.clock, sign: h.signAsCustomer,
      }).accepted);
      const authz = h.service.authorize({
        eventId: h.eid("authz"), transaction: "tx-1", lineage: "lineage-1",
        version, approvalIdentity: "approval-1",
        authorizationIdentity: "authz-1", nowMs: h.clock,
      });
      assert.ok(authz.accepted, authz.refusal ?? "");
      h.clock += 100;
      const outcome = h.service.claim({
        eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock,
      });
      assert.equal(outcome.accepted, expected, `claim at valid_until ${delta >= 0 ? "+" : ""}${delta}: ${outcome.refusal}`);
      if (!expected) {
        assert.ok((outcome.refusal ?? "").includes("validity"));
      }
    }
  });
});

describe("TestTemporalAndRecurrenceConformance", () => {
  // Validity-boundary and authenticated-recurrence conformance: approval
  // validity is evaluated at authorization exactly as at intake and claim,
  // and recurrence consumes independently established occurrence identities
  // through occurrence-bound approvals.

  test("approval lapsing between intake and authorization refuses", () => {
    const h = new AuthorizedHarness();
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const artifact = h.approval(version, "approval-1", h.clock + 1000);
    assert.ok(
      h.service.intakeApproval({
        eventId: h.eid("appr"),
        approvalBytes: artifact,
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    h.clock += 2000;
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-1",
      lineage: "lineage-1",
      version,
      approvalIdentity: "approval-1",
      authorizationIdentity: "authz-1",
      nowMs: h.clock,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("validity"));
  });

  test("approval free recurring authorization refuses", () => {
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-x",
      lineage: "lineage-1",
      version: state.lineages.get("lineage-1")!.headVersion!,
      approvalIdentity: null,
      authorizationIdentity: "authz-x",
      nowMs: h.clock,
      occurrenceIdentity: "2027-01",
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("approval"));
  });

  test("cross occurrence approval misuse refuses", () => {
    // One occurrence's approval cannot be spent on another: the binding is
    // the independent establishment of the occurrence.
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const artifact = h.approval(version, "appr-jan", undefined, "2027-01");
    assert.ok(
      h.service.intakeApproval({
        eventId: h.eid("appr"),
        approvalBytes: artifact,
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    const outcome = h.service.authorize({
      eventId: h.eid("authz"),
      transaction: "tx-x",
      lineage: "lineage-1",
      version,
      approvalIdentity: "appr-jan",
      authorizationIdentity: "authz-x",
      nowMs: h.clock,
      occurrenceIdentity: "2027-02",
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("occurrence"));
  });

  test("unbound approval for recurring refused at intake", () => {
    const h = setupRecurring();
    const state = foldLifecycleEvents(h.store.eventsTo());
    const artifact = h.approval(state.lineages.get("lineage-1")!.headVersion!, "appr-unbound");
    const outcome = h.service.intakeApproval({
      eventId: h.eid("appr"),
      approvalBytes: artifact,
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsCustomer,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("occurrence"));
  });

  test("occurrence bound approval for one shot refused at intake", () => {
    const h = new AuthorizedHarness();
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const artifact = h.approval(state.lineages.get("lineage-1")!.headVersion!, "appr-spurious", undefined, "spurious");
    const outcome = h.service.intakeApproval({
      eventId: h.eid("appr"),
      approvalBytes: artifact,
      proofs: null,
      nowMs: h.clock,
      sign: h.signAsCustomer,
    });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("one-shot"));
  });

  test("claim still verifies approval lapse present tense", () => {
    const h = new AuthorizedHarness();
    assert.ok(h.register({}).accepted);
    assert.ok(h.lineage("lineage-1").accepted);
    assert.ok(h.correct("lineage-1", "v1").accepted);
    const state = foldLifecycleEvents(h.store.eventsTo());
    const version = state.lineages.get("lineage-1")!.headVersion!;
    const artifact = h.approval(version, "approval-1", h.clock + 3000);
    assert.ok(
      h.service.intakeApproval({
        eventId: h.eid("appr"),
        approvalBytes: artifact,
        proofs: null,
        nowMs: h.clock,
        sign: h.signAsCustomer,
      }).accepted,
    );
    assert.ok(
      h.service.authorize({
        eventId: h.eid("authz"),
        transaction: "tx-1",
        lineage: "lineage-1",
        version,
        approvalIdentity: "approval-1",
        authorizationIdentity: "authz-1",
        nowMs: h.clock,
      }).accepted,
    );
    h.clock += 4000;
    const outcome = h.service.claim({ eventId: h.eid("claim"), transaction: "tx-1", claimant: "d1", nowMs: h.clock });
    assert.ok(!outcome.accepted);
    assert.ok(outcome.refusal!.includes("validity"));
  });
});
