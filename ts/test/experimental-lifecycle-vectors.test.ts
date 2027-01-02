/** P7 lifecycle golden-vector verification (EXPERIMENTAL): the
 * cross-language mirror. This suite re-drives the real TypeScript service
 * against the inputs recorded in spec/vectors/experimental-lifecycle.json
 * and requires every committed event byte sequence, every proof byte
 * sequence, every applied time and every state digest to reproduce
 * byte-identically against the Python-generated reference. Divergence in
 * either direction is two machines sharing a specification's vocabulary,
 * which the parity contract forbids.
 *
 * The factor seam mirrors the Python generator exactly: the vector file
 * records one fixed blinding factor per correction as an INPUT, and the
 * harness replaces only randomness, never commitment math, by routing
 * creation through createWithFactor with the recorded factor. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

import { encodeArtifact } from "../src/experimental/artifacts";
import { createWithFactor } from "../src/experimental/commitments";
import * as commitmentsModule from "../src/experimental/commitments";
import { FactorCustody, LifecycleService } from "../src/experimental/lifecycle";
import { foldLifecycleEvents, type LifecycleState } from "../src/experimental/lifecyclefold";
import { APPROVAL_ARTIFACT_SCHEMA } from "../src/experimental/lifecycleschemas";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { AuthoritativeStore } from "../src/experimental/store";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

interface VectorStep {
  op: string;
  event_id: string;
  now_ms: number;
  principal?: string;
  authority?: string;
  instruction?: string;
  entitlement?: string;
  recurring?: boolean;
  content_seed?: string;
  authenticated?: boolean;
  lineage?: string;
  factor_index?: number;
  approval_id?: string | null;
  version_of?: { lineage: string };
  valid_until?: number;
  transaction?: string;
  authorization_id?: string;
  occurrence?: string;
  claimant?: string;
  outcome?: string;
  evidence_seed?: string | null;
}

interface VectorRecord {
  event_id: string;
  position: number;
  event_bytes_hex: string;
  proofs: Record<string, string>;
  applied_at_ms: number;
  state_digest: string;
}

interface VectorFile {
  format: string;
  trust_domain: string;
  customer_seed_hex: string;
  recon_seed_hex: string;
  factors_hex: string[];
  steps: VectorStep[];
  records: VectorRecord[];
}

const VECTORS: VectorFile = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/vectors/experimental-lifecycle.json"), "utf8"),
) as VectorFile;

function content(seed: string): Buffer {
  return Buffer.from(`canonical-instruction:${seed}`, "utf8");
}

function sha256(data: Buffer | string): Buffer {
  return createHash("sha256").update(data).digest();
}

/** Canonical JSON serialization matching Python's
 * json.dumps(sort_keys=True, separators=(",", ":")) exactly: object keys
 * sorted recursively, arrays in order, no whitespace. This serialization
 * is the equivalence instrument of the state digest, and any divergence
 * in it diverges every digest. */
function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${parts.join(",")}}`;
}

function stateDigest(state: LifecycleState): string {
  const hx = (b: Buffer | null): string | null => (b === null ? null : b.toString("hex"));

  const registrations = [...state.registrations.entries()]
    .map(([key, value]) => [
      key,
      {
        original_content_commitment: hx(value.originalContentCommitment),
        recurrence_authorization: value.recurrenceAuthorization,
        entitlement_identity: value.entitlementIdentity,
        origination_mode: value.originationMode,
        position: value.position,
      },
    ] as [string, unknown])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const lineages = [...state.lineages.entries()]
    .map(([name, lin]) => [
      name,
      {
        state: lin.state,
        origination_mode: lin.originationMode,
        recurring: lin.recurring,
        head_version: hx(lin.headVersion),
        head_version_number: lin.headVersionNumber,
        entitlement: lin.entitlement,
        entitlement_holder: lin.entitlementHolder,
        halt_reason: lin.haltReason,
        state_entered_at_ms: lin.stateEnteredAtMs,
        position: lin.position,
        awaiting_reconciliation: [...lin.awaitingReconciliation],
        occurrences: lin.occurrences.map((entry) => [...entry]),
      },
    ] as [string, unknown])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const versions = [...state.versions.entries()]
    .map(([key, ver]) => [
      key,
      {
        lineage: ver.lineage,
        version_number: ver.versionNumber,
        predecessor: hx(ver.predecessor),
        content_commitment: hx(ver.contentCommitment),
        retired: ver.retired,
        position: ver.position,
      },
    ] as [string, unknown])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const approvals = [...state.approvals.entries()]
    .map(([id, appr]) => [
      id,
      {
        version_binding: hx(appr.versionBinding),
        approving_authority: appr.approvingAuthority,
        valid_until_ms: appr.validUntilMs,
        occurrence_binding: appr.occurrenceBinding,
        consumed: appr.consumed,
        consuming_authorization: appr.consumingAuthorization,
        position: appr.position,
      },
    ] as [string, unknown])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const attempts = [...state.attempts.entries()]
    .map(([tx, att]) => [
      tx,
      {
        lineage: att.lineage,
        version: hx(att.version),
        state: att.state,
        authorization_identity: att.authorizationIdentity,
        consumed_approval: att.consumedApproval,
        claimant: att.claimant,
        void_cause: att.voidCause,
        authorized_at_ms: att.authorizedAtMs,
        position: att.position,
      },
    ] as [string, unknown])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const observations = state.observations.map((obs) => ({
    transaction: obs.transaction,
    lineage: obs.lineage,
    outcome: obs.outcome,
    evidence_commitment: hx(obs.evidenceCommitment),
    recorded_at_ms: obs.recordedAtMs,
    position: obs.position,
  }));

  const canonical = {
    registrations,
    lineages,
    versions,
    approvals,
    attempts,
    observations,
    events_folded: state.eventsFolded,
  };
  return createHash("sha256").update(canonicalJson(canonical), "utf8").digest("hex");
}

function approvalBytes(version: Buffer, approvalId: string, validUntil: number, occurrence?: string | null): Buffer {
  return encodeArtifact(APPROVAL_ARTIFACT_SCHEMA, {
    approval_identity: approvalId,
    trust_domain: VECTORS.trust_domain,
    version_binding: version,
    approving_authority: "customer-authority",
    valid_until_ms: validUntil,
    occurrence_binding: occurrence ?? null,
  } as never);
}

describe("lifecycle golden vectors", () => {
  test("format and inputs pinned", () => {
    assert.equal(VECTORS.format, "experimental-lifecycle-vectors-v1");
    assert.equal(VECTORS.steps.length, 29);
    assert.equal(VECTORS.records.length, 29);
  });

  test("every event, proof and state digest reproduces byte-identically", () => {
    // The deterministic factor seam: replace the module's createCommitment
    // export with a queue-consuming wrapper around createWithFactor, the
    // same internal construction the production path uses. Compiled CJS
    // resolves the imported binding as a property lookup at call time, so
    // the service observes the replacement exactly as Python's lazy import
    // observes the monkeypatched module attribute.
    const factors = VECTORS.factors_hex.map((f) => Buffer.from(f, "hex"));
    const queue = [...factors];
    const original = (commitmentsModule as Record<string, unknown>)["createCommitment"];
    (commitmentsModule as Record<string, unknown>)["createCommitment"] = (
      profile: string,
      purpose: string,
      slot: string,
      contextBytes: Buffer,
      contentBytes: Buffer,
    ) => {
      if (queue.length === 0) {
        throw new Error("factor queue exhausted: scenario and vector inputs diverge");
      }
      return createWithFactor(profile, purpose, slot, contextBytes, contentBytes, queue.shift()!);
    };

    try {
      const store = new AuthoritativeStore();
      const custody = new FactorCustody();
      const customerKey = privateKeyFromSeedHex(VECTORS.customer_seed_hex);
      const customerVkHex = publicKeyHex(customerKey);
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
      const reconKey = privateKeyFromSeedHex(VECTORS.recon_seed_hex);
      const reconVkHex = publicKeyHex(reconKey);
      const reconciliationVerifier = ({ transaction, outcome, evidence }: {
        transaction: string;
        outcome: string;
        evidence: Buffer;
        state: unknown;
      }): true | string => {
        const payload = Buffer.from(`${transaction}:${outcome}`);
        const decision = verifyPayload(reconVkHex, evidence, {
          expectedProfile: PROFILE_ED25519,
          purpose: "reconciliation-outcome",
          payloadBytes: payload,
          expectedSigner: "reconciliation-authority",
        });
        return decision.valid ? true : `evidence invalid: ${decision.reason}`;
      };
      const reconEvidence = (transaction: string, outcome: string): Buffer =>
        signPayload(reconKey, {
          profile: PROFILE_ED25519,
          purpose: "reconciliation-outcome",
          signer: "reconciliation-authority",
          keyVersion: 1,
          payloadBytes: Buffer.from(`${transaction}:${outcome}`),
        });
      const service = new LifecycleService(store, custody, {
        trustDomain: VECTORS.trust_domain,
        authorityVerifier: verifier,
        presentTense: {
          mandateValidity: () => true,
          revocationEffectiveness: () => true,
          anchoringAssurance: () => true,
        },
        reconciliationVerifier,
      });
      const sign = (actBytes: Buffer): Record<string, Buffer | null> => ({
        authority: signPayload(customerKey, {
          profile: PROFILE_ED25519,
          purpose: "lifecycle-act",
          signer: "customer-authority",
          keyVersion: 1,
          payloadBytes: actBytes,
        }),
      });

      VECTORS.steps.forEach((step, index) => {
        const expected = VECTORS.records[index];
        assert.equal(step.event_id, expected.event_id, "step/record ordering diverges");
        const now = step.now_ms;
        let outcome;
        switch (step.op) {
          case "register":
            outcome = service.registerOrigination({
              eventId: step.event_id,
              principalIdentity: step.principal!,
              originationAuthority: step.authority!,
              instructionIdentifier: step.instruction!,
              originalContentCommitment: sha256(content(step.content_seed!)),
              recurrenceAuthorization: step.recurring!,
              entitlementIdentity: step.entitlement!,
              authenticated: step.authenticated!,
              proofs: null,
              nowMs: now,
              sign: step.authenticated! ? sign : null,
            });
            break;
          case "lineage":
            outcome = service.registerLineage({
              eventId: step.event_id,
              lineage: step.lineage!,
              principalIdentity: step.principal!,
              originationAuthority: step.authority!,
              instructionIdentifier: step.instruction!,
              recurring: false,
              proofs: null,
              nowMs: now,
            });
            break;
          case "correct":
            outcome = service.correct({
              eventId: step.event_id,
              lineage: step.lineage!,
              contentBytes: content(step.content_seed!),
              proofs: null,
              nowMs: now,
              sign,
            });
            break;
          case "intake": {
            const state = foldLifecycleEvents(store.eventsTo());
            const version = state.lineages.get(step.version_of!.lineage)!.headVersion!;
            outcome = service.intakeApproval({
              eventId: step.event_id,
              approvalBytes: approvalBytes(version, step.approval_id!, step.valid_until!, step.occurrence),
              proofs: null,
              nowMs: now,
              sign,
            });
            break;
          }
          case "authorize": {
            const state = foldLifecycleEvents(store.eventsTo());
            const version = state.lineages.get(step.lineage!)!.headVersion!;
            outcome = service.authorize({
              eventId: step.event_id,
              transaction: step.transaction!,
              lineage: step.lineage!,
              version,
              approvalIdentity: step.approval_id ?? null,
              authorizationIdentity: step.authorization_id!,
              nowMs: now,
              occurrenceIdentity: step.occurrence ?? null,
            });
            break;
          }
          case "claim":
            outcome = service.claim({
              eventId: step.event_id,
              transaction: step.transaction!,
              claimant: step.claimant!,
              nowMs: now,
            });
            break;
          case "observe":
            outcome = service.recordObservation({
              eventId: step.event_id,
              transaction: step.transaction!,
              outcome: step.outcome!,
              evidenceCommitment: step.evidence_seed ? sha256(content(step.evidence_seed)) : null,
              nowMs: now,
            });
            break;
          case "execute":
            outcome = service.applyExecution({
              eventId: step.event_id,
              transaction: step.transaction!,
              reconciliationEvidence: reconEvidence(step.transaction!, "execution"),
              nowMs: now,
            });
            break;
          case "reversal":
            outcome = service.applyReversal({
              eventId: step.event_id,
              transaction: step.transaction!,
              reconciliationEvidence: reconEvidence(step.transaction!, "reversal"),
              nowMs: now,
            });
            break;
          case "cancel":
            outcome = service.cancel({
              eventId: step.event_id,
              lineage: step.lineage!,
              proofs: null,
              nowMs: now,
              sign,
            });
            break;
          default:
            throw new Error(`unknown scenario op ${step.op}`);
        }

        assert.ok(outcome.accepted, `scenario step ${step.event_id} (${step.op}) refused: ${outcome.refusal}`);
        const events = store.eventsTo();
        const applied = events[events.length - 1];
        assert.equal(
          applied.eventBytes.toString("hex"),
          expected.event_bytes_hex,
          `canonical event bytes diverge at ${step.event_id}`,
        );
        const proofsHex: Record<string, string> = {};
        for (const [role, proof] of Object.entries(applied.proofs)) {
          proofsHex[role] = proof === null ? "" : proof.toString("hex");
        }
        assert.deepEqual(proofsHex, expected.proofs, `proof bytes diverge at ${step.event_id}`);
        assert.equal(applied.appliedAtMs, expected.applied_at_ms, `applied time diverges at ${step.event_id}`);
        const state = foldLifecycleEvents(store.eventsTo());
        assert.equal(
          stateDigest(state),
          expected.state_digest,
          `state history diverges at ${step.event_id}`,
        );
      });
    } finally {
      (commitmentsModule as Record<string, unknown>)["createCommitment"] = original;
    }
  });
});
