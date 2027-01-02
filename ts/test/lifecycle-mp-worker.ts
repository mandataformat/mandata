/** P7 multi-process worker (EXPERIMENTAL). One child process performing
 * exactly one lifecycle act against the shared SQLite-backed store,
 * mirroring the Python worker. Real signature verification everywhere:
 * the actor wall is never decoration, not even in a serialization-focused
 * campaign. Not a test file itself; forked by the campaign tests. */

import { createHash } from "node:crypto";

import { FactorCustody, LifecycleService, SqliteFactorPersistence } from "../src/experimental/lifecycle";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

const NOW = 1_700_000_000_000;
const DOMAIN = "multiprocess-test";
const CUSTOMER_SEED_HEX = "01".repeat(32);

const customerKey = privateKeyFromSeedHex(CUSTOMER_SEED_HEX);
const customerVkHex = publicKeyHex(customerKey);

function verifier(actBytes: Buffer, proofs: Record<string, Buffer | null>): true | string {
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
}

function signAsCustomer(actBytes: Buffer): Record<string, Buffer | null> {
  return {
    authority: signPayload(customerKey, {
      profile: PROFILE_ED25519,
      purpose: "lifecycle-act",
      signer: "customer-authority",
      keyVersion: 1,
      payloadBytes: actBytes,
    }),
  };
}

function content(seed: string): Buffer {
  return Buffer.from(`canonical-instruction:${seed}`, "utf8");
}

function sha256(data: Buffer | string): Buffer {
  return createHash("sha256").update(data).digest();
}

interface Task {
  mode: "setup" | "claim" | "authorize";
  path: string;
  custodyPath: string;
  worker?: number;
  versionHex?: string;
}

function makeService(store: SqliteAuthoritativeStore, custodyPath: string): LifecycleService {
  // Custody is DURABLE and shared across every process through one
  // backend, exactly the production-shaped composition the custody
  // architecture describes: the version-recording process persists
  // opening material before its commit, and the dispatching processes
  // recover it through the same durable backend, because the claim
  // boundary now refuses dispatch whose mandatory custody material is
  // unavailable. Ephemeral custody cannot cross a process boundary at
  // all, which is precisely why the enforcement distinguishes it.
  return new LifecycleService(store, new FactorCustody(new SqliteFactorPersistence(custodyPath)), {
    trustDomain: DOMAIN,
    authorityVerifier: verifier,
    // Each worker process wires its own present-tense composition, exactly
    // as the Python mirror does: the consumption happens inside the
    // serialized boundary, and multi-process conservation is precisely
    // what it must not weaken. The determinations are harness stand-ins.
    presentTense: {
      mandateValidity: () => true,
      revocationEffectiveness: () => true,
      anchoringAssurance: () => true,
    },
  });
}

process.on("message", (task: Task) => {
  try {
    const store = new SqliteAuthoritativeStore(task.path);
    const service = makeService(store, task.custodyPath);
    if (task.mode === "setup") {
      const reg = service.registerOrigination({
        eventId: "reg-1",
        principalIdentity: "p",
        originationAuthority: "a",
        instructionIdentifier: "i",
        originalContentCommitment: sha256(content("original")),
        recurrenceAuthorization: false,
        entitlementIdentity: "lineage-1",
        authenticated: false,
        proofs: null,
        nowMs: NOW,
      });
      if (!reg.accepted) {
        throw new Error(`setup registration refused: ${reg.refusal}`);
      }
      const lin = service.registerLineage({
        eventId: "lin-1",
        lineage: "lineage-1",
        principalIdentity: "p",
        originationAuthority: "a",
        instructionIdentifier: "i",
        recurring: false,
        proofs: null,
        nowMs: NOW,
      });
      if (!lin.accepted) {
        throw new Error(`setup lineage refused: ${lin.refusal}`);
      }
      const ver = service.correct({
        eventId: "ver-1",
        lineage: "lineage-1",
        contentBytes: content("v1"),
        proofs: null,
        nowMs: NOW,
        sign: signAsCustomer,
      });
      if (!ver.accepted) {
        throw new Error(`setup correction refused: ${ver.refusal}`);
      }
      store.close();
      process.send!({ status: "setup-done" });
      process.exit(0);
    }
    if (task.mode === "claim") {
      const outcome = service.claim({
        eventId: `claim-w${task.worker}`,
        transaction: "tx-1",
        claimant: `worker-${task.worker}`,
        nowMs: NOW + 1000,
      });
      store.close();
      process.send!({ status: "done", accepted: outcome.accepted, refusal: outcome.refusal });
      process.exit(0);
    }
    const outcome = service.authorize({
      eventId: `authz-w${task.worker}`,
      transaction: `tx-w${task.worker}`,
      lineage: "lineage-1",
      version: Buffer.from(task.versionHex!, "hex"),
      approvalIdentity: null,
      authorizationIdentity: `authz-w${task.worker}`,
      nowMs: NOW + 1000,
      occurrenceIdentity: null,
    });
    store.close();
    process.send!({ status: "done", accepted: outcome.accepted, refusal: outcome.refusal });
    process.exit(0);
  } catch (exc) {
    process.send!({ status: "error", error: `${(exc as Error).name}: ${(exc as Error).message}` });
    process.exit(1);
  }
});
