/**
 * Regenerate the cross-verification fixture signed by the TypeScript
 * implementation under the v0.6 canonical contract. The Python gate consumes
 * it. Hedged production-mode ML-DSA signatures only — node:crypto exposes no
 * deterministic mode at all, which enforces the draft's hedged-signing rule
 * structurally.
 */

import { writeFileSync } from "node:fs";

import { Mandate, Bounds } from "./src/models";
import {
  CONTEXT_CHECKPOINT,
  checkpointPayload,
  issueCredential,
  keypairFromSeed,
  publicKeyHex,
  sign,
} from "./src/pq";

const ED_SEED = "01".repeat(32);
const PQ_SEED = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");

function main() {
  const pqKey = keypairFromSeed(PQ_SEED);
  const m = new Mandate(
    "alice@corp",
    "procurement-bot",
    new Bounds({
      maxAmount: 50000,
      currency: "GBP",
      allowedPayees: ["tesco.com", "amazon.co.uk"],
      expiresInDays: 30,
      velocityLimit: 10,
      totalBudget: 200000,
      budgetWindowDays: 30,
    }),
    { mandateId: "m-root", issuedAt: 1700000000.0 },
  );
  const cred = issueCredential(m, ED_SEED, pqKey);

  const head = "cd".repeat(32);
  const cpPayload = checkpointPayload(head, 5, 1700000500.0);
  const cpSig = sign(cpPayload, pqKey, CONTEXT_CHECKPOINT);

  const fixture = [{
    id: "PQ-XV-TS-1",
    kind: "pq-cross-verification",
    status: "EXPERIMENTAL",
    note:
      "Hybrid credential and checkpoint signed by the TypeScript implementation " +
      "(node:crypto OpenSSL, HEDGED production mode) under the MMF v0.6 canonical " +
      "contract. The Python implementation MUST verify both. Verification time " +
      "1700000100.0 is inside the validity window.",
    inputs: {
      mandate: {
        mandate_id: "m-root", principal: "alice@corp", agent: "procurement-bot",
        issued_at: 1700000000.0, parent_mandate_id: "",
        bounds: {
          max_amount: 50000, currency: "GBP",
          allowed_payees: ["tesco.com", "amazon.co.uk"],
          expires_in_days: 30, velocity_limit: 10,
          total_budget: 200000, budget_window_days: 30,
        },
      },
      verify_at: 1700000100.0,
    },
    credential: {
      mandate_id: cred.mandateId,
      agent: cred.agent,
      bounds_hash: cred.boundsHash,
      expires_at_ms: cred.expiresAtMs,
      signature: cred.signature,
      public_key: cred.publicKey,
      pq_algorithm: cred.pqAlgorithm,
      pq_public_key: cred.pqPublicKey,
      pq_signature: cred.pqSignature,
      profile: cred.profile,
      credential_format: cred.credentialFormat,
    },
    checkpoint: {
      head_hash: head,
      record_count: 5,
      timestamp: 1700000500.0,
      pq_algorithm: "ML-DSA-87",
      pq_public_key: publicKeyHex(pqKey),
      pq_signature: cpSig,
      profile: "MMF-PQ-HYBRID-1",
    },
    expected: { credential_valid: true, checkpoint_valid: true },
  }];
  writeFileSync("../spec/drafts/vectors/pq-cross-node.json", JSON.stringify(fixture, null, 1) + "\n");
  console.log("regenerated pq-cross-node.json under v0.6");
}

main();
