/**
 * PQ-E checkpoint coverage — spec/drafts/vectors/pq-checkpoint-coverage.json.
 * Mirrors tests/test_pq_coverage.py: same vectors, same mutations, same verdicts.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import { EvidenceRecord } from "../src/models";
import { Checkpoint, verifyCheckpointCoverage } from "../src/pq";

const VECTOR = JSON.parse(
  readFileSync(
    path.resolve(__dirname, "../../../spec/drafts/vectors/pq-checkpoint-coverage.json"),
    "utf8",
  ),
)[0]; // the file is a list per directory convention; coverage is one group entry

function reconstruct(entry: any): EvidenceRecord {
  return new EvidenceRecord({
    mandateId: entry.mandate_id,
    agent: entry.agent,
    payee: entry.payee,
    amount: entry.amount,
    allowed: entry.allowed,
    check: entry.check,
    status: entry.status,
    currency: entry.currency,
    txId: entry.tx_id,
    event: entry.event,
    reference: entry.reference,
    timestamp: entry.timestamp,
    prevHash: entry.expected_prev_hash,
    detail: "",
  });
}

function pristineChain(): EvidenceRecord[] {
  return VECTOR.chain.map(reconstruct);
}

function pristineCheckpoint(): Checkpoint {
  const cp = VECTOR.checkpoint;
  return new Checkpoint({
    headHash: cp.head_hash,
    recordCount: cp.record_count,
    timestamp: cp.timestamp,
    pqAlgorithm: "ML-DSA-87",
    pqPublicKey: VECTOR.mldsa87_public_key_hex,
    pqSignature: cp.mldsa87_signature_deterministic,
  });
}

function applyMutation(
  chain: EvidenceRecord[],
  checkpoint: Checkpoint,
  mutation: any,
): [EvidenceRecord[], Checkpoint] {
  const mutated = [...chain];
  switch (mutation.op) {
    case "none":
      break;
    case "set_field": {
      const original = mutated[mutation.index];
      const init: any = {
        mandateId: original.mandateId,
        agent: original.agent,
        payee: original.payee,
        amount: original.amount,
        allowed: original.allowed,
        check: original.check,
        status: original.status,
        currency: original.currency,
        txId: original.txId,
        event: original.event,
        reference: original.reference,
        timestamp: original.timestamp,
        prevHash: original.prevHash,
        detail: original.detail,
      };
      const fieldMap: Record<string, string> = {
        amount: "amount",
        payee: "payee",
      };
      init[fieldMap[mutation.field] ?? mutation.field] = mutation.value;
      mutated[mutation.index] = new EvidenceRecord(init);
      break;
    }
    case "truncate":
      return [mutated.slice(0, mutation.length), checkpoint];
    case "swap": {
      const tmp = mutated[mutation.a];
      mutated[mutation.a] = mutated[mutation.b];
      mutated[mutation.b] = tmp;
      break;
    }
    case "checkpoint_count":
      return [
        mutated,
        new Checkpoint({
          headHash: checkpoint.headHash,
          recordCount: mutation.value,
          timestamp: checkpoint.timestamp,
          pqAlgorithm: checkpoint.pqAlgorithm,
          pqPublicKey: checkpoint.pqPublicKey,
          pqSignature: checkpoint.pqSignature,
        }),
      ];
    default:
      throw new Error(`unknown mutation op: ${mutation.op}`);
  }
  return [mutated, checkpoint];
}

test("record reconstruction matches pinned hashes", () => {
  const chain = pristineChain();
  for (let i = 0; i < VECTOR.chain.length; i++) {
    assert.equal(
      chain[i].hash,
      VECTOR.chain[i].expected_hash,
      `record ${i}: reconstructed hash diverged — canonical serialization drifted`,
    );
  }
});

test("every coverage case", () => {
  for (const c of VECTOR.cases) {
    const [chain, checkpoint] = applyMutation(pristineChain(), pristineCheckpoint(), c.mutation);
    const got = verifyCheckpointCoverage(checkpoint, chain);
    assert.equal(got, c.expected_coverage, `${c.id}: coverage=${got}, expected ${c.expected_coverage} — ${c.note}`);
  }
});

test("checkpoint payload reconstructs byte-identically", () => {
  // the signed payload is a canonical artifact: fractional timestamp rendering
  // inside it must produce the same bytes in every implementation
  const cp = pristineCheckpoint();
  assert.equal(cp.payload().toString("hex"), VECTOR.checkpoint.payload_hex);
});

test("mutation corpus is not vacuous", () => {
  const negatives = VECTOR.cases.filter((c: any) => !c.expected_coverage);
  assert.ok(negatives.length >= 4, "coverage corpus must be predominantly negative");
});
