/** P6 production evidence integration tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { EvidenceLog } from "../src/evidence";
import {
  IntegrationError,
  anchorArtifactDigest,
  recordTrustAnchor,
} from "../src/experimental/evidenceintegration";
import { EvidenceRecord } from "../src/models";

const DIGEST = "ab".repeat(32);
const DIGEST2 = "cd".repeat(32);

function plainFields() {
  return {
    mandateId: "m-1",
    agent: "agent",
    payee: "payee",
    amount: 1000,
    allowed: true,
    check: "cap",
    timestamp: 1700000000.0,
    txId: "tx-1",
    event: "DECISION",
    currency: "USD",
  };
}

describe("schema invariants", () => {
  test("anchor digest only on trust-anchor", () => {
    assert.throws(
      () =>
        new EvidenceRecord({
          mandateId: "m",
          agent: "a",
          payee: "p",
          amount: 1,
          allowed: true,
          check: "c",
          timestamp: 1.0,
          prevHash: "0".repeat(64),
          event: "DECISION",
          anchorDigest: DIGEST,
        }),
      /only valid on TRUST-ANCHOR/,
    );
  });

  test("trust-anchor requires digest", () => {
    assert.throws(
      () =>
        new EvidenceRecord({
          mandateId: "",
          agent: "",
          payee: "",
          amount: null,
          allowed: false,
          check: "",
          timestamp: 1.0,
          prevHash: "0".repeat(64),
          event: "TRUST-ANCHOR",
        }),
      /meaningless/,
    );
  });

  test("digest format enforced", () => {
    assert.throws(
      () =>
        new EvidenceRecord({
          mandateId: "",
          agent: "",
          payee: "",
          amount: null,
          allowed: false,
          check: "",
          timestamp: 1.0,
          prevHash: "0".repeat(64),
          event: "TRUST-ANCHOR",
          anchorDigest: "nothex",
        }),
      /lowercase hex SHA-256/,
    );
  });
});

describe("additive versioning", () => {
  test("plain records byte identical", () => {
    const record = new EvidenceRecord({ ...plainFields(), prevHash: "0".repeat(64) });
    assert.equal(record.canonicalPayload().includes("MMF-TRUST-ANCHOR"), false);
    assert.ok(record.canonicalPayload().endsWith("64:" + "0".repeat(64)));
  });

  test("anchor record tagged canonical form", () => {
    const record = new EvidenceRecord({
      mandateId: "",
      agent: "",
      payee: "",
      amount: null,
      allowed: false,
      check: "trust-anchor",
      timestamp: 1.0,
      prevHash: "0".repeat(64),
      event: "TRUST-ANCHOR",
      anchorDigest: DIGEST,
    });
    assert.ok(record.canonicalPayload().includes("MMF-TRUST-ANCHOR-v1"));
    assert.ok(record.canonicalPayload().includes(DIGEST));
  });
});

describe("chain integration", () => {
  test("mixed chain verifies", () => {
    const log = new EvidenceLog();
    log.append(plainFields());
    const artifact = Buffer.from("the-canonical-anchor-artifact-bytes");
    const record = recordTrustAnchor(log, artifact, 1700000001.0);
    log.append({ ...plainFields(), amount: 200, txId: "tx-2", timestamp: 1700000002.0 });
    assert.equal(log.records.length, 3);
    assert.equal(log.verifyChain(), true);
    assert.equal(record.anchorDigest, anchorArtifactDigest(artifact));
    assert.equal(record.event, "TRUST-ANCHOR");
  });

  test("anchor tampering breaks chain", () => {
    const log = new EvidenceLog();
    recordTrustAnchor(log, Buffer.from("artifact"), 1700000001.0);
    log.append({ ...plainFields(), timestamp: 1700000002.0 });
    log.records[0].anchorDigest = DIGEST2;
    assert.equal(log.verifyChain(), false);
  });

  test("integration input validation", () => {
    const log = new EvidenceLog();
    assert.throws(() => recordTrustAnchor(log, Buffer.alloc(0), 1.0), IntegrationError);
    assert.throws(() => recordTrustAnchor("not-a-log" as never, Buffer.from("a"), 1.0), IntegrationError);
  });
});
