/**
 * EXPERIMENTAL — MMF-PQ-HYBRID-1 hybrid credential + checkpoint tests.
 *
 * Mirrors tests/test_pq.py in the Python reference: same vectors, same
 * verdicts, same reasons. Runs only when the runtime can do ML-DSA-87
 * (Node >= 24.8 with OpenSSL 3.5+); on older Node the suite skips itself.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  Bounds,
  Credential,
  EvidenceLog,
  Mandate,
  issueCredential as issueClassic,
  privateKeyFromSeedHex,
  publicKeyHex as edPublicKeyHexFromKey,
  verifyHex,
  verifyCredential as verifyClassic,
} from "../src/index";
import {
  Checkpoint,
  PQCredential,
  PROFILE_CLASSIC,
  PROFILE_DOWNGRADE,
  PROFILE_HYBRID,
  checkpointDue,
  generateKeypair,
  hasMldsa,
  hybridPayload,
  issueCredential,
  keypairFromSeed,
  publicKeyHex,
  sign,
  signCheckpoint,
  verify,
  verifyAnyCredential,
  verifyCheckpoint,
  verifyCheckpointCoverage,
  verifyCredential,
  CONTEXT_CREDENTIAL,
} from "../src/pq";

const DRAFT = path.resolve(__dirname, "../../../spec/drafts/vectors");
const PQ_SIGN = JSON.parse(readFileSync(path.join(DRAFT, "pq-credential-sign.json"), "utf8"));
const PQ_POLICY = JSON.parse(readFileSync(path.join(DRAFT, "pq-credential-policy.json"), "utf8"));

const ED_SEED = "01".repeat(32);
const PQ_SEED = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");

function make() {
  const pqKey = keypairFromSeed(PQ_SEED);
  const m = new Mandate(
    "user:alice",
    "agent:bot",
    new Bounds({ maxAmount: 500, currency: "GBP", allowedPayees: ["store.example"] }),
    { issuedAt: Math.floor(Date.now() / 1000) - 60 },  // exact integer seconds: exact ms conversion
  );
  const cred = issueCredential(m, ED_SEED, pqKey);
  return { pqKey, m, cred };
}

const describe = hasMldsa() ? test : test.skip;

describe("pq: hybrid credentials", async (t) => {
  await t.test("hybrid credential verifies", () => {
    const { cred, m } = make();
    const pub = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const [ok, reason] = verifyCredential(cred, m, pub, cred.pqPublicKey);
    assert.ok(ok, reason);
    assert.equal(reason, "credential valid");
  });

  await t.test("rejects wrong ed25519 component", () => {
    const { cred, m } = make();
    const forged = new PQCredential({
      mandateId: cred.mandateId,
      agent: cred.agent,
      boundsHash: cred.boundsHash,
      expiresAtMs: cred.expiresAtMs,
      signature: "00" + cred.signature.slice(2),
      publicKey: cred.publicKey,
      pqAlgorithm: cred.pqAlgorithm,
      pqPublicKey: cred.pqPublicKey,
      pqSignature: cred.pqSignature,
    });
    const pub = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const [ok, reason] = verifyCredential(forged, m, pub, cred.pqPublicKey);
    assert.equal(ok, false);
    assert.equal(reason, "invalid ed25519 signature");
  });

  await t.test("rejects wrong ml-dsa component", () => {
    const { cred, m } = make();
    const other = generateKeypair();
    const forged = new PQCredential({
      mandateId: cred.mandateId,
      agent: cred.agent,
      boundsHash: cred.boundsHash,
      expiresAtMs: cred.expiresAtMs,
      signature: cred.signature,
      publicKey: cred.publicKey,
      pqAlgorithm: cred.pqAlgorithm,
      pqPublicKey: cred.pqPublicKey,
      pqSignature: sign(cred.payload(), other, CONTEXT_CREDENTIAL),
    });
    const pub = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const [ok, reason] = verifyCredential(forged, m, pub, cred.pqPublicKey);
    assert.equal(ok, false);
    assert.equal(reason, "invalid ml-dsa signature");
  });

  await t.test("classic credential under hybrid requirement is PROFILE_DOWNGRADE", () => {
    const { m } = make();
    const classic = issueClassic(m, ED_SEED);
    const pub = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const { cred } = make();
    const [ok, reason] = verifyAnyCredential(classic, m, pub, cred.pqPublicKey, PROFILE_HYBRID);
    assert.equal(ok, false);
    assert.equal(reason, PROFILE_DOWNGRADE);
  });

  await t.test("stripped hybrid is PROFILE_DOWNGRADE", () => {
    const { cred, m } = make();
    const stripped = new PQCredential({
      mandateId: cred.mandateId,
      agent: cred.agent,
      boundsHash: cred.boundsHash,
      expiresAtMs: cred.expiresAtMs,
      signature: cred.signature,
      publicKey: cred.publicKey,
      pqAlgorithm: cred.pqAlgorithm,
      pqPublicKey: "",
      pqSignature: "",
    });
    const pub = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const [ok, reason] = verifyAnyCredential(stripped, m, pub, cred.pqPublicKey, PROFILE_HYBRID);
    assert.equal(ok, false);
    assert.equal(reason, PROFILE_DOWNGRADE);
  });

  await t.test("cross-profile replay fails through the classic path", () => {
    const { cred, m } = make();
    const pub = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    // The hybrid artifact duck-types as a classic credential; the verifier
    // constructs the classic payload itself, so the hybrid signature MUST fail.
    const [ok, reason] = verifyClassic(cred as unknown as Credential, m, pub);
    assert.equal(ok, false);
    assert.equal(reason, "invalid signature");
  });
});

describe("pq: checkpoints", async (t) => {
  await t.test("sign, verify, coverage", () => {
    const log = new EvidenceLog();
    for (let i = 0; i < 5; i++) {
      log.append({ mandateId: "m-1", agent: "agent:bot", payee: "store.example", amount: 100, allowed: true, check: "", txId: `tx-${i}` });
    }
    const pqKey = keypairFromSeed(PQ_SEED);
    const cp = signCheckpoint(log.headHash, log.records.length, pqKey, 1700000000.0);
    const [ok, reason] = verifyCheckpoint(cp, cp.pqPublicKey);
    assert.ok(ok, reason);
    assert.equal(reason, "checkpoint valid");
    assert.ok(verifyCheckpointCoverage(cp, log.records));
  });

  await t.test("coverage detects rewrite", () => {
    const log = new EvidenceLog();
    for (let i = 0; i < 5; i++) {
      log.append({ mandateId: "m-1", agent: "agent:bot", payee: "store.example", amount: 100, allowed: true, check: "", txId: `tx-${i}` });
    }
    const pqKey = keypairFromSeed(PQ_SEED);
    const cp = signCheckpoint(log.headHash, log.records.length, pqKey, 1700000000.0);
    const tampered = log.records.map((r, i) => {
      if (i !== 2) return r;
      const copy = new (r.constructor as any)(r);
      copy.amount = 999999;
      return copy;
    });
    assert.equal(verifyCheckpointCoverage(cp, tampered), false);
  });

  await t.test("cadence", () => {
    assert.ok(checkpointDue(0, 0, true));
    assert.ok(checkpointDue(1000, 10));
    assert.ok(!checkpointDue(999, 10));
    assert.ok(checkpointDue(3, 24 * 3600));
    assert.ok(!checkpointDue(3, 24 * 3600 - 1));
  });
});

describe("pq: signature vectors", async (t) => {
  for (const v of PQ_SIGN) {
    await t.test(v.id, () => {
      const pqKey = keypairFromSeed(Buffer.from(v.mldsa87_seed_hex, "hex"));
      assert.equal(publicKeyHex(pqKey), v.mldsa87_public_key_hex);

      const payload = hybridPayload(v.inputs.mandate_id, v.inputs.agent, v.inputs.bounds_hash, v.inputs.expires_at_ms);
      assert.equal(payload.toString("hex"), v.expected.payload_hex);

      // Ed25519 component: reproduce + verify through the raw primitives.
      const edKey = privateKeyFromSeedHex(v.ed25519_seed_hex);
      assert.equal(edPublicKeyHexFromKey(edKey), v.ed25519_public_key_hex);
      const okEd = verifyHex(v.ed25519_public_key_hex, payload, v.expected.ed25519_signature);
      const okPq = verify(v.mldsa87_public_key_hex, payload, v.expected.mldsa87_signature_deterministic, CONTEXT_CREDENTIAL);
      assert.equal(okEd && okPq, v.expected.valid);
    });
  }
});

describe("pq: policy vectors", async (t) => {
  function buildMandate(spec: any): Mandate {
    const b = spec.bounds;
    return new Mandate(
      spec.principal,
      spec.agent,
      new Bounds({
        maxAmount: b.max_amount,
        currency: b.currency,
        allowedPayees: b.allowed_payees,
        expiresInDays: b.expires_in_days,
        velocityLimit: b.velocity_limit,
        totalBudget: b.total_budget,
        budgetWindowDays: b.budget_window_days,
      }),
      { mandateId: spec.mandate_id, issuedAt: spec.issued_at },
    );
  }

  function buildArtifact(spec: any): Credential | PQCredential {
    if (spec.profile === "MMF-PQ-HYBRID-1") {
      return new PQCredential({
        mandateId: spec.mandate_id,
        agent: spec.agent,
        boundsHash: spec.bounds_hash,
        expiresAtMs: spec.expires_at_ms,
        signature: spec.signature,
        publicKey: spec.public_key,
        pqAlgorithm: spec.pq_algorithm ?? "",
        pqPublicKey: spec.pq_public_key ?? "",
        pqSignature: spec.pq_signature ?? "",
        ...(spec.credential_format !== undefined ? { credentialFormat: spec.credential_format } : {}),
      });
    }
    return new Credential({
      mandateId: spec.mandate_id,
      agent: spec.agent,
      boundsHash: spec.bounds_hash,
      expiresAtMs: spec.expires_at_ms,
      signature: spec.signature,
      publicKey: spec.public_key,
      ...(spec.credential_format !== undefined ? { credentialFormat: spec.credential_format } : {}),
    });
  }

  for (const v of PQ_POLICY) {
    await t.test(v.id, () => {
      const mandate = buildMandate(v.inputs.mandate);
      const artifact = buildArtifact(v.inputs.artifact);
      const cfg = v.inputs.verifier;
      const [ok, reason] = verifyAnyCredential(
        artifact,
        mandate,
        cfg.expected_public_key,
        cfg.expected_pq_public_key,
        cfg.min_profile,
        v.inputs.mandate.issued_at + 100,
      );
      assert.equal(ok, v.expected.valid, `${v.id}: got (${ok}, ${reason})`);
      assert.equal(reason, v.expected.reason, `${v.id}: reason`);
    });
  }
});

describe("pq: cross-verification with the Python implementation", async (t) => {
  await t.test("node verifies python-signed hedged credential and checkpoint (PQ-XV-PY-1)", () => {
    const fixture = JSON.parse(readFileSync(path.join(DRAFT, "pq-cross-python.json"), "utf8"))[0];
    const fc = fixture.credential;
    const artifact = new PQCredential({
      mandateId: fc.mandate_id,
      agent: fc.agent,
      boundsHash: fc.bounds_hash,
      expiresAtMs: fc.expires_at_ms,
      signature: fc.signature,
      publicKey: fc.public_key,
      pqAlgorithm: fc.pq_algorithm,
      pqPublicKey: fc.pq_public_key,
      pqSignature: fc.pq_signature,
    });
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
    const [okCred, reasonCred] = verifyCredential(artifact, m, fc.public_key, fc.pq_public_key, 1700000100.0);
    assert.ok(okCred, reasonCred);
    assert.equal(reasonCred, "credential valid");

    const fcp = fixture.checkpoint;
    const cp = new Checkpoint({
      headHash: fcp.head_hash,
      recordCount: fcp.record_count,
      timestamp: fcp.timestamp,
      pqAlgorithm: fcp.pq_algorithm,
      pqPublicKey: fcp.pq_public_key,
      pqSignature: fcp.pq_signature,
    });
    const [okCp, reasonCp] = verifyCheckpoint(cp, fcp.pq_public_key);
    assert.ok(okCp, reasonCp);
    assert.equal(reasonCp, "checkpoint valid");
  });

  await t.test("node verifies the deterministic vector sig; hedged node sig is verify-compatible", () => {
    const v = PQ_SIGN[0];
    const payload = Buffer.from(v.expected.payload_hex, "hex");
    // already covered by the vector test, but state it explicitly once more
    assert.ok(verify(v.mldsa87_public_key_hex, payload, v.expected.mldsa87_signature_deterministic, CONTEXT_CREDENTIAL));
    // hedged production signature verifies under the same key — cross-checks
    // the shared verification path Python uses in the other direction.
    const pqKey = keypairFromSeed(PQ_SEED);
    const hedged = sign(payload, pqKey, CONTEXT_CREDENTIAL);
    assert.notEqual(hedged, v.expected.mldsa87_signature_deterministic);
    assert.ok(verify(v.mldsa87_public_key_hex, payload, hedged, CONTEXT_CREDENTIAL));
  });
});
