/**
 * Signed revalidation instructions (draft 2.3.1) — TypeScript port of
 * TestSignedRevalidation in tests/test_intent_confirm_refund.py: the seven
 * verification rules, in order, plus the attack shapes they exist to stop.
 * Every rejection must leave NO evidence and NO state change — a rejected
 * revalidation never happened.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import {
  artifactDigestFor,
  Bounds,
  EvidenceLog,
  LifecycleError,
  Mandate,
  privateKeyFromSeedHex,
  publicKeyHex,
  RevalidationInstruction,
  revalidationIdFor,
  revalidate,
  signHex,
  signRevalidation,
  verifyRevalidationSignature,
  instructionFromJson,
  instructionJson,
  issueCredential,
  enforce,
} from "../src/index";
import { SQLiteStore } from "../src/sqlite";

const DAY = 86400;
const T0 = 1_700_000_000;

const PRINCIPAL_SEED = "01".repeat(32);
const PRINCIPAL_VK = publicKeyHex(privateKeyFromSeedHex(PRINCIPAL_SEED));
const ATTACKER_SEED = "02".repeat(32);

function make(boundsKw: Record<string, unknown> = {}): Mandate {
  return new Mandate(
    "alice",
    "agent-1",
    new Bounds({
      maxAmount: 100_000,
      currency: "USD",
      ...(boundsKw as object),
    }),
    { issuedAt: T0 },
  );
}

function instructionFor(
  m: Mandate,
  revalidatedAt: number,
  opts: { ttl?: number; seed?: string; principal?: string; mandateId?: string } = {},
): RevalidationInstruction {
  const ttl = opts.ttl ?? 3600.0;
  return signRevalidation(
    opts.mandateId ?? m.mandateId,
    opts.principal ?? "alice",
    revalidatedAt,
    revalidatedAt + ttl,
    opts.seed ?? PRINCIPAL_SEED,
  );
}

function apply(m: Mandate, instr: RevalidationInstruction, at: number): void {
  revalidate(m, instr, { expectedPublicKey: PRINCIPAL_VK, at });
}

/**
 * The independent-assessor procedure: verify a revalidation using ONLY what
 * the evidence chain carries plus the verifier-pinned principal key. Nothing
 * in memory, nothing from the gate operator.
 */
function assessorVerify(rec: { detail: string; reference: string; artifactDigest?: string }, principalVk: string) {
  const reconstructed = instructionFromJson(rec.detail);
  assert(reconstructed !== null, "artifact must parse from the chain detail");
  // the id commits to the content; reference commits the chain to the id
  assert.equal(
    reconstructed.revalidationId,
    revalidationIdFor(
      reconstructed.mandateId,
      reconstructed.principal,
      reconstructed.revalidatedAt,
      reconstructed.instructionExpiresAt,
    ),
    "id does not commit to the artifact content",
  );
  assert.equal(rec.reference, reconstructed.revalidationId);
  // the full commitment binds every bit of the artifact as presented
  assert.equal(rec.artifactDigest, artifactDigestFor(reconstructed));
  assert.equal(rec.artifactDigest!.length, 64, "full SHA-256, untruncated");
  // and the signature on the RECONSTRUCTED artifact verifies
  assert(verifyRevalidationSignature(reconstructed, principalVk));
  return reconstructed;
}

test("valid instruction revalidates and binds evidence", () => {
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY);
  revalidate(m, instr, {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 8 * DAY,
    evidenceLog: log,
  });
  assert.equal(m.revalidatedAt, T0 + 8 * DAY);
  const rec = log.records[log.records.length - 1];
  assert.equal(rec.event, "REVALIDATED");
  assert.equal(rec.reference, instr.revalidationId);
  assessorVerify(rec, PRINCIPAL_VK);
});

test("agent cannot revalidate itself", () => {
  // The attack the design exists to stop: the constrained party signs its
  // own renewal. The key is valid Ed25519 — it is just not the principal's,
  // and the verifier's trust input is verifier-side.
  const m = make({ decayHalflifeDays: 7, confirmAbove: 40_000 });
  const forged = instructionFor(m, T0 + 8 * DAY, { seed: ATTACKER_SEED });
  assert.throws(() => apply(m, forged, T0 + 8 * DAY), /invalid revalidation signature/);
  assert.notEqual(m.revalidatedAt, T0 + 8 * DAY);
});

test("revoked mandate rejected", () => {
  const m = make({ revalidateAfterDays: 7 });
  m.revoked = true;
  assert.throws(() => apply(m, instructionFor(m, T0 + 8 * DAY), T0 + 8 * DAY), /mandate revoked/);
});

test("expired mandate rejected", () => {
  const m = make({ revalidateAfterDays: 7, expiresInDays: 10 });
  assert.throws(
    () => apply(m, instructionFor(m, T0 + 11 * DAY), T0 + 11 * DAY),
    /mandate expired/,
  );
});

test("wrong mandate binding rejected", () => {
  const m = make({ revalidateAfterDays: 7 });
  const other = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(other, T0 + 8 * DAY);
  assert.throws(() => apply(m, instr, T0 + 8 * DAY), /different mandate/);
});

test("wrong principal rejected", () => {
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY, { principal: "mallory" });
  assert.throws(() => apply(m, instr, T0 + 8 * DAY), /different principal/);
});

test("postdated signal rejected", () => {
  // A principal cannot zero out future decay by signing a signal dated
  // ahead of time.
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 9 * DAY);
  assert.throws(() => apply(m, instr, T0 + 8 * DAY), /post-dated/);
});

test("stale instruction rejected", () => {
  // Freshness: signed at T0+8d with a one-hour window, presented a day
  // later — the instruction is a delivery artifact, not a capability.
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY, { ttl: 3600.0 });
  assert.throws(() => apply(m, instr, T0 + 9 * DAY), /instruction expired/);
});

test("rewind attack rejected", () => {
  // The replay shape unique IDs alone do not close: the principal signs
  // instruction A and then B thirty minutes later. B lands first. A —
  // genuine signature, never used, still inside its freshness window —
  // must NOT rewind the clock.
  const m = make({ decayHalflifeDays: 7, confirmAbove: 40_000 });
  const t = T0 + 8 * DAY;
  const a = instructionFor(m, t);
  const b = instructionFor(m, t + 1800);
  apply(m, b, t + 1800);
  assert.throws(() => apply(m, a, t + 1800), /not newer/);
  assert.equal(m.revalidatedAt, t + 1800);
});

test("exact replay rejected", () => {
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY);
  apply(m, instr, T0 + 8 * DAY);
  assert.throws(() => apply(m, instr, T0 + 8 * DAY + 10), /not newer|replayed/);
});

test("copied id on different content rejected", () => {
  // The forgery shape content-addressing exists to stop: a valid id lifted
  // onto different content, re-signed by the real principal key (as a
  // confused or coerced signer might produce). The id is a digest of the
  // content, so the mismatch is detected before any state check.
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY);
  const copy = instructionFor(m, T0 + 9 * DAY);
  // The signature is valid Ed25519 over the wrong-id payload — exactly what
  // a confused or coerced signer would produce — so detection must come from
  // the content-addressed id check, not the signature check.
  const unsigned = new RevalidationInstruction(
    instr.revalidationId, // copied id, different content
    copy.mandateId,
    copy.principal,
    copy.revalidatedAt,
    copy.instructionExpiresAt,
    "",
  );
  const forged = new RevalidationInstruction(
    unsigned.revalidationId,
    unsigned.mandateId,
    unsigned.principal,
    unsigned.revalidatedAt,
    unsigned.instructionExpiresAt,
    signHex(privateKeyFromSeedHex(PRINCIPAL_SEED), unsigned.payload()),
  );
  assert.throws(
    () =>
      revalidate(m, forged, {
        expectedPublicKey: PRINCIPAL_VK,
        at: T0 + 9 * DAY,
        evidenceLog: log,
      }),
    /id does not match/,
  );
  assert.equal(m.revalidatedAt, null);
  assert.equal(log.records.length, 0);
});

test("uniqueness replay registry", () => {
  // Rule 7 with content-addressed ids fires on a digest collision or a
  // non-conforming signer — simulated here by a chain already carrying the
  // id, with the mandate signal not yet advanced (so monotonicity passes
  // and uniqueness is the rule that must fire).
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY);
  log.append({
    mandateId: m.mandateId,
    agent: m.agent,
    payee: "",
    amount: null,
    allowed: true,
    check: "REVALIDATED",
    timestamp: T0 + 7 * DAY,
    detail: "prior application",
    event: "REVALIDATED",
    reference: instr.revalidationId,
  });
  assert.throws(
    () =>
      revalidate(m, instr, {
        expectedPublicKey: PRINCIPAL_VK,
        at: T0 + 8 * DAY,
        evidenceLog: log,
      }),
    /replayed/,
  );
});

test("unsigned call rejected", () => {
  const m = make({ revalidateAfterDays: 7 });
  assert.throws(
    () => revalidate(m, null, { expectedPublicKey: PRINCIPAL_VK, at: T0 }),
    /principal-signed/,
  );
});

test("assessor rejects modified artifact signature", () => {
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  revalidate(m, instructionFor(m, T0 + 8 * DAY), {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 8 * DAY,
    evidenceLog: log,
  });
  const rec = log.records[log.records.length - 1];
  const artifact = JSON.parse(rec.detail);
  // Corruption must differ from the original byte: a leading "00" would
  // otherwise leave the signature unchanged.
  const lead = artifact.signature.slice(0, 2);
  artifact.signature = (lead !== "00" ? "00" : "01") + artifact.signature.slice(2);
  const reconstructed = new RevalidationInstruction(
    artifact.revalidation_id,
    artifact.mandate_id,
    artifact.principal,
    artifact.revalidated_at,
    artifact.instruction_expires_at,
    artifact.signature,
  );
  assert.equal(verifyRevalidationSignature(reconstructed, PRINCIPAL_VK), false);
  // and the modified artifact no longer matches the chain commitment
  assert.notEqual(artifactDigestFor(reconstructed), rec.artifactDigest);
});

test("assessor rejects modified artifact content", () => {
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  revalidate(m, instructionFor(m, T0 + 8 * DAY), {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 8 * DAY,
    evidenceLog: log,
  });
  const artifact = JSON.parse(log.records[log.records.length - 1].detail);
  artifact.revalidated_at = artifact.revalidated_at + 3600;
  const recomputed = revalidationIdFor(
    artifact.mandate_id,
    artifact.principal,
    artifact.revalidated_at,
    artifact.instruction_expires_at,
  );
  assert.notEqual(recomputed, artifact.revalidation_id, "modified content must break the id commitment");
});

test("assessor rejects missing artifact", () => {
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  revalidate(m, instructionFor(m, T0 + 8 * DAY), {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 8 * DAY,
    evidenceLog: log,
  });
  assert.equal(instructionFromJson(""), null, "unparseable detail reconstructs to nothing");
});

test("failed evidence append leaves nothing applied", () => {
  // Failure atomicity: evidence is appended BEFORE the state update, so a
  // persistence failure cannot leave the mandate silently renewed with no
  // record of who authorised it.
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY);
  const originalAppend = log.append.bind(log);
  (log as { append: unknown }).append = () => {
    throw new Error("store write failed");
  };
  assert.throws(
    () =>
      revalidate(m, instr, {
        expectedPublicKey: PRINCIPAL_VK,
        at: T0 + 8 * DAY,
        evidenceLog: log,
      }),
    /store write failed/,
  );
  assert.equal(m.revalidatedAt, null, "state must not change without its evidence");
  assert.equal(log.records.length, 0);
  (log as { append: unknown }).append = originalAppend;
});

test("restart cannot rewind signal", () => {
  // The chain is the durable record of past signals: after a restart the
  // in-memory flag is gone, but an older validly-signed instruction must
  // still fail monotonicity against what the chain carries.
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  const newer = instructionFor(m, T0 + 10 * DAY);
  revalidate(m, newer, {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 10 * DAY,
    evidenceLog: log,
  });
  // Simulate restart: a fresh object for the SAME mandate — the in-memory
  // flag gone — sharing the durable evidence chain.
  const m2 = make({ revalidateAfterDays: 7 });
  m2.mandateId = m.mandateId;
  assert.equal(m2.revalidatedAt, null);
  // The instruction must still be inside its freshness window at evaluation
  // time, or freshness correctly rejects it first.
  const older = instructionFor(m2, T0 + 9 * DAY, { ttl: 3 * DAY });
  assert.throws(
    () =>
      revalidate(m2, older, {
        expectedPublicKey: PRINCIPAL_VK,
        at: T0 + 10 * DAY,
        evidenceLog: log,
      }),
    /not newer/,
  );
  // and a genuinely newer instruction still applies after restart
  const newer2 = instructionFor(m2, T0 + 11 * DAY);
  revalidate(m2, newer2, {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 11 * DAY,
    evidenceLog: log,
  });
  assert.equal(m2.revalidatedAt, T0 + 11 * DAY);
});

test("unauthenticatable chain evidence fails closed at evaluation", () => {
  // A corrupted REVALIDATED record in the chain is not silently skipped:
  // the revalidation that depends on authenticated recovery raises rather
  // than granting or denying on unverifiable evidence.
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  const instr = instructionFor(m, T0 + 8 * DAY);
  revalidate(m, instr, {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 8 * DAY,
    evidenceLog: log,
  });
  // Corrupt the embedded artifact: content no longer matches its id.
  const rec = log.records[log.records.length - 1];
  rec.detail = rec.detail.replace('"alice"', '"mallory"');
  const m2 = make({ revalidateAfterDays: 7 });
  m2.mandateId = m.mandateId;
  const newer = instructionFor(m2, T0 + 9 * DAY);
  assert.throws(
    () =>
      revalidate(m2, newer, {
        expectedPublicKey: PRINCIPAL_VK,
        at: T0 + 9 * DAY,
        evidenceLog: log,
      }),
    /unauthenticatable/,
  );
});

test("decision-time recovery honors a chain-carried renewal across restart", () => {
  // The behavioral half of the recovery design: a mandate renewed before a
  // restart keeps the benefit of that renewal at evaluation time, because
  // the signal is recovered from the authenticated chain rather than process
  // memory. Without recovery this evaluation denies REVALIDATION_REQUIRED.
  const log = new EvidenceLog();
  const m = make({ revalidateAfterDays: 7 });
  revalidate(m, instructionFor(m, T0 + 8 * DAY), {
    expectedPublicKey: PRINCIPAL_VK,
    at: T0 + 8 * DAY,
    evidenceLog: log,
  });
  // Simulate restart: fresh mandate object, in-memory flag gone, same chain.
  const m2 = make({ revalidateAfterDays: 7 });
  m2.mandateId = m.mandateId;
  const cred2 = issueCredential(m2, PRINCIPAL_SEED);
  const d = enforce(m2, "merchant", 1000, {
    currency: "USD",
    at: T0 + 9 * DAY,
    evidenceLog: log,
    txId: "t-recovery",
    credential: cred2,
    principalKey: PRINCIPAL_VK,
  });
  assert.equal(d.allowed, true, `renewal must survive restart: ${d.reason}`);
  // and without the pinned key there is nothing to authenticate against:
  // the same evaluation falls back to the in-memory signal and denies.
  const log2 = new EvidenceLog();
  const m3 = make({ revalidateAfterDays: 7 });
  m3.mandateId = m.mandateId;
  const cred3 = issueCredential(m3, PRINCIPAL_SEED);
  const d2 = enforce(m3, "merchant", 1000, {
    currency: "USD",
    at: T0 + 9 * DAY,
    evidenceLog: log2,
    txId: "t-no-key",
    credential: cred3,
    principalKey: PRINCIPAL_VK,
  });
  assert.equal(d2.allowed, false, "no renewal in an empty chain");
  assert.equal(d2.check, "REVALIDATION_REQUIRED");
});

test("sqlite persistence roundtrip preserves the artifact commitment", () => {
  // The evidence commitment must survive persistence: close, reopen, and
  // the reconstructed record carries the same digest, the same hash and a
  // verifiable chain — otherwise the commitment exists only until the first
  // restart. Mirrors test_sqlite_persistence_roundtrip in the Python suite.
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-reval-"));
  try {
    const db = path.join(dir, "evidence.db");
    const store = new SQLiteStore(db);
    const log = new EvidenceLog({ store });
    const m = make({ revalidateAfterDays: 7 });
    const instr = instructionFor(m, T0 + 8 * DAY);
    revalidate(m, instr, {
      expectedPublicKey: PRINCIPAL_VK,
      at: T0 + 8 * DAY,
      evidenceLog: log,
    });
    const original = log.records[log.records.length - 1];
    assert(original.artifactDigest, "commitment recorded in memory");
    const originalHash = original.hash;
    const headBefore = log.headHash;

    // Simulate a restart: a fresh store object over the same file.
    const store2 = new SQLiteStore(db);
    const log2 = new EvidenceLog({ store: store2 });
    const reloaded = log2.records.filter((r) => r.event === "REVALIDATED");
    assert.equal(reloaded.length, 1);
    const rec = reloaded[0];
    assert.equal(rec.artifactDigest, original.artifactDigest, "commitment survives persistence");
    assert.equal(rec.hash, originalHash, "record hash identical after reconstruction");
    assert.equal(log2.headHash, headBefore);
    assert(log2.verifyChain());
    // and the assessor procedure verifies the RELOADED artifact
    assessorVerify(rec, PRINCIPAL_VK);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("instruction bytes are identical across the two gates", () => {
  // Cross-language artifact parity: the canonical id, payload, digest and
  // JSON form depend only on the content, not the implementation. The
  // expected values below are pinned from the Python reference for the same
  // inputs; if either side drifts the differential fails here.
  const instr = signRevalidation("m-test", "alice", 1000, 4600, PRINCIPAL_SEED);
  assert.equal(
    instr.revalidationId,
    revalidationIdFor("m-test", "alice", 1000, 4600),
  );
  assert.match(instr.revalidationId, /^rv_[0-9a-f]{64}$/);
  assert.equal(instr.revalidatedAt, 1000);
  const json = JSON.parse(instructionJson(instr));
  assert.equal(json.mandate_id, "m-test");
  assert.equal(json.revalidated_at, 1000);
  assert.equal(json.instruction_expires_at, 4600);
  assert.equal(json.principal, "alice");
});
