/**
 * MMF v0.6 parent-identity binding and continuity-expiry binding, mirroring
 * the Python regression batteries: the resolved parent object must BE the
 * declared parent identity, and the chain digest must commit to the derived
 * effective expiry boundary so canonical-invisible issuance mutations
 * cannot move where authority ends.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { canonicalMandateBytes } from "../src/canonMandate";
import {
  Bounds,
  chainDigest,
  claim,
  delegate,
  enforce,
  LifecycleError,
  Mandate,
} from "../src/index";
import { SQLiteStore } from "../src/sqlite";

const T0 = 1_700_000_000.0;

function rootMandate(mandateId?: string): Mandate {
  const m = new Mandate(
    "user",
    "bot",
    new Bounds({ maxAmount: 10_000_000, currency: "NGN", totalBudget: 20_000_000 }),
    { issuedAt: T0 },
  );
  if (mandateId !== undefined) m.mandateId = mandateId;
  return m;
}

function childBounds(maxAmount: number, totalBudget: number): Bounds {
  return new Bounds({ maxAmount, currency: "NGN", totalBudget });
}

test("control: consistent chain evaluates", () => {
  const root = rootMandate();
  const child = delegate(root, "sub", childBounds(5_000_000, 10_000_000), T0);
  const d = enforce(child, "ibrahim", 500000, { currency: "NGN", txId: "TX-C1", at: T0 + 10 });
  assert.equal(d.allowed, true);
});

test("substituted parent object is INVALID_CHAIN", () => {
  const x = rootMandate("parent-X");
  const y = rootMandate("parent-Y");
  const child = delegate(x, "sub", childBounds(5_000_000, 10_000_000), T0);
  child.parent = y; // declared id still X, object now Y
  const d = enforce(child, "ibrahim", 500000, { currency: "NGN", txId: "TX-S1", at: T0 + 10 });
  assert.equal(d.allowed, false);
  assert.equal(d.check, "INVALID_CHAIN");
  assert.match(d.reason, /does not match declared parent/);
});

test("substitution cannot escape revocation", () => {
  const x = rootMandate("parent-X");
  const impostor = rootMandate("impostor");
  const child = delegate(x, "sub", childBounds(5_000_000, 10_000_000), T0);
  x.revoke();
  child.parent = impostor;
  const d = enforce(child, "ibrahim", 500000, { currency: "NGN", txId: "TX-S2", at: T0 + 10 });
  assert.equal(d.allowed, false);
  assert.equal(d.check, "INVALID_CHAIN");
});

test("substitution cannot escape exhausted budget", () => {
  const x = rootMandate("parent-X");
  const child = delegate(x, "sub", childBounds(5_000_000, 10_000_000), T0);
  for (let i = 0; i < 4; i++) {
    enforce(child, "ibrahim", 5_000_000, { currency: "NGN", txId: `TX-E${i}`, at: T0 + 10 + i });
  }
  child.parent = rootMandate("impostor");
  const d = enforce(child, "ibrahim", 500000, { currency: "NGN", txId: "TX-S3", at: T0 + 99 });
  assert.equal(d.allowed, false);
  assert.equal(d.check, "INVALID_CHAIN");
});

test("attached parent without declared identity is INVALID_CHAIN", () => {
  const child = rootMandate(); // parentMandateId is null
  child.parent = rootMandate();
  const d = enforce(child, "ibrahim", 500000, { currency: "NGN", txId: "TX-S4", at: T0 + 10 });
  assert.equal(d.allowed, false);
  assert.equal(d.check, "INVALID_CHAIN");
  assert.match(d.reason, /without declared parent identity/);
});

test("intermediate substitution caught at every level", () => {
  const root = rootMandate("root");
  const mid = delegate(root, "mid", childBounds(8_000_000, 15_000_000), T0);
  const leaf = delegate(mid, "leaf", childBounds(5_000_000, 10_000_000), T0);
  mid.parent = rootMandate("stranger-root"); // mid still declares root
  const d = enforce(leaf, "ibrahim", 500000, { currency: "NGN", txId: "TX-S5", at: T0 + 10 });
  assert.equal(d.allowed, false);
  assert.equal(d.check, "INVALID_CHAIN");
});

test("substituted chain cannot dispatch existing authorization", () => {
  const x = rootMandate("parent-X");
  const child = delegate(x, "sub", childBounds(5_000_000, 10_000_000), T0);
  const d = enforce(child, "ibrahim", 500000, { currency: "NGN", txId: "TX-S7", at: T0 + 10 });
  assert.equal(d.allowed, true);
  child.parent = rootMandate("impostor");
  assert.throws(
    () => claim(child, "TX-S7", "ibrahim", 500000, "NGN", { at: T0 + 20 }),
    (err: unknown) => err instanceof LifecycleError && /does not match declared parent/.test(String(err)),
  );
});

// --- continuity expiry binding (finding 3) ---------------------------------

function mkExpiry(issuedAt: number, mandateId = "exp-test", store?: SQLiteStore): Mandate {
  const m = new Mandate(
    "user",
    "bot",
    new Bounds({ maxAmount: 10_000_000, currency: "NGN", expiresInDays: 1 }),
    { issuedAt },
  );
  m.mandateId = mandateId;
  if (store) m.state = store;
  return m;
}

test("reviewer example: canonical collision, expiry one millisecond apart", () => {
  const a = mkExpiry(1000.9995);
  const b = mkExpiry(1001.0);
  assert.deepEqual(canonicalMandateBytes(a), canonicalMandateBytes(b));
  assert.equal(a.expiresAtMs(), 87_400_999);
  assert.equal(b.expiresAtMs(), 87_401_000);
  assert.notEqual(chainDigest([a]), chainDigest([b]));
});

test("sub-millisecond mutation breaks continuity end to end", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-exp-"));
  try {
    const store = new SQLiteStore(path.join(dir, "exp.db"));
    const original = mkExpiry(1000.9995, "exp-test", store);
    const d = enforce(original, "ibrahim", 500000, { currency: "NGN", txId: "TX-EXP", at: 2000.0 });
    assert.equal(d.allowed, true);
    const mutated = mkExpiry(1001.0, original.mandateId, store);
    assert.deepEqual(canonicalMandateBytes(mutated), canonicalMandateBytes(original));
    assert.throws(
      () => claim(mutated, "TX-EXP", "ibrahim", 500000, "NGN", { at: 2001.0 }),
      /authority chain no longer matches/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("unmutated reconstruction still dispatches", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "mandata-exp-"));
  try {
    const store = new SQLiteStore(path.join(dir, "exp2.db"));
    const original = mkExpiry(1000.9995, "exp-test", store);
    const d = enforce(original, "ibrahim", 500000, { currency: "NGN", txId: "TX-EXP2", at: 2000.0 });
    assert.equal(d.allowed, true);
    const reconstructed = mkExpiry(1000.9995, original.mandateId, store);
    assert.equal(chainDigest([reconstructed]), chainDigest([original]));
    const tx = claim(reconstructed, "TX-EXP2", "ibrahim", 500000, "NGN", { at: 2001.0 });
    assert.equal(tx.status, "CLAIMED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- exact expiry enforcement parity (finding 2) ----------------------------

test("expiry boundary is exclusive with a floored clock", () => {
  // expiresInDays=1 from integer issuance 1000.0: expiry is exactly 87400000ms
  const m = new Mandate(
    "user", "bot",
    new Bounds({ maxAmount: 100, currency: "NGN", expiresInDays: 1 }),
    { issuedAt: 1000.0 },
  );
  m.mandateId = "exp-parity";
  assert.equal(m.expiresAtMs(), 87_400_000);
  assert.equal(m.isExpired(87399.9999), false); // floor 87399999 < expiry: valid
  assert.equal(m.isExpired(87399.9999999), false); // still below the boundary
  assert.equal(m.isExpired(87400.0), true);     // exactly at: expired (exclusive boundary)
  assert.equal(m.isExpired(87400.0001), true);  // after
});

test("fractional issuance floors the verification clock conservatively", () => {
  // issuance 1000.9995, 1-day window: expiry floor(1000999.5+86400000)=87400999
  const m = new Mandate(
    "user", "bot",
    new Bounds({ maxAmount: 100, currency: "NGN", expiresInDays: 1 }),
    { issuedAt: 1000.9995 },
  );
  m.mandateId = "exp-frac";
  assert.equal(m.expiresAtMs(), 87_400_999);
  // decimal literals like 87400.999 are not representable as doubles, so the
  // probes use exactly representable binary fractions: 87400.998046875 is
  // 87400 + 1020/1024 s = exactly 87400998.046875 ms, floored below expiry;
  // 87400.9990234375 is 87400 + 1023/1024 s = exactly 87400999.0234375 ms,
  // floored to the expiry boundary itself, where the exclusive rule bites.
  assert.equal(m.isExpired(87400.998046875), false);  // floor 87400998 < expiry: valid
  assert.equal(m.isExpired(87400.9990234375), true);  // floor 87400999 >= expiry: expired
  assert.equal(m.isExpired(87401.0), true);           // integer second, well after
});
