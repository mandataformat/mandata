/**
 * The canonical coverage guard (MMF v0.6 section 4), TypeScript mirror of
 * tests/test_canonical_coverage_guard.py: the classification registry is
 * load-bearing machinery. These tests fail CI if any model field is added
 * without classification, if the canonical constructor consumes anything
 * other than exactly the signed set, if any signed field can mutate without
 * changing the canonical bytes, or if the signed classification diverges
 * from the Python reference (spec/vectors/registry.json).
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  CANONICAL_ORDER,
  FIELD_REGISTRY,
  SIGNED_CLASSES,
  canonicalMandateBytes,
} from "../src/canonMandate";
import { Bounds, Mandate } from "../src/index";

const ARTIFACT = JSON.parse(
  readFileSync(path.resolve(__dirname, "../../../spec/vectors/registry.json"), "utf8"),
);

function baseMandate(): Mandate {
  return new Mandate("alice@corp", "bot", new Bounds({
    maxAmount: 50000,
    currency: "GBP",
    allowedPayees: ["tesco"],
    expiresInDays: 30,
    velocityLimit: 10,
    totalBudget: 200000,
    budgetWindowDays: 30,
    merchantCategories: ["5411"],
    geoScope: ["GB"],
    actionKinds: ["purchase"],
    allowedDestinations: [["tesco", "bank-ng", "0123456789"]],
    confirmAbove: 1000,
    confirmNewPayee: true,
    confirmTtlSeconds: 3600,
    decayHalflifeDays: 7,
    revalidateAfterDays: 30,
    clamp: true,
  }), {
    mandateId: "guard-test",
    issuedAt: 1700000000,
  });
}

test("every runtime model field is classified in the registry", () => {
  const m = baseMandate();
  // TypeScript has no dataclass reflection, but constructors assign every
  // field, so own-property enumeration of an instance is the runtime model
  // surface. A field added to a constructor without classification fails here.
  const paths = new Set(Object.keys(FIELD_REGISTRY)
    .map((k) => FIELD_REGISTRY[k].path)
    .filter((p) => p !== undefined));
  const registryKeys = new Set(Object.keys(FIELD_REGISTRY));
  for (const prop of Object.keys(m)) {
    const isClassified = paths.has(prop) ||
      registryKeys.has(prop) ||
      prop === "bounds"; // the container itself
    assert.ok(isClassified, `Mandate field '${prop}' has no classification in canonMandate.FIELD_REGISTRY`);
  }
  for (const prop of Object.keys(m.bounds)) {
    const pathKey = `bounds.${prop}`;
    assert.ok(
      paths.has(pathKey),
      `Bounds field '${prop}' has no classification in canonMandate.FIELD_REGISTRY`,
    );
  }
});

test("canonical order is exactly the signed set in spec order", () => {
  const signed = Object.keys(FIELD_REGISTRY).filter((k) =>
    SIGNED_CLASSES.includes(FIELD_REGISTRY[k].cls) && k !== "bounds"
  );
  assert.deepEqual([...CANONICAL_ORDER].sort(), signed.sort());
  for (const name of CANONICAL_ORDER) {
    assert.ok(
      SIGNED_CLASSES.includes(FIELD_REGISTRY[name]?.cls),
      `canonical order entry '${name}' is not a signed field`,
    );
  }
});

test("no phantom signed registry entries: every signed field has kind and path", () => {
  for (const [key, spec] of Object.entries(FIELD_REGISTRY)) {
    if (!SIGNED_CLASSES.includes(spec.cls) || spec.cls === "container") continue;
    assert.ok(spec.kind, `${key}: signed field without an encoding kind`);
    assert.ok(spec.path, `${key}: signed field without a property path`);
  }
});

test("signed classification parity with the Python reference artifact", () => {
  // The signed surface enters canonical bytes, so it must be identical
  // across implementations. Unsigned (lifecycle/runtime) field naming is
  // implementation surface and may differ: Python's `_state` is `state`
  // here, and neither ever enters the canonical encoding.
  const signedArtifact = Object.fromEntries(
    Object.entries(ARTIFACT.registry as Record<string, string>)
      .filter(([, cls]) => SIGNED_CLASSES.includes(cls)),
  );
  const signedHere = Object.fromEntries(
    Object.entries(FIELD_REGISTRY)
      .filter(([, spec]) => SIGNED_CLASSES.includes(spec.cls) && spec.cls !== "container")
      .map(([k, spec]) => [k, spec.cls]),
  );
  assert.deepEqual(signedHere, signedArtifact);
  assert.deepEqual([...CANONICAL_ORDER], ARTIFACT.canonical_order);
});

test("mutation coverage: every signed field mutation changes the canonical bytes", () => {
  const base = canonicalMandateBytes(baseMandate());
  const mutations: Array<[string, (m: Mandate) => void]> = [
    ["principal", (m) => { (m as any).principal = "eve@corp"; }],
    ["agent", (m) => { (m as any).agent = "other-bot"; }],
    ["mandate_id", (m) => { (m as any).mandateId = "other"; }],
    ["issued_at", (m) => { (m as any).issuedAt = 1700000001; }],
    ["parent_mandate_id", (m) => { (m as any).parentMandateId = "parent-1"; }],
    ["max_amount", (m) => { (m.bounds as any).maxAmount = 50001; }],
    ["currency", (m) => { (m.bounds as any).currency = "USD"; }],
    ["allowed_payees insertion", (m) => { (m.bounds as any).allowedPayees = ["tesco", "extra"]; }],
    ["expires_in_days", (m) => { (m.bounds as any).expiresInDays = 31; }],
    ["velocity_limit", (m) => { (m.bounds as any).velocityLimit = 11; }],
    ["total_budget removal", (m) => { (m.bounds as any).totalBudget = null; }],
    ["budget_window_days", (m) => { (m.bounds as any).budgetWindowDays = 31; }],
    ["clamp false vs true", (m) => { (m.bounds as any).clamp = false; }],
    ["merchant_categories empty vs populated", (m) => { (m.bounds as any).merchantCategories = []; }],
    ["geo_scope member mutation", (m) => { (m.bounds as any).geoScope = ["US"]; }],
    ["action_kinds", (m) => { (m.bounds as any).actionKinds = []; }],
    ["allowed_destinations triple substitution", (m) => {
      (m.bounds as any).allowedDestinations = [["tesco", "bank-ng", "9999999999"]];
    }],
    ["confirm_above", (m) => { (m.bounds as any).confirmAbove = 2000; }],
    ["confirm_new_payee", (m) => { (m.bounds as any).confirmNewPayee = false; }],
    ["confirm_ttl_seconds", (m) => { (m.bounds as any).confirmTtlSeconds = 7200; }],
    ["decay_halflife_days removal", (m) => { (m.bounds as any).decayHalflifeDays = null; }],
    ["revalidate_after_days removal", (m) => { (m.bounds as any).revalidateAfterDays = null; }],
  ];
  for (const [name, mutate] of mutations) {
    const m = baseMandate();
    mutate(m);
    assert.notDeepEqual(
      canonicalMandateBytes(m), base,
      `mutation '${name}' did not change the canonical bytes: the field is not really signed`,
    );
  }
});

test("unsigned mutations must NOT change the canonical bytes", () => {
  const base = canonicalMandateBytes(baseMandate());
  const m = baseMandate();
  (m as any).revoked = true;
  (m as any).revalidatedAt = 1700000005;
  assert.deepEqual(canonicalMandateBytes(m), base);
});

/**
 * The evidence coverage extension: every EvidenceRecord field either enters
 * the signed canonical payload or carries an explicit non-signed
 * classification, mirroring the Python guard. detail is deliberately
 * unsigned advisory prose; signature cannot cover itself.
 */
const EVIDENCE_REGISTRY: Record<string, string> = {
  event: "signed",
  txId: "signed",
  mandateId: "signed",
  agent: "signed",
  payee: "signed",
  amount: "signed",
  currency: "signed",
  allowed: "signed",
  check: "signed",
  status: "signed",
  reference: "signed",
  timestamp: "signed",
  prevHash: "signed",
  clamped: "signed",
  requestedAmount: "signed",
  effectiveCap: "signed",
  artifactDigest: "signed",
  destinationCommitment: "signed",
    anchorDigest: "signed", // P6: hashed into the record like the other digests
  detail: "advisory",
  signature: "self",
};

test("evidence: every record field is classified", async () => {
  const { EvidenceRecord } = await import("../src/index");
  const rec = new EvidenceRecord({
    event: "DECISION", txId: "t1", mandateId: "m1", agent: "a",
    payee: "x", amount: 100, allowed: true, check: "WITHIN",
    timestamp: 1700000000, prevHash: "0".repeat(64), currency: "GBP",
    status: "AUTHORIZED", reference: "ref",
  });
  for (const prop of Object.keys(rec)) {
    assert.ok(
      prop in EVIDENCE_REGISTRY,
      `EvidenceRecord field '${prop}' has no classification: classify it in the evidence registry`,
    );
  }
});

test("evidence: signed mutations change the hash, advisory mutations do not", async () => {
  const { EvidenceRecord } = await import("../src/index");
  const make = (kw: Record<string, unknown> = {}) => new EvidenceRecord({
    event: "DECISION", txId: "t1", mandateId: "m1", agent: "a",
    payee: "x", amount: 100, allowed: true, check: "WITHIN",
    timestamp: 1700000000, prevHash: "0".repeat(64), currency: "GBP",
    status: "AUTHORIZED", reference: "ref",
    ...kw,
  } as any);
  const base = make();
  const mutations: Array<[string, Record<string, unknown>]> = [
    ["event", { event: "REPLAY" }],
    ["txId", { txId: "t2" }],
    ["mandateId", { mandateId: "m2" }],
    ["payee", { payee: "y" }],
    ["amount", { amount: 101 }],
    ["currency", { currency: "USD" }],
    ["allowed", { allowed: false }],
    ["check", { check: "CAP_EXCEEDED" }],
    ["status", { status: "DENIED" }],
    ["reference", { reference: "other" }],
    ["timestamp", { timestamp: 1700000001 }],
    ["prevHash", { prevHash: "1".repeat(64) }],
    ["destinationCommitment", { destinationCommitment: "cd".repeat(32) }],
  ];
  for (const [name, kw] of mutations) {
    assert.equal(EVIDENCE_REGISTRY[name], "signed");
    assert.notEqual(make(kw).hash, base.hash, `evidence mutation '${name}' did not change the hash`);
  }
  assert.equal(make({ detail: "completely different prose" }).hash, base.hash);
});
