/**
 * MMF conformance — run spec/vectors/*.json against the TypeScript gate.
 *
 * Mirrors tests/test_conformance.py in the Python reference: any MMF
 * implementation must produce the same `allowed` + `check` results, the same
 * canonical payloads and the same evidence hashes.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  Bounds,
  Credential,
  EvidenceLog,
  EvidenceRecord,
  InMemoryRegistry,
  LifecycleError,
  Mandate,
  boundsHash,
  canonicalNumber,
  claim,
  credentialPayload,
  canonicalMandateBytes,
  expiryMs,
  issueCredential,
  delegate,
  enforce,
  lpFields,
  privateKeyFromSeedHex,
  publicKeyHex,
  chainDigest,
  confirm,
  settle,
  signHex,
  verifyCredential,
  void_,
  CREDENTIAL_FORMAT,
  TxRecord,
  type Mandate as MandateT,
  type RevocationRegistry,
} from "../src/index";

const SPEC = path.resolve(__dirname, "../../../spec/vectors");
const DRAFT = path.resolve(__dirname, "../../../spec/drafts/vectors");
const load = (name: string) => JSON.parse(readFileSync(path.join(SPEC, name), "utf8"));
const loadDraft = (name: string) => JSON.parse(readFileSync(path.join(DRAFT, name), "utf8"));

const CORE = load("core.json").vectors;
const DELEGATION = load("delegation.json").vectors;
const LIFECYCLE = load("lifecycle.json").vectors;
const MIGRATION = load("migration.json").vectors;
const EXPIRY = load("expiry.json").vectors;
const EVIDENCE = [...load("evidence.json").vectors, ...loadDraft("clamp-evidence.json").vectors];
const CREDENTIAL: any[] = [...load("credential.json"), ...loadDraft("clamp-credential.json").vectors];
// MMF v0.5 draft vectors — this gate implements clamp, so every one MUST pass.
const CLAMP_CORE = loadDraft("clamp-core.json").vectors;
const CLAMP_DELEG = loadDraft("clamp-delegation.json").vectors;

class UnavailableRegistry implements RevocationRegistry {
  isRevoked(): boolean {
    throw new Error("registry unreachable");
  }
}

function buildBounds(b: any): Bounds {
  return new Bounds({
    maxAmount: b.max_amount ?? 10 ** 9,
    currency: b.currency ?? "GBP",
    allowedPayees: b.allowed_payees ?? [],
    expiresInDays: b.expires_in_days ?? 30,
    velocityLimit: b.velocity_limit ?? 0,
    totalBudget: b.total_budget ?? null,
    budgetWindowDays: b.budget_window_days ?? 30,
    clamp: b.clamp ?? false,
  });
}

function buildMandate(spec: any): MandateT {
  const m = new Mandate(spec.principal ?? "u", spec.agent ?? "a", buildBounds(spec.bounds ?? {}), {
    issuedAt: spec.issued_at ?? 0,
  });
  if ("mandate_id" in spec) m.mandateId = spec.mandate_id;
  if (spec.revoked) m.revoke();
  return m;
}

function buildRegistry(spec: any): RevocationRegistry | undefined {
  if (spec === undefined || spec === null) return undefined;
  if (spec.unavailable) return new UnavailableRegistry();
  const reg = new InMemoryRegistry();
  for (const mid of spec.revoked ?? []) reg.revoke(mid);
  return reg;
}

/**
 * "amount_json" carries the amount as raw JSON text, so lexical forms such
 * as 1.0, 1e0 and -0 reach the gate exactly as a wire parser would yield
 * them. CPython's json.loads returns `int` for integer literals and `float`
 * otherwise; JS numbers can't carry that distinction, so a non-integer
 * lexical form is passed through unparsed (string, float or NaN stand-in) —
 * anything that fails `isMinorAmount`, exactly as a Python float would.
 */
function amountOf(tx: any): number {
  if (!("amount_json" in tx)) return tx.amount;
  const raw = String(tx.amount_json).trim();
  if (!/^-?\d+$/.test(raw)) {
    const parsed = JSON.parse(raw);
    return typeof parsed === "number" && Number.isInteger(parsed) ? (NaN as number) : (parsed as number);
  }
  return JSON.parse(raw);
}

function run(m: MandateT, tx: any, log: EvidenceLog, registry?: RevocationRegistry, cred?: any) {
  return enforce(m, tx.payee, amountOf(tx), {
    currency: tx.currency ?? null,
    at: tx.at,
    evidenceLog: log,
    registry,
    txId: tx.tx_id,
    ...cred,
  });
}

/**
 * The enforcement target of a step-sequenced vector: a single mandate, or
 * the leaf of a delegation chain built by successive delegate() calls, plus
 * credential options when the vector asks for genuine credentialed
 * evaluation. The harness seed is fixed and test-only; signatures need no
 * cross-language byte equality because each language issues and verifies
 * its own credential over the identical mandate definition.
 */
function buildTarget(v: any): { leaf: MandateT; cred: any } {
  const one = (spec: any, parent?: MandateT): MandateT => {
    let m: MandateT;
    if (parent === undefined) {
      m = buildMandate(spec);
    } else {
      m = delegate(parent, spec.agent ?? "sub", buildBounds(spec.bounds ?? {}), spec.issued_at ?? parent.issuedAt);
      if (spec.mandate_id !== undefined) m.mandateId = spec.mandate_id;
    }
    if (spec.revoked) m.revoke();
    return m;
  };
  const chainSpecs = v.chain;
  let leaf: MandateT;
  let leafSpec: any;
  if (chainSpecs) {
    let parent: MandateT | undefined;
    for (const spec of chainSpecs) {
      leaf = one(spec, parent);
      parent = leaf!;
    }
    leafSpec = chainSpecs[chainSpecs.length - 1];
  } else {
    leaf = one(v.mandate);
    leafSpec = v.mandate;
  }
  const cred: any = {};
  if (leafSpec.credential) {
    const seedHex = "02".repeat(32);
    cred.credential = issueCredential(leaf!, seedHex);
    cred.principalKey = publicKeyHex(privateKeyFromSeedHex(seedHex));
  }
  return { leaf: leaf!, cred };
}

function assertTransition(step: any, expect: any, v: any, m: MandateT, log: EvidenceLog, registry: any) {
  const before = log.records.length;
  try {
    let tx;
    if ("claim" in step) {
      const c = step.claim;
      tx = claim(m, c.tx_id, c.payee, c.amount, c.currency, {
        evidenceLog: log,
        at: step.at,
        registry,
      });
    } else if ("confirm" in step) {
      tx = confirm(m, step.confirm, { evidenceLog: log, at: step.at });
    } else if ("settle" in step) {
      tx = settle(m, step.settle, { evidenceLog: log, at: step.at });
    } else {
      tx = void_(m, step.void, {
        evidenceLog: log,
        at: step.at,
        cancellation: step.cancellation,
      });
    }
    assert.ok(!expect.error, `${v.id}: expected rejection`);
    assert.equal(tx.status, expect.status);
  } catch (e) {
    assert.ok(e instanceof LifecycleError, `${v.id}: unexpected error ${e}`);
    assert.ok(expect.error, `${v.id}: unexpected rejection`);
    assert.equal(log.records.length, before + 1);
    const rec = log.records.at(-1)!;
    assert.equal(rec.event, "REJECTED");
    if ("check" in expect) assert.equal(rec.check, expect.check);
  }
}

/**
 * The shared step-sequence runner behind the migration and expiry corpora
 * (spec/vectors/migration.json, spec/vectors/expiry.json), consumed
 * identically by Python.
 */
function runStepVectors(v: any): void {
  const { leaf: m, cred } = buildTarget(v);
  const registry = buildRegistry(v.registry);
  const log = new EvidenceLog();
  for (const step of v.steps) {
    if ("inject" in step) {
      injectRow(m, step.inject);
      continue;
    }
    const expect = step.expect;
    if ("tx" in step) {
      const d = run(m, step.tx, log, registry, cred);
      assertDecision(d, expect, v.id);
      continue;
    }
    assertTransition(step, expect, v, m, log, registry);
  }
  assert.deepEqual(
    log.records.map((r) => r.event),
    v.events,
  );
  assert.ok(log.verifyChain());
}

const FIELD: Record<string, string> = {
  tx_id: "txId",
  mandate_id: "mandateId",
  prev_hash: "prevHash",
  requested_amount: "requestedAmount",
  effective_amount: "effectiveAmount",
  effective_cap: "effectiveCap",
};
const field = (rec: any, k: string) => rec[FIELD[k] ?? k];

// Expect keys on a tx step -> Decision properties (snake_case in vectors).
const DEC: Record<string, string> = {
  requested_amount: "requestedAmount",
  effective_amount: "effectiveAmount",
  effective_cap: "effectiveCap",
};
const decisionGot = (d: any): Record<string, unknown> => ({
  allowed: d.allowed,
  check: d.check,
  replayed: d.replayed,
  status: d.status,
  dispatchable: d.dispatchable,
  clamped: d.clamped,
  requestedAmount: d.requestedAmount,
  effectiveAmount: d.effectiveAmount,
  effectiveCap: d.effectiveCap,
});
const assertDecision = (d: any, expect: any, vid: string) => {
  const got = decisionGot(d);
  for (const [k, val] of Object.entries(expect)) {
    if (k === "record" || k === "error") continue;
    assert.equal(got[DEC[k] ?? k], val, `${vid}: ${k} (${d.reason})`);
  }
};

for (const v of CORE) {
  test(`core ${v.id}: ${v.desc}`, () => {
    const m = buildMandate(v.mandate);
    const registry = buildRegistry(v.registry);
    const log = new EvidenceLog();
    for (const p of v.prior_txns ?? []) {
      // seed prior completed (resolved) spend
      m.record(p.at, p.amount, `prior-${p.at}`);
      m.state.resolve(m.mandateId, `prior-${p.at}`);
    }

    if (v.expect.rejected) {
      // malformed input refused before evaluation (§5.6)
      assert.throws(() => run(m, v.tx, log, registry));
      assert.equal(log.records.length, 0);
      return;
    }

    const d = run(m, v.tx, log, registry);
    assert.deepEqual([d.allowed, d.check], [v.expect.allowed, v.expect.check], d.reason);
    assert.equal(d.evidence.check, d.check);

    if ("then_tx" in v) {
      const d2 = run(m, v.then_tx, log, registry);
      assert.deepEqual([d2.allowed, d2.check], [v.then_expect.allowed, v.then_expect.check], d2.reason);
    }

    assert.equal(log.records.length, "then_tx" in v ? 2 : 1); // denials recorded too
    assert.ok(log.verifyChain());
  });
}

for (const v of DELEGATION) {
  test(`delegation ${v.id}: ${v.desc}`, () => {
    const mandates: Record<string, MandateT> = {
      parent: buildMandate({ bounds: v.parent, issued_at: 0 }),
    };
    const log = new EvidenceLog();
    for (const step of v.steps) {
      if ("revoke" in step) {
        mandates[step.revoke].revoke();
      } else if ("delegate" in step) {
        const source = mandates[step.from ?? "parent"];
        const bounds = buildBounds(step.bounds);
        if (step.expect === "invalid") {
          assert.throws(() => delegate(source, step.delegate, bounds, 1000));
        } else {
          const child = delegate(source, step.delegate, bounds, 1000);
          assert.equal(child.parentMandateId, source.mandateId);
          mandates[step.delegate] = child;
        }
      } else if ("claim" in step) {
        const c = step.claim;
        claim(mandates[c.as], c.tx_id, c.payee, c.amount, c.currency, {
          evidenceLog: log,
          at: step.at,
        });
      } else if ("settle" in step) {
        const c = step.settle;
        settle(mandates[c.as], c.tx_id, { evidenceLog: log, at: step.at });
      } else {
        const tx = step.tx;
        const d = run(mandates[tx.as], tx, log);
        assert.deepEqual([d.allowed, d.check], [step.expect.allowed, step.expect.check], d.reason);
      }
    }
    assert.ok(log.verifyChain());
  });
}

for (const v of LIFECYCLE) {
  test(`lifecycle ${v.id}: ${v.desc}`, () => {
    const m = buildMandate(v.mandate);
    const mandates: Record<string, MandateT> = { m };
    if ("mandate2" in v) {
      // a second mandate sharing the gate-wide ledger (MMF §5.3)
      mandates.m2 = buildMandate(v.mandate2);
      mandates.m2.state = m.state;
    }
    const registry = buildRegistry(v.registry);
    const log = new EvidenceLog();
    for (const step of v.steps) {
      const expect = step.expect;
      if ("tx" in step) {
        const d = run(mandates[step.tx.as ?? "m"], step.tx, log);
        const got: Record<string, unknown> = {
          allowed: d.allowed,
          check: d.check,
          replayed: d.replayed,
          status: d.status,
        };
        for (const [k, val] of Object.entries(expect)) {
          if (k !== "record") assert.equal(got[k], val, `${v.id}: ${k}`);
        }
        for (const [k, val] of Object.entries(expect.record ?? {})) {
          assert.equal(field(log.records.at(-1), k), val, `${v.id}: record.${k}`);
        }
        continue;
      }
      const before = log.records.length;
      try {
        let tx;
        if ("claim" in step) {
          const c = step.claim;
          tx = claim(m, c.tx_id, c.payee, c.amount, c.currency, {
            evidenceLog: log,
            at: step.at,
            registry,
          });
        } else if ("settle" in step) {
          tx = settle(m, step.settle, { evidenceLog: log, at: step.at });
        } else {
          tx = void_(m, step.void, {
            evidenceLog: log,
            at: step.at,
            cancellation: step.cancellation,
          });
        }
        assert.ok(!expect.error, `${v.id}: expected rejection`);
        assert.equal(tx.status, expect.status);
      } catch (e) {
        assert.ok(e instanceof LifecycleError, `${v.id}: unexpected error ${e}`);
        assert.ok(expect.error, `${v.id}: unexpected rejection`);
        // rejected transitions append exactly one REJECTED evidence record
        assert.equal(log.records.length, before + 1);
        const rec = log.records.at(-1)!;
        assert.equal(rec.event, "REJECTED");
        if ("check" in expect) assert.equal(rec.check, expect.check); // <OP>:<CAUSE> (MMF §5.6)
        for (const [k, val] of Object.entries(expect.record ?? {})) {
          assert.equal(field(rec, k), val, `${v.id}: record.${k}`);
        }
      }
    }
    assert.deepEqual(
      log.records.map((r) => r.event),
      v.events,
    );
    assert.ok(log.verifyChain());
  });
}

/**
 * Write a raw ledger row simulating pre-upgrade or crafted state
 * (spec/vectors/migration.json): legacy = NULL format and digest;
 * unsupported = format MMF-CREDENTIAL-v0 with the valid chain digest;
 * mismatch = format MMF-CREDENTIAL-v1 with a zero digest; valid = correct
 * format and digest. Rows carry identity_version 2 to isolate the
 * provenance dimension.
 */
function injectRow(m: MandateT, row: any): void {
  const [chain, err] = m.resolveChain();
  assert.equal(err, null);
  const digest = chainDigest(chain);
  let fmt: string | null;
  let dg: string | null;
  if (row.provenance === "legacy") {
    fmt = null;
    dg = null;
  } else if (row.provenance === "unsupported") {
    fmt = "MMF-CREDENTIAL-v0";
    dg = digest;
  } else if (row.provenance === "mismatch") {
    fmt = CREDENTIAL_FORMAT;
    dg = "0".repeat(64);
  } else {
    fmt = row.credentialed ? CREDENTIAL_FORMAT : "";
    dg = digest;
  }
  m.state.putTx(new TxRecord(
    row.tx_id, m.mandateId, row.payee, row.amount, row.currency,
    row.allowed, row.check, row.status,
    false, null, null, null,
    0, 0, "",
    null, null, null, null, null,
    row.identity_version ?? 2,
    fmt, dg,
  ));
}

for (const v of MIGRATION) {
  test(`migration ${v.id}: ${v.desc}`, () => runStepVectors(v));
}

for (const v of EXPIRY) {
  test(`expiry ${v.id}: ${v.desc}`, () => runStepVectors(v));
}

for (const v of EVIDENCE) {
  test(`evidence ${v.id}: ${v.desc}`, () => {
    // Canonical serialization + SHA-256 must match byte-for-byte (MMF §5.2).
    let prev = "0".repeat(64);
    v.records.forEach((r: any, i: number) => {
      const rec = new EvidenceRecord({
        event: r.event,
        txId: r.tx_id,
        mandateId: r.mandate_id,
        agent: r.agent,
        payee: r.payee,
        amount: r.amount,
        allowed: r.allowed,
        check: r.check,
        timestamp: r.timestamp,
        currency: r.currency,
        status: r.status,
        detail: r.detail,
        reference: r.reference,
        prevHash: prev,
        clamped: r.clamped,
        requestedAmount: r.requested_amount,
        effectiveCap: r.effective_cap,
        artifactDigest: r.artifact_digest,
        destinationCommitment: r.destination_commitment,
      });
      assert.equal(rec.canonicalPayload(), v.expect[i].payload, `${v.id}: payload`);
      assert.equal(rec.hash, v.expect[i].hash, `${v.id}: hash`);
      prev = rec.hash;
    });
    assert.equal(prev, v.head);
  });
}

for (const v of CREDENTIAL) {
  test(`credential ${v.id}: ${v.desc ?? v.kind}`, () => {
    // MMF v0.6 credential vectors: canonical mandate bytes, payload bytes and
    // the deterministic Ed25519 signature reproduce exactly for C01; every
    // negative credential (C02+) MUST fail verification with the pinned
    // outcome. The v0.5 form of these vectors is archived and must fail here.
    const i = v.inputs ?? v.mandate_inputs;
    const b = i.bounds;
    const bounds = new Bounds({
      maxAmount: b.max_amount,
      currency: b.currency,
      allowedPayees: b.allowed_payees ?? [],
      expiresInDays: b.expires_in_days ?? 30,
      velocityLimit: b.velocity_limit ?? 0,
      totalBudget: b.total_budget ?? null,
      budgetWindowDays: b.budget_window_days ?? 30,
      clamp: b.clamp ?? false,
    });
    const m = new Mandate(i.principal, i.agent, bounds, {
      mandateId: i.mandate_id,
      issuedAt: i.issued_at,
    });
    m.parentMandateId = i.parent_mandate_id || null;

    const exp = v.expected;
    if ("credential" in v) {
      // negative vectors: verification MUST fail as specified
      const c = v.credential;
      const cred = new Credential({
        mandateId: c.mandate_id,
        agent: c.agent,
        boundsHash: c.bounds_hash,
        expiresAtMs: c.expires_at_ms,
        signature: c.signature,
        publicKey: c.public_key,
        ...(c.credential_format !== undefined ? { credentialFormat: c.credential_format } : {}),
      });
      // the conformance contract: verification inside the validity window
      // (issued_at + 100s is deep inside for a 30-day mandate)
      const [ok] = verifyCredential(cred, m, v.principal_public_key_hex, m.issuedAt + 100);
      assert.equal(ok, exp.valid, `${v.id}: expected valid=${exp.valid}`);
      return;
    }
    assert.equal(
      canonicalMandateBytes(m).toString("hex"),
      exp.canonical_mandate_hex,
      `${v.id}: canonical mandate bytes diverge`,
    );
    assert.equal(boundsHash(m), exp.bounds_hash, `${v.id}: bounds hash diverges`);
    assert.equal(expiryMs(m), exp.expires_at_ms, `${v.id}: expiry derivation diverges`);
    const payload = credentialPayload(m.mandateId, m.agent, exp.bounds_hash, exp.expires_at_ms);
    assert.equal(payload.toString("hex"), exp.payload_hex, `${v.id}: payload bytes diverge`);
    const sk = privateKeyFromSeedHex(v.seed_hex);
    assert.equal(publicKeyHex(sk), v.public_key_hex);
    assert.equal(signHex(sk, payload), exp.signature, `${v.id}: signature diverges`);
  });
}

// ---- MMF v0.5 draft: clamp vectors ----------------------------------------

for (const v of CLAMP_CORE) {
  test(`clamp ${v.id}: ${v.desc}`, () => {
    const m = buildMandate(v.mandate);
    const log = new EvidenceLog();
    for (const step of v.steps) {
      const expect = step.expect;
      if ("tx" in step) {
        const d = run(m, step.tx, log);
        assertDecision(d, expect, v.id);
        for (const [k, val] of Object.entries(expect.record ?? {})) {
          assert.equal(field(log.records.at(-1), k), val, `${v.id}: record.${k}`);
        }
        continue;
      }
      const before = log.records.length;
      try {
        let tx;
        if ("claim" in step) {
          const c = step.claim;
          tx = claim(m, c.tx_id, c.payee, c.amount, c.currency, {
            evidenceLog: log,
            at: step.at,
          });
        } else if ("settle" in step) {
          tx = settle(m, step.settle, { evidenceLog: log, at: step.at });
        } else {
          tx = void_(m, step.void, { evidenceLog: log, at: step.at });
        }
        assert.ok(!expect.error, `${v.id}: expected rejection`);
        assert.equal(tx.status, expect.status);
      } catch (e) {
        assert.ok(e instanceof LifecycleError, `${v.id}: unexpected error ${e}`);
        assert.ok(expect.error, `${v.id}: unexpected rejection`);
        assert.equal(log.records.length, before + 1);
        const rec = log.records.at(-1)!;
        assert.equal(rec.event, "REJECTED");
        if ("check" in expect) assert.equal(rec.check, expect.check);
      }
    }
    if ("events" in v) {
      assert.deepEqual(
        log.records.map((r) => r.event),
        v.events,
      );
    }
    assert.ok(log.verifyChain());
  });
}

for (const v of CLAMP_DELEG) {
  test(`clamp ${v.id}: ${v.desc}`, () => {
    const mandates: Record<string, MandateT> = {
      parent: buildMandate({ bounds: v.parent, issued_at: 0 }),
    };
    const log = new EvidenceLog();
    for (const step of v.steps) {
      if ("delegate" in step) {
        const source = mandates[step.from ?? "parent"];
        const bounds = buildBounds(step.bounds);
        if (step.expect === "invalid") {
          assert.throws(() => delegate(source, step.delegate, bounds, 1000));
        } else {
          mandates[step.delegate] = delegate(source, step.delegate, bounds, 1000);
        }
      } else {
        const tx = step.tx;
        const d = run(mandates[tx.as], tx, log);
        assertDecision(d, step.expect, v.id);
      }
    }
    assert.ok(log.verifyChain());
  });
}
