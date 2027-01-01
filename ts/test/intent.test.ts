/**
 * MMF intent/confirm/refund DRAFT conformance — spec/drafts/vectors/intent-*.json.
 * Mirrors tests/test_intent_vectors.py in the Python reference.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  Bounds,
  EvidenceLog,
  LifecycleError,
  Mandate,
  claim,
  confirm,
  dispute,
  enforce,
  privateKeyFromSeedHex,
  publicKeyHex,
  refund,
  reject,
  revalidate,
  resolveDispute,
  settle,
  signRevalidation,
  void_,
} from "../src/index";

// Harness principal key material for signed revalidation instructions
// (draft 2.3.1), identical to the Python conformance harness.
const HARNESS_SEED = "01".repeat(32);
const HARNESS_VK = publicKeyHex(privateKeyFromSeedHex(HARNESS_SEED));

const DRAFT = path.resolve(__dirname, "../../../spec/drafts/vectors");
const INTENT = JSON.parse(readFileSync(path.join(DRAFT, "intent-core.json"), "utf8")).vectors;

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
    merchantCategories: b.merchant_categories ?? [],
    geoScope: b.geo_scope ?? [],
    confirmAbove: b.confirm_above ?? null,
    confirmNewPayee: b.confirm_new_payee ?? false,
    confirmTtlSeconds: b.confirm_ttl_seconds ?? 86400,
    decayHalflifeDays: b.decay_halflife_days ?? null,
    revalidateAfterDays: b.revalidate_after_days ?? null,
  });
}

function buildMandate(spec: any): Mandate {
  const m = new Mandate(spec.principal ?? "u", spec.agent ?? "a", buildBounds(spec.bounds ?? {}), {
    issuedAt: spec.issued_at ?? 0,
  });
  if (spec.mandate_id !== undefined) m.mandateId = spec.mandate_id;
  return m;
}

const DECISION_KEYS = ["allowed", "check", "status", "replayed"];

for (const v of INTENT) {
  test(`intent ${v.id}: ${v.desc}`, () => {
    const m = buildMandate(v.mandate);
    const log = new EvidenceLog();
    for (const step of v.steps) {
      const expect = step.expect;
      if ("tx" in step) {
        const t = step.tx;
        const d = enforce(m, t.payee, t.amount, {
          currency: t.currency ?? null,
          at: t.at,
          evidenceLog: log,
          txId: t.tx_id,
          merchantCategory: t.merchant_category ?? null,
          merchantGeo: t.merchant_geo ?? null,
          contextHash: t.context_hash ?? null,
        });
        for (const k of DECISION_KEYS) {
          if (k in expect) {
            assert.equal((d as any)[k], expect[k], `${v.id}: decision.${k} (${d.reason})`);
          }
        }
        const rec = log.records[log.records.length - 1];
        for (const [k, val] of Object.entries(expect.record ?? {})) {
          assert.equal((rec as any)[k], val, `${v.id}: record.${k}`);
        }
        continue;
      }
      const before = log.records.length;
      let tx: any = null;
      try {
        if ("claim" in step) {
          const c = step.claim;
          tx = claim(m, c.tx_id, c.payee, c.amount, c.currency, {
            evidenceLog: log, at: step.at,
          });
        } else if ("settle" in step) {
          tx = settle(m, step.settle, { evidenceLog: log, at: step.at });
        } else if ("void" in step) {
          tx = void_(m, step.void, {
            evidenceLog: log, at: step.at, cancellation: step.cancellation,
          });
        } else if ("confirm" in step) {
          tx = confirm(m, step.confirm, { evidenceLog: log, at: step.at });
        } else if ("reject" in step) {
          tx = reject(m, step.reject, { evidenceLog: log, at: step.at });
        } else if ("revalidate" in step) {
          // draft 2.3.1: the harness principal signs an instruction for
          // this exact step — revalidatedAt and a one-hour freshness window
          // anchored at the step time, fixed test seed.
          const instr = signRevalidation(
            m.mandateId,
            m.principal,
            step.at,
            step.at + 3600.0,
            HARNESS_SEED,
          );
          revalidate(m, instr, {
            expectedPublicKey: HARNESS_VK,
            evidenceLog: log,
            at: step.at,
          });
        } else if ("refund" in step) {
          tx = refund(m, step.refund.tx_id, step.refund.amount, "", {
            evidenceLog: log, at: step.at,
          });
        } else if ("dispute" in step) {
          tx = dispute(m, step.dispute, "", { evidenceLog: log, at: step.at });
        } else {
          const r = step.resolve_dispute;
          tx = resolveDispute(m, r.tx_id, r.outcome ?? "", {
            evidenceLog: log, at: step.at,
          });
        }
      } catch (e) {
        assert(e instanceof LifecycleError, `${v.id}: ${e}`);
        assert(expect.error, `${v.id}: unexpected rejection ${e}`);
        // An expired-confirm failure appends the auto-void VOID record before
        // the REJECTED error record; other failures append one.
        assert(log.records.length > before);
        const rec = log.records[log.records.length - 1];
        assert.equal(rec.event, "REJECTED");
        if ("check" in expect) assert.equal(rec.check, expect.check);
        continue;
      }
      assert(!expect.error, `${v.id}: expected rejection`);
      if (tx !== null && "status" in expect) assert.equal(tx.status, expect.status);
    }
    if ("events" in v) {
      assert.deepEqual(log.records.map((r) => r.event), v.events);
    }
    assert(log.verifyChain());
  });
}

test("unsigned revalidation fails closed in TypeScript", () => {
  // Revalidation extends effective spending authority, so renewal must be a
  // principal-signed artifact: the bare path throws rather than resetting
  // the revalidation clock.
  const m = new Mandate("u", "a", buildBounds({ max_amount: 1000, revalidate_after_days: 7 }), {
    issuedAt: 0,
  });
  assert.throws(() => revalidate(m, null, { at: 1000 }), (e: unknown) => {
    assert.ok(e instanceof LifecycleError);
    assert.match((e as Error).message, /principal-signed instruction/);
    return true;
  });
  assert.equal(m.revalidatedAt, null); // no state mutation
});
