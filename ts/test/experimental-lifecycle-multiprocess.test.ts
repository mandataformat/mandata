/** P7 multi-process concurrency conformance (EXPERIMENTAL), mirroring the
 * Python campaign. The contract requirement: lifecycle decisions evaluate
 * against authoritative persisted state, never process-local copies, and
 * linearization is a property of the deployment's store serialization
 * across PROCESSES, not merely threads. Real worker processes race
 * against one shared SQLite-backed store; conservation outcomes pinned. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { foldLifecycleEvents } from "../src/experimental/lifecyclefold";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";

const WORKER = join(__dirname, "lifecycle-mp-worker.js");

interface WorkerResult {
  status: string;
  accepted?: boolean;
  refusal?: string;
  error?: string;
}

function runWorker(task: Record<string, unknown>): Promise<WorkerResult> {
  return new Promise((resolve, reject) => {
    const child = fork(WORKER, [], { stdio: ["ignore", "ignore", "inherit", "ipc"] });
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("worker timed out"));
    }, 30_000);
    child.on("message", (message: WorkerResult) => {
      clearTimeout(timer);
      resolve(message);
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.send(task);
  });
}

describe("TestMultiProcessConservation", () => {
  test("parallel claims: exactly one winner across processes", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "p7-mp-"));
    try {
      const path = join(tmp, "shared.db");
      const custodyPath = join(tmp, "custody.db");
      await runWorker({ mode: "setup", path, custodyPath });
      // plant the claimable authorization directly in this process: the
      // setup worker establishes the lineage, and one deterministic
      // authorization gives the racers a target. authorize is
      // authority-free in the harness composition, so planting it here
      // crosses no actor wall.
      const store = new SqliteAuthoritativeStore(path);
      const { FactorCustody, LifecycleService } = await import("../src/experimental/lifecycle");
      const service = new LifecycleService(store, new FactorCustody(), {
        trustDomain: "multiprocess-test",
        authorityVerifier: null,
        presentTense: {
          mandateValidity: () => true,
          revocationEffectiveness: () => true,
          anchoringAssurance: () => true,
        },
      });
      const state = foldLifecycleEvents(store.eventsTo());
      const version = state.lineages.get("lineage-1")!.headVersion!;
      const planted = service.authorize({
        eventId: "authz-1",
        transaction: "tx-1",
        lineage: "lineage-1",
        version,
        approvalIdentity: null,
        authorizationIdentity: "authz-tx-1",
        nowMs: 1_700_000_000_000,
      });
      assert.ok(planted.accepted, planted.refusal ?? "");
      store.close();

      const workers = [0, 1, 2, 3].map((i) => runWorker({ mode: "claim", path, custodyPath, worker: i }));
      const results = await Promise.all(workers);
      const errors = results.filter((r) => r.status === "error");
      assert.deepEqual(errors, [], `worker errors: ${JSON.stringify(errors)}`);
      const winners = results.filter((r) => r.accepted === true);
      // THE conservation property, demonstrated across processes: one
      // live claimant per attempt, however many processes race.
      assert.equal(winners.length, 1, `expected exactly one claim winner: ${JSON.stringify(results)}`);
      const verifyStore = new SqliteAuthoritativeStore(path);
      const finalState = foldLifecycleEvents(verifyStore.eventsTo());
      assert.equal(finalState.attempts.get("tx-1")!.state, "claimed");
      assert.equal(finalState.lineages.get("lineage-1")!.entitlement, "blocked");
      verifyStore.close();
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("parallel authorizations: exactly one entitlement across processes", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "p7-mp-"));
    try {
      const path = join(tmp, "shared.db");
      const custodyPath = join(tmp, "custody.db");
      await runWorker({ mode: "setup", path, custodyPath });
      const store = new SqliteAuthoritativeStore(path);
      const state = foldLifecycleEvents(store.eventsTo());
      const versionHex = state.lineages.get("lineage-1")!.headVersion!.toString("hex");
      store.close();

      const workers = [0, 1, 2, 3].map((i) =>
        runWorker({ mode: "authorize", path, custodyPath, worker: i, versionHex }),
      );
      const results = await Promise.all(workers);
      const errors = results.filter((r) => r.status === "error");
      assert.deepEqual(errors, [], `worker errors: ${JSON.stringify(errors)}`);
      const winners = results.filter((r) => r.accepted === true);
      // no one-shot lineage ever carries multiple simultaneously
      // exercisable entitlements, across processes, full stop
      assert.equal(winners.length, 1, `expected exactly one authorization winner: ${JSON.stringify(results)}`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
