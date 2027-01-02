/** Multi-process conservation and conflict campaigns for P8, mirroring
 * the Python suite: identical-artifact races, authenticated conflict
 * races and differing-context transplant races against shared SQLite. */

import { test } from "node:test";
import assert from "node:assert/strict";
import * as os from "os";
import * as path from "path";
import * as fs from "fs";
import { foldFreshnessEvents } from "../src/experimental/freshnessfold";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { makeMpService, proofsFor, extractor } from "./freshness-mp-worker";

const WORKER = path.join(__dirname, "freshness-mp-worker.js");

function setupRegisteredStore(dbPath: string, artifact: Buffer): void {
  const { service, store } = makeMpService(dbPath, 1700000000000);
  const outcome = service.registerArtifact({ eventId: "setup-registration", artifactBytes: artifact, extractFacts: extractor, proofs: proofsFor(artifact) });
  assert.ok(outcome.committed);
  store.close();
}

async function raceAsync(dbPath: string, artifact: Buffer, context: string, workers: number, mode: string) {
  const { spawn } = require("node:child_process");
  const outputs: string[] = new Array(workers).fill("");
  const running: Promise<void>[] = [];
  for (let index = 0; index < workers; index++) {
    const child = spawn(process.execPath, [WORKER, dbPath, artifact.toString("base64"), context, String(index), mode]);
    let buffer = "";
    child.stdout.on("data", (data: Buffer) => {
      buffer += data.toString();
    });
    running.push(
      new Promise<void>((resolve, reject) => {
        child.on("close", (code: number) => {
          outputs[index] = buffer;
          if (code === 0) resolve();
          else reject(new Error(`worker ${index} exited ${code}`));
        });
      }),
    );
  }
  await Promise.all(running);
  return outputs.map((line) => JSON.parse(line.trim().split("\n")[0]));
}

test("identical-artifact consumption race conserves across processes", async () => {
  for (let round = 0; round < 4; round++) {
    const artifact = Buffer.from("id:race-artifact");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-mp-"));
    const dbPath = path.join(tmp, "race.db");
    setupRegisteredStore(dbPath, artifact);
    const results = await raceAsync(dbPath, artifact, "ctx-race", 8, "race");
    const winners = results.filter((r) => r.committed);
    assert.equal(winners.length, 1, `round ${round}: exactly one consumption may commit`);
    for (const loser of results.filter((r) => !r.committed)) {
      assert.ok(["redelivery", "refused"].includes(loser.disposition), `round ${round}: loser outcome ${loser.disposition}`);
    }
    const store = new SqliteAuthoritativeStore(dbPath);
    const state = foldFreshnessEvents(store.eventsTo());
    assert.equal(state.consumptions.size, 1);
    store.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("authenticated conflict race preserves committed effects", async () => {
  for (let round = 0; round < 4; round++) {
    const artifact = Buffer.from("id:conflict-race-artifact");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-mp-"));
    const dbPath = path.join(tmp, "race.db");
    setupRegisteredStore(dbPath, artifact);
    const results = await raceAsync(dbPath, artifact, "ctx-race", 8, "conflict");
    const honestCommits = results.filter((r) => r.committed);
    assert.ok(honestCommits.length <= 1, `round ${round}: at most one honest effect`);
    const store = new SqliteAuthoritativeStore(dbPath);
    const state = foldFreshnessEvents(store.eventsTo());
    assert.ok(state.consumptions.size <= 1);
    const conflict = state.conflicts.get("conflict-race-artifact");
    if (conflict !== undefined && conflict.consumptionPreceded) {
      assert.equal(state.consumptions.size, 1, "the previously committed effect must remain preserved");
    }
    if (conflict !== undefined && !conflict.consumptionPreceded) {
      assert.equal(state.consumptions.size, 0, "conflict before consumption blocks: no effect may exist");
    }
    store.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("differing-context race never produces transplant effects", async () => {
  for (let round = 0; round < 4; round++) {
    const artifact = Buffer.from("id:ctx-race-artifact|ctx:right");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fresh-mp-"));
    const dbPath = path.join(tmp, "race.db");
    setupRegisteredStore(dbPath, artifact);
    const results = await raceAsync(dbPath, artifact, "right", 8, "context");
    // workers in the wrong context must never commit; at most one right-context effect
    const store = new SqliteAuthoritativeStore(dbPath);
    const state = foldFreshnessEvents(store.eventsTo());
    assert.ok(state.consumptions.size <= 1);
    if (state.consumptions.size === 1) {
      const consumption = [...state.consumptions.values()][0];
      assert.equal(consumption.contextBinding, "right", "the committed effect must be in the bound context only");
    }
    store.close();
    fs.rmSync(tmp, { recursive: true, force: true });
    void results;
  }
});
