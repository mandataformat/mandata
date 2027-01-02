/** P8 multi-process concurrency conformance (EXPERIMENTAL), mirroring
 * the Python campaign. The contract requirement: single-use conservation
 * holds across PROCESSES sharing one authoritative store, never merely
 * across threads, because process-local registry copies would serialize
 * correctly per process and diverge across them. Real worker processes
 * race consumption of one artifact and one challenge against one shared
 * SQLite-backed store, with real signature verification everywhere. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { FreshnessService } from "../src/experimental/freshness";
import { foldFreshnessEvents } from "../src/experimental/freshnessfold";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

const WORKER = join(__dirname, "freshness-mp-worker.js");
const DOMAIN = "freshness-multiprocess";
const AUTHORITY_SEED_HEX = "07".repeat(32);

const authorityKey = privateKeyFromSeedHex(AUTHORITY_SEED_HEX);
const authorityVkHex = publicKeyHex(authorityKey);

function verifier(artifactBytes: Buffer, proofs: Record<string, Buffer | null>): true | string {
  const proof = (proofs ?? {})["authority"];
  if (proof == null) {
    return "no authority proof presented";
  }
  const decision = verifyPayload(authorityVkHex, proof, {
    expectedProfile: PROFILE_ED25519,
    purpose: "freshness-artifact",
    payloadBytes: artifactBytes,
    expectedSigner: "test-authority",
  });
  return decision.valid ? true : `signature invalid: ${decision.reason}`;
}

function signArtifact(artifactBytes: Buffer): Record<string, Buffer | null> {
  return {
    authority: signPayload(authorityKey, {
      profile: PROFILE_ED25519,
      purpose: "freshness-artifact",
      signer: "test-authority",
      keyVersion: 1,
      payloadBytes: artifactBytes,
    }),
  };
}

interface WorkerResult {
  status: string;
  committed?: boolean;
  disposition?: string;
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

async function consumptionRound(roundIndex: number, workers: number): Promise<{ results: WorkerResult[]; conserved: number }> {
  const tmp = mkdtempSync(join(tmpdir(), "p8-mp-"));
  try {
    const path = join(tmp, "shared.db");
    const artifactBytes = Buffer.from(`artifact-content-round-${roundIndex}`, "utf8");
    const setupStore = new SqliteAuthoritativeStore(path);
    const setupSvc = new FreshnessService(setupStore, { trustDomain: DOMAIN, artifactVerifier: verifier });
    const intake = setupSvc.registerArtifact({
      eventId: `intake-r${roundIndex}`,
      artifactIdentity: "race-artifact",
      artifactBytes,
      nowMs: 1_000_000,
      proofs: signArtifact(artifactBytes),
    });
    assert.ok(intake.committed, intake.refusal ?? "");
    setupStore.close();

    const results = await Promise.all(
      Array.from({ length: workers }, (_, i) =>
        runWorker({
          mode: "consume", path, worker: i,
          artifactIdentity: "race-artifact", artifactHex: artifactBytes.toString("hex"),
        }),
      ),
    );
    const verifyStore = new SqliteAuthoritativeStore(path);
    const state = foldFreshnessEvents(verifyStore.eventsTo());
    const conserved = state.consumptions.has("race-artifact") ? 1 : 0;
    verifyStore.close();
    return { results, conserved };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

async function challengeRound(roundIndex: number, workers: number): Promise<{ results: WorkerResult[]; conserved: number }> {
  const tmp = mkdtempSync(join(tmpdir(), "p8-mp-"));
  try {
    const path = join(tmp, "shared.db");
    const setupStore = new SqliteAuthoritativeStore(path);
    const setupSvc = new FreshnessService(setupStore, { trustDomain: DOMAIN, artifactVerifier: verifier });
    const [minted, challengeBytes] = setupSvc.mintChallenge({
      eventId: `mint-r${roundIndex}`,
      verifierIdentity: "race-verifier",
      purpose: "race-purpose",
      validForMs: 10_000_000,
      nowMs: 1_000_000,
    });
    assert.ok(minted.committed, minted.refusal ?? "");
    assert.ok(challengeBytes !== null);
    setupStore.close();

    const results = await Promise.all(
      Array.from({ length: workers }, (_, i) =>
        runWorker({ mode: "challenge", path, worker: i, challengeHex: (challengeBytes as Buffer).toString("hex") }),
      ),
    );
    const verifyStore = new SqliteAuthoritativeStore(path);
    const state = foldFreshnessEvents(verifyStore.eventsTo());
    const consumed = [...state.challenges.values()].filter((facts) => facts.consumedPosition !== null).length;
    verifyStore.close();
    return { results, conserved: consumed };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

describe("TestMultiProcessConservation", () => {
  test("parallel consumption: exactly one winner across processes", { timeout: 120_000 }, async () => {
    // Eight racing processes per round, four rounds: exactly one
    // consumption ever commits, every other racer resolves to redelivery
    // or a clean refusal, and no worker errors. Exactly one effect in
    // the positive test, per the approved implementation interpretation.
    for (let round = 0; round < 4; round += 1) {
      const { results, conserved } = await consumptionRound(round, 8);
      const errors = results.filter((r) => r.status === "error");
      assert.deepEqual(errors, [], `worker errors: ${JSON.stringify(errors)}`);
      const winners = results.filter((r) => r.committed === true);
      assert.equal(winners.length, 1, `exactly one consumption commits: ${JSON.stringify(results)}`);
      const losers = results.filter((r) => r.committed === false);
      for (const loser of losers) {
        assert.ok(
          loser.disposition === "redelivery" || loser.disposition === "refused",
          `loser disposition ${loser.disposition} outside the honest vocabulary`,
        );
      }
      assert.equal(conserved, 1);
    }
  });

  test("crash injection: no third thing exists after SIGKILL", { timeout: 120_000 }, async () => {
    // SIGKILL at uncontrolled instants inside the consumption act: after
    // every kill the committed history either holds a complete act or
    // does not hold it, never a third thing. The fold reconstructing
    // without error is itself the proof that no partial event exists,
    // because the fold fails loudly on conservation violations in
    // history.
    const rounds = 12;
    for (let roundIndex = 0; roundIndex < 6; roundIndex += 1) {
      const tmp = mkdtempSync(join(tmpdir(), "p8-crash-"));
      try {
        const path = join(tmp, "shared.db");
        const artifactBytes = Buffer.from(`crash-artifact-${roundIndex}`, "utf8");
        const setupStore = new SqliteAuthoritativeStore(path);
        const setupSvc = new FreshnessService(setupStore, { trustDomain: DOMAIN, artifactVerifier: verifier });
        for (let index = 0; index < rounds; index += 1) {
          const intake = setupSvc.registerArtifact({
            eventId: `crash-intake-${roundIndex}-${index}`,
            artifactIdentity: `crash-artifact-${roundIndex}-${index}`,
            artifactBytes,
            nowMs: 2_500_000 + index,
            proofs: signArtifact(artifactBytes),
          });
          assert.ok(intake.committed, intake.refusal ?? "");
        }
        setupStore.close();

        // fork the crash target directly and SIGKILL it at an
        // uncontrolled instant rather than awaiting its completion
        const child = fork(WORKER, [], { stdio: ["ignore", "ignore", "inherit", "ipc"] });
        child.send({
          mode: "crash-loop", path, worker: 0, rounds,
          artifactIdentity: `crash-artifact-${roundIndex}`, artifactHex: artifactBytes.toString("hex"),
        });
        await new Promise((resolve) => setTimeout(resolve, Math.random() * 50));
        child.kill("SIGKILL");
        await new Promise((resolve) => child.on("exit", resolve));

        const verifyStore = new SqliteAuthoritativeStore(path);
        const state = foldFreshnessEvents(verifyStore.eventsTo());
        const consumed = [...state.consumptions.keys()].filter((id) => id.startsWith(`crash-artifact-${roundIndex}-`));
        const positions = consumed.map((id) => state.consumptions.get(id)!.position);
        assert.equal(new Set(positions).size, positions.length, "two consumptions at one position: serialization violated");
        assert.ok(consumed.length <= rounds);
        for (const identity of consumed) {
          const registration = state.registrations.get(identity);
          assert.ok(registration !== undefined);
          assert.ok(state.consumptions.get(identity)!.contentBinding.equals(registration.contentBinding));
          assert.ok(
            state.consumptions.get(identity)!.position > registration.position,
            "consumption preceding its registration in history: a third thing exists",
          );
        }
        verifyStore.close();
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }
  });

  test("parallel challenge consumption: exactly one winner across processes", { timeout: 120_000 }, async () => {
    // One challenge, eight racing consumers per round: at most one
    // accepted presentation ever, and exactly one in the positive race.
    for (let round = 0; round < 4; round += 1) {
      const { results, conserved } = await challengeRound(round, 8);
      const errors = results.filter((r) => r.status === "error");
      assert.deepEqual(errors, [], `worker errors: ${JSON.stringify(errors)}`);
      const winners = results.filter((r) => r.committed === true);
      assert.equal(winners.length, 1, `exactly one consumption commits: ${JSON.stringify(results)}`);
      assert.equal(conserved, 1);
    }
  });
});
