/** P8 multi-process worker (EXPERIMENTAL). One child process performing
 * exactly one freshness act against the shared SQLite-backed store,
 * mirroring the Python worker. Real signature verification everywhere:
 * the actor wall is never decoration, not even in a serialization-focused
 * campaign. Not a test file itself; forked by the campaign tests. */

import { FreshnessService } from "../src/experimental/freshness";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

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

interface Task {
  mode: "consume" | "challenge" | "crash-loop";
  path: string;
  worker: number;
  artifactIdentity?: string;
  artifactHex?: string;
  challengeHex?: string;
  rounds?: number;
}

process.on("message", (task: Task) => {
  void (async () => {
    try {
      const store = new SqliteAuthoritativeStore(task.path);
      const svc = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: verifier });
      if (task.mode === "crash-loop") {
        // The crash target: consumption attempts in a tight loop, each
        // with a distinct identity so every commit is independent
        // evidence. The parent kills this process with SIGKILL at an
        // uncontrolled instant; what the campaign pins is what the
        // STORE looks like afterwards, never the timing.
        const artifactBytes = Buffer.from(task.artifactHex as string, "hex");
        for (let index = 0; index < (task.rounds as number); index += 1) {
          svc.consumeArtifact({
            eventId: `loop-consume-${index}`,
            artifactIdentity: `${task.artifactIdentity}-${index}`,
            artifactBytes,
            contextBinding: "crash-context",
            nowMs: 3_000_000 + index,
            proofs: signArtifact(artifactBytes),
          });
        }
        process.send?.({ status: "done", survived: true });
        store.close();
        process.exit(0);
      }
      if (task.mode === "consume") {
        const artifactBytes = Buffer.from(task.artifactHex as string, "hex");
        const out = svc.consumeArtifact({
          eventId: `consume-w${task.worker}`,
          artifactIdentity: task.artifactIdentity as string,
          artifactBytes,
          contextBinding: "race-context",
          nowMs: 2_000_000 + task.worker,
          proofs: signArtifact(artifactBytes),
        });
        process.send?.({ status: "done", committed: out.committed, disposition: out.disposition });
      } else {
        const out = svc.consumeChallenge({
          eventId: `ch-consume-w${task.worker}`,
          challengeBytes: Buffer.from(task.challengeHex as string, "hex"),
          expectedVerifier: "race-verifier",
          expectedPurpose: "race-purpose",
          contextBinding: "race-proof",
          nowMs: 2_000_000 + task.worker,
        });
        process.send?.({ status: "done", committed: out.committed, disposition: out.disposition });
      }
      store.close();
      process.exit(0);
    } catch (error) {
      process.send?.({ status: "error", error: `${(error as Error).name}: ${(error as Error).message}` });
      process.exit(1);
    }
  })();
});
