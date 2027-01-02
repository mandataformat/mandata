/** Worker entry for the P8 multiprocess campaigns (EXPERIMENTAL). */

import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { FreshnessService, ArtifactFacts } from "../src/experimental/freshness";
import { SqliteAuthoritativeStore } from "../src/experimental/sqlitestore";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";

const DOMAIN = "freshness-mp-domain";
const AUTHORITY_SEED = Buffer.alloc(32, 7);

function seedKeypair() {
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), AUTHORITY_SEED]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKeyHex = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { privateKey, publicKeyHex };
}

function verifier(binding: Buffer, proofs: Record<string, Buffer | null>): true | string {
  const proof = (proofs ?? {})["authority"];
  if (proof == null) return "no authority proof";
  const decision = verifyPayload(seedKeypair().publicKeyHex, proof, {
    expectedProfile: PROFILE_ED25519,
    purpose: "freshness-artifact",
    payloadBytes: binding,
    expectedSigner: "mp-authority",
  });
  return decision.valid ? true : "invalid";
}

export function proofsFor(artifactBytes: Buffer): Record<string, Buffer> {
  const digest = createHash("sha256").update(artifactBytes).digest();
  return {
    authority: signPayload(seedKeypair().privateKey, {
      profile: PROFILE_ED25519,
      purpose: "freshness-artifact",
      signer: "mp-authority",
      keyVersion: 1,
      payloadBytes: digest,
    }),
  };
}

function mpEffect(eventId: string) {
  return {
    eventId: eventId + "-effect",
    eventBytes: Buffer.from("mp-transition-" + eventId),
    kind: "lifecycle-event",
    authorize: () => null,
    proofs: null,
  };
}

export function extractor(artifactBytes: Buffer): ArtifactFacts {
  const parts: Record<string, string> = {};
  for (const segment of artifactBytes.toString().split("|")) {
    const idx = segment.indexOf(":");
    parts[segment.slice(0, idx)] = segment.slice(idx + 1);
  }
  return { artifactIdentity: parts["id"], contextBinding: parts["ctx"] || null };
}

export function makeMpService(dbPath: string, startMs: number) {
  let now = startMs;
  const clock = () => {
    const value = now;
    now += 1;
    return value;
  };
  const store = new SqliteAuthoritativeStore(dbPath);
  const service = new FreshnessService(store, { trustDomain: DOMAIN, artifactVerifier: verifier, trustedClock: clock });
  return { service, store };
}

function main() {
  const [, , dbPath, artifactB64, context, workerIndexStr, mode] = process.argv;
  const workerIndex = parseInt(workerIndexStr, 10);
  const artifact = Buffer.from(artifactB64, "base64");
  const { service, store } = makeMpService(dbPath, 1700000000000 + 10000 + workerIndex);
  let outcome;
  if (mode === "conflict" && workerIndex % 2 === 1) {
    const conflicting = Buffer.concat([artifact, Buffer.from("|extra:conflicting-content")]);
    outcome = service.consumeArtifact({
      eventId: `conflict-${workerIndex}`, artifactBytes: conflicting,
      extractFacts: extractor, contextBinding: context, proofs: proofsFor(conflicting),
      effect: mpEffect(`conflict-${workerIndex}`),
    });
  } else {
    const useContext = mode === "context" ? (workerIndex % 2 === 0 ? "right" : "wrong-transplant-attempt") : context;
    outcome = service.consumeArtifact({
      eventId: `consume-${workerIndex}`, artifactBytes: artifact,
      extractFacts: extractor, contextBinding: useContext, proofs: proofsFor(artifact),
      effect: mpEffect(`consume-${workerIndex}`),
    });
  }
  process.stdout.write(JSON.stringify({ worker: workerIndex, committed: outcome.committed, disposition: outcome.disposition }) + "\n");
  store.close();
}

if (require.main === module) {
  main();
}
