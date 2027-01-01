#!/usr/bin/env node
/**
 * Reverse-direction vector generation for P2 (EXPERIMENTAL).
 *
 * Reads spec/vectors/experimental-signatures.json after the Python
 * generator has populated it, re-signs every case with the TypeScript
 * implementation and records ts_artifact_hex plus the TypeScript-derived
 * public keys. Python conformance then verifies TypeScript-signed
 * artifacts, completing both directions of cross-language verification.
 * Requires Node >= 24.8 (OpenSSL 3.5+) for the hybrid cases.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { createPrivateKey } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { signPayload, PROFILE_HYBRID } = await import(join(root, "ts/dist/src/experimental/signatures.js"));
const { privateKeyFromSeedHex } = await import(join(root, "ts/dist/src/ed25519.js"));

const path = join(root, "spec/vectors/experimental-signatures.json");
const data = JSON.parse(readFileSync(path, "utf8"));

const edKey = privateKeyFromSeedHex(data.ed25519_seed_hex);
const pqKey = createPrivateKey({
  key: Buffer.from(data.mldsa_seed_hex, "hex"),
  format: "raw-seed",
  asymmetricKeyType: "ml-dsa-87",
});

for (const entry of data.cases) {
  const artifact = signPayload(edKey, {
    profile: entry.profile,
    purpose: entry.purpose,
    signer: entry.signer,
    keyVersion: entry.key_version,
    payloadBytes: Buffer.from(entry.payload_hex, "hex"),
    pqSigningKey: entry.profile === PROFILE_HYBRID ? pqKey : null,
  });
  entry.ts_artifact_hex = artifact.toString("hex");
}

writeFileSync(path, JSON.stringify(data, null, 2) + "\n");
console.log(`ts artifacts recorded for ${data.cases.length} cases`);
