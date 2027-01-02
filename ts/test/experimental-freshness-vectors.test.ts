/** Cross-language vector conformance for P8 (EXPERIMENTAL). The shared
 * corpus is Python-generated; this harness re-drives the real TypeScript
 * service against the identical fixed inputs and requires byte-identical
 * canonical events and identically digested state histories. Divergence
 * in canonical arithmetic, extraction, window evaluation, conflict
 * disposition or serialization surfaces here as a byte mismatch. */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import * as fs from "fs";
import * as path from "path";
import { FreshnessService, ArtifactFacts } from "../src/experimental/freshness";
import { foldFreshnessEvents, FreshnessState } from "../src/experimental/freshnessfold";
import { AuthoritativeStore } from "../src/experimental/store";
import { PROFILE_ED25519, signPayload, verifyPayload } from "../src/experimental/signatures";
import { mintChallengeForVectors } from "../src/experimental/_conformancefreshness";

const VECTORS = JSON.parse(
  fs.readFileSync(path.join(__dirname, "..", "..", "..", "spec", "vectors", "experimental-freshness.json"), "utf8"),
);

const AUTHORITY_SEED = Buffer.from(VECTORS.authority_seed_hex, "hex");
const NONCES = VECTORS.nonces_hex.map((h: string) => Buffer.from(h, "hex"));

function seedKeypair() {
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), AUTHORITY_SEED]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKeyHex = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { privateKey, publicKeyHex };
}

function vectorVerifier(binding: Buffer, proofs: Record<string, Buffer | null>): true | string {
  const { publicKeyHex } = seedKeypair();
  const proof = (proofs ?? {})["authority"];
  if (proof == null) return "no authority proof presented";
  const decision = verifyPayload(publicKeyHex, proof, {
    expectedProfile: PROFILE_ED25519,
    purpose: "freshness-artifact",
    payloadBytes: binding,
    expectedSigner: "test-authority",
  });
  return decision.valid ? true : `signature invalid: ${decision.reason}`;
}

function signDigest(binding: Buffer): Record<string, Buffer> {
  const { privateKey } = seedKeypair();
  return {
    authority: signPayload(privateKey, {
      profile: PROFILE_ED25519,
      purpose: "freshness-artifact",
      signer: "test-authority",
      keyVersion: 1,
      payloadBytes: binding,
    }),
  };
}

function digestOf(bytes: Buffer): Buffer {
  return createHash("sha256").update(bytes).digest();
}

function vectorArtifact(identity: string, opts: { ctx?: string | null; opening?: number | null; closing?: number | null; scope?: string | null; signal?: number | null } = {}): Buffer {
  const parts = [`id:${identity}`];
  if (opts.ctx !== undefined && opts.ctx !== null) parts.push(`ctx:${opts.ctx}`);
  if (opts.opening !== undefined && opts.opening !== null) parts.push(`open:${opts.opening}`);
  if (opts.closing !== undefined && opts.closing !== null) parts.push(`close:${opts.closing}`);
  if (opts.scope !== undefined && opts.scope !== null) parts.push(`scope:${opts.scope}`);
  if (opts.signal !== undefined && opts.signal !== null) parts.push(`sig:${opts.signal}`);
  return Buffer.from(parts.join("|"));
}

function extractor(artifactBytes: Buffer): ArtifactFacts {
  const parts: Record<string, string> = {};
  for (const segment of artifactBytes.toString().split("|")) {
    const idx = segment.indexOf(":");
    parts[segment.slice(0, idx)] = segment.slice(idx + 1);
  }
  return {
    artifactIdentity: parts["id"],
    contextBinding: parts["ctx"] || null,
    openingMs: parts["open"] ? parseInt(parts["open"], 10) : null,
    closingMs: parts["close"] ? parseInt(parts["close"], 10) : null,
    markScope: parts["scope"] || null,
    orderingSignal: parts["sig"] ? parseInt(parts["sig"], 10) : null,
    retainedContent: artifactBytes,
  };
}

function stateDigest(state: FreshnessState): string {
  const hx = (b: Buffer | null) => (b === null ? null : b.toString("hex"));
  const registrations = [...state.registrations.entries()]
    .map(([identity, f]) => [identity, { content_binding: hx(f.contentBinding), context_binding: f.contextBinding, position: f.position }])
    .sort();
  const consumptions = [...state.consumptions.entries()]
    .map(([identity, f]) => [identity, { content_binding: hx(f.contentBinding), context_binding: f.contextBinding, position: f.position, authority_bearing: f.authorityBearing }])
    .sort();
  const conflicts = [...state.conflicts.entries()]
    .map(([identity, f]) => [identity, { conflicting_content_binding: hx(f.conflictingContentBinding), position: f.position, consumption_preceded: f.consumptionPreceded }])
    .sort();
  const marks = [...state.marks.entries()].map(([scope, f]) => [scope, { signal: f.signal, authority_bearing: f.authorityBearing }]).sort();
  const challenges = [...state.challenges.entries()]
    .map(([identity, f]) => [
      identity,
      {
        verifier_identity: f.verifierIdentity,
        purpose: f.purpose,
        opening_ms: f.openingMs,
        closing_ms: f.closingMs,
        content_binding: hx(f.contentBinding),
        minted_position: f.mintedPosition,
        consumed_position: f.consumedPosition,
        consumed_context_binding: f.consumedContextBinding,
      },
    ])
    .sort();
  const evidence = [...state.evidence.entries()]
    .map(([identity, f]) => [identity, { content_binding: hx(f.contentBinding), opening_ms: f.openingMs, closing_ms: f.closingMs, position: f.position }])
    .sort();
  const canonical = { registrations, consumptions, conflicts, marks, challenges, evidence };
  const blob = JSON.stringify(canonical, Object.keys(canonical).sort());
  // json.dumps(sort_keys=True, separators) ordering: nested objects are
  // key-sorted; reproduce exactly by sorting every object's keys.
  const sortDeep = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(sortDeep);
    if (value !== null && typeof value === "object") {
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(value as object).sort()) {
        sorted[key] = sortDeep((value as Record<string, unknown>)[key]);
      }
      return sorted;
    }
    return value;
  };
  const exact = JSON.stringify(sortDeep(canonical));
  void blob;
  return createHash("sha256").update(exact).digest("hex");
}

test("every vector record regenerates byte-identically in TypeScript", () => {
  assert.equal(VECTORS.format, "experimental-freshness-vectors-v2");
  const store = new AuthoritativeStore();
  const clockState = { now: 0 };
  const service = new FreshnessService(store, {
    trustDomain: VECTORS.trust_domain,
    artifactVerifier: vectorVerifier,
    trustedClock: () => clockState.now,
  });

  const minted = new Map<number, Buffer>();
  const steps = VECTORS.steps;
  const records = VECTORS.records;
  assert.equal(steps.length, records.length);

  for (let index = 0; index < steps.length; index++) {
    const step = steps[index];
    clockState.now = step.now_ms;
    const op = step.op;
    if (op === "register" || op === "register-ctx" || op === "register-variant") {
      let artifact = vectorArtifact(step.artifact_identity, { ctx: step.context ?? null });
      if (op === "register-variant") artifact = Buffer.concat([artifact, Buffer.from("|extra:conflicting-content")]);
      service.registerArtifact({ eventId: step.event_id, artifactBytes: artifact, extractFacts: extractor, proofs: signDigest(digestOf(artifact)) });
    } else if (op === "consume" || op === "consume-variant") {
      let artifact = vectorArtifact(step.artifact_identity);
      if (op === "consume-variant") artifact = Buffer.concat([artifact, Buffer.from("|extra:conflicting-content")]);
      service.consumeArtifact({
        eventId: step.event_id, artifactBytes: artifact, extractFacts: extractor, contextBinding: step.context, proofs: signDigest(digestOf(artifact)),
        effect: {
          eventId: step.event_id + "-effect",
          eventBytes: Buffer.from("vector-owning-transition-" + step.event_id),
          kind: "lifecycle-event",
          authorize: () => null,
          proofs: null,
        },
      });
    } else if (op === "mint") {
      const { artifactBytes } = mintChallengeForVectors(service, {
        eventId: step.event_id,
        verifierIdentity: step.verifier,
        purpose: step.purpose,
        validForMs: step.valid_for_ms,
        nonce: NONCES[step.nonce_index],
      });
      if (artifactBytes !== null) minted.set(step.nonce_index, artifactBytes);
    } else if (op === "consume-challenge") {
      service.consumeChallenge({
        eventId: step.event_id,
        challengeBytes: minted.get(step.nonce_index)!,
        expectedVerifier: step.expected_verifier,
        expectedPurpose: step.expected_purpose,
        contextBinding: step.context,
      });
    } else if (op === "admit-evidence") {
      const opening = step.now_ms + step.opening_delta;
      const closing = step.now_ms + step.closing_delta;
      const artifact = vectorArtifact(step.evidence_identity, { opening, closing });
      service.admitEvidence({ eventId: step.event_id, evidenceBytes: artifact, extractFacts: extractor, proofs: signDigest(digestOf(artifact)) });
    } else if (op === "mark") {
      const artifact = vectorArtifact(`signal-${step.signal}`, { scope: step.scope, signal: step.signal });
      service.advanceMark({
        eventId: step.event_id, artifactBytes: artifact, extractFacts: extractor, permissibility: () => null, proofs: signDigest(digestOf(artifact)),
        effect: {
          eventId: step.event_id + "-effect",
          eventBytes: Buffer.from("vector-owning-transition-" + step.event_id),
          kind: "lifecycle-event",
          authorize: () => null,
          proofs: null,
        },
      });
    } else {
      throw new Error(`unknown scenario op ${op}`);
    }

    const events = store.eventsTo();
    const record = records[index];
    const priorCount = records.slice(0, index).reduce((sum: number, r: { events: unknown[] }) => sum + r.events.length, 0);
    const group = events.slice(priorCount);
    assert.equal(group.length, record.events.length, `group size divergence at step ${step.event_id}`);
    for (let eventIndex = 0; eventIndex < group.length; eventIndex++) {
      const expectedEvent = record.events[eventIndex];
      const applied = group[eventIndex];
      assert.equal(applied.position, expectedEvent.position, `position divergence at step ${step.event_id}`);
      assert.equal(applied.kind, expectedEvent.kind, `kind divergence at step ${step.event_id}`);
      assert.equal(applied.eventBytes.toString("hex"), expectedEvent.event_bytes_hex, `event bytes divergence at step ${step.event_id}: cross-language canonical encoding must be byte-identical`);
      assert.equal(applied.appliedAtMs, expectedEvent.applied_at_ms, `application time divergence at step ${step.event_id}`);
    }
    const state = foldFreshnessEvents(store.eventsTo());
    assert.equal(stateDigest(state), record.state_digest, `state digest divergence at step ${step.event_id}: reconstruction must be identical across languages`);
  }
});
