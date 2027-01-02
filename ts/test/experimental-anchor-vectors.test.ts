/**
 * P6 anchor artifact golden vectors: cross-language byte-identity mirror.
 * This suite regenerates every context, proof and artifact byte-identically
 * against the Python-generated reference in spec/vectors/experimental-anchors.json.
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createAnchor, encodeAnchorContext, validateAnchor } from "../src/experimental/anchors";
import { InMemoryMedium } from "../src/experimental/medium";
import { chainHead, sequenceIdentityFor, type ChainEventLike } from "../src/experimental/trustchain";

interface VectorFile {
  trust_domain: string;
  sequence_identity_hex: string;
  medium_identity: string;
  medium_key_seed_hex: string;
  medium_time_ms: number;
  events: Array<{
    position: number;
    event_bytes_hex: string;
    proofs: Record<string, string>;
    applied_at_ms: number;
  }>;
  positions: Array<{
    position: number;
    chain_head_hex: string;
    context_hex: string;
    artifact_hex: string;
    artifact_sha256: string;
  }>;
}

const VECTORS: VectorFile = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/vectors/experimental-anchors.json"), "utf8"),
) as VectorFile;

function vectorEvents(): readonly ChainEventLike[] {
  return VECTORS.events.map((e) => ({
    position: e.position,
    eventBytes: Buffer.from(e.event_bytes_hex, "hex"),
    proofs: Object.fromEntries(Object.entries(e.proofs).map(([role, hex]) => [role, Buffer.from(hex, "hex")])),
    appliedAtMs: e.applied_at_ms,
    eventId: `ev-${e.position}`,
    kind: "registration-event",
  }));
}

function vectorMedium(): InMemoryMedium {
  return new InMemoryMedium(VECTORS.medium_identity, VECTORS.medium_key_seed_hex, () => VECTORS.medium_time_ms);
}

describe("anchor artifact golden vectors", () => {
  test("sequence identity matches", () => {
    const events = vectorEvents();
    assert.equal(
      sequenceIdentityFor(VECTORS.trust_domain, events[0].eventBytes).toString("hex"),
      VECTORS.sequence_identity_hex,
    );
  });

  test("every position byte-identical", () => {
    const events = vectorEvents();
    const medium = vectorMedium();
    const seq = sequenceIdentityFor(VECTORS.trust_domain, events[0].eventBytes);
    for (const entry of VECTORS.positions) {
      const head = chainHead(events.slice(0, entry.position), VECTORS.trust_domain);
      assert.equal(head.toString("hex"), entry.chain_head_hex);
      const context = encodeAnchorContext(VECTORS.trust_domain, seq, entry.position, head);
      assert.equal(context.toString("hex"), entry.context_hex);
      const artifact = createAnchor(events, VECTORS.trust_domain, entry.position, medium);
      assert.equal(
        artifact.toString("hex"),
        entry.artifact_hex,
        `position ${entry.position} artifact diverges from the Python golden vector`,
      );
    }
  });

  test("vector artifacts validate", () => {
    const medium = vectorMedium();
    for (const entry of VECTORS.positions) {
      const validation = validateAnchor(Buffer.from(entry.artifact_hex, "hex"), medium);
      assert.equal(validation.valid, true, validation.reason);
    }
  });
});
