/** P6 chain golden-vector verification (EXPERIMENTAL), mirroring Python. */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  chainHead,
  computeLinkHash,
  encodeLinkPreimage,
  sequenceIdentityFor,
} from "../src/experimental/trustchain";

const VECTORS = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/vectors/experimental-trustchain.json"), "utf8"),
);

interface VectorEvent {
  position: number;
  eventBytes: Buffer;
  proofs: Record<string, Buffer>;
  appliedAtMs: number;
}

const DOMAIN: string = VECTORS.trust_domain;
const EVENTS: VectorEvent[] = VECTORS.events.map(
  (d: { position: number; event_bytes_hex: string; proofs: Record<string, string>; applied_at_ms: number }) => ({
    position: d.position,
    eventBytes: Buffer.from(d.event_bytes_hex, "hex"),
    proofs: (() => {
      const out: Record<string, Buffer> = {};
      for (const [role, hex] of Object.entries(d.proofs)) {
        out[role] = Buffer.from(hex, "hex");
      }
      return out;
    })(),
    appliedAtMs: d.applied_at_ms,
  }),
);

test("genesis predecessor pinned exactly in the shared vectors", () => {
  assert.equal(VECTORS.genesis_predecessor_hex, "00".repeat(32));
});

test("format and sequence identity regenerate byte-identically", () => {
  assert.equal(VECTORS.format, "experimental-trustchain-vectors-v1");
  assert.equal(sequenceIdentityFor(DOMAIN, EVENTS[0].eventBytes).toString("hex"), VECTORS.sequence_identity_hex);
});

test("every link preimage and hash regenerates byte-identically", () => {
  let predecessor: Buffer = Buffer.alloc(32);
  const seqId = Buffer.from(VECTORS.sequence_identity_hex, "hex");
  for (let i = 0; i < EVENTS.length; i++) {
    const ev = EVENTS[i];
    const link = VECTORS.links[i];
    const preimage = encodeLinkPreimage(DOMAIN, seqId, ev.position, ev.eventBytes, ev.proofs, ev.appliedAtMs, predecessor);
    assert.equal(preimage.toString("hex"), link.preimage_hex, `preimage divergence at position ${ev.position}`);
    const digest = computeLinkHash(DOMAIN, seqId, ev.position, ev.eventBytes, ev.proofs, ev.appliedAtMs, predecessor);
    assert.equal(digest.toString("hex"), link.link_hash_hex, `link hash divergence at position ${ev.position}`);
    predecessor = digest;
  }
});

test("chain head and prefix heads regenerate byte-identically", () => {
  assert.equal(chainHead(EVENTS, DOMAIN).toString("hex"), VECTORS.chain_head_hex);
  for (let n = 1; n <= 4; n++) {
    assert.equal(chainHead(EVENTS.slice(0, n), DOMAIN).toString("hex"), VECTORS.prefix_heads_hex[n - 1], `prefix divergence at ${n}`);
  }
});
