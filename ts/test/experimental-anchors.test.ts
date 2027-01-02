/** P6 anchor/observation artifact and medium tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  AnchorError,
  buildAnchorArtifact,
  createAnchor,
  decodeAnchor,
  decodeAnchorContext,
  decodeObservation,
  encodeAnchorContext,
  encodeObservation,
  validateAnchor,
} from "../src/experimental/anchors";
import { InMemoryMedium, MediumUnavailable } from "../src/experimental/medium";
import { AuthoritativeStore } from "../src/experimental/store";
import { chainHead, sequenceIdentityFor, type ChainEventLike } from "../src/experimental/trustchain";

const DOMAIN = "anchor-test-domain";

function seedHex(start: number): string {
  return Buffer.from(Array.from({ length: 32 }, (_, i) => (start + i) % 256)).toString("hex");
}

function makeMedium(now = 1_700_000_000_000): { medium: InMemoryMedium; state: { now: number } } {
  const state = { now };
  return { medium: new InMemoryMedium("test-medium-1", seedHex(0), () => state.now), state };
}

function makeEvents(n = 3): readonly ChainEventLike[] {
  const store = new AuthoritativeStore();
  const base = 1_700_000_000_000;
  for (let i = 1; i <= n; i++) {
    store.transact(
      i - 1,
      `ev-${i}`,
      Buffer.concat([Buffer.from("event-"), Buffer.from([i])]),
      "registration-event",
      base + i * 1000,
      () => null,
      { authorization: Buffer.concat([Buffer.from("sig-"), Buffer.from([i])]) },
    );
  }
  return store.eventsTo();
}

describe("anchor context", () => {
  test("context round trip", () => {
    const events = makeEvents();
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    const head = chainHead(events, DOMAIN);
    const ctx = encodeAnchorContext(DOMAIN, seq, 3, head);
    const values = decodeAnchorContext(ctx);
    assert.equal(values.trust_domain, DOMAIN);
    assert.ok(values.sequence_identity.equals(seq));
    assert.equal(values.position, 3);
    assert.ok(values.chain_head.equals(head));
    assert.equal(values.chain_format_version, 1);
  });

  test("context validation strict", () => {
    assert.throws(() => encodeAnchorContext("", Buffer.alloc(32), 1, Buffer.alloc(32)), AnchorError);
    assert.throws(() => encodeAnchorContext(DOMAIN, Buffer.alloc(5), 1, Buffer.alloc(32)), AnchorError);
    assert.throws(() => encodeAnchorContext(DOMAIN, Buffer.alloc(32), 0, Buffer.alloc(32)), AnchorError);
    assert.throws(() => encodeAnchorContext(DOMAIN, Buffer.alloc(32), 1, Buffer.alloc(5)), AnchorError);
  });

  test("malformed context refuses", () => {
    assert.throws(() => decodeAnchorContext(Buffer.from("not-canonical")), AnchorError);
    assert.throws(() => decodeAnchorContext(Buffer.alloc(0)), AnchorError);
  });
});

describe("anchor artifacts", () => {
  test("create and validate anchor", () => {
    const events = makeEvents();
    const { medium } = makeMedium();
    const artifact = createAnchor(events, DOMAIN, 3, medium);
    const result = validateAnchor(artifact, medium);
    assert.equal(result.valid, true, result.reason);
    assert.equal(result.anchor!.context.position, 3);
    assert.ok((result.anchor!.context.chain_head as Buffer).equals(chainHead(events, DOMAIN)));
  });

  test("wrong medium identity refuses", () => {
    const events = makeEvents();
    const { medium } = makeMedium();
    const other = new InMemoryMedium("test-medium-2", seedHex(32), () => 1_700_000_000_000);
    const artifact = createAnchor(events, DOMAIN, 2, medium);
    const result = validateAnchor(artifact, other);
    assert.equal(result.valid, false);
    assert.equal(result.reason, "medium_identity_mismatch");
  });

  test("tampered proof refuses", () => {
    const events = makeEvents();
    const { medium } = makeMedium();
    const artifact = createAnchor(events, DOMAIN, 2, medium);
    const decoded = decodeAnchor(artifact);
    const tampered = buildAnchorArtifact(decoded.contextBytes, decoded.mediumIdentity, Buffer.from("forged-proof"));
    const result = validateAnchor(tampered, medium);
    assert.equal(result.valid, false);
    assert.equal(result.reason, "medium_proof_invalid");
  });

  test("proof for different commitment invalid", () => {
    const events = makeEvents();
    const { medium } = makeMedium();
    const a2 = createAnchor(events, DOMAIN, 2, medium);
    const a3 = createAnchor(events, DOMAIN, 3, medium);
    const d2 = decodeAnchor(a2);
    const d3 = decodeAnchor(a3);
    const swapped = buildAnchorArtifact(d2.contextBytes, d2.mediumIdentity, d3.mediumProof);
    assert.equal(validateAnchor(swapped, medium).valid, false);
  });

  test("medium unavailable raises not invalid", () => {
    const events = makeEvents();
    const { medium } = makeMedium();
    medium.setAvailable(false);
    assert.throws(() => createAnchor(events, DOMAIN, 2, medium), MediumUnavailable);
  });

  test("idempotent resubmission", () => {
    const { medium } = makeMedium();
    const commitment = Buffer.from("some-commitment-bytes");
    const p1 = medium.submit(commitment);
    const p2 = medium.submit(commitment);
    assert.ok(p1.equals(p2));
  });

  test("malformed artifacts refuse validation not crash", () => {
    const { medium } = makeMedium();
    const result = validateAnchor(Buffer.from("garbage"), medium);
    assert.equal(result.valid, false);
    assert.ok(result.reason.startsWith("malformed"));
  });
});

describe("observations", () => {
  test("observation round trip", () => {
    const events = makeEvents();
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    const head = chainHead(events, DOMAIN);
    const obs = encodeObservation(DOMAIN, seq, 3, head, 1_700_000_005_000, "consumer-1", "deployment-tls");
    const values = decodeObservation(obs);
    assert.equal(values.observer, "consumer-1");
    assert.ok((values.chain_head as Buffer).equals(head));
    assert.equal(values.authentication, "deployment-tls");
  });

  test("observation requires complete binding", () => {
    const events = makeEvents();
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    const head = chainHead(events, DOMAIN);
    assert.throws(() => encodeObservation(DOMAIN, seq, 3, head, 1_700_000_005_000, "", "deployment-tls"), AnchorError);
    assert.throws(() => encodeObservation(DOMAIN, seq, 3, head, 1_700_000_005_000, "consumer-1", ""), AnchorError);
    assert.throws(() => encodeObservation(DOMAIN, seq, 3, head, -1, "consumer-1", "deployment-tls"), AnchorError);
  });
});
