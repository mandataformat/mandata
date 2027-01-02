/** P6 section 9 conformance battery (EXPERIMENTAL), mirroring Python identically. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { createAnchor } from "../src/experimental/anchors";
import { TIME_MEDIUM_AUTHENTICATED, evaluateAssurance } from "../src/experimental/assurance";
import { TrustedCadencePolicy } from "../src/experimental/anchorpolicy";
import { CheckpointStore } from "../src/experimental/checkpoints";
import {
  CONSISTENT,
  DIVERGENT,
  INCOMPARABLE,
  INSUFFICIENT,
  REGRESSIVE,
  compareCommitments,
} from "../src/experimental/crosscheck";
import { InMemoryMedium } from "../src/experimental/medium";
import { chainHead, sequenceIdentityFor, verifyExtension } from "../src/experimental/trustchain";

const DOMAIN = "conformance-domain";
const BASE = 1_700_000_000_000;

function seed(byte: number): string {
  return Buffer.alloc(32, byte).toString("hex");
}

interface Ev {
  position: number;
  eventBytes: Buffer;
  proofs: Record<string, Buffer | null>;
  appliedAtMs: number;
  eventId: string;
  kind: string;
}

function makeEvents(count = 6, genesis = Buffer.from("genesis-event-bytes")): Ev[] {
  const e = (position: number, eventBytes: Buffer): Ev => ({
    position,
    eventBytes,
    proofs: { control: Buffer.concat([Buffer.from("proof-"), Buffer.from([position % 256])]) },
    appliedAtMs: BASE + position,
    eventId: `ev-${position}`,
    kind: "registration-event",
  });
  return [e(1, genesis), ...Array.from({ length: count - 1 }, (_, i) => e(i + 2, Buffer.concat([Buffer.from("event-bytes-"), Buffer.from([(i + 2) % 256])])))];
}

function commitmentFor(events: Ev[], position: number, version = 1, seq?: Buffer) {
  return {
    trust_domain: DOMAIN,
    sequence_identity: seq ?? sequenceIdentityFor(DOMAIN, events[0].eventBytes),
    chain_format_version: version,
    position,
    chain_head: chainHead(events.slice(0, position), DOMAIN),
  };
}

describe("adversarial batteries", () => {
  test("truncation is regressive", () => {
    const events = makeEvents();
    assert.equal(compareCommitments(commitmentFor(events, 4), commitmentFor(events, 2), events).outcome, REGRESSIVE);
  });

  test("omission is divergent", () => {
    const events = makeEvents();
    const renumbered = events.filter((_, i) => i !== 2).map((e, idx) => ({ ...e, position: idx + 1 }));
    const genuine = commitmentFor(events, 4);
    const falseC = commitmentFor(renumbered, 4);
    assert.equal(compareCommitments(genuine, falseC, renumbered).outcome, DIVERGENT);
  });

  test("substitution is divergent", () => {
    const events = makeEvents();
    const substituted = events.map((e, i) => (i === 2 ? { ...e, eventBytes: Buffer.from("substituted-content") } : e));
    assert.equal(compareCommitments(commitmentFor(events, 4), commitmentFor(substituted, 4), substituted).outcome, DIVERGENT);
  });

  test("stripping proofs is divergent", () => {
    const events = makeEvents();
    const stripped = events.map((e, i) => (i === 1 ? { ...e, proofs: { control: null } } : e));
    assert.equal(compareCommitments(commitmentFor(events, 4), commitmentFor(stripped, 4), stripped).outcome, DIVERGENT);
  });

  test("fork same position divergent immediately", () => {
    const events = makeEvents();
    const forked = events.map((e, i) => (i === 2 ? { ...e, eventBytes: Buffer.from("forked-content") } : e));
    assert.equal(compareCommitments(commitmentFor(events, 3), commitmentFor(forked, 3)).outcome, DIVERGENT);
  });

  test("insufficient evidence never divergence", () => {
    const events = makeEvents();
    assert.equal(compareCommitments(commitmentFor(events, 2), commitmentFor(events, 5), undefined).outcome, INSUFFICIENT);
  });

  test("incomparable versions and sequences", () => {
    const events = makeEvents();
    assert.equal(compareCommitments(commitmentFor(events, 2), commitmentFor(events, 5, 2), events).outcome, INCOMPARABLE);
    const other = makeEvents(6, Buffer.from("different-genesis"));
    assert.equal(compareCommitments(commitmentFor(events, 2), commitmentFor(other, 5), events).outcome, INCOMPARABLE);
  });

  test("verified extension across growth", () => {
    const events = makeEvents();
    assert.equal(compareCommitments(commitmentFor(events, 2), commitmentFor(events, 6), events).outcome, CONSISTENT);
  });
});

describe("checkpoint regression battery", () => {
  test("regression detection survives operator copy loss", () => {
    const events = makeEvents();
    const store = new CheckpointStore({});
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    store.authorizeSequence(DOMAIN, seq);
    assert.equal(store.record(commitmentFor(events, 5), "medium-x", BASE, events).accepted, true);
    const regressive = store.record(commitmentFor(events, 2), "medium-x", BASE + 1, events);
    assert.equal(regressive.outcome, REGRESSIVE);
    assert.equal(regressive.accepted, false);
    assert.equal(store.maxPosition(seq), 5);
  });

  test("higher positions cannot launder substitution", () => {
    const events = makeEvents();
    const store = new CheckpointStore({});
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    store.authorizeSequence(DOMAIN, seq);
    store.record(commitmentFor(events, 3), "medium-x", BASE, events);
    const substituted = events.map((e, i) => (i === 1 ? { ...e, eventBytes: Buffer.from("laundered") } : e));
    const outcome = store.record(commitmentFor(substituted, 6), "medium-x", BASE + 1, substituted);
    assert.equal(outcome.outcome, DIVERGENT);
    assert.equal(outcome.accepted, false);
    assert.equal(store.maxPosition(seq), 3);
  });

  test("absent reference reported as absent", () => {
    const store = new CheckpointStore({});
    const seq = sequenceIdentityFor(DOMAIN, makeEvents()[0].eventBytes);
    assert.equal(store.maxPosition(seq), 0);
  });
});

describe("four property independence", () => {
  function evaluate(availability: boolean, freshness: boolean, authenticity: boolean, consistency: boolean) {
    return evaluateAssurance(
      availability ? 5 : null,
      availability ? BASE : null,
      freshness ? 5 : 9,
      freshness ? BASE + 1000 : BASE + 70000,
      new TrustedCadencePolicy(3, 60000),
      authenticity,
      consistency,
      TIME_MEDIUM_AUTHENTICATED,
    );
  }

  test("each property fails alone", () => {
    assert.equal(evaluate(false, true, true, true).sufficient, false);
    const stale = evaluate(true, false, true, true);
    assert.equal(stale.availability, true);
    assert.equal(stale.freshness, false);
    assert.equal(stale.sufficient, false);
    assert.equal(evaluate(true, true, false, true).sufficient, false);
    assert.equal(evaluate(true, true, true, false).sufficient, false);
    assert.equal(evaluate(true, true, true, true).sufficient, true);
  });
});

describe("extension performance", () => {
  test("large backlog extension correctness", () => {
    // cost measurement lives in bench/trustchain.ts as a benchmark, not a
    // correctness gate: timing assertions under shared CI contention are
    // noise, mirroring the Python suite exactly
    const count = 2000;
    const events = makeEvents(count);
    const head = chainHead(events, DOMAIN);
    const prefixHead = chainHead(events.slice(0, 1000), DOMAIN);
    assert.equal(verifyExtension(events, DOMAIN, 1000, prefixHead), true);
    assert.equal(verifyExtension(events, DOMAIN, count, head), true);
    assert.equal(verifyExtension(events, DOMAIN, 999, prefixHead), false);
  });
});

describe("confidentiality exposure", () => {
  test("anchor context exposes no content", () => {
    const events = makeEvents();
    const medium = new InMemoryMedium("medium-conf", seed(88), () => BASE);
    const artifact = createAnchor(events, DOMAIN, 4, medium);
    for (const event of events) {
      assert.equal(artifact.includes(event.eventBytes), false, `event bytes at position ${event.position} leaked into the artifact`);
    }
    for (const event of events) {
      for (const proof of Object.values(event.proofs)) {
        if (proof) assert.equal(artifact.includes(proof), false);
      }
    }
  });

  test("chain head not equality correlatable across domains", () => {
    const a = chainHead(makeEvents(), DOMAIN);
    const b = chainHead(makeEvents(), "other-domain");
    assert.notEqual(a.toString("hex"), b.toString("hex"));
  });
});
