/** P6 cross-check comparison and checkpoint tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { CheckpointError, CheckpointStore } from "../src/experimental/checkpoints";
import {
  CONSISTENT,
  DIVERGENT,
  INCOMPARABLE,
  INSUFFICIENT,
  REGRESSIVE,
  CrossCheckError,
  compareCommitments,
  type Commitment,
} from "../src/experimental/crosscheck";
import { AuthoritativeStore } from "../src/experimental/store";
import { chainHead, sequenceIdentityFor, type ChainEventLike } from "../src/experimental/trustchain";

const DOMAIN = "crosscheck-domain";

function makeEvents(n = 4, seed = Buffer.from("event-")): readonly ChainEventLike[] {
  const store = new AuthoritativeStore();
  const base = 1_700_000_000_000;
  for (let i = 1; i <= n; i++) {
    store.transact(
      i - 1,
      `ev-${i}`,
      Buffer.concat([seed, Buffer.from([i])]),
      "registration-event",
      base + i * 1000,
      () => null,
      { authorization: Buffer.concat([Buffer.from("sig-"), Buffer.from([i])]) },
    );
  }
  return store.eventsTo();
}

function commitmentFor(
  events: readonly ChainEventLike[],
  position: number,
  domain = DOMAIN,
  seq?: Buffer,
  version = 1,
): Commitment {
  return {
    trust_domain: domain,
    sequence_identity: seq ?? sequenceIdentityFor(domain, events[0].eventBytes),
    chain_format_version: version,
    position,
    chain_head: chainHead(events.slice(0, position), domain),
  };
}

describe("comparison outcomes", () => {
  test("trivial equality consistent", () => {
    const events = makeEvents();
    const c = commitmentFor(events, 2);
    assert.equal(compareCommitments(c, c).outcome, CONSISTENT);
  });

  test("same position different heads divergent", () => {
    const events = makeEvents();
    const other = makeEvents(4, Buffer.from("other-"));
    const c1 = commitmentFor(events, 2);
    const c2 = commitmentFor(other, 2, DOMAIN, c1.sequence_identity);
    assert.equal(compareCommitments(c1, c2).outcome, DIVERGENT);
  });

  test("extension verified consistent", () => {
    const events = makeEvents();
    assert.equal(compareCommitments(commitmentFor(events, 2), commitmentFor(events, 4), events).outcome, CONSISTENT);
  });

  test("extension needs content, short content never divergent", () => {
    const events = makeEvents();
    const c2 = commitmentFor(events, 2);
    const c4 = commitmentFor(events, 4);
    assert.equal(compareCommitments(c2, c4).outcome, INSUFFICIENT);
    assert.equal(compareCommitments(c2, c4, events.slice(0, 3)).outcome, INSUFFICIENT);
    const short = compareCommitments(c2, c4, events.slice(0, 1));
    assert.equal(short.outcome, INSUFFICIENT);
    assert.notEqual(short.outcome, DIVERGENT);
  });

  test("substituted history divergent", () => {
    const events = makeEvents();
    const forged = makeEvents(4, Buffer.from("forge-"));
    const c2 = commitmentFor(events, 2);
    const forgedC4 = commitmentFor(forged, 4, DOMAIN, c2.sequence_identity);
    assert.equal(compareCommitments(c2, forgedC4, forged).outcome, DIVERGENT);
  });

  test("content not matching later commitment is insufficient", () => {
    const events = makeEvents();
    const other = makeEvents(4, Buffer.from("other-"));
    assert.equal(compareCommitments(commitmentFor(events, 2), commitmentFor(events, 4), other).outcome, INSUFFICIENT);
  });

  test("regressive outcome", () => {
    const events = makeEvents();
    assert.equal(compareCommitments(commitmentFor(events, 4), commitmentFor(events, 2)).outcome, REGRESSIVE);
  });

  test("incomparable domains identities versions", () => {
    const events = makeEvents();
    const c2 = commitmentFor(events, 2);
    assert.equal(compareCommitments(c2, commitmentFor(events, 2, "other-domain")).outcome, INCOMPARABLE);
    assert.equal(compareCommitments(c2, commitmentFor(events, 2, DOMAIN, Buffer.alloc(32))).outcome, INCOMPARABLE);
    assert.equal(compareCommitments(c2, commitmentFor(events, 2, DOMAIN, undefined, 2)).outcome, INCOMPARABLE);
  });

  test("malformed commitments refuse", () => {
    assert.throws(
      () => compareCommitments({ trust_domain: "", sequence_identity: Buffer.alloc(32), chain_format_version: 1, position: 1, chain_head: Buffer.alloc(32) }, commitmentFor(makeEvents(), 1)),
      CrossCheckError,
    );
  });
});

describe("checkpoint store", () => {
  function setup() {
    const events = makeEvents();
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    const store = new CheckpointStore({ [DOMAIN]: seq });
    return { events, seq, store };
  }

  test("first checkpoint recorded, monotonic advancement with extension", () => {
    const { events, seq, store } = setup();
    const o1 = store.record(commitmentFor(events, 2), "test-medium", 1_700_000_000_002, events);
    assert.equal(o1.outcome, CONSISTENT);
    assert.equal(store.maxPosition(seq), 2);
    const o2 = store.record(commitmentFor(events, 4), "test-medium", 1_700_000_000_004, events);
    assert.equal(o2.outcome, CONSISTENT);
    assert.equal(store.maxPosition(seq), 4);
  });

  test("advancement requires extension evidence", () => {
    const { events, seq, store } = setup();
    store.record(commitmentFor(events, 2), "test-medium", 1_700_000_000_002, events);
    const outcome = store.record(commitmentFor(events, 4), "test-medium", 1_700_000_000_004, null);
    assert.equal(outcome.outcome, INSUFFICIENT);
    assert.equal(outcome.accepted, false);
    assert.equal(store.maxPosition(seq), 2);
  });

  test("regression never accepted as current, evidence retained", () => {
    const { events, seq, store } = setup();
    store.record(commitmentFor(events, 4), "test-medium", 1_700_000_000_004, events);
    const outcome = store.record(commitmentFor(events, 2), "test-medium", 1_700_000_000_002, events);
    assert.equal(outcome.outcome, REGRESSIVE);
    assert.equal(outcome.accepted, false);
    assert.equal(store.maxPosition(seq), 4);
    // discrepancy evidence is preserved separately, never as accepted reference
    assert.equal(store.retained(seq).length, 1);
    assert.equal(store.discrepancies(seq).length, 1);
  });

  test("divergence preserved as evidence", () => {
    const { events, seq, store } = setup();
    store.record(commitmentFor(events, 2), "test-medium", 1_700_000_000_002, events);
    const forged = makeEvents(4, Buffer.from("forge-"));
    const outcome = store.record(commitmentFor(forged, 2, DOMAIN, seq), "suspicious", 1_700_000_000_002, forged);
    assert.equal(outcome.outcome, DIVERGENT);
    assert.equal(store.retained(seq).length, 1);
    assert.equal(store.discrepancies(seq).length, 1);
    assert.equal(store.discrepancies(seq)[0].provenance, "suspicious");
  });

  test("unexpected sequence refuses silent continuity, authorization explicit", () => {
    const { events, seq, store } = setup();
    store.record(commitmentFor(events, 2), "test-medium", 1_700_000_000_002, events);
    const rebooted = makeEvents(4, Buffer.from("reboot-"));
    const newSeq = sequenceIdentityFor(DOMAIN, rebooted[0].eventBytes);
    const c = commitmentFor(rebooted, 1, DOMAIN, newSeq);
    assert.equal(store.record(c, "test-medium", 1_700_000_000_001, rebooted).outcome, "unexpected_sequence");
    store.authorizeSequence(DOMAIN, newSeq);
    assert.equal(store.record(c, "test-medium", 1_700_000_000_001, rebooted).outcome, CONSISTENT);
    assert.equal(store.maxPosition(seq), 2);
    assert.equal(store.maxPosition(newSeq), 1);
    const stale = store.record(commitmentFor(events, 3), "test-medium", 1_700_000_000_003, events);
    assert.equal(stale.outcome, "unexpected_sequence");
  });

  test("absent reference is absent not consistent", () => {
    const { store } = setup();
    const foreign = sequenceIdentityFor("never-seen", Buffer.from("genesis-bytes"));
    assert.equal(store.maxPosition(foreign), 0);
    assert.equal(store.retained(foreign).length, 0);
  });

  test("mutating caller buffers cannot alter retained evidence", () => {
    const { events, seq, store } = setup();
    const c = commitmentFor(events, 2);
    const headCopy = Buffer.from(c.chain_head);
    store.record(c, "test-medium", 1_700_000_000_002, events);
    c.chain_head.fill(0); // caller-side mutation after retention
    const retained = store.retained(seq);
    assert.ok(retained[0].commitment.chain_head.equals(headCopy));
    // and mutation of the READ snapshot cannot reach back either
    const readback = store.retained(seq);
    readback[0].commitment.chain_head.fill(0);
    assert.ok(store.retained(seq)[0].commitment.chain_head.equals(headCopy));
  });

  test("strict inputs", () => {
    const { events, seq, store } = setup();
    assert.throws(() => new CheckpointStore({ "": seq }), CheckpointError);
    assert.throws(() => new CheckpointStore({ [DOMAIN]: Buffer.alloc(5) }), CheckpointError);
    const c = commitmentFor(events, 1);
    assert.throws(() => store.record(c, "", 1_700_000_000_001, events), CheckpointError);
    assert.throws(() => store.record(c, "p", -1, events), CheckpointError);
  });
});

describe("accepted-only comparison point", () => {
  test("divergent high position never becomes reference", () => {
    const events = makeEvents(7);
    const store = new CheckpointStore({});
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    store.authorizeSequence(DOMAIN, seq);
    store.record(commitmentFor(events, 3), "medium-a", 1700000000001, events);
    const forged = events.map((e) =>
      e.position === 2 ? { ...e, eventBytes: Buffer.concat([e.eventBytes, Buffer.from("x")]) } : e,
    );
    const outcome = store.record(commitmentFor(forged, 5), "medium-evil", 1700000000002, forged);
    assert.equal(outcome.outcome, DIVERGENT);
    const genuine = store.record(commitmentFor(events, 6), "medium-a", 1700000000003, events);
    assert.equal(genuine.outcome, CONSISTENT);
    assert.equal(genuine.accepted, true);
    assert.equal(store.maxPosition(seq), 6);
    assert.equal(store.retained(seq).filter((r) => r.commitment.position === 5).length, 0);
    assert.equal(store.discrepancies(seq).length, 1);
  });

  test("discrepancy never shadows acceptance", () => {
    const events = makeEvents(7);
    const store = new CheckpointStore({});
    const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    store.authorizeSequence(DOMAIN, seq);
    store.record(commitmentFor(events, 4), "medium-a", 1700000000001, events);
    const regressive = store.record(commitmentFor(events, 2), "medium-stale", 1700000000002, events);
    assert.equal(regressive.outcome, REGRESSIVE);
    assert.equal(store.maxPosition(seq), 4);
    assert.ok(store.retained(seq).every((r) => r.commitment.position <= 4));
    assert.equal(store.discrepancies(seq).length, 1);
  });
});
