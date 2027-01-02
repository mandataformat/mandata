/** P6 trust-sequence chain construction tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { AuthoritativeStore } from "../src/experimental/store";
import {
  CHAIN_FORMAT_VERSION,
  GENESIS_PREDECESSOR,
  ChainError,
  chainHead,
  computeLinkHash,
  encodeProofs,
  sequenceIdentityFor,
  verifyExtension,
} from "../src/experimental/trustchain";

const DOMAIN = "chain-test-domain";

function commitEvent(
  store: AuthoritativeStore,
  position: number,
  eventBytes: Buffer,
  proofs: Record<string, Buffer>,
  nowMs: number,
  eventId?: string,
): void {
  const eid = eventId ?? createHash("sha256").update(eventBytes).digest("hex");
  const result = store.transact(position - 1, eid, eventBytes, "registration-event", nowMs, () => null, proofs);
  assert.equal(result.committed, true, result.reason);
}

function makeStoreWithEvents(n = 3): AuthoritativeStore {
  const store = new AuthoritativeStore();
  const base = 1_700_000_000_000;
  for (let i = 1; i <= n; i++) {
    commitEvent(
      store,
      i,
      Buffer.concat([Buffer.from("event-bytes-"), Buffer.from([i]), Buffer.from("-" + DOMAIN)]),
      {
        authorization: Buffer.concat([Buffer.from("sig-auth-"), Buffer.from([i])]),
        control: Buffer.concat([Buffer.from("sig-control-"), Buffer.from([i])]),
      },
      base + i * 1000,
    );
  }
  return store;
}

describe("chain construction", () => {
  test("chain head deterministic", () => {
    const store = makeStoreWithEvents();
    const events = store.eventsTo();
    const h1 = chainHead(events, DOMAIN);
    const h2 = chainHead(events, DOMAIN);
    assert.ok(h1.equals(h2));
    assert.equal(h1.length, 32);
  });

  test("chain head depends on every retained input", () => {
    const store = makeStoreWithEvents();
    const events = store.eventsTo();
    const base = chainHead(events, DOMAIN);
    for (const tamper of ["eventBytes", "proofs", "appliedAtMs"] as const) {
      const store2 = new AuthoritativeStore();
      for (let i = 1; i <= events.length; i++) {
        const ev = events[i - 1];
        const eb = tamper === "eventBytes" && i === 2 ? Buffer.concat([ev.eventBytes, Buffer.from("x")]) : ev.eventBytes;
        const pr = tamper === "proofs" && i === 2 ? { authorization: Buffer.from("forged") } : { ...ev.proofs };
        const at = tamper === "appliedAtMs" && i === 2 ? ev.appliedAtMs + 1 : ev.appliedAtMs;
        commitEvent(store2, i, eb, pr as Record<string, Buffer>, at, ev.eventId);
      }
      assert.ok(!chainHead(store2.eventsTo(), DOMAIN).equals(base), tamper);
    }
  });

  test("proof order does not affect encoding", () => {
    const a = encodeProofs({ authorization: Buffer.from("1"), control: Buffer.from("2") });
    const b = encodeProofs({ control: Buffer.from("2"), authorization: Buffer.from("1") });
    assert.ok(a.equals(b));
  });

  test("null proof encodes distinctly from absence and empty bytes", () => {
    const withNull = encodeProofs({ control: null });
    const empty = encodeProofs({});
    const withBytes = encodeProofs({ control: Buffer.alloc(0) });
    assert.ok(!withNull.equals(empty));
    assert.ok(!withNull.equals(withBytes));
    assert.ok(!empty.equals(withBytes));
  });

  test("genesis predecessor is the fixed empty value", () => {
    assert.ok(GENESIS_PREDECESSOR.equals(Buffer.alloc(32)));
    assert.equal(CHAIN_FORMAT_VERSION, 1);
  });
});

describe("totality", () => {
  test("non-dense positions refuse", () => {
    const store = makeStoreWithEvents();
    const events = store.eventsTo();
    const gapped = [{ ...events[0], position: 1 }, { ...events[2], position: 3 }];
    assert.throws(() => chainHead(gapped, DOMAIN), ChainError);
    const duplicated = [events[0], { ...events[0], position: 1 }, { ...events[1], position: 2 }];
    assert.throws(() => chainHead(duplicated, DOMAIN), ChainError);
  });

  test("empty sequence has no head", () => {
    assert.throws(() => chainHead([], DOMAIN), ChainError);
  });

  test("malformed inputs refuse", () => {
    const store = makeStoreWithEvents(1);
    const ev = store.eventsTo()[0];
    assert.throws(() => computeLinkHash(DOMAIN, Buffer.alloc(5), 1, ev.eventBytes, {}, ev.appliedAtMs, GENESIS_PREDECESSOR), ChainError);
    assert.throws(() => computeLinkHash(DOMAIN, Buffer.alloc(32), 0, ev.eventBytes, {}, ev.appliedAtMs, GENESIS_PREDECESSOR), ChainError);
    assert.throws(() => computeLinkHash(DOMAIN, Buffer.alloc(32), 1.5, ev.eventBytes, {}, ev.appliedAtMs, GENESIS_PREDECESSOR), ChainError);
    assert.throws(() => computeLinkHash(DOMAIN, Buffer.alloc(32), 1, Buffer.alloc(0), {}, ev.appliedAtMs, GENESIS_PREDECESSOR), ChainError);
    assert.throws(() => computeLinkHash(DOMAIN, Buffer.alloc(32), 1, ev.eventBytes, {}, -1, GENESIS_PREDECESSOR), ChainError);
    assert.throws(() => computeLinkHash("", Buffer.alloc(32), 1, ev.eventBytes, {}, ev.appliedAtMs, GENESIS_PREDECESSOR), ChainError);
  });

  test("non-bytes proofs refuse", () => {
    assert.throws(() => encodeProofs({ control: "not-bytes" as unknown as Buffer }), ChainError);
    assert.throws(() => encodeProofs({ "": Buffer.from("x") }), ChainError);
  });
});

describe("sequence identity", () => {
  test("derivation deterministic and content-bound", () => {
    const store = makeStoreWithEvents(2);
    const first = store.eventsTo()[0].eventBytes;
    const id1 = sequenceIdentityFor(DOMAIN, first);
    const id2 = sequenceIdentityFor(DOMAIN, first);
    assert.ok(id1.equals(id2));
    assert.equal(id1.length, 32);
  });

  test("identical genesis replay derives the same identity", () => {
    // Acceptance clarification: identical replay produces the SAME
    // identity, never a new one, so replay cannot escape the original
    // sequence's checkpoint continuity requirements.
    const first = makeStoreWithEvents(1).eventsTo()[0].eventBytes;
    const replayed = Buffer.from(first);
    assert.ok(sequenceIdentityFor(DOMAIN, first).equals(sequenceIdentityFor(DOMAIN, replayed)));
  });

  test("rebootstrap produces different identity", () => {
    const first = makeStoreWithEvents(1).eventsTo()[0].eventBytes;
    const other = Buffer.concat([first, Buffer.from("-different-genesis")]);
    assert.ok(!sequenceIdentityFor(DOMAIN, first).equals(sequenceIdentityFor(DOMAIN, other)));
  });

  test("domain binds identity", () => {
    const first = makeStoreWithEvents(1).eventsTo()[0].eventBytes;
    assert.ok(!sequenceIdentityFor(DOMAIN, first).equals(sequenceIdentityFor("other-domain", first)));
  });

  test("supplied identity must match derivation", () => {
    const store = makeStoreWithEvents(2);
    const events = store.eventsTo();
    const correct = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
    assert.ok(chainHead(events, DOMAIN, correct).equals(chainHead(events, DOMAIN)));
    assert.throws(() => chainHead(events, DOMAIN, Buffer.alloc(32)), ChainError);
  });
});

describe("extension verification", () => {
  test("extension verified over growth", () => {
    const store = makeStoreWithEvents(4);
    const events = store.eventsTo();
    const h2 = chainHead(events.slice(0, 2), DOMAIN);
    assert.equal(verifyExtension(events, DOMAIN, 2, h2), true);
  });

  test("extension fails for divergent history", () => {
    const store = makeStoreWithEvents(4);
    const events = store.eventsTo();
    assert.equal(verifyExtension(events, DOMAIN, 2, Buffer.alloc(32)), false);
  });

  test("short sequence is undecidable not consistent", () => {
    const store = makeStoreWithEvents(4);
    const events = store.eventsTo();
    const h2 = chainHead(events.slice(0, 2), DOMAIN);
    assert.equal(verifyExtension(events.slice(0, 1), DOMAIN, 2, h2), false);
  });

  test("malformed extension inputs raise", () => {
    const store = makeStoreWithEvents(2);
    const events = store.eventsTo();
    assert.throws(() => verifyExtension(events, DOMAIN, 0, Buffer.alloc(32)), ChainError);
    assert.throws(() => verifyExtension(events, DOMAIN, 1, Buffer.alloc(5)), ChainError);
  });
});
