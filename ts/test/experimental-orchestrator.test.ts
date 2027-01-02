/** P6 anchoring operations: fault injection and outage composition (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { createAnchor, validateAnchor } from "../src/experimental/anchors";
import { TIME_MEDIUM_AUTHENTICATED, evaluateAssurance } from "../src/experimental/assurance";
import { TrustedCadencePolicy } from "../src/experimental/anchorpolicy";
import { CheckpointStore } from "../src/experimental/checkpoints";
import { InMemoryMedium } from "../src/experimental/medium";
import { AnchoringService, InMemoryAnchorPersistence } from "../src/experimental/orchestrator";
import { AuthoritativeStore } from "../src/experimental/store";
import { sequenceIdentityFor } from "../src/experimental/trustchain";

const DOMAIN = "orchestrator-domain";
const BASE = 1_700_000_000_000;

function seed(byte: number): string {
  return Buffer.alloc(32, byte).toString("hex");
}

function makeWorld(eventsLimit = 3, msLimit = 60000) {
  const state = { now: BASE };
  const medium = new InMemoryMedium("medium-1", seed(77), () => state.now);
  const persistence = new InMemoryAnchorPersistence();
  const store = new AuthoritativeStore();
  const checkpoints = new CheckpointStore({});
  const policy = new TrustedCadencePolicy(eventsLimit, msLimit);
  return { state, medium, persistence, store, checkpoints, policy };
}

function commit(store: AuthoritativeStore, position: number, seedBytes = Buffer.from("event-")): void {
  const result = store.transact(
    position - 1,
    `ev-${position}`,
    Buffer.concat([seedBytes, Buffer.from([position])]),
    "registration-event",
    BASE + position * 1000,
    () => null,
    { authorization: Buffer.concat([Buffer.from("sig-"), Buffer.from([position])]) },
  );
  assert.equal(result.committed, true, result.reason);
}

function bindCheckpoints(store: AuthoritativeStore, checkpoints: CheckpointStore): Buffer {
  const seq = sequenceIdentityFor(DOMAIN, store.eventsTo()[0].eventBytes);
  checkpoints.authorizeSequence(DOMAIN, seq);
  return seq;
}


function anchorAt(service: AnchoringService, world: { state: { now: number } }, events: readonly import("../src/experimental/trustchain").ChainEventLike[], position: number, ms: number) {
  // Recording time is the medium-signed proof time, never the operator
  // argument, so tests control it through the medium clock: the honest
  // control channel.
  world.state.now = ms;
  return service.anchorNow(events, position, ms);
}

describe("outage composition", () => {
  test("happy path assurance sufficient", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    assert.equal(anchorAt(service, world, store.eventsTo(), 1, BASE + 5000).outcome, "anchored");
    assert.equal(service.evaluateForDecision(store.eventsTo().slice(0, 1), BASE + 5000).sufficient, true);
  });

  test("mutation never depends on medium", () => {
    const { medium, store } = makeWorld();
    commit(store, 1);
    medium.setAvailable(false);
    for (const pos of [2, 3, 4]) commit(store, pos);
    assert.equal(store.headPosition(), 4);
  });

  test("retained fresh assurance serves through outage", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    medium.setAvailable(false);
    assert.equal(service.evaluateForDecision(store.eventsTo().slice(0, 1), BASE + 10000).sufficient, true);
  });

  test("stale assurance refuses authority, mutation continues", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    medium.setAvailable(false);
    assert.equal(anchorAt(service, world, store.eventsTo(), 1, BASE + 70000).outcome, "medium_unavailable");
    const evaluation = service.evaluateForDecision(store.eventsTo().slice(0, 1), BASE + 70000);
    assert.equal(evaluation.sufficient, false);
    assert.equal(evaluation.freshness, false);
    commit(store, 2);
    assert.equal(store.headPosition(), 2);
  });

  test("count exposure independent of time", () => {
    const world = makeWorld(2);
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    for (const pos of [2, 3, 4]) commit(store, pos);
    const evaluation = service.evaluateForDecision(store.eventsTo().slice(0, 4), BASE + 6000);
    assert.equal(evaluation.sufficient, false);
    assert.ok(evaluation.detail.includes("count 3 against limit 2"));
  });

  test("recovery anchor covers backlog honestly", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    medium.setAvailable(false);
    for (const pos of [2, 3, 4]) commit(store, pos);
    assert.equal(service.evaluateForDecision(store.eventsTo().slice(0, 4), BASE + 70000).sufficient, false);
    medium.setAvailable(true);
    assert.equal(anchorAt(service, world, store.eventsTo(), 4, BASE + 80000).outcome, "anchored");
    assert.equal(service.evaluateForDecision(store.eventsTo().slice(0, 4), BASE + 80000).sufficient, true);
  });
});

describe("fault matrix", () => {
  test("persistence failure does not advance assurance", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    persistence.failNextStore = true;
    assert.equal(anchorAt(service, world, store.eventsTo(), 1, BASE + 5000).outcome, "persistence_failed");
    assert.equal(service.evaluateForDecision(store.eventsTo().slice(0, 1), BASE + 5000).availability, false);
  });

  test("crash between submission and persistence recovery benign", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    persistence.failNextStore = true;
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    assert.equal(anchorAt(service, world, store.eventsTo(), 1, BASE + 6000).outcome, "anchored");
    assert.equal(persistence.loadArtifacts().length, 1);
  });

  test("restart recovery restores assurance", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    assert.equal(restarted.assuranceState().validationOk, false);
    const outcomes = restarted.recover(store.eventsTo(), BASE + 6000);
    assert.deepEqual(outcomes, [["restored", "position 1"]]);
    assert.equal(restarted.evaluateForDecision(store.eventsTo().slice(0, 1), BASE + 6000).sufficient, true);
  });

  test("corrupted artifacts fail at load", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    persistence.corruptNextRead = true;
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    const outcomes = restarted.recover(store.eventsTo(), BASE + 6000);
    assert.deepEqual(outcomes[0], ["restored", "position 1"]);
    assert.equal(outcomes[1][0], "rejected");
  });

  test("regressive anchor does not advance assurance backwards", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    for (const pos of [1, 2, 3]) commit(store, pos);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    assert.equal(anchorAt(service, world, store.eventsTo(), 3, BASE + 5000).outcome, "anchored");
    assert.equal(anchorAt(service, world, store.eventsTo(), 1, BASE + 6000).outcome, "anchored");
    const state = service.assuranceState();
    assert.equal(state.validationOk, true);
    assert.equal(state.maxAnchoredPosition, 3);
    assert.equal(state.consistencyOk, false);
    assert.equal(service.evaluateForDecision(store.eventsTo().slice(0, 3), BASE + 6000).sufficient, false);
  });
});

describe("corrected recovery semantics", () => {
  test("recovery preserves original recording time", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    restarted.recover(store.eventsTo(), BASE + 70000);
    const state = restarted.assuranceState();
    assert.equal(state.anchorRecordedMs, BASE + 5000);
    const evaluation = restarted.evaluateForDecision(store.eventsTo(), BASE + 70000);
    assert.equal(evaluation.freshness, false);
    assert.equal(evaluation.sufficient, false);
  });

  test("decision binding rejects substituted content", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    const genuine = store.eventsTo();
    assert.equal(service.evaluateForDecision(genuine, BASE + 6000).sufficient, true);
    const tampered = [{ ...genuine[0], eventBytes: Buffer.from("substituted") }];
    assert.equal(service.evaluateForDecision(tampered, BASE + 6000).sufficient, false);
  });

  test("decision binding rejects wrong sequence identity", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    const other = [{
      position: 1,
      eventBytes: Buffer.from("other-sequence-genesis"),
      proofs: { control: Buffer.from("x") },
      appliedAtMs: BASE,
      eventId: "ev-1",
      kind: "registration-event",
    }];
    assert.equal(service.evaluateForDecision(other, BASE + 6000).sufficient, false);
  });

  test("recovery with sequence identity mismatch restores nothing consumable", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    restarted.recover(store.eventsTo(), BASE + 6000);
    const rebooted = [{
      position: 1,
      eventBytes: Buffer.from("different-genesis-content"),
      proofs: { control: Buffer.from("x") },
      appliedAtMs: BASE,
      eventId: "ev-1",
      kind: "registration-event",
    }];
    assert.equal(restarted.evaluateForDecision(rebooted, BASE + 7000).sufficient, false);
  });
});

describe("fault matrix parity", () => {
  test("validation failure is distinct", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    void medium;
    commit(store, 1);
    // artifact signed under one key, service validating under another
    const signingMedium = new InMemoryMedium("medium-1", seed(77), () => BASE);
    const validatingMedium = new InMemoryMedium("medium-1", seed(78), () => BASE);
    const artifact = createAnchor(store.eventsTo(), DOMAIN, 1, signingMedium);
    const validation = validateAnchor(artifact, validatingMedium);
    assert.equal(validation.valid, false);
    const service = new AnchoringService(DOMAIN, validatingMedium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    (persistence as unknown as { entries: Array<[Buffer, number]> }).entries.push([artifact, BASE + 5000]);
    const outcomes = service.recover(store.eventsTo(), BASE + 6000);
    assert.deepEqual(outcomes, [["rejected", validation.reason]]);
    const state = service.assuranceState();
    assert.equal(state.maxAnchoredPosition, null);
    assert.equal(state.validationOk, false);
  });

  test("recovery enforces continuity not mere proof authentication", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    for (const pos of [1, 2, 3]) commit(store, pos);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 3, BASE + 5000);
    // a valid but regressive artifact, as if persisted in an odd ordering before a crash
    const artifact = createAnchor(store.eventsTo(), DOMAIN, 1, medium);
    const entries = (persistence as unknown as { entries: Array<[Buffer, number]> }).entries;
    entries.length = 0;
    entries.push([artifact, BASE + 4000]);
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    const outcomes = restarted.recover(store.eventsTo(), BASE + 6000);
    assert.equal(outcomes[0][0], "not_restored");
    const state = restarted.assuranceState();
    assert.equal(state.maxAnchoredPosition, null);
    assert.equal(state.consistencyOk, false);
  });

  test("assurance never advances on inconsistent anchor", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    for (const pos of [1, 2, 3]) commit(store, pos);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    assert.equal(anchorAt(service, world, store.eventsTo(), 3, BASE + 5000).outcome, "anchored");
    assert.equal(anchorAt(service, world, store.eventsTo(), 1, BASE + 6000).outcome, "anchored");
    const state = service.assuranceState();
    assert.equal(state.validationOk, true);
    assert.equal(state.maxAnchoredPosition, 3);
  });
});

describe("freshness integrity", () => {
  test("future-dated recording refuses freshness", () => {
    const evaluation = evaluateAssurance(2, BASE + 90000, 2, BASE + 5000, new TrustedCadencePolicy(3, 60000), true, true, TIME_MEDIUM_AUTHENTICATED);
    assert.equal(evaluation.freshness, false);
    assert.equal(evaluation.sufficient, false);
    assert.ok(evaluation.detail.includes("future-dated"));
  });

  test("evaluation clock regression refused", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    service.evaluateForDecision(store.eventsTo(), BASE + 6000);
    assert.throws(() => service.evaluateForDecision(store.eventsTo(), BASE + 5500), /clock regressed/);
  });

  test("tampered persisted timestamp detected at recovery", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    const entries = (persistence as unknown as { entries: Array<[Buffer, number]> }).entries;
    const [artifact] = entries[0];
    entries[0] = [artifact, BASE + 10 ** 9];
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    const outcomes = restarted.recover(store.eventsTo(), BASE + 6000);
    assert.equal(outcomes[0][0], "restored");
    assert.ok(outcomes[0][1].includes("tampering evident"));
    // the authenticated proof time prevails, never the tampered value
    assert.equal(restarted.assuranceState().anchorRecordedMs, BASE + 5000);
  });

  test("recording time is proof time not operator argument", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    world.state.now = BASE + 5000;
    service.anchorNow(store.eventsTo(), 1, BASE + 10 ** 9); // operator claims far future
    assert.equal(service.assuranceState().anchorRecordedMs, BASE + 5000);
  });
});

describe("provenance integration", () => {
  // a medium whose proofs authenticate the commitment but carry no
  // authenticated timestamp: extraction disabled, standing for integrations
  // whose proof format has no time field
  class TimelessMedium extends InMemoryMedium {
    proofTimestampMs(): number | null {
      return null;
    }
  }

  test("timeless medium integrity stands freshness unestablished", () => {
    const world = makeWorld();
    const { persistence, store, checkpoints, policy } = world;
    const timeless = new TimelessMedium("medium-1", seed(77), () => world.state.now);
    const service = new AnchoringService(DOMAIN, timeless, persistence, checkpoints, policy);
    commit(store, 1);
    bindCheckpoints(store, checkpoints);
    world.state.now = BASE + 5000;
    assert.equal(service.anchorNow(store.eventsTo(), 1, BASE + 5000).outcome, "anchored");
    const state = service.assuranceState();
    assert.equal(state.validationOk, true);
    assert.equal(state.consistencyOk, true);
    const evaluation = service.evaluateForDecision(store.eventsTo(), BASE + 6000);
    assert.equal(evaluation.authenticity, true);
    assert.equal(evaluation.consistency, true);
    assert.equal(evaluation.freshness, false);
    assert.equal(evaluation.sufficient, false);
    assert.ok(evaluation.detail.includes("unestablished"));
  });

  test("trusted time source permits freshness", () => {
    const world = makeWorld();
    const { persistence, store, checkpoints, policy } = world;
    const timeless = new TimelessMedium("medium-1", seed(77), () => world.state.now);
    const verifierClock = { now: BASE + 5000 };
    const service = new AnchoringService(DOMAIN, timeless, persistence, checkpoints, policy, () => verifierClock.now);
    commit(store, 1);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    const evaluation = service.evaluateForDecision(store.eventsTo(), BASE + 6000);
    assert.equal(evaluation.freshness, true);
    assert.equal(evaluation.sufficient, true);
  });

  test("recovery degrades non-proof time to unauthenticated", () => {
    // only medium-authenticated time survives restart with provenance intact
    const world = makeWorld();
    const { persistence, store, checkpoints, policy } = world;
    const timeless = new TimelessMedium("medium-1", seed(77), () => world.state.now);
    const verifierClock = { now: BASE + 5000 };
    const service = new AnchoringService(DOMAIN, timeless, persistence, checkpoints, policy, () => verifierClock.now);
    commit(store, 1);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    const restarted = new AnchoringService(DOMAIN, timeless, persistence, checkpoints, policy, () => verifierClock.now);
    restarted.recover(store.eventsTo(), BASE + 6000);
    const evaluation = restarted.evaluateForDecision(store.eventsTo(), BASE + 7000);
    assert.equal(evaluation.freshness, false);
    assert.ok(evaluation.detail.includes("unestablished"));
  });
});

describe("restart clock continuity", () => {
  test("restart does not reset clock continuity", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    commit(store, 1);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    service.evaluateForDecision(store.eventsTo(), BASE + 9000);
    // a fresh service over the same persistence still refuses regression
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    assert.throws(() => restarted.evaluateForDecision(store.eventsTo(), BASE + 8000), /clock regressed/);
  });

  test("continuity honesty absent mark degrades to lifetime", () => {
    const world = makeWorld();
    const { medium, persistence, store, checkpoints, policy } = world;
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    commit(store, 1);
    bindCheckpoints(store, checkpoints);
    anchorAt(service, world, store.eventsTo(), 1, BASE + 5000);
    // never evaluated before restart: no mark exists
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    restarted.evaluateForDecision(store.eventsTo(), BASE + 1000);
    assert.throws(() => restarted.evaluateForDecision(store.eventsTo(), BASE + 999), /clock regressed/);
  });
});
