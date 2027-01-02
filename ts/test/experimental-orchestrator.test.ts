/** P6 anchoring operations: fault injection and outage composition (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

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

describe("outage composition", () => {
  test("happy path assurance sufficient", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    assert.equal(service.anchorNow(store.eventsTo(), 1, BASE + 5000).outcome, "anchored");
    assert.equal(service.evaluateForDecision(1, BASE + 5000).sufficient, true);
  });

  test("mutation never depends on medium", () => {
    const { medium, store } = makeWorld();
    commit(store, 1);
    medium.setAvailable(false);
    for (const pos of [2, 3, 4]) commit(store, pos);
    assert.equal(store.headPosition(), 4);
  });

  test("retained fresh assurance serves through outage", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    medium.setAvailable(false);
    assert.equal(service.evaluateForDecision(1, BASE + 10000).sufficient, true);
  });

  test("stale assurance refuses authority, mutation continues", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    medium.setAvailable(false);
    assert.equal(service.anchorNow(store.eventsTo(), 1, BASE + 70000).outcome, "medium_unavailable");
    const evaluation = service.evaluateForDecision(1, BASE + 70000);
    assert.equal(evaluation.sufficient, false);
    assert.equal(evaluation.freshness, false);
    commit(store, 2);
    assert.equal(store.headPosition(), 2);
  });

  test("count exposure independent of time", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld(2);
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    for (const pos of [2, 3, 4]) commit(store, pos);
    const evaluation = service.evaluateForDecision(4, BASE + 6000);
    assert.equal(evaluation.sufficient, false);
    assert.ok(evaluation.detail.includes("count 3 against limit 2"));
  });

  test("recovery anchor covers backlog honestly", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    medium.setAvailable(false);
    for (const pos of [2, 3, 4]) commit(store, pos);
    assert.equal(service.evaluateForDecision(4, BASE + 70000).sufficient, false);
    medium.setAvailable(true);
    assert.equal(service.anchorNow(store.eventsTo(), 4, BASE + 80000).outcome, "anchored");
    assert.equal(service.evaluateForDecision(4, BASE + 80000).sufficient, true);
  });
});

describe("fault matrix", () => {
  test("persistence failure does not advance assurance", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    persistence.failNextStore = true;
    assert.equal(service.anchorNow(store.eventsTo(), 1, BASE + 5000).outcome, "persistence_failed");
    assert.equal(service.evaluateForDecision(1, BASE + 5000).availability, false);
  });

  test("crash between submission and persistence recovery benign", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    persistence.failNextStore = true;
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    assert.equal(service.anchorNow(store.eventsTo(), 1, BASE + 6000).outcome, "anchored");
    assert.equal(persistence.loadArtifacts().length, 1);
  });

  test("restart recovery restores assurance", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    assert.equal(restarted.assuranceState().validationOk, false);
    const outcomes = restarted.recover(BASE + 6000);
    assert.deepEqual(outcomes, [["restored", "position 1"]]);
    assert.equal(restarted.evaluateForDecision(1, BASE + 6000).sufficient, true);
  });

  test("corrupted artifacts fail at load", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    commit(store, 1);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    service.anchorNow(store.eventsTo(), 1, BASE + 5000);
    persistence.corruptNextRead = true;
    const restarted = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    const outcomes = restarted.recover(BASE + 6000);
    assert.deepEqual(outcomes[0], ["restored", "position 1"]);
    assert.equal(outcomes[1][0], "rejected");
  });

  test("regressive anchor does not advance assurance backwards", () => {
    const { medium, persistence, store, checkpoints, policy } = makeWorld();
    for (const pos of [1, 2, 3]) commit(store, pos);
    const service = new AnchoringService(DOMAIN, medium, persistence, checkpoints, policy);
    bindCheckpoints(store, checkpoints);
    assert.equal(service.anchorNow(store.eventsTo(), 3, BASE + 5000).outcome, "anchored");
    assert.equal(service.anchorNow(store.eventsTo(), 1, BASE + 6000).outcome, "anchored");
    const state = service.assuranceState();
    assert.equal(state.validationOk, true);
    assert.equal(state.maxAnchoredPosition, 3);
    assert.equal(state.consistencyOk, false);
    assert.equal(service.evaluateForDecision(3, BASE + 6000).sufficient, false);
  });
});
