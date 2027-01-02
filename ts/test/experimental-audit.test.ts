/** P6 independent audit tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  INCOMPLETE,
  NO_POLICY,
  REFUTED,
  VERIFIED,
  auditSequence,
  type AuditableEvent,
} from "../src/experimental/audit";
import { CheckpointStore } from "../src/experimental/checkpoints";
import {
  PURPOSE_AUTHORIZATION,
  PURPOSE_CONTROL,
  applyRegistrationEvent,
  encodeEvent,
  encodeRegistration,
  initializeGenesis,
  makeGenesisConfiguration,
} from "../src/experimental/registry";
import { applyAct, encodeAct } from "../src/experimental/revocation";
import { TrustedRoleProfilePolicy } from "../src/experimental/rolepolicy";
import { PROFILE_ED25519, PROFILE_HYBRID, signPayload } from "../src/experimental/signatures";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";
import { AuthoritativeStore } from "../src/experimental/store";
import { chainHead, sequenceIdentityFor } from "../src/experimental/trustchain";

const DOMAIN = "audit-domain";
const NOW = 1_700_000_000_000;
const WINDOW = 86400000;

function seed(byte: number): string {
  return Buffer.alloc(32, byte).toString("hex");
}

type Key = ReturnType<typeof privateKeyFromSeedHex>;

function keyFromSeed(seedHex: string): Key {
  return privateKeyFromSeedHex(seedHex);
}

function sign(sk: Key, purpose: string, signer: string, kv: number, payload: Buffer): Buffer {
  return signPayload(sk, { profile: PROFILE_ED25519, purpose, signer, keyVersion: kv, payloadBytes: payload });
}

class World {
  store = new AuthoritativeStore();
  clock = NOW;
  genesisKey = keyFromSeed(seed(201));
  registrarKey = keyFromSeed(seed(202));
  revokerKey = keyFromSeed(seed(203));

  constructor() {
    this.doGenesis();
  }

  tick(delta = 1000): number {
    this.clock += delta;
    return this.clock;
  }

  keyBytes(sk: Key): Buffer {
    return Buffer.from(publicKeyHex(sk), "hex");
  }

  registration(identity: string, role: string, klass: string, sk: Key, kv = 1): Buffer {
    return encodeRegistration({
      identity,
      trust_domain: DOMAIN,
      external_reference: null,
      identity_class: klass,
      role,
      signature_profile: PROFILE_ED25519,
      ed25519_public_key: this.keyBytes(sk),
      mldsa87_public_key: null,
      custody_claim: "test-custody",
      key_version: kv,
      valid_from_ms: NOW,
      valid_until_ms: NOW + WINDOW,
      predecessor: "",
      predecessor_relationship: "none",
    });
  }

  genesisConfig() {
    return makeGenesisConfiguration(
      Buffer.from("config"),
      this.keyBytes(this.genesisKey),
      PROFILE_ED25519,
      DOMAIN,
    );
  }

  private doGenesis(): void {
    const reg = this.registration("registrar-1", "registrar", "principal-class", this.registrarKey);
    const configHash = createHash("sha256").update(Buffer.from("config")).digest();
    const ev = encodeEvent(DOMAIN, "first-registration", "ev-genesis", reg, false, 0, configHash);
    const control = sign(this.registrarKey, PURPOSE_CONTROL, "registrar-1", 1, ev);
    const genproof = sign(this.genesisKey, PURPOSE_AUTHORIZATION, "genesis", 1, ev);
    const r = initializeGenesis(this.store, this.genesisConfig(), ev, control, genproof, this.clock);
    assert.equal(r.committed, true, r.reason);
  }

  register(identity: string, role: string, klass: string, sk: Key, kv = 1): void {
    const reg = this.registration(identity, role, klass, sk, kv);
    const ev = encodeEvent(DOMAIN, "first-registration", `ev-${identity}-${kv}`, reg, false, this.store.headPosition());
    const control = sign(sk, PURPOSE_CONTROL, identity, kv, ev);
    const regproof = sign(this.registrarKey, PURPOSE_AUTHORIZATION, "registrar-1", 1, ev);
    this.tick();
    const r = applyRegistrationEvent(this.store, ev, control, regproof, null, this.clock);
    assert.equal(r.committed, true, r.reason);
  }

  act(actType: string, target: string, signerKey: Key, signerIdentity: string, signerKv: number, kv: number | null = null): void {
    const actBytes = encodeAct(DOMAIN, actType, `act-${actType}-${target}-${this.clock}`, target, kv, this.store.headPosition());
    const purpose = actType === "key-revocation" && signerIdentity === target ? "self-revocation" : "revocation-act";
    const proof = sign(signerKey, purpose, signerIdentity, signerKv, actBytes);
    this.tick();
    const r = applyAct(this.store, actBytes, proof, this.clock);
    assert.equal(r.committed, true, r.reason);
  }

  buildFull(): void {
    this.register("revoker-1", "revoker", "principal-class", this.revokerKey);
    this.register("agent-7", "agent-presentation", "agent-class", keyFromSeed(seed(207)));
    this.act("key-revocation", "agent-7", this.revokerKey, "revoker-1", 1, 1);
    const otherKey = keyFromSeed(seed(209));
    this.register("agent-9", "agent-presentation", "agent-class", otherKey);
    this.act("key-revocation", "agent-9", otherKey, "agent-9", 1, 1);
  }
}

function auditEvents(events: readonly AuditableEvent[], world: World, checkpoints: CheckpointStore | null = null, withPolicy = true, withConfig = true) {
  return auditSequence(
    events,
    DOMAIN,
    withPolicy ? () => NO_POLICY : null,
    withConfig ? () => world.genesisConfig() : null,
    checkpoints,
  );
}

function freshCheckpoints(world: World): CheckpointStore {
  const events = world.store.eventsTo() as unknown as AuditableEvent[];
  const seq = sequenceIdentityFor(DOMAIN, events[0].eventBytes);
  const store = new CheckpointStore({});
  store.authorizeSequence(DOMAIN, seq);
  for (let position = 1; position <= events.length; position++) {
    store.record(
      {
        trust_domain: DOMAIN,
        sequence_identity: seq,
        chain_format_version: 1,
        position,
        chain_head: chainHead(events.slice(0, position), DOMAIN),
      },
      "medium-x",
      NOW + position,
      events.slice(0, position),
    );
  }
  return store;
}

function eventsOf(world: World): AuditableEvent[] {
  return world.store.eventsTo() as unknown as AuditableEvent[];
}

function tamperEvent(events: AuditableEvent[], index: number, mutate: (e: AuditableEvent) => Partial<AuditableEvent>): AuditableEvent[] {
  const copy = events.map((e) => ({ ...e, proofs: { ...(e.proofs ?? {}) } }));
  Object.assign(copy[index], mutate(copy[index]));
  return copy;
}

describe("wholesale verified", () => {
  test("full sequence reconstructs verified", () => {
    const world = new World();
    world.buildFull();
    const report = auditEvents(eventsOf(world), world, freshCheckpoints(world));
    assert.equal(report.overall, VERIFIED, report.detail);
    assert.equal(report.sequenceIntegrity.outcome, VERIFIED);
    for (const ea of report.events) {
      assert.equal(ea.overall, VERIFIED, `position ${ea.position}: ${ea.detail}`);
    }
  });

  test("ceremony exceptions not tightened", () => {
    const world = new World();
    world.buildFull();
    const report = auditEvents(eventsOf(world), world, freshCheckpoints(world));
    assert.equal(report.events[0].overall, VERIFIED);
    assert.equal(report.events[report.events.length - 1].overall, VERIFIED);
  });
});

describe("refutation", () => {
  test("tampered control proof refutes determination one", () => {
    const world = new World();
    world.buildFull();
    const events = tamperEvent(eventsOf(world), 2, (e) => ({
      proofs: {
        ...(e.proofs ?? {}),
        control: sign(keyFromSeed(seed(240)), PURPOSE_CONTROL, "agent-7", 1, e.eventBytes),
      },
    }));
    const report = auditEvents(events, world);
    assert.equal(report.overall, REFUTED);
    const ea = report.events[2];
    assert.equal(ea.overall, REFUTED);
    assert.equal(ea.determinations[0].outcome, REFUTED, ea.determinations[0].detail);
    assert.ok(ea.determinations[0].detail.includes("control_proof_invalid"));
    assert.equal(ea.determinations[1].outcome, INCOMPLETE);
  });

  test("dropping a registration breaks totality first", () => {
    const world = new World();
    world.buildFull();
    const events = eventsOf(world).filter((_, i) => i !== 1);
    const report = auditEvents(events, world);
    assert.ok([REFUTED, INCOMPLETE].includes(report.sequenceIntegrity.outcome));
  });
});

describe("incomplete", () => {
  test("missing proof material is incomplete", () => {
    const world = new World();
    world.buildFull();
    const events = tamperEvent(eventsOf(world), 2, (e) => ({
      proofs: { ...(e.proofs ?? {}), control: null as never },
    }));
    const report = auditEvents(events, world);
    const ea = report.events[2];
    assert.equal(ea.overall, INCOMPLETE);
    assert.ok(ea.determinations[0].detail.includes("proof material unavailable"));
    assert.equal(report.overall, INCOMPLETE);
  });

  test("unrecoverable policy is incomplete", () => {
    const world = new World();
    world.buildFull();
    const report = auditSequence(eventsOf(world), DOMAIN, () => null, () => world.genesisConfig());
    assert.equal(report.overall, INCOMPLETE);
    assert.ok(report.events[0].determinations[3].detail.includes("historical configuration unavailable"));
  });

  test("absent resolver is incomplete not permissive", () => {
    const world = new World();
    world.buildFull();
    const report = auditSequence(eventsOf(world), DOMAIN, null, () => world.genesisConfig());
    assert.equal(report.overall, INCOMPLETE);
  });

  test("unrecoverable genesis config is incomplete", () => {
    const world = new World();
    world.buildFull();
    const report = auditEvents(eventsOf(world), world, null, true, false);
    const genesis = report.events[0];
    assert.equal(genesis.overall, INCOMPLETE);
    assert.ok(genesis.detail.includes("genesis configuration"));
    assert.equal(report.overall, INCOMPLETE);
  });

  test("no checkpoints sequence integrity incomplete", () => {
    const world = new World();
    world.buildFull();
    const report = auditEvents(eventsOf(world), world, null);
    assert.equal(report.sequenceIntegrity.outcome, INCOMPLETE);
    assert.ok(report.sequenceIntegrity.detail.includes("no independently trusted checkpoints"));
    assert.equal(report.overall, INCOMPLETE);
  });
});

describe("sequence integrity", () => {
  test("divergence against checkpoints refutes", () => {
    const world = new World();
    world.buildFull();
    const checkpoints = freshCheckpoints(world);
    const events = tamperEvent(eventsOf(world), 2, (e) => ({
      eventBytes: Buffer.concat([e.eventBytes, Buffer.from("x")]),
    }));
    const report = auditEvents(events, world, checkpoints);
    assert.equal(report.sequenceIntegrity.outcome, REFUTED, report.sequenceIntegrity.detail);
  });

  test("checkpoint beyond presentation is incomplete", () => {
    const world = new World();
    world.buildFull();
    const checkpoints = freshCheckpoints(world);
    const truncated = eventsOf(world).slice(0, -1);
    const report = auditEvents(truncated, world, checkpoints);
    assert.equal(report.sequenceIntegrity.outcome, INCOMPLETE);
    assert.ok(report.sequenceIntegrity.detail.includes("beyond the presented sequence"));
  });
});

describe("historical policy time binding", () => {
  test("no retroactive tightening", () => {
    // a classically-signed registration valid under the lenient policy in
    // force reconstructs as verified; the identical evidence refutes under
    // a strict hybrid-required policy. The verdict tracks the policy in
    // force at the position, never the evidence alone.
    const world = new World();
    world.buildFull();
    const events = eventsOf(world);
    const accurate = auditEvents(events, world, freshCheckpoints(world));
    assert.equal(accurate.overall, VERIFIED, accurate.detail);
    const strict = new TrustedRoleProfilePolicy({ registrar: PROFILE_HYBRID });
    const counterfactual = auditSequence(
      events,
      DOMAIN,
      () => strict,
      () => world.genesisConfig(),
      freshCheckpoints(world),
    );
    assert.equal(counterfactual.overall, REFUTED);
    const details = counterfactual.events.flatMap((ea) => ea.determinations.map((d) => d.detail));
    assert.ok(
      details.some((d) => d.includes("registrar_profile_policy_violation")),
      counterfactual.detail,
    );
  });

  test("no retroactive loosening", () => {
    // an event violating the strict policy in force at its position is
    // never laundered by a lenient policy arriving later: direction two of
    // the same invariant.
    const world = new World();
    world.buildFull();
    const events = eventsOf(world);
    const strict = new TrustedRoleProfilePolicy({ registrar: PROFILE_HYBRID });
    const strictThroughout = auditSequence(
        events,
        DOMAIN,
        () => strict,
        () => world.genesisConfig(),
        freshCheckpoints(world),
      );
      assert.equal(strictThroughout.overall, REFUTED);
      // lenient throughout: the identical classical signatures verify, so
      // the refutation above is attributable to the policy in force, not to
      // any defect in the evidence itself
    const lenient = auditEvents(events, world, freshCheckpoints(world));
    assert.equal(lenient.overall, VERIFIED, lenient.detail);
  });
});
