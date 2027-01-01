/** P4/P5 joint integration conformance tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as cryptoSign, createPrivateKey, createHash } from "node:crypto";

import { AuthoritativeStore } from "../src/experimental/store";
import {
  PURPOSE_AUTHORIZATION,
  PURPOSE_CONTINUITY,
  PURPOSE_CONTROL,
  applyRegistrationEvent,
  encodeEvent,
  encodeRegistration,
  initializeGenesis,
  resolveKeyset,
  verifyRegisteredSignature,
} from "../src/experimental/registry";
import {
  applyAct,
  assessFreshness,
  assessRequirement,
  effectivenessAt,
  encodeAct,
  eventStateAt,
  observeEffectiveness,
} from "../src/experimental/revocation";
import { encodeArtifact } from "../src/experimental/artifacts";
import { EVENT_SCHEMA } from "../src/experimental/registryschemas";
import { PROFILE_ED25519, signPayload } from "../src/experimental/signatures";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

const NOW = 1_700_000_000_000;
const WINDOW = 10 ** 9;
const DOMAIN = "test-domain";

function freshKey(seedByte: number) {
  const seed = Buffer.alloc(32, seedByte);
  return privateKeyFromSeedHex(seed.toString("hex"));
}

class Harness {
  store = new AuthoritativeStore();
  clock = NOW;
  genesisSk = freshKey(1);
  registrarSk = freshKey(2);
  revokerSk = freshKey(3);
  keys = new Map<string, ReturnType<typeof freshKey>>();
  counter = 10;

  constructor() {
    this.genesis();
  }

  tick(delta = 1000): number {
    this.clock += delta;
    return this.clock;
  }

  newKey(): ReturnType<typeof freshKey> {
    this.counter += 1;
    return freshKey(this.counter);
  }

  sign(key: ReturnType<typeof freshKey>, purpose: string, payload: Buffer, signer: string, kv: number): Buffer {
    return signPayload(key, {
      profile: PROFILE_ED25519,
      purpose,
      signer,
      keyVersion: kv,
      payloadBytes: payload,
    });
  }

  registration(
    identity: string,
    role: string,
    klass: string,
    sk: ReturnType<typeof freshKey>,
    opts: {
      kv?: number;
      vf?: number;
      vu?: number;
      pred?: string;
      rel?: string;
    } = {},
  ): Buffer {
    const pubhex = publicKeyHex(sk);
    return encodeRegistration({
      identity,
      trust_domain: DOMAIN,
      external_reference: null,
      identity_class: klass,
      role,
      signature_profile: PROFILE_ED25519,
      ed25519_public_key: Buffer.from(pubhex, "hex"),
      mldsa87_public_key: null,
      custody_claim: "test-custody",
      key_version: opts.kv ?? 1,
      valid_from_ms: opts.vf ?? NOW,
      valid_until_ms: opts.vu ?? NOW + WINDOW,
      predecessor: opts.pred ?? "",
      predecessor_relationship: opts.rel ?? "none",
    });
  }

  event(etype: string, eid: string, regBytes: Buffer, retires = false): Buffer {
    return encodeEvent(DOMAIN, etype, eid, regBytes, retires);
  }

  genesis(): void {
    const reg = this.registration("registrar-1", "registrar", "principal-class", this.registrarSk);
    const ev = encodeEvent(
      DOMAIN,
      "first-registration",
      "ev-genesis",
      reg,
      false,
      createHash("sha256").update(Buffer.from("config")).digest(),
    );
    const control = this.sign(this.registrarSk, PURPOSE_CONTROL, ev, "registrar-1", 1);
    const genproof = signPayload(this.genesisSk, {
      profile: PROFILE_ED25519,
      purpose: PURPOSE_AUTHORIZATION,
      signer: "genesis",
      keyVersion: 1,
      payloadBytes: ev,
    });
    const r = initializeGenesis(
      this.store,
      Buffer.from("config"),
      ev,
      control,
      genproof,
      publicKeyHex(this.genesisSk),
      this.clock,
    );
    assert.equal(r.committed, true, `genesis failed: ${r.reason}`);
    this.keys.set("registrar-1", this.registrarSk);
  }

  register(
    identity: string,
    role: string,
    klass: string,
    opts: {
      sk?: ReturnType<typeof freshKey>;
      kv?: number;
      pred?: string;
      rel?: string;
      etype?: string;
      continuityKey?: ReturnType<typeof freshKey> | null;
      retires?: boolean;
      vf?: number;
      vu?: number;
      registrarKey?: ReturnType<typeof freshKey>;
      registrarIdentity?: string;
      registrarKv?: number;
      controlKey?: ReturnType<typeof freshKey>;
    } = {},
  ) {
    const sk = opts.sk ?? this.newKey();
    this.keys.set(identity, sk);
    const kv = opts.kv ?? 1;
    const reg = this.registration(identity, role, klass, sk, {
      kv,
      pred: opts.pred,
      rel: opts.rel,
      vf: opts.vf,
      vu: opts.vu,
    });
    const eid = `ev-${identity}-${kv}`;
    const etype = opts.etype ?? "first-registration";
    const retires = opts.retires ?? (etype === "rotation" || etype === "replacement");
    const ev = this.event(etype, eid, reg, retires);
    const control = this.sign(opts.controlKey ?? sk, PURPOSE_CONTROL, ev, identity, kv);
    const regproof = this.sign(
      opts.registrarKey ?? this.registrarSk,
      PURPOSE_AUTHORIZATION,
      ev,
      opts.registrarIdentity ?? "registrar-1",
      opts.registrarKv ?? 1,
    );
    let cont: Buffer | null = null;
    if (opts.continuityKey) {
      cont = this.sign(opts.continuityKey, PURPOSE_CONTINUITY, ev, identity, kv - 1);
    }
    this.tick(1);
    const r = applyRegistrationEvent(this.store, ev, control, regproof, cont, this.clock);
    return { r, sk, ev };
  }

  act(
    actType: string,
    target: string,
    signerSk: ReturnType<typeof freshKey>,
    signerIdentity: string,
    signerKv: number,
    opts: { kv?: number | null; actId?: string } = {},
  ) {
    const kv = opts.kv ?? null;
    const actBytes = encodeAct(
      DOMAIN,
      actType,
      opts.actId ?? `act-${actType}-${target}-${this.clock}`,
      target,
      kv,
    );
    const purpose =
      actType === "key-revocation" && signerIdentity === target && signerKv === kv
        ? "self-revocation"
        : "revocation-act";
    const proof = this.sign(signerSk, purpose, actBytes, signerIdentity, signerKv);
    this.tick(1);
    return { r: applyAct(this.store, actBytes, proof, this.clock), actBytes };
  }

  setupRevoker(): void {
    const { r } = this.register("revoker-1", "revoker", "principal-class", { sk: this.revokerSk });
    assert.equal(r.committed, true, `revoker setup: ${r.reason}`);
  }

  setupAgent(identity = "agent-7"): ReturnType<typeof freshKey> {
    const { r, sk } = this.register(identity, "agent-presentation", "agent-class");
    assert.equal(r.committed, true, `agent setup: ${r.reason}`);
    return sk;
  }
}

describe("ceremonies", () => {
  test("agent registration commits", () => {
    const h = new Harness();
    h.setupAgent();
    const res = resolveKeyset(h.store, DOMAIN, "agent-7", 1);
    assert.equal(res.found, true);
    assert.equal(res.registration?.role, "agent-presentation");
  });

  test("proof of control alone is self-enrollment", () => {
    const h = new Harness();
    const sk = h.newKey();
    const reg = h.registration("agent-x", "agent-presentation", "agent-class", sk);
    const ev = h.event("first-registration", "ev-x", reg);
    const control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-x", 1);
    const selfAuthz = h.sign(sk, PURPOSE_AUTHORIZATION, ev, "agent-x", 1);
    h.tick(1);
    const r = applyRegistrationEvent(h.store, ev, control, selfAuthz, null, h.clock);
    assert.equal(r.committed, false);
    assert.ok(["self_authorization", "registrar_unauthorized"].includes(r.reason), r.reason);
  });

  test("key reuse across roles refuses", () => {
    const h = new Harness();
    const sk = h.setupAgent();
    const { r } = h.register("approver-evil", "independent-approval", "principal-class", { sk });
    assert.equal(r.committed, false);
    assert.equal(r.reason, "key_already_registered");
  });

  test("agent class cannot acquire approval role", () => {
    const h = new Harness();
    const { r } = h.register("agent-9", "independent-approval", "agent-class");
    assert.equal(r.reason, "class_role_violation");
  });

  test("rotation with continuity and atomic retirement", () => {
    const h = new Harness();
    const sk1 = h.setupAgent();
    const sk2 = h.newKey();
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: sk2,
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: sk1,
      retires: true,
    });
    assert.equal(r.committed, true, r.reason);
    const head = h.store.headPosition();
    assert.equal(effectivenessAt(h.store, "agent-7", 1, head, h.clock), "retired");
    assert.equal(effectivenessAt(h.store, "agent-7", 2, head, h.clock), "active");
  });

  test("rotation missing continuity rejects without downgrade", () => {
    const h = new Harness();
    h.setupAgent();
    const sk2 = h.newKey();
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: sk2,
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
    });
    assert.equal(r.reason, "continuity_proof_required");
    const head = h.store.headPosition();
    assert.equal(effectivenessAt(h.store, "agent-7", 2, head, h.clock), "unregistered");
  });

  test("registrar cannot rotate itself", () => {
    const h = new Harness();
    const newSk = h.newKey();
    const { r } = h.register("registrar-1", "registrar", "principal-class", {
      sk: newSk,
      kv: 2,
      pred: "registrar-1:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: h.registrarSk,
    });
    assert.equal(r.reason, "self_authorization");
  });

  test("idempotent redelivery", () => {
    const h = new Harness();
    const skr = h.newKey();
    const reg = h.registration("agent-r", "agent-presentation", "agent-class", skr);
    const ev = h.event("first-registration", "ev-redeliver", reg);
    const control = h.sign(skr, PURPOSE_CONTROL, ev, "agent-r", 1);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    h.tick(1);
    const r1 = applyRegistrationEvent(h.store, ev, control, regproof, null, h.clock);
    assert.equal(r1.reason, "committed");
    h.tick(1);
    const r2 = applyRegistrationEvent(h.store, ev, control, regproof, null, h.clock);
    assert.equal(r2.reason, "idempotent_redelivery");
  });

  test("conflicting event id refuses", () => {
    const h = new Harness();
    const sk = h.newKey();
    const reg = h.registration("agent-z", "agent-presentation", "agent-class", sk);
    const ev = h.event("first-registration", "ev-dup", reg);
    const control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-z", 1);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    h.tick(1);
    assert.equal(applyRegistrationEvent(h.store, ev, control, regproof, null, h.clock).committed, true);
    const sk2 = h.newKey();
    const reg2 = h.registration("agent-z2", "agent-presentation", "agent-class", sk2);
    const ev2 = h.event("first-registration", "ev-dup", reg2);
    const control2 = h.sign(sk2, PURPOSE_CONTROL, ev2, "agent-z2", 1);
    const regproof2 = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev2, "registrar-1", 1);
    h.tick(1);
    const r = applyRegistrationEvent(h.store, ev2, control2, regproof2, null, h.clock);
    assert.equal(r.reason, "event_conflict");
  });
});

describe("verification pipeline", () => {
  test("attacker key claiming victim never verifies", () => {
    const h = new Harness();
    const victimSk = h.setupAgent();
    const attackerSk = h.newKey();
    const reg = h.registration("agent-7", "agent-presentation", "agent-class", victimSk);
    const ev = h.event("first-registration", "ev-x", reg);
    const evil = signPayload(attackerSk, {
      profile: PROFILE_ED25519,
      purpose: "presentation",
      signer: "agent-7",
      keyVersion: 1,
      payloadBytes: ev,
    });
    const vb = verifyRegisteredSignature(h.store, evil, ev, {
      expectedTrustDomain: DOMAIN,
      expectedProfile: PROFILE_ED25519,
      expectedPurpose: "presentation",
      requiredRole: "agent-presentation",
    });
    assert.equal(vb.valid, false);
    assert.equal(vb.reason, "bad_signature");
  });

  test("cross-domain replay refuses", () => {
    const h = new Harness();
    const victimSk = h.setupAgent();
    const reg = h.registration("agent-7", "agent-presentation", "agent-class", victimSk);
    const ev = h.event("first-registration", "ev-x", reg);
    const proof = h.sign(victimSk, "presentation", ev, "agent-7", 1);
    const vb = verifyRegisteredSignature(h.store, proof, ev, {
      expectedTrustDomain: "other-domain",
      expectedProfile: PROFILE_ED25519,
      expectedPurpose: "presentation",
      requiredRole: "agent-presentation",
    });
    assert.equal(vb.reason, "domain_mismatch");
  });

  test("cross-role verification refuses valid signature", () => {
    const h = new Harness();
    const sk = h.setupAgent();
    const reg = h.registration("agent-7", "agent-presentation", "agent-class", sk);
    const ev = h.event("first-registration", "ev-x", reg);
    const proof = h.sign(sk, "approval", ev, "agent-7", 1);
    const vb = verifyRegisteredSignature(h.store, proof, ev, {
      expectedTrustDomain: DOMAIN,
      expectedProfile: PROFILE_ED25519,
      expectedPurpose: "approval",
      requiredRole: "independent-approval",
    });
    assert.equal(vb.reason, "role_mismatch");
  });
});

describe("effectiveness acts", () => {
  test("suspension and reinstatement cycle", () => {
    const h = new Harness();
    h.setupRevoker();
    h.setupAgent();
    const { r } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, true, r.reason);
    assert.equal(observeEffectiveness(h.store, "agent-7", 1, h.clock).state, "suspended");
    const { r: r2 } = h.act("reinstatement", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r2.committed, true, r2.reason);
    assert.equal(observeEffectiveness(h.store, "agent-7", 1, h.clock).state, "active");
  });

  test("revocation terminal, succession requires revoked predecessor", () => {
    const h = new Harness();
    h.setupRevoker();
    h.setupAgent();
    const { r: r0 } = h.register("agent-7-new", "agent-presentation", "agent-class", {
      pred: "agent-7",
      rel: "succession",
      etype: "succession-registration",
    });
    assert.equal(r0.reason, "succession_requires_revoked_predecessor");
    h.act("identity-revocation", "agent-7", h.revokerSk, "revoker-1", 1);
    const { r: r2 } = h.act("reinstatement", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r2.reason, "terminal_state_revoked");
    const { r: r3 } = h.register("agent-7-new", "agent-presentation", "agent-class", {
      pred: "agent-7",
      rel: "succession",
      etype: "succession-registration",
    });
    assert.equal(r3.committed, true, r3.reason);
    const head = h.store.headPosition();
    assert.equal(effectivenessAt(h.store, "agent-7", 1, head, h.clock), "revoked");
    assert.equal(effectivenessAt(h.store, "agent-7-new", 1, head, h.clock), "active");
  });

  test("unauthorized revocation act refuses", () => {
    const h = new Harness();
    h.setupRevoker();
    const agentSk = h.setupAgent();
    const { r } = h.act("identity-revocation", "revoker-1", agentSk, "agent-7", 1);
    assert.equal(r.reason, "actor_not_revoker");
  });

  test("self revocation exact binding", () => {
    const h = new Harness();
    const agentSk = h.setupAgent();
    const { r } = h.act("key-revocation", "agent-7", agentSk, "agent-7", 1, { kv: 1 });
    assert.equal(r.committed, true, r.reason);
    assert.equal(observeEffectiveness(h.store, "agent-7", 1, h.clock).state, "revoked");
  });

  test("self revocation with wrong key refuses", () => {
    const h = new Harness();
    h.setupAgent();
    const attacker = h.newKey();
    const { r } = h.act("key-revocation", "agent-7", attacker, "agent-7", 1, { kv: 1 });
    assert.equal(r.reason, "act_signature_invalid");
  });

  test("suspended revoker cannot act", () => {
    const h = new Harness();
    h.setupRevoker();
    h.setupAgent();
    h.act("identity-suspension", "revoker-1", h.revokerSk, "revoker-1", 1);
    const { r } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.reason, "actor_not_effective");
  });
});

describe("temporal semantics", () => {
  test("exact window boundaries", () => {
    const h = new Harness();
    const vf = NOW + 5000;
    const vu = NOW + 9000;
    const sk = h.newKey();
    h.register("agent-w", "agent-presentation", "agent-class", { sk, vf, vu });
    const head = h.store.headPosition();
    assert.equal(effectivenessAt(h.store, "agent-w", 1, head, vf - 1), "not_yet_valid");
    assert.equal(effectivenessAt(h.store, "agent-w", 1, head, vf), "active");
    assert.equal(effectivenessAt(h.store, "agent-w", 1, head, vu - 1), "active");
    assert.equal(effectivenessAt(h.store, "agent-w", 1, head, vu), "expired");
  });

  test("future-dated registrar cannot authorize early", () => {
    const h = new Harness();
    const futureRegistrar = h.newKey();
    const { r } = h.register("registrar-future", "registrar", "principal-class", {
      sk: futureRegistrar,
      vf: NOW + 10 ** 7,
      vu: NOW + 10 ** 8,
    });
    assert.equal(r.committed, true);
    const { r: r2 } = h.register("agent-victim", "agent-presentation", "agent-class", {
      registrarKey: futureRegistrar,
      registrarIdentity: "registrar-future",
    });
    assert.equal(r2.reason, "registrar_unauthorized");
  });

  test("expired registrar cannot authorize", () => {
    const h = new Harness();
    const shortSk = h.newKey();
    const { r } = h.register("registrar-2", "registrar", "principal-class", {
      sk: shortSk,
      vf: NOW,
      vu: h.clock + 3000,
    });
    assert.equal(r.committed, true, r.reason);
    const { r: ok } = h.register("agent-intime", "agent-presentation", "agent-class", {
      registrarKey: shortSk,
      registrarIdentity: "registrar-2",
    });
    assert.equal(ok.committed, true, ok.reason);
    h.tick(5000);
    const { r: r2 } = h.register("agent-late", "agent-presentation", "agent-class", {
      registrarKey: shortSk,
      registrarIdentity: "registrar-2",
    });
    assert.equal(r2.reason, "registrar_unauthorized");
  });

  test("suspended registrar cannot authorize, reinstatement restores", () => {
    const h = new Harness();
    h.setupRevoker();
    h.act("identity-suspension", "registrar-1", h.revokerSk, "revoker-1", 1);
    const { r } = h.register("agent-victim2", "agent-presentation", "agent-class");
    assert.equal(r.reason, "registrar_unauthorized");
    h.act("reinstatement", "registrar-1", h.revokerSk, "revoker-1", 1);
    const { r: r2 } = h.register("agent-victim3", "agent-presentation", "agent-class");
    assert.equal(r2.committed, true, r2.reason);
  });

  test("revoked key cannot establish continuity, replacement remains available", () => {
    const h = new Harness();
    h.setupRevoker();
    const sk1 = h.setupAgent();
    const { r } = h.act("key-revocation", "agent-7", sk1, "agent-7", 1, { kv: 1 });
    assert.equal(r.committed, true);
    const sk2 = h.newKey();
    const { r: r2 } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: sk2,
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: sk1,
    });
    assert.equal(r2.reason, "continuity_from_revoked_key");
    const { r: r3 } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: sk2,
      kv: 2,
      pred: "agent-7:1",
      rel: "replacement",
      etype: "replacement",
    });
    assert.equal(r3.committed, true, r3.reason);
  });
});

describe("historical queries and freshness", () => {
  test("event state vs effectiveness distinguished", () => {
    const h = new Harness();
    const vf = NOW;
    const vu = NOW + 4000;
    const sk = h.newKey();
    h.register("agent-h", "agent-presentation", "agent-class", { sk, vf, vu });
    const head = h.store.headPosition();
    const state = eventStateAt(h.store, "agent-h", 1, head);
    assert.equal(state.registered, true);
    assert.equal(state.bindingRevoked, false);
    assert.equal(effectivenessAt(h.store, "agent-h", 1, head, vu + 1), "expired");
    assert.equal(effectivenessAt(h.store, "agent-h", 1, head, vf + 1), "active");
  });

  test("historical revocation does not rewrite the past", () => {
    const h = new Harness();
    h.setupRevoker();
    h.setupAgent();
    const posBefore = h.store.headPosition();
    const timeBefore = h.clock;
    h.act("identity-revocation", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(observeEffectiveness(h.store, "agent-7", 1, h.clock).state, "revoked");
    assert.equal(effectivenessAt(h.store, "agent-7", 1, posBefore, timeBefore), "active");
  });

  test("stale observation detected, old events fresh observation", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, "agent-7", 1, h.clock);
    assert.equal(assessFreshness(obs, h.clock + 500, 1000), true);
    assert.equal(assessFreshness(obs, h.clock + 1500, 1000), false);
    h.tick(10 ** 8);
    const obs2 = observeEffectiveness(h.store, "agent-7", 1, h.clock);
    assert.equal(assessFreshness(obs2, h.clock, 1000), true);
  });
});

describe("genesis config commitment", () => {
  test("genesis event must commit to the deployment config", () => {
    const h = Object.create(Harness.prototype) as Harness;
    h.store = new AuthoritativeStore();
    h.clock = NOW;
    h.genesisSk = freshKey(1);
    h.registrarSk = freshKey(2);
    h.keys = new Map();
    const reg = h.registration("registrar-1", "registrar", "principal-class", h.registrarSk);
    const ev = encodeEvent(
      DOMAIN,
      "first-registration",
      "ev-genesis",
      reg,
      false,
      createHash("sha256").update(Buffer.from("some-other-config")).digest(),
    );
    const control = h.sign(h.registrarSk, PURPOSE_CONTROL, ev, "registrar-1", 1);
    const genproof = signPayload(h.genesisSk, {
      profile: PROFILE_ED25519,
      purpose: PURPOSE_AUTHORIZATION,
      signer: "genesis",
      keyVersion: 1,
      payloadBytes: ev,
    });
    assert.throws(() =>
      initializeGenesis(h.store, Buffer.from("config"), ev, control, genproof, publicKeyHex(h.genesisSk), h.clock),
    );
    assert.equal(h.store.headPosition(), 0);
  });

  test("non-genesis event carrying a config commitment refuses", () => {
    const h = new Harness();
    const sk = freshKey(9);
    const reg = h.registration("agent-x", "agent-presentation", "agent-class", sk);
    const ev = encodeEvent(DOMAIN, "first-registration", "ev-bad-commit", reg, false, Buffer.alloc(32));
    const control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-x", 1);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    h.tick(1);
    assert.throws(() => applyRegistrationEvent(h.store, ev, control, regproof, null, h.clock));
  });
});

describe("correction A: rotation requires an effective predecessor", () => {
  test("suspended predecessor cannot establish continuity", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    const { r } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, true);
    const sk2 = h.newKey();
    const { r: r2 } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: sk2,
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: h.keys.get("agent-7"),
    });
    assert.equal(r2.committed, false);
    assert.equal(r2.reason, "continuity_predecessor_not_effective");
  });

  test("expired predecessor cannot establish continuity", () => {
    const h = new Harness();
    const sk1 = h.newKey();
    const { r } = h.register("agent-exp", "agent-presentation", "agent-class", {
      sk: sk1,
      vf: NOW,
      vu: NOW + 5000,
    });
    assert.equal(r.committed, true);
    h.clock = NOW + 6000;
    const { r: r2 } = h.register("agent-exp", "agent-presentation", "agent-class", {
      sk: h.newKey(),
      kv: 2,
      pred: "agent-exp:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: sk1,
      vf: NOW + 6000,
      vu: NOW + 6000 + WINDOW,
    });
    assert.equal(r2.committed, false);
    assert.equal(r2.reason, "continuity_predecessor_not_effective");
  });

  test("replacement during suspension leaves suspension intact", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: h.newKey(),
      kv: 2,
      pred: "agent-7:1",
      rel: "replacement",
      etype: "replacement",
      continuityKey: null,
    });
    assert.equal(r.committed, true, `replacement must remain available during suspension: ${r.reason}`);
    assert.equal(effectivenessAt(h.store, "agent-7", 2, h.store.headPosition(), h.clock), "suspended");
    h.act("reinstatement", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(effectivenessAt(h.store, "agent-7", 1, h.store.headPosition(), h.clock), "retired");
    assert.equal(effectivenessAt(h.store, "agent-7", 2, h.store.headPosition(), h.clock), "active");
  });
});

describe("correction B: atomic mandatory retirement", () => {
  test("rotation without retirement is unrepresentable", () => {
    const h = new Harness();
    const reg = h.registration("agent-7", "agent-presentation", "agent-class", h.newKey(), {
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
    });
    assert.throws(() => encodeEvent(DOMAIN, "rotation", "ev-x", reg, false));
  });

  test("raw rotation without retirement refused at application", () => {
    const h = new Harness();
    h.setupAgent();
    const sk2 = h.newKey();
    const reg = h.registration("agent-7", "agent-presentation", "agent-class", sk2, {
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
    });
    const ev = encodeArtifact(EVENT_SCHEMA, {
      trust_domain: DOMAIN,
      event_type: "rotation",
      event_id: "ev-raw-overlap",
      registration: reg,
      retires_predecessor: false,
      genesis_config_hash: null,
    } as never);
    const control = h.sign(sk2, PURPOSE_CONTROL, ev, "agent-7", 2);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    const cont = h.sign(h.keys.get("agent-7") as ReturnType<typeof freshKey>, PURPOSE_CONTINUITY, ev, "agent-7", 1);
    h.tick(1);
    assert.throws(() => applyRegistrationEvent(h.store, ev, control, regproof, cont, h.clock));
  });

  test("first registration must not carry retirement", () => {
    const h = new Harness();
    const reg = h.registration("agent-fr", "agent-presentation", "agent-class", h.newKey());
    assert.throws(() => encodeEvent(DOMAIN, "first-registration", "ev-x2", reg, true));
  });

  test("rotation with atomic retirement commits", () => {
    const h = new Harness();
    h.setupAgent();
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: h.newKey(),
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: h.keys.get("agent-7"),
    });
    assert.equal(r.committed, true);
    assert.equal(effectivenessAt(h.store, "agent-7", 1, h.store.headPosition(), h.clock), "retired");
    assert.equal(effectivenessAt(h.store, "agent-7", 2, h.store.headPosition(), h.clock), "active");
  });
});

describe("correction C: trusted freshness policy", () => {
  const POLICY: Readonly<Record<string, number>> = {
    presentation: 1000,
    approval: 500,
    dispatch: 250,
    attestation: 5000,
  };

  test("enforcement uses policy not caller input", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, "agent-7", 1, h.clock);
    const t = h.clock + 800;
    assert.equal(assessRequirement(obs, t, "presentation", POLICY), true);
    assert.equal(assessRequirement(obs, t, "dispatch", POLICY), false);
  });

  test("stale state cannot be laundered through caller generosity", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, "agent-7", 1, h.clock);
    assert.equal(assessRequirement(obs, h.clock + 4000, "approval", POLICY), false);
    assert.equal(assessRequirement(obs, h.clock + 6000, "attestation", POLICY), false);
  });

  test("unknown or uncovered requirement class fails closed", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, "agent-7", 1, h.clock);
    assert.equal(assessRequirement(obs, h.clock, "executive-override", POLICY), false);
    assert.equal(assessRequirement(obs, h.clock, "presentation", {}), false);
  });
});

describe("idempotent act redelivery", () => {
  test("redelivered suspension is idempotent not invalid", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    const { r: r1, actBytes } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r1.committed, true);
    const { r: r2 } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r2.committed, false);
    assert.equal(r2.reason, "invalid_transition");
    const proof = h.sign(h.revokerSk, "revocation-act", actBytes, "revoker-1", 1);
    h.tick(1);
    const r3 = applyAct(h.store, actBytes, proof, h.clock);
    assert.equal(r3.committed, true);
    assert.equal(r3.reason, "idempotent_redelivery");
  });
});
