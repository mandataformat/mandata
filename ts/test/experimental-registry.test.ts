/** P4/P5 joint integration conformance tests (EXPERIMENTAL), mirroring Python. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as cryptoSign, createPrivateKey, createHash } from "node:crypto";

import { TrustedRoleProfilePolicy } from "../src/experimental/rolepolicy";
import { AuthoritativeStore, StoreError } from "../src/experimental/store";
import {
  PURPOSE_AUTHORIZATION,
  PURPOSE_CONTINUITY,
  PURPOSE_CONTROL,
  applyRegistrationEvent,
  encodeEvent,
  encodeRegistration,
  initializeGenesis,
  makeGenesisConfiguration,
  resolveKeyset,
  verifyRegisteredSignature,
} from "../src/experimental/registry";
import {
  applyAct,
  assessFreshness,
  effectivenessAt,
  encodeAct,
  eventStateAt,
  observeEffectiveness,
  RevocationError,
  TrustedFreshnessPolicy,
} from "../src/experimental/revocation";
import { encodeArtifact } from "../src/experimental/artifacts";
import { ACT_SCHEMA, EVENT_SCHEMA } from "../src/experimental/registryschemas";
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

  constructor(policy: TrustedRoleProfilePolicy | null = null) {
    if (policy !== null) {
      this.store = new AuthoritativeStore(policy);
    }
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

  event(etype: string, eid: string, regBytes: Buffer, retires = false, position?: number, configHash?: Buffer): Buffer {
    const pos = position ?? this.store.headPosition();
    return encodeEvent(DOMAIN, etype, eid, regBytes, retires, pos, configHash ?? null);
  }

  genesisConfig() {
    return makeGenesisConfiguration(
      Buffer.from("config"),
      Buffer.from(publicKeyHex(this.genesisSk), "hex"),
      PROFILE_ED25519,
      DOMAIN,
    );
  }

  genesis(): void {
    const reg = this.registration("registrar-1", "registrar", "principal-class", this.registrarSk);
    const ev = this.event(
      "first-registration",
      "ev-genesis",
      reg,
      false,
      0,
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
    const r = initializeGenesis(this.store, this.genesisConfig(), ev, control, genproof, this.clock);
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
      eid?: string;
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
    const eid = opts.eid ?? `ev-${identity}-${kv}`;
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
    opts: { kv?: number | null; actId?: string; position?: number } = {},
  ) {
    const kv = opts.kv ?? null;
    const actBytes = encodeAct(
      DOMAIN,
      actType,
      opts.actId ?? `act-${actType}-${target}-${this.clock}`,
      target,
      kv,
      opts.position ?? this.store.headPosition(),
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
    assert.equal(observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state, "suspended");
    const { r: r2 } = h.act("reinstatement", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r2.committed, true, r2.reason);
    assert.equal(observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state, "active");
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
    assert.equal(observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state, "revoked");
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
    assert.equal(observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state, "revoked");
    assert.equal(effectivenessAt(h.store, "agent-7", 1, posBefore, timeBefore), "active");
  });

  test("stale observation detected, old events fresh observation", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(assessFreshness(obs, h.clock + 500, 1000), true);
    assert.equal(assessFreshness(obs, h.clock + 1500, 1000), false);
    h.tick(10 ** 8);
    const obs2 = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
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
      0,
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
    assert.throws(() => initializeGenesis(h.store, h.genesisConfig(), ev, control, genproof, h.clock));
    assert.equal(h.store.headPosition(), 0);
  });

  test("non-genesis event carrying a config commitment refuses", () => {
    const h = new Harness();
    const sk = freshKey(9);
    const reg = h.registration("agent-x", "agent-presentation", "agent-class", sk);
    const ev = encodeEvent(DOMAIN, "first-registration", "ev-bad-commit", reg, false, h.store.headPosition(), Buffer.alloc(32));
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
    assert.throws(() => encodeEvent(DOMAIN, "rotation", "ev-x", reg, false, h.store.headPosition()));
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
      expected_position: h.store.headPosition(),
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
    assert.throws(() => encodeEvent(DOMAIN, "first-registration", "ev-x2", reg, true, h.store.headPosition()));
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
  const LIMITS: Record<string, number> = {
    presentation: 1000,
    approval: 500,
    dispatch: 250,
    attestation: 5000,
  };

  const policy = () => new TrustedFreshnessPolicy(DOMAIN, { ...LIMITS });

  test("enforcement uses trusted policy only", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    const t = h.clock + 800;
    assert.equal(policy().assess(obs, t, "presentation", "agent-7", 1), true);
    assert.equal(policy().assess(obs, t, "dispatch", "agent-7", 1), false);
  });

  test("stale state cannot be laundered through any caller input", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(policy().assess(obs, h.clock + 4000, "approval", "agent-7", 1), false);
    assert.equal(policy().assess(obs, h.clock + 6000, "attestation", "agent-7", 1), false);
  });

  test("unknown or uncovered requirement class fails closed", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(policy().assess(obs, h.clock, "executive-override", "agent-7", 1), false);
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-7", 1), true); // positive control
    const sparse = new TrustedFreshnessPolicy(DOMAIN, { dispatch: 100 });
    assert.equal(sparse.assess(obs, h.clock, "presentation", "agent-7", 1), false);
  });

  test("policy construction rejects unknown classes", () => {
    assert.throws(() => new TrustedFreshnessPolicy(DOMAIN, { "executive-override": 10 }));
  });

  test("policy is immutable after construction", () => {
    const limits: Record<string, number> = { presentation: 1000 };
    const pol = new TrustedFreshnessPolicy(DOMAIN, limits);
    limits["presentation"] = 10 ** 9; // mutating constructor input must not alter enforcement
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(pol.assess(obs, h.clock + 1500, "presentation", "agent-7", 1), false);
  });

  test("observation entity binding enforced", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    const pol = policy();
    assert.equal(pol.assess(obs, h.clock, "presentation", "agent-7", 1), true);
    assert.equal(pol.assess(obs, h.clock, "presentation", "agent-7", 2), false);
    assert.equal(pol.assess(obs, h.clock, "presentation", "agent-other", 1), false);
  });

  test("observation domain binding enforced", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    const foreign = new TrustedFreshnessPolicy("other-domain", { presentation: 1000 });
    assert.equal(foreign.assess(obs, h.clock, "presentation", "agent-7", 1), false);
  });

  test("week-old events still fresh when read now", () => {
    const h = new Harness();
    h.setupAgent();
    h.clock += 7 * 24 * 3600 * 1000;
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-7", 1), true);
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

describe("finding 1: succession integrity", () => {
  test("succession targeting existing identity refuses without touching history", () => {
    const h = new Harness();
    h.setupAgent();
    const predator = h.newKey();
    const headBefore = h.store.headPosition();
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: predator,
      kv: 1,
      pred: "revoked-old-identity",
      rel: "succession",
      etype: "succession-registration",
      eid: "ev-predator-succession",
    });
    assert.equal(r.committed, false);
    assert.equal(r.reason, "identity_already_registered");
    assert.equal(h.store.headPosition(), headBefore);
    assert.equal(effectivenessAt(h.store, "agent-7", 1, h.store.headPosition(), h.clock), "active");
    const resolution = resolveKeyset(h.store, DOMAIN, "agent-7", 1);
    assert.equal(resolution.found, true);
    assert.notEqual(
      (resolution.registration as { ed25519PublicKey: Buffer }).ed25519PublicKey.toString("hex"),
      publicKeyHex(predator),
    );
  });

  test("succession of revoked identity creates new identity", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    const { r } = h.act("identity-revocation", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, true);
    const { r: r2 } = h.register("agent-8", "agent-presentation", "agent-class", {
      sk: h.newKey(),
      kv: 1,
      pred: "agent-7",
      rel: "succession",
      etype: "succession-registration",
    });
    assert.equal(r2.committed, true, `legitimate succession must remain possible: ${r2.reason}`);
  });

  test("rotation of revoked identity refuses", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    h.act("identity-revocation", "agent-7", h.revokerSk, "revoker-1", 1);
    const headBefore = h.store.headPosition();
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: h.newKey(),
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: h.keys.get("agent-7"),
      eid: "ev-revoked-rotation",
    });
    assert.equal(r.committed, false);
    assert.equal(r.reason, "terminal_state_revoked");
    assert.equal(h.store.headPosition(), headBefore);
  });

  test("replacement of revoked identity refuses", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    h.act("identity-revocation", "agent-7", h.revokerSk, "revoker-1", 1);
    const { r } = h.register("agent-7", "agent-presentation", "agent-class", {
      sk: h.newKey(),
      kv: 2,
      pred: "agent-7:1",
      rel: "replacement",
      etype: "replacement",
      continuityKey: null,
      eid: "ev-revoked-replacement",
    });
    assert.equal(r.committed, false);
    assert.equal(r.reason, "terminal_state_revoked");
  });
});

describe("finding 2: application boundary validation", () => {
  function rawEvent(h: Harness, overrides: Record<string, unknown>): { ev: Buffer; sk: ReturnType<typeof freshKey> } {
    const sk = h.newKey();
    const reg = h.registration("agent-raw", "agent-presentation", "agent-class", sk);
    const base: Record<string, unknown> = {
      trust_domain: DOMAIN,
      event_type: "first-registration",
      event_id: "ev-raw",
      registration: reg,
      retires_predecessor: false,
      genesis_config_hash: null,
      expected_position: h.store.headPosition(),
    };
    Object.assign(base, overrides);
    return { ev: encodeArtifact(EVENT_SCHEMA, base as never), sk };
  }

  test("unknown event type refused at application", () => {
    const h = new Harness();
    const { ev, sk } = rawEvent(h, { event_type: "coup" });
    const control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-raw", 1);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    const headBefore = h.store.headPosition();
    h.tick(1);
    assert.throws(() => applyRegistrationEvent(h.store, ev, control, regproof, null, h.clock));
    assert.equal(h.store.headPosition(), headBefore);
  });

  test("inconsistent predecessor relationship refused", () => {
    const h = new Harness();
    const sk = h.newKey();
    const reg = h.registration("agent-raw", "agent-presentation", "agent-class", sk, {
      kv: 1,
      pred: "agent-raw:0",
      rel: "rotation",
    });
    const ev = encodeArtifact(EVENT_SCHEMA, {
      trust_domain: DOMAIN,
      event_type: "first-registration",
      event_id: "ev-raw2",
      registration: reg,
      retires_predecessor: false,
      genesis_config_hash: null,
      expected_position: h.store.headPosition(),
    } as never);
    const headBefore = h.store.headPosition();
    h.tick(1);
    assert.throws(() => applyRegistrationEvent(h.store, ev, Buffer.alloc(100), Buffer.alloc(100), null, h.clock));
    assert.equal(h.store.headPosition(), headBefore);
  });

  test("unknown act type refused at application", () => {
    const h = new Harness();
    h.setupAgent();
    const actBytes = encodeArtifact(ACT_SCHEMA, {
      trust_domain: DOMAIN,
      act: "excommunicate",
      act_id: "act-bogus",
      identity: "agent-7",
      key_version: null,
      expected_position: h.store.headPosition(),
    } as never);
    const proof = h.sign(h.revokerSk, "revocation-act", actBytes, "revoker-1", 1);
    const headBefore = h.store.headPosition();
    h.tick(1);
    assert.throws(() => applyAct(h.store, actBytes, proof, h.clock));
    assert.equal(h.store.headPosition(), headBefore);
  });

  test("act with wrong target shape refused", () => {
    const h = new Harness();
    h.setupAgent();
    const actBytes = encodeArtifact(ACT_SCHEMA, {
      trust_domain: DOMAIN,
      act: "identity-suspension",
      act_id: "act-shape",
      identity: "agent-7",
      key_version: 1,
      expected_position: h.store.headPosition(),
    } as never);
    const headBefore = h.store.headPosition();
    h.tick(1);
    assert.throws(() => applyAct(h.store, actBytes, Buffer.alloc(100), h.clock));
    assert.equal(h.store.headPosition(), headBefore);
  });
});

describe("finding 3: signed predecessor binding", () => {
  test("stale reinstatement cannot clear later suspension", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    // position N: identity suspended
    const { r } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, true);
    // reinstatement artifact signed against the CURRENT head but never submitted
    const stalePos = h.store.headPosition();
    const staleAct = encodeAct(DOMAIN, "reinstatement", "act-stale-reinstate", "agent-7", null, stalePos);
    const staleProof = h.sign(h.revokerSk, "revocation-act", staleAct, "revoker-1", 1);
    // reinstated through another authorized act, then suspended again
    h.act("reinstatement", "agent-7", h.revokerSk, "revoker-1", 1);
    h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    // the original unused artifact arrives: it must refuse
    const headBefore = h.store.headPosition();
    h.tick(1);
    const r2 = applyAct(h.store, staleAct, staleProof, h.clock);
    assert.equal(r2.committed, false);
    assert.equal(r2.reason, "position_conflict");
    assert.equal(h.store.headPosition(), headBefore);
    assert.equal(observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state, "suspended");
  });

  test("currently signed reinstatement applies", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    const { r } = h.act("reinstatement", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, true);
    assert.equal(observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state, "active");
  });

  test("stale registration event refuses", () => {
    const h = new Harness();
    h.setupAgent();
    const pos = h.store.headPosition();
    const sk2 = h.newKey();
    const reg = h.registration("agent-7", "agent-presentation", "agent-class", sk2, {
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
    });
    const ev = h.event("rotation", "ev-stale-rotation", reg, true, pos);
    const control = h.sign(sk2, PURPOSE_CONTROL, ev, "agent-7", 2);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    const cont = h.sign(h.keys.get("agent-7") as ReturnType<typeof freshKey>, PURPOSE_CONTINUITY, ev, "agent-7", 1);
    // something unrelated commits first, moving the head
    h.setupRevoker();
    h.tick(1);
    const r = applyRegistrationEvent(h.store, ev, control, regproof, cont, h.clock);
    assert.equal(r.committed, false);
    assert.equal(r.reason, "position_conflict");
  });

  test("redelivery remains idempotent despite stale position", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    const { r: r1, actBytes } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r1.committed, true);
    const proof = h.sign(h.revokerSk, "revocation-act", actBytes, "revoker-1", 1);
    h.tick(1);
    const r2 = applyAct(h.store, actBytes, proof, h.clock);
    assert.equal(r2.committed, true);
    assert.equal(r2.reason, "idempotent_redelivery");
  });
});

describe("finding 5: time discipline", () => {
  const BAD_TIMES: unknown[] = [true, false, -1, 1.5, NaN, Infinity, -Infinity, "now", null];

  test("transact rejects non-integer times", () => {
    for (const bad of BAD_TIMES) {
      const store = new AuthoritativeStore();
      assert.throws(() =>
        store.transact(0, "ev", Buffer.from("x"), "registration-event", bad as number, () => null),
      );
    }
  });

  test("checkClock rejects invalid times", () => {
    for (const bad of [true, -1, 1.5, NaN, Infinity]) {
      const store = new AuthoritativeStore();
      assert.throws(() => store.checkClock(bad as number));
    }
  });

  test("eventsTo rejects negative and future positions", () => {
    const h = new Harness();
    assert.throws(() => h.store.eventsTo(-1));
    assert.throws(() => h.store.eventsTo(h.store.headPosition() + 1));
    assert.throws(() => h.store.eventsTo(1.5));
    assert.throws(() => h.store.eventsTo(NaN));
  });

  test("max representable time accepted and beyond-range refused", () => {
    const store = new AuthoritativeStore();
    store.checkClock(2 ** 53 - 1); // boundary value valid in both languages
    const store2 = new AuthoritativeStore();
    assert.throws(() => store2.checkClock(2 ** 53));
  });

  test("effectiveness validates eval time internally", () => {
    const h = new Harness();
    h.setupAgent();
    for (const bad of [-1, 1.5, NaN, Infinity, 2 ** 53]) {
      assert.throws(() => effectivenessAt(h.store, "agent-7", 1, h.store.headPosition(), bad));
    }
    assert.equal(effectivenessAt(h.store, "agent-7", 1, h.store.headPosition(), NOW), "active");
    assert.equal(effectivenessAt(h.store, "agent-7", 1, h.store.headPosition(), 2 ** 53 - 1), "expired");
  });

  test("atomic observation captures consistent head", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(obs.headPosition, h.store.headPosition());
    assert.equal(obs.observedAtMs, h.clock);
    assert.equal(obs.trustDomain, DOMAIN);
    assert.equal(obs.identity, "agent-7");
    assert.equal(obs.keyVersion, 1);
  });
});

describe("finding 6: domain pinning and evidence retention", () => {
  test("foreign domain registration refused", () => {
    const h = new Harness();
    const sk = h.newKey();
    const reg = encodeRegistration({
      identity: "foreign-agent",
      trust_domain: "other-domain",
      external_reference: null,
      identity_class: "agent-class",
      role: "agent-presentation",
      signature_profile: PROFILE_ED25519,
      ed25519_public_key: Buffer.from(publicKeyHex(sk), "hex"),
      mldsa87_public_key: null,
      custody_claim: "c",
      key_version: 1,
      valid_from_ms: NOW,
      valid_until_ms: NOW + WINDOW,
      predecessor: "",
      predecessor_relationship: "none",
    } as never);
    const ev = encodeEvent("other-domain", "first-registration", "ev-foreign", reg, false, h.store.headPosition());
    const control = h.sign(sk, PURPOSE_CONTROL, ev, "foreign-agent", 1);
    const regproof = h.sign(h.registrarSk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1);
    h.tick(1);
    const r = applyRegistrationEvent(h.store, ev, control, regproof, null, h.clock);
    assert.equal(r.committed, false);
    assert.equal(r.reason, "domain_violation");
  });

  test("foreign domain act refused", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    const actBytes = encodeAct("other-domain", "identity-suspension", "act-foreign", "agent-7", null, h.store.headPosition());
    const proof = h.sign(h.revokerSk, "revocation-act", actBytes, "revoker-1", 1);
    h.tick(1);
    const r = applyAct(h.store, actBytes, proof, h.clock);
    assert.equal(r.committed, false);
    assert.equal(r.reason, "domain_violation");
  });

  test("registration proofs retained with event", () => {
    const h = new Harness();
    h.setupAgent();
    const events = h.store.eventsTo();
    const agentEvent = events.filter((e) => e.kind === "registration-event").pop();
    assert.ok(agentEvent);
    assert.ok(agentEvent.proofs.control);
    assert.ok(agentEvent.proofs.registrar_authorization);
    assert.ok(agentEvent.appliedAtMs >= NOW);
  });

  test("rotation retains continuity proof", () => {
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
    const events = h.store.eventsTo();
    const rotation = events.filter((e) => e.kind === "registration-event").pop();
    assert.ok(rotation);
    assert.ok(rotation.proofs.continuity instanceof Buffer);
  });

  test("act proofs retained with event", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    const { r } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, true);
    const events = h.store.eventsTo();
    const actEvent = events.filter((e) => e.kind === "effectiveness-act").pop();
    assert.ok(actEvent);
    assert.ok(actEvent.proofs.act_authorization);
  });

  test("genesis proofs retained", () => {
    const h = new Harness();
    const genesis = h.store.eventsTo()[0];
    assert.ok(genesis.proofs.control);
    assert.ok(genesis.proofs.genesis_authorization);
  });

  test("hybrid bootstrap requirement refuses explicitly", () => {
    const h = Object.create(Harness.prototype) as Harness;
    h.store = new AuthoritativeStore();
    h.clock = NOW;
    h.genesisSk = freshKey(1);
    h.registrarSk = freshKey(2);
    h.keys = new Map();
    const reg = h.registration("registrar-1", "registrar", "principal-class", h.registrarSk);
    const ev = h.event(
      "first-registration",
      "ev-genesis",
      reg,
      false,
      0,
      createHash("sha256").update(Buffer.from("config")).digest(),
    );
    const control = h.sign(h.registrarSk, PURPOSE_CONTROL, ev, "registrar-1", 1);
    const genproof = signPayload(h.genesisSk, {
      profile: PROFILE_ED25519,
      purpose: PURPOSE_AUTHORIZATION,
      signer: "genesis",
      keyVersion: 1,
      payloadBytes: ev,
    });
    const hybridConfig = makeGenesisConfiguration(
      Buffer.from("config"),
      Buffer.from(publicKeyHex(h.genesisSk), "hex"),
      "ed25519+mldsa87-hybrid-v1",
      DOMAIN,
    );
    assert.throws(() => initializeGenesis(h.store, hybridConfig, ev, control, genproof, h.clock));
    assert.equal(h.store.headPosition(), 0);
  });
});

describe("role profile policy", () => {
  test("construction validation", () => {
    assert.throws(() => new TrustedRoleProfilePolicy({ "not-a-role": PROFILE_ED25519 }));
    assert.throws(() => new TrustedRoleProfilePolicy({ registrar: "not-a-profile" }));
    const policy = new TrustedRoleProfilePolicy({ registrar: PROFILE_ED25519 });
    assert.equal(policy.requiredProfile("registrar"), PROFILE_ED25519);
    assert.equal(policy.requiredProfile("revoker"), undefined);
  });

  test("the store rejects non-policy objects", () => {
    assert.throws(() => new AuthoritativeStore({ registrar: PROFILE_ED25519 } as never));
  });

  test("the application paths accept no policy parameter", () => {
    // the substitution interface itself must not exist: both application
    // functions take exactly their artifact, proof, store and time inputs
    assert.equal(applyRegistrationEvent.length, 6);
    assert.equal(applyAct.length, 4);
  });

  test("hybrid-required refuses a classical registrar", () => {
    const h = new Harness(new TrustedRoleProfilePolicy({ registrar: "ed25519+mldsa87-hybrid-v1" }));
    const { r } = h.register("agent-7", "agent-presentation", "agent-class");
    assert.equal(r.committed, false);
    assert.equal(r.reason, "registrar_profile_policy_violation");
    // positive control: an unrestricted deployment commits the same ceremony
    const h2 = new Harness();
    const { r: r2 } = h2.register("agent-7", "agent-presentation", "agent-class");
    assert.equal(r2.committed, true);
  });

  test("classical-required policy accepts a classical registrar", () => {
    const h = new Harness(new TrustedRoleProfilePolicy({ registrar: PROFILE_ED25519 }));
    const { r } = h.register("agent-7", "agent-presentation", "agent-class");
    assert.equal(r.committed, true);
  });

  test("policy source mutation has no effect", () => {
    const requirements: Record<string, string> = { registrar: "ed25519+mldsa87-hybrid-v1" };
    const policy = new TrustedRoleProfilePolicy(requirements);
    requirements.registrar = PROFILE_ED25519; // too late: frozen at construction
    const h = new Harness(policy);
    const { r } = h.register("agent-7", "agent-presentation", "agent-class");
    assert.equal(r.committed, false);
    assert.equal(r.reason, "registrar_profile_policy_violation");
  });

  test("hybrid-required refuses a classical revoker", () => {
    const h = new Harness(new TrustedRoleProfilePolicy({ revoker: "ed25519+mldsa87-hybrid-v1" }));
    h.setupRevoker();
    h.setupAgent();
    const { r } = h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    assert.equal(r.committed, false);
    assert.equal(r.reason, "actor_profile_policy_violation");
    // positive control: the unrestricted deployment commits the same act
    const h2 = new Harness();
    h2.setupRevoker();
    h2.setupAgent();
    const { r: r2 } = h2.act("identity-suspension", "agent-7", h2.revokerSk, "revoker-1", 1);
    assert.equal(r2.committed, true);
  });

  test("self-revocation is exempt from revoker policy", () => {
    const h = new Harness(new TrustedRoleProfilePolicy({ revoker: "ed25519+mldsa87-hybrid-v1" }));
    h.setupRevoker();
    const sk = h.setupAgent();
    // the agent's own classical key signing its own revocation exercises no
    // authority over others: the policy does not constrain it
    const { r } = h.act("key-revocation", "agent-7", sk, "agent-7", 1, { kv: 1 });
    assert.equal(r.committed, true, `self-revocation must remain available: ${r.reason}`);
  });

  test("the store binding is read-only", () => {
    const policy = new TrustedRoleProfilePolicy({ registrar: PROFILE_ED25519 });
    const store = new AuthoritativeStore(policy);
    assert.equal(store.roleProfilePolicy, policy);
    assert.throws(() => {
      (store as { roleProfilePolicy: unknown }).roleProfilePolicy = null;
    });
  });
});

describe("store reentrancy and snapshot immutability", () => {
  test("entry points refuse during authorization", () => {
    const store = new AuthoritativeStore();
    const observed: string[] = [];
    const authorize = (_history: readonly import("../src/experimental/store").AppliedEvent[]): string | null => {
      const attempts: Array<[string, () => unknown]> = [
        ["transact", () => store.transact(0, "inner", Buffer.from("x"), "registration-event", NOW, () => null)],
        ["observeHistory", () => store.observeHistory(NOW)],
        ["eventsTo", () => store.eventsTo()],
        ["checkClock", () => store.checkClock(NOW)],
        ["headPosition", () => store.headPosition()],
      ];
      for (const [name, call] of attempts) {
        assert.throws(call, StoreError);
        observed.push(name);
      }
      return null;
    };
    const r = store.transact(0, "outer", Buffer.from("event-bytes"), "registration-event", NOW, authorize);
    assert.equal(r.committed, true, "the outer transaction must still commit after refused reentry attempts");
    assert.equal(observed.length, 5);
    assert.equal(store.headPosition(), 1);
  });

  test("recursive transact cannot corrupt ordering", () => {
    const store = new AuthoritativeStore();
    const authorize = (): string | null => {
      // without the guard this recursive mutation would append ahead of the
      // outer event and invert their ordering
      assert.throws(
        () => store.transact(0, "inner", Buffer.from("inner-bytes"), "registration-event", NOW, () => null),
        StoreError,
      );
      return null;
    };
    const r = store.transact(0, "outer", Buffer.from("outer-bytes"), "registration-event", NOW, authorize);
    assert.equal(r.committed, true);
    const events = store.eventsTo();
    assert.equal(events.length, 1);
    assert.equal(events[0].eventId, "outer");
  });

  test("mutating a returned snapshot cannot alter authoritative history", () => {
    const h = new Harness();
    h.setupAgent();
    const before = h.store.eventsTo();
    const originalBytes = Buffer.from(before[0].eventBytes);
    const originalPosition = before[0].position;
    // mutate everything the snapshot hands out: object fields, event buffer
    // contents and proof buffer contents
    const snap = h.store.observeHistory(h.clock);
    (snap[0] as { position: number }).position = 999;
    snap[0].eventBytes[0] = snap[0].eventBytes[0] ^ 0xff;
    const proof = snap[0].proofs.control;
    if (proof !== null && proof !== undefined) {
      proof[0] = proof[0] ^ 0xff;
    }
    const after = h.store.eventsTo();
    assert.equal(after[0].position, originalPosition);
    assert.equal(after[0].eventBytes.equals(originalBytes), true, "event bytes must be independent copies");
    const resolution = resolveKeyset(h.store, DOMAIN, "agent-7", 1);
    assert.equal(resolution.found, true, "resolution must be unaffected by snapshot mutation");
  });

  test("mutating the authorization snapshot cannot alter committed history", () => {
    const h = new Harness();
    h.setupAgent();
    const originalBytes = Buffer.from(h.store.eventsTo()[0].eventBytes);
    const head = h.store.headPosition();
    // an authorize callback that tampers with every object in the snapshot
    // it receives before answering: the tampering must have no effect on
    // authoritative history, because the snapshot is independently owned
    const authorize = (history: readonly import("../src/experimental/store").AppliedEvent[]): string | null => {
      for (const e of history) {
        e.eventBytes[0] = e.eventBytes[0] ^ 0xff;
        (e as { position: number }).position = 999;
        for (const proof of Object.values(e.proofs)) {
          if (proof !== null) proof[0] = proof[0] ^ 0xff;
        }
      }
      return "refused_for_test";
    };
    const r = h.store.transact(head, "probe", Buffer.from("probe"), "registration-event", h.clock, authorize);
    assert.equal(r.committed, false);
    assert.equal(r.reason, "refused_for_test");
    const after = h.store.eventsTo();
    assert.equal(after[0].eventBytes.equals(originalBytes), true, "authoritative bytes must be unaffected");
    assert.equal(after[0].position, 1);
    // resolution still works: the registry state is intact
    const resolution = resolveKeyset(h.store, DOMAIN, "agent-7", 1);
    assert.equal(resolution.found, true);
  });
});

describe("genesis domain binding", () => {
  test("genesis refuses an event carrying a different domain", () => {
    const h = new Harness();
    h.store = new AuthoritativeStore();
    h.clock = NOW;
    h.genesisSk = freshKey(1);
    h.registrarSk = freshKey(2);
    h.keys = new Map();
    // a well-formed genesis event for a domain the deployment does not permit
    const reg = encodeRegistration({
      identity: "registrar-1",
      trust_domain: "other-domain",
      external_reference: null,
      identity_class: "principal-class",
      role: "registrar",
      signature_profile: PROFILE_ED25519,
      ed25519_public_key: Buffer.from(publicKeyHex(h.registrarSk), "hex"),
      mldsa87_public_key: null,
      custody_claim: "test-custody",
      key_version: 1,
      valid_from_ms: NOW,
      valid_until_ms: NOW + WINDOW,
      predecessor: "",
      predecessor_relationship: "none",
    });
    const ev = encodeEvent(
      "other-domain",
      "first-registration",
      "ev-genesis",
      reg,
      false,
      0,
      createHash("sha256").update(Buffer.from("config")).digest(),
    );
    const control = h.sign(h.registrarSk, PURPOSE_CONTROL, ev, "registrar-1", 1);
    const genproof = signPayload(h.genesisSk, {
      profile: PROFILE_ED25519,
      purpose: PURPOSE_AUTHORIZATION,
      signer: "genesis",
      keyVersion: 1,
      payloadBytes: ev,
    });
    // the deployment permits only DOMAIN: the artifact's claim is irrelevant
    const config = makeGenesisConfiguration(
      Buffer.from("config"),
      Buffer.from(publicKeyHex(h.genesisSk), "hex"),
      PROFILE_ED25519,
      DOMAIN,
    );
    assert.throws(() => initializeGenesis(h.store, config, ev, control, genproof, h.clock));
    assert.equal(h.store.headPosition(), 0);
  });

  test("genesis accepts exactly the configured domain", () => {
    const h = new Harness();
    h.genesis();
    assert.equal(h.store.headPosition(), 1);
  });

  test("genesis configuration bytes are inaccessible through mutable references", () => {
    const h = new Harness();
    const config = h.genesisConfig();
    // mutate everything the object hands out: the internally retained bytes
    // must be unaffected because every access returns an independent copy
    const exposedConfig = config.configBytes;
    exposedConfig[0] = exposedConfig[0] ^ 0xff;
    const exposedKey = config.genesisVerifyKey;
    exposedKey[0] = exposedKey[0] ^ 0xff;
    // a second access returns pristine bytes: the first mutation touched
    // only the copy it was handed
    assert.notEqual(config.configBytes[0], exposedConfig[0]);
    assert.notEqual(config.genesisVerifyKey[0], exposedKey[0]);
    // genesis validation against the configuration still succeeds exactly
    const fresh = new Harness();
    assert.equal(fresh.store.headPosition(), 1, "genesis commits against the uncorrupted configuration");
  });

  test("genesis configuration requires a non-empty domain", () => {
    assert.throws(() =>
      makeGenesisConfiguration(Buffer.from("config"), Buffer.alloc(32), PROFILE_ED25519, ""),
    );
  });
});

describe("acceptance point 1: observation domain integrity", () => {
  test("wrong domain expectation refused before observation", () => {
    const h = new Harness();
    h.setupAgent();
    assert.throws(() => observeEffectiveness(h.store, "other-domain", "agent-7", 1, h.clock));
  });

  test("empty store observation fails closed", () => {
    const store = new AuthoritativeStore();
    assert.throws(() => observeEffectiveness(store, DOMAIN, "anyone", 1, NOW));
  });

  test("observation binds store pinned domain", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(obs.trustDomain, DOMAIN);
  });
});

describe("acceptance point 2: freshness is not effectiveness", () => {
  const LIMITS: Record<string, number> = { presentation: 1000, approval: 500, dispatch: 250, attestation: 5000 };
  const policy = () => new TrustedFreshnessPolicy(DOMAIN, { ...LIMITS });

  test("fresh but suspended refuses", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    h.act("identity-suspension", "agent-7", h.revokerSk, "revoker-1", 1);
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(obs.state, "suspended");
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-7", 1), false);
  });

  test("fresh but revoked refuses", () => {
    const h = new Harness();
    h.setupAgent();
    h.setupRevoker();
    h.act("identity-revocation", "agent-7", h.revokerSk, "revoker-1", 1);
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(obs.state, "revoked");
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-7", 1), false);
  });

  test("fresh but expired refuses", () => {
    const h = new Harness();
    const sk = freshKey(30);
    h.register("agent-x", "agent-presentation", "agent-class", { sk, vf: NOW, vu: NOW + 500 });
    h.clock = NOW + 600;
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-x", 1, h.clock);
    assert.equal(obs.state, "expired");
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-x", 1), false);
  });

  test("fresh but not-yet-valid refuses", () => {
    const h = new Harness();
    const sk = freshKey(31);
    h.register("agent-y", "agent-presentation", "agent-class", { sk, vf: NOW + 5000, vu: NOW + 10 ** 7 });
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-y", 1, h.clock);
    assert.equal(obs.state, "not_yet_valid");
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-y", 1), false);
  });

  test("active but stale refuses", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(obs.state, "active");
    assert.equal(policy().assess(obs, h.clock + 4000, "approval", "agent-7", 1), false);
  });

  test("active and fresh accepts", () => {
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(policy().assess(obs, h.clock + 400, "approval", "agent-7", 1), true);
  });

  test("fresh but retired refuses", () => {
    const h = new Harness();
    h.setupAgent();
    h.register("agent-7", "agent-presentation", "agent-class", {
      sk: freshKey(32),
      kv: 2,
      pred: "agent-7:1",
      rel: "rotation",
      etype: "rotation",
      continuityKey: h.keys.get("agent-7"),
    });
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(obs.state, "retired");
    assert.equal(policy().assess(obs, h.clock, "presentation", "agent-7", 1), false);
  });
});

describe("acceptance point 3: policy ownership", () => {
  test("constructor input mutation cannot alter enforcement", () => {
    const limits: Record<string, number> = { presentation: 1000 };
    const pol = new TrustedFreshnessPolicy(DOMAIN, limits);
    limits["presentation"] = 10 ** 9;
    const h = new Harness();
    h.setupAgent();
    const obs = observeEffectiveness(h.store, DOMAIN, "agent-7", 1, h.clock);
    assert.equal(pol.assess(obs, h.clock + 1500, "presentation", "agent-7", 1), false);
  });

  test("policy construction rejects non-integer limits", () => {
    assert.throws(() => new TrustedFreshnessPolicy(DOMAIN, { presentation: 1.5 }));
    assert.throws(() => new TrustedFreshnessPolicy(DOMAIN, { presentation: -1 }));
    assert.throws(() => new TrustedFreshnessPolicy(DOMAIN, { presentation: NaN }));
  });

  test("enforcement method admits no policy parameter", () => {
    // the method signature takes only observation, time, class and entity:
    // there is no decision-time input through which a caller-selected
    // policy can be substituted
    assert.equal(TrustedFreshnessPolicy.prototype.assess.length, 5);
  });
});
