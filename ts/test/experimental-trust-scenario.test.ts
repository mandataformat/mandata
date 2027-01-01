/**
 * P4/P5 cross-language scenario conformance (EXPERIMENTAL).
 *
 * Replays the identical scripted operation sequence the Python suite
 * replays, regenerating every artifact byte-exactly from the fixed seeds
 * and asserting identical security outcomes. Per the implementation plan:
 * security decisions are never divergent across languages.
 */

import { test } from "node:test";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { AuthoritativeStore } from "../src/experimental/store";
import {
  PURPOSE_AUTHORIZATION,
  PURPOSE_CONTINUITY,
  PURPOSE_CONTROL,
  applyRegistrationEvent,
  encodeEvent,
  encodeRegistration,
  initializeGenesis,
  makeGenesisConfiguration,
} from "../src/experimental/registry";
import { applyAct, effectivenessAt, encodeAct } from "../src/experimental/revocation";
import { PROFILE_ED25519, signPayload } from "../src/experimental/signatures";
import { privateKeyFromSeedHex, publicKeyHex } from "../src/ed25519";

const SCENARIO = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/vectors/experimental-trust-scenario.json"), "utf8"),
);

const DOMAIN = SCENARIO.domain;
const NOW = SCENARIO.start_ms;
const WINDOW = SCENARIO.window;
const KEYS = new Map<string, ReturnType<typeof privateKeyFromSeedHex>>(
  Object.entries(SCENARIO.keys).map(([name, k]) => [
    name,
    privateKeyFromSeedHex((k as { seed_hex: string }).seed_hex),
  ]),
);

function key(name: string) {
  return KEYS.get(name) as ReturnType<typeof privateKeyFromSeedHex>;
}

function sign(sk: ReturnType<typeof privateKeyFromSeedHex>, purpose: string, payload: Buffer, signer: string, kv: number) {
  return signPayload(sk, {
    profile: PROFILE_ED25519,
    purpose,
    signer,
    keyVersion: kv,
    payloadBytes: payload,
  });
}

function registration(
  identity: string,
  role: string,
  klass: string,
  sk: ReturnType<typeof privateKeyFromSeedHex>,
  opts: { kv?: number; vf?: number; vu?: number; pred?: string; rel?: string } = {},
): Buffer {
  return encodeRegistration({
    identity,
    trust_domain: DOMAIN,
    external_reference: null,
    identity_class: klass,
    role,
    signature_profile: PROFILE_ED25519,
    ed25519_public_key: Buffer.from(publicKeyHex(sk), "hex"),
    mldsa87_public_key: null,
    custody_claim: "conformance-custody",
    key_version: opts.kv ?? 1,
    valid_from_ms: opts.vf ?? NOW,
    valid_until_ms: opts.vu ?? NOW + WINDOW,
    predecessor: opts.pred ?? "",
    predecessor_relationship: opts.rel ?? "none",
  });
}

test("scenario replays byte-exact with identical outcomes", () => {
  const store = new AuthoritativeStore();
  for (const step of SCENARIO.steps) {
    if (step.step === "genesis") {
      const reg = registration("registrar-1", "registrar", "principal-class", key("registrar"));
      const ev = encodeEvent(
        DOMAIN,
        "first-registration",
        "ev-001-genesis",
        reg,
        false,
        0,
        createHash("sha256").update(Buffer.from("conformance-config")).digest(),
      );
      assert.equal(ev.toString("hex"), step.event_hex, "genesis event bytes diverge across languages");
      const control = sign(key("registrar"), PURPOSE_CONTROL, ev, "registrar-1", 1);
      const genproof = sign(key("genesis"), PURPOSE_AUTHORIZATION, ev, "genesis", 1);
      assert.equal(control.toString("hex"), step.control_proof_hex, "control proof bytes diverge");
      assert.equal(genproof.toString("hex"), step.genesis_proof_hex, "genesis proof bytes diverge");
      const genesisConfig = makeGenesisConfiguration(
        Buffer.from("conformance-config"),
        Buffer.from(publicKeyHex(key("genesis")), "hex"),
        PROFILE_ED25519,
        DOMAIN,
      );
      const r = initializeGenesis(store, genesisConfig, ev, control, genproof, NOW);
      assert.equal(r.committed, step.committed);
      assert.equal(r.reason, step.outcome);
    } else if (step.step === "register") {
      const ev = Buffer.from(step.event_hex, "hex");
      const control = Buffer.from(step.control_proof_hex, "hex");
      const regproof = Buffer.from(step.registrar_proof_hex, "hex");
      const continuity = step.continuity_proof_hex ? Buffer.from(step.continuity_proof_hex, "hex") : null;
      let outcome: string;
      let committed: boolean;
      try {
        const r = applyRegistrationEvent(store, ev, control, regproof, continuity, step.at_ms);
        outcome = r.reason;
        committed = r.committed;
      } catch (exc) {
        // the exception class is the conformance outcome: validation refusals
        // must be identical across languages
        outcome = `exception:${(exc as Error).constructor.name}`;
        committed = false;
      }
      assert.equal(outcome, step.outcome, `outcome mismatch: ${outcome} != ${step.outcome}`);
      assert.equal(committed, step.committed, `commit mismatch at ${step.event_hex.slice(0, 24)}: ${outcome}`);
    } else if (step.step === "act") {
      const act = Buffer.from(step.act_hex, "hex");
      const proof = Buffer.from(step.proof_hex, "hex");
      let outcome: string;
      let committed: boolean;
      try {
        const r = applyAct(store, act, proof, step.at_ms);
        outcome = r.reason;
        committed = r.committed;
      } catch (exc) {
        outcome = `exception:${(exc as Error).constructor.name}`;
        committed = false;
      }
      assert.equal(outcome, step.outcome, `outcome mismatch: ${outcome} != ${step.outcome}`);
      assert.equal(committed, step.committed);
    }
    for (const ps of step.post_states ?? []) {
      const actual = effectivenessAt(store, ps.identity, ps.key_version, ps.position, ps.eval_ms);
      assert.equal(
        actual,
        ps.effectiveness,
        `state mismatch for ${ps.identity}:${ps.key_version}: ${actual} != ${ps.effectiveness}`,
      );
    }
  }
});

test("positive artifacts regenerate byte-exactly in typescript", () => {
  // agent registration
  let step = SCENARIO.steps[2];
  let reg = registration("agent-1", "agent-presentation", "agent-class", key("agent"));
  let ev = encodeEvent(DOMAIN, "first-registration", "ev-003-agent", reg, false, 2);
  assert.equal(ev.toString("hex"), step.event_hex);
  assert.equal(sign(key("agent"), PURPOSE_CONTROL, ev, "agent-1", 1).toString("hex"), step.control_proof_hex);
  assert.equal(
    sign(key("registrar"), PURPOSE_AUTHORIZATION, ev, "registrar-1", 1).toString("hex"),
    step.registrar_proof_hex,
  );

  // rotation
  step = SCENARIO.steps[3];
  reg = registration("agent-1", "agent-presentation", "agent-class", key("agent_rotated"), {
    kv: 2,
    pred: "agent-1:1",
    rel: "rotation",
  });
  ev = encodeEvent(DOMAIN, "rotation", "ev-004-rotation", reg, true, 3);
  assert.equal(ev.toString("hex"), step.event_hex);
  assert.equal(
    sign(key("agent"), PURPOSE_CONTINUITY, ev, "agent-1", 1).toString("hex"),
    step.continuity_proof_hex,
  );

  // act and proof
  step = SCENARIO.steps[4];
  const act = encodeAct(DOMAIN, "identity-suspension", "act-001-suspend", "agent-1", null, 4);
  assert.equal(act.toString("hex"), step.act_hex);
  assert.equal(sign(key("revoker"), "revocation-act", act, "revoker-1", 1).toString("hex"), step.proof_hex);
});
