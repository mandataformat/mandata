"""P4/P5 joint integration conformance tests (EXPERIMENTAL).

The mutual authorization requirement is the point: no registry mutation may
accept an unauthorized, suspended, expired or revoked authority, and no act
may be authorized by a key the registry does not bind for that role. These
tests exercise the two primitives together because neither accepts alone.
"""

import dataclasses
from hashlib import sha256
from typing import ClassVar

import pytest
from nacl.signing import SigningKey

from mandata.experimental.registry import (
    PURPOSE_AUTHORIZATION,
    PURPOSE_CONTINUITY,
    PURPOSE_CONTROL,
    RegistryError,
    TrustedGenesisConfiguration,
    apply_registration_event,
    encode_event,
    encode_registration,
    initialize_genesis,
    resolve_keyset,
    verify_registered_signature,
)
from mandata.experimental.revocation import (
    RevocationError,
    TrustedFreshnessPolicy,
    apply_act,
    assess_freshness,
    effectiveness_at,
    encode_act,
    event_state_at,
    observe_effectiveness,
)
from mandata.experimental.rolepolicy import RoleProfilePolicyError, TrustedRoleProfilePolicy
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload
from mandata.experimental.store import AuthoritativeStore, StoreError
from mandata.experimental.trustfold import effectiveness, fold_events

NOW = 1_700_000_000_000
WINDOW = 10**9
DOMAIN = "test-domain"


class Harness:
    """A deterministic trust environment: genesis, registrar, revoker and
    helper methods, with monotonic time enforced throughout."""

    def __init__(self, policy=None):
        self.store = AuthoritativeStore(policy)
        self.clock = NOW
        self.genesis_sk = SigningKey.generate()
        self.registrar_sk = SigningKey.generate()
        self.revoker_sk = SigningKey.generate()
        self.keys = {}
        self._genesis()

    def tick(self, delta=1000):
        self.clock += delta
        return self.clock

    def sign(self, sk, purpose, payload, signer, kv):
        return sign_payload(sk, PROFILE_ED25519, purpose, signer, kv, payload)

    def registration(self, identity, role, klass, sk, kv=1, vf=None, vu=None, pred="", rel="none"):
        return encode_registration(
            identity=identity, trust_domain=DOMAIN, external_reference=None,
            identity_class=klass, role=role, signature_profile=PROFILE_ED25519,
            ed25519_public_key=bytes(sk.verify_key), mldsa87_public_key=None,
            custody_claim="test-custody", key_version=kv,
            valid_from_ms=vf if vf is not None else NOW,
            valid_until_ms=vu if vu is not None else NOW + WINDOW,
            predecessor=pred, predecessor_relationship=rel,
        )

    def event(self, etype, eid, reg_bytes, retires=False, position=None, config_hash=None):
        pos = position if position is not None else self.store.head_position()
        return encode_event(DOMAIN, etype, eid, reg_bytes, retires, pos, genesis_config_hash=config_hash)

    def _genesis(self):
        reg = self.registration("registrar-1", "registrar", "principal-class", self.registrar_sk)
        ev = self.event("first-registration", "ev-genesis", reg, False, position=0, config_hash=sha256(b"config").digest())
        control = self.sign(self.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(self.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        r = initialize_genesis(
            self.store, self.genesis_config(), ev, control, genproof, self.clock
        )
        assert r.committed, f"genesis failed: {r.reason}"
        self.keys["registrar-1"] = self.registrar_sk

    def genesis_config(self):
        return TrustedGenesisConfiguration(
            config_bytes=b"config",
            genesis_verify_key=bytes(self.genesis_sk.verify_key),
            bootstrap_profile=PROFILE_ED25519,
            trust_domain=DOMAIN,
        )

    def register(self, identity, role, klass, sk=None, kv=1, pred="", rel="none",
                 etype="first-registration", continuity_key=None, retires=None, vf=None, vu=None,
                 registrar_key=None, control_key=None, registrar_kv=1, registrar_identity="registrar-1",
                 eid=None):
        sk = sk or SigningKey.generate()
        self.keys[identity] = sk
        reg = self.registration(identity, role, klass, sk, kv=kv, pred=pred, rel=rel, vf=vf, vu=vu)
        eid = eid or f"ev-{identity}-{kv}"
        if retires is None:
            retires = etype in ("rotation", "replacement")
        ev = self.event(etype, eid, reg, retires)
        control = self.sign(control_key or sk, PURPOSE_CONTROL, ev, identity, kv)
        regproof = self.sign(registrar_key or self.registrar_sk, PURPOSE_AUTHORIZATION, ev, registrar_identity, registrar_kv)
        cont = None
        if continuity_key is not None:
            cont = self.sign(continuity_key, PURPOSE_CONTINUITY, ev, identity, kv - 1)
        self.tick(1)
        r = apply_registration_event(self.store, ev, control, regproof, cont, self.clock)
        return r, sk, ev

    def act(self, act_type, target, signer_sk, signer_identity, signer_kv, kv=None, act_id=None, position=None):
        pos = position if position is not None else self.store.head_position()
        act_bytes = encode_act(DOMAIN, act_type, act_id or f"act-{act_type}-{target}-{self.clock}", target, kv, pos)
        purpose = "self-revocation" if (act_type == "key-revocation" and signer_identity == target and signer_kv == kv) else "revocation-act"
        proof = self.sign(signer_sk, purpose, act_bytes, signer_identity, signer_kv)
        self.tick(1)
        return apply_act(self.store, act_bytes, proof, self.clock), act_bytes

    def setup_revoker(self):
        r, _sk, _ = self.register("revoker-1", "revoker", "principal-class", sk=self.revoker_sk)
        assert r.committed, f"revoker setup: {r.reason}"

    def setup_agent(self, identity="agent-7"):
        r, sk, _ = self.register(identity, "agent-presentation", "agent-class")
        assert r.committed, f"agent setup: {r.reason}"
        return sk


@pytest.fixture
def h():
    return Harness()


class TestCeremonies:
    def test_agent_registration_commits(self, h):
        h.setup_agent()
        res = resolve_keyset(h.store, DOMAIN, "agent-7", 1)
        assert res.found and res.registration.role == "agent-presentation"

    def test_proof_of_control_only_is_self_enrollment(self, h):
        sk = SigningKey.generate()
        reg = h.registration("agent-x", "agent-presentation", "agent-class", sk)
        ev = h.event("first-registration", "ev-x", reg)
        control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-x", 1)
        bad_registrar_proof = h.sign(sk, PURPOSE_AUTHORIZATION, ev, "agent-x", 1)  # self-signed authz
        h.tick(1)
        r = apply_registration_event(h.store, ev, control, bad_registrar_proof, None, h.clock)
        assert not r.committed and r.reason in ("self_authorization", "registrar_unauthorized")

    def test_key_reuse_across_roles_refuses(self, h):
        sk = h.setup_agent()
        # attempt to register the SAME key as an approval key
        r, _, _ = h.register("approver-evil", "independent-approval", "principal-class", sk=sk)
        assert not r.committed and r.reason == "key_already_registered"

    def test_key_reuse_across_identities_refuses(self, h):
        sk = h.setup_agent()
        r, _, _ = h.register("agent-8", "agent-presentation", "agent-class", sk=sk)
        assert not r.committed and r.reason == "key_already_registered"

    def test_agent_class_cannot_acquire_approval_role(self, h):
        r, _, _ = h.register("agent-9", "independent-approval", "agent-class")
        assert not r.committed and r.reason == "class_role_violation"

    def test_wrong_registrar_role_refuses(self, h):
        h.setup_agent()  # agent-7 exists, not a registrar
        agent_sk = h.keys["agent-7"]
        r, _, _ = h.register("agent-10", "agent-presentation", "agent-class",
                             registrar_key=agent_sk)
        assert not r.committed and r.reason == "registrar_unauthorized"

    def test_control_proof_missing_or_wrong_refuses(self, h):
        sk = SigningKey.generate()
        reg = h.registration("agent-c", "agent-presentation", "agent-class", sk)
        ev = h.event("first-registration", "ev-c", reg)
        wrong_control = h.sign(SigningKey.generate(), PURPOSE_CONTROL, ev, "agent-c", 1)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        h.tick(1)
        r = apply_registration_event(h.store, ev, wrong_control, regproof, None, h.clock)
        assert not r.committed and r.reason == "control_proof_invalid"

    def test_rotation_with_continuity_and_atomic_retirement(self, h):
        sk1 = h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation",
                             continuity_key=sk1, retires=True)
        assert r.committed, r.reason
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "retired"
        assert effectiveness_at(h.store, "agent-7", 2, h.store.head_position(), h.clock) == "active"

    def test_rotation_missing_continuity_rejects_no_downgrade(self, h):
        h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=None)
        assert not r.committed and r.reason == "continuity_proof_required"
        # the identity must remain at version 1: no silent replacement occurred
        assert effectiveness_at(h.store, "agent-7", 2, h.store.head_position(), h.clock) == "unregistered"

    def test_rotation_missing_new_key_control_proof_rejects(self, h):
        sk1 = h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation",
                             continuity_key=sk1, control_key=SigningKey.generate())
        assert not r.committed and r.reason == "control_proof_invalid"

    def test_role_mutation_through_rotation_refuses(self, h):
        sk1 = h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "independent-approval", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=sk1)
        assert not r.committed and r.reason in ("class_role_violation", "role_mutation")

    def test_idempotent_redelivery(self, h):
        h.setup_agent()
        skr = SigningKey.generate()
        reg2 = h.registration("agent-r", "agent-presentation", "agent-class", skr)
        ev2 = h.event("first-registration", "ev-redeliver", reg2)
        control = h.sign(skr, PURPOSE_CONTROL, ev2, "agent-r", 1)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev2, "registrar-1", 1)
        h.tick(1)
        r1 = apply_registration_event(h.store, ev2, control, regproof, None, h.clock)
        assert r1.committed and r1.reason == "committed"
        h.tick(1)
        r2 = apply_registration_event(h.store, ev2, control, regproof, None, h.clock)
        assert r2.committed and r2.reason == "idempotent_redelivery"

    def test_conflicting_event_id_refuses(self, h):
        sk = SigningKey.generate()
        reg = h.registration("agent-z", "agent-presentation", "agent-class", sk)
        ev = h.event("first-registration", "ev-dup", reg)
        control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-z", 1)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        h.tick(1)
        assert apply_registration_event(h.store, ev, control, regproof, None, h.clock).committed
        # same event id, different content: conflict, never silent overwrite
        sk2 = SigningKey.generate()
        reg2 = h.registration("agent-z2", "agent-presentation", "agent-class", sk2)
        ev2 = h.event("first-registration", "ev-dup", reg2)
        control2 = h.sign(sk2, PURPOSE_CONTROL, ev2, "agent-z2", 1)
        regproof2 = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev2, "registrar-1", 1)
        h.tick(1)
        r = apply_registration_event(h.store, ev2, control2, regproof2, None, h.clock)
        assert not r.committed and r.reason == "event_conflict"

    def test_registrar_cannot_rotate_itself(self, h):
        # the no-self-grant rule applied to rotation: a registrar's own
        # rotation requires a DIFFERENT registrar's authorization
        new_sk = SigningKey.generate()
        r, _, _ = h.register("registrar-1", "registrar", "principal-class", sk=new_sk, kv=2,
                             pred="registrar-1:1", rel="rotation", etype="rotation",
                             continuity_key=h.registrar_sk)
        assert not r.committed and r.reason == "self_authorization"


class TestVerificationPipeline:
    def test_attacker_key_claiming_victim_never_verifies(self, h):
        victim_sk = h.setup_agent()
        attacker_sk = SigningKey.generate()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", victim_sk)
        ev = h.event("first-registration", "ev-x", reg)
        # attacker signs with THEIR key but claims victim identity and version
        evil = sign_payload(attacker_sk, PROFILE_ED25519, "presentation", "agent-7", 1, ev)
        vb = verify_registered_signature(
            h.store, evil, ev, expected_trust_domain=DOMAIN, expected_profile=PROFILE_ED25519,
            expected_purpose="presentation", required_role="agent-presentation",
        )
        assert not vb.valid and vb.reason == "bad_signature"

    def test_cross_domain_replay_refuses(self, h):
        victim_sk = h.setup_agent()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", victim_sk)
        ev = h.event("first-registration", "ev-x", reg)
        proof = sign_payload(victim_sk, PROFILE_ED25519, "presentation", "agent-7", 1, ev)
        vb = verify_registered_signature(
            h.store, proof, ev, expected_trust_domain="other-domain", expected_profile=PROFILE_ED25519,
            expected_purpose="presentation", required_role="agent-presentation",
        )
        assert not vb.valid and vb.reason == "domain_mismatch"

    def test_cross_role_verification_refuses_valid_signature(self, h):
        sk = h.setup_agent()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", sk)
        ev = h.event("first-registration", "ev-x", reg)
        proof = sign_payload(sk, PROFILE_ED25519, "approval", "agent-7", 1, ev)
        # mathematically valid signature, but role is agent-presentation not independent-approval
        vb = verify_registered_signature(
            h.store, proof, ev, expected_trust_domain=DOMAIN, expected_profile=PROFILE_ED25519,
            expected_purpose="approval", required_role="independent-approval",
        )
        assert not vb.valid and vb.reason == "role_mismatch"

    def test_unregistered_signer_refuses(self, h):
        sk = SigningKey.generate()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", sk)
        ev = h.event("first-registration", "ev-x", reg)
        proof = sign_payload(sk, PROFILE_ED25519, "presentation", "ghost", 1, ev)
        vb = verify_registered_signature(
            h.store, proof, ev, expected_trust_domain=DOMAIN, expected_profile=PROFILE_ED25519,
            expected_purpose="presentation", required_role="agent-presentation",
        )
        assert not vb.valid and vb.reason == "unregistered"


class TestEffectivenessActs:
    def test_suspension_and_reinstatement_cycle(self, h):
        h.setup_revoker()
        h.setup_agent()
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed, r.reason
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "suspended"
        r2, _ = h.act("reinstatement", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r2.committed, r2.reason
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "active"

    def test_revocation_terminal(self, h):
        h.setup_revoker()
        h.setup_agent()
        r, _ = h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "revoked"
        # no reinstatement of a revoked identity, ever
        r2, _ = h.act("reinstatement", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert not r2.committed and r2.reason == "terminal_state_revoked"
        # and no re-registration of the same identity
        r3, _, _ = h.register("agent-7", "agent-presentation", "agent-class")
        assert not r3.committed

    def test_succession_registration_requires_revoked_predecessor(self, h):
        h.setup_revoker()
        h.setup_agent()
        # succession while live refuses
        r0, _, _ = h.register("agent-7-new", "agent-presentation", "agent-class",
                              pred="agent-7", rel="succession", etype="succession-registration")
        assert not r0.committed and r0.reason == "succession_requires_revoked_predecessor"
        # revoke, then succession is legal
        h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        r, _, _ = h.register("agent-7-new", "agent-presentation", "agent-class",
                             pred="agent-7", rel="succession", etype="succession-registration")
        assert r.committed, r.reason
        # succession transfers nothing: the new identity is a distinct binding
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "revoked"
        assert effectiveness_at(h.store, "agent-7-new", 1, h.store.head_position(), h.clock) == "active"

    def test_unauthorized_revocation_act_refuses(self, h):
        h.setup_revoker()
        agent_sk = h.setup_agent()
        # agent attempts to revoke the revoker: not a revoker itself
        r, _ = h.act("identity-revocation", "revoker-1", agent_sk, "agent-7", 1)
        assert not r.committed and r.reason == "actor_not_revoker"

    def test_suspended_revoker_cannot_act(self, h):
        h.setup_revoker()
        h.setup_agent()
        # suspend the revoker, then revoker acts must refuse
        h.act("identity-suspension", "revoker-1", h.revoker_sk, "revoker-1", 1)
        # note: the suspension act itself was valid because it was authorized while active
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert not r.committed and r.reason == "actor_not_effective"

    def test_self_revocation_exact_binding(self, h):
        agent_sk = h.setup_agent()
        r, _ = h.act("key-revocation", "agent-7", agent_sk, "agent-7", 1, kv=1)
        assert r.committed, r.reason
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "revoked"

    def test_self_revocation_wrong_key_refuses(self, h):
        h.setup_agent()
        attacker = SigningKey.generate()
        # attacker tries self-revocation shape but attacker key is not the victim key
        r, _ = h.act("key-revocation", "agent-7", attacker, "agent-7", 1, kv=1)
        assert not r.committed and r.reason == "act_signature_invalid"

    def test_noop_transitions_refuse(self, h):
        h.setup_revoker()
        h.setup_agent()
        # suspension of a non-suspended... first suspend, then suspend again
        h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert not r.committed and r.reason == "invalid_transition"
        # reinstatement of non-suspended refuses
        r2, _ = h.act("reinstatement", "revoker-1", h.revoker_sk, "revoker-1", 1)
        assert not r2.committed and r2.reason == "invalid_transition"


class TestTemporalSemantics:
    def test_not_yet_valid_refuses_before_window(self, h):
        future_sk = SigningKey.generate()
        r, _, _ = h.register("agent-future", "agent-presentation", "agent-class", sk=future_sk,
                             vf=NOW + 5000, vu=NOW + WINDOW)
        assert r.committed
        state = observe_effectiveness(h.store, DOMAIN, "agent-future", 1, h.clock).state
        assert state == "not_yet_valid"

    def test_exact_window_boundaries(self, h):
        vf = NOW + 5000
        vu = NOW + 9000
        sk = SigningKey.generate()
        h.register("agent-w", "agent-presentation", "agent-class", sk=sk, vf=vf, vu=vu)
        head = h.store.head_position()
        assert effectiveness_at(h.store, "agent-w", 1, head, vf - 1) == "not_yet_valid"
        assert effectiveness_at(h.store, "agent-w", 1, head, vf) == "active"
        assert effectiveness_at(h.store, "agent-w", 1, head, vu - 1) == "active"
        assert effectiveness_at(h.store, "agent-w", 1, head, vu) == "expired"
        assert effectiveness_at(h.store, "agent-w", 1, head, vu + 1) == "expired"

    def test_future_dated_registration_cannot_act_early(self, h):
        # a future-dated registrar cannot authorize registrations before its window
        future_registrar = SigningKey.generate()
        r, _, _ = h.register("registrar-future", "registrar", "principal-class", sk=future_registrar,
                             vf=NOW + 10**7, vu=NOW + 10**8)
        assert r.committed
        r2, _, _ = h.register("agent-victim", "agent-presentation", "agent-class",
                              registrar_key=future_registrar)
        assert not r2.committed and r2.reason == "registrar_unauthorized"

    def test_expired_registrar_cannot_authorize(self, h):
        # registrar-2 with a short window, authorized by registrar-1
        short_sk = SigningKey.generate()
        r, _, _ = h.register("registrar-2", "registrar", "principal-class", sk=short_sk,
                             vf=NOW, vu=h.clock + 3000)
        assert r.committed, r.reason
        # within the window registrar-2 can authorize
        r_ok, _, _ = h.register("agent-intime", "agent-presentation", "agent-class",
                                registrar_key=short_sk, registrar_identity="registrar-2")
        assert r_ok.committed, r_ok.reason
        h.tick(5000)  # past the short window
        r2, _, _ = h.register("agent-late", "agent-presentation", "agent-class",
                              registrar_key=short_sk, registrar_identity="registrar-2")
        assert not r2.committed and r2.reason == "registrar_unauthorized"

    def test_suspended_registrar_cannot_authorize(self, h):
        h.setup_revoker()
        h.act("identity-suspension", "registrar-1", h.revoker_sk, "revoker-1", 1)
        r, _, _ = h.register("agent-victim2", "agent-presentation", "agent-class")
        assert not r.committed and r.reason == "registrar_unauthorized"
        # and reinstatement restores capability: effectiveness is live state
        h.act("reinstatement", "registrar-1", h.revoker_sk, "revoker-1", 1)
        r2, _, _ = h.register("agent-victim3", "agent-presentation", "agent-class")
        assert r2.committed, r2.reason

    def test_clock_rollback_fails_closed(self, h):
        h.setup_agent()
        with pytest.raises(StoreError, match="rollback"):
            h.store.check_clock(100)  # far before any observation

    def test_revoked_key_cannot_establish_continuity(self, h):
        h.setup_revoker()
        sk1 = h.setup_agent()
        # self-revoke the key, then attempt rotation using it for continuity
        r, _ = h.act("key-revocation", "agent-7", sk1, "agent-7", 1, kv=1)
        assert r.committed
        sk2 = SigningKey.generate()
        r2, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                              pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=sk1)
        assert not r2.committed and r2.reason == "continuity_from_revoked_key"
        # replacement remains available through its own ceremony
        r3, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                              pred="agent-7:1", rel="replacement", etype="replacement")
        assert r3.committed, r3.reason


class TestHistoricalQueries:
    def test_event_state_vs_effectiveness_distinguished(self, h):
        vf = NOW
        vu = NOW + 4000
        sk = SigningKey.generate()
        h.register("agent-h", "agent-presentation", "agent-class", sk=sk, vf=vf, vu=vu)
        head = h.store.head_position()
        # at a position BEFORE expiry but a time AFTER expiry:
        state = event_state_at(h.store, "agent-h", 1, head)
        assert state["registered"] and not state["binding_revoked"]
        # pure event state shows no adverse acts; temporal evaluation shows expired
        assert effectiveness_at(h.store, "agent-h", 1, head, vu + 1) == "expired"
        assert effectiveness_at(h.store, "agent-h", 1, head, vf + 1) == "active"

    def test_historical_revocation_does_not_rewrite_past(self, h):
        h.setup_revoker()
        h.setup_agent()
        pos_before = h.store.head_position()
        time_before = h.clock
        h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        # current state revoked; historical state at earlier position+time still active
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "revoked"
        assert effectiveness_at(h.store, "agent-7", 1, pos_before, time_before) == "active"


class TestFreshness:
    def test_observation_binds_state_position_time(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert obs.state == "active" and obs.observed_at_ms == h.clock
        assert obs.head_position == h.store.head_position()

    def test_stale_observation_detected(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert assess_freshness(obs, h.clock + 500, 1000)
        assert not assess_freshness(obs, h.clock + 1500, 1000)

    def test_old_events_fresh_observation(self, h):
        # weeks since last event but read now: fresh, per the corrected contract
        h.setup_agent()
        h.tick(10**8)
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert assess_freshness(obs, h.clock, 1000)


class TestGenesisConfigCommitment:
    def test_genesis_event_must_commit_to_deployment_config(self):
        """A genesis event whose config commitment does not match the
        deployment's actual configuration refuses before any state change."""
        env = Harness.__new__(Harness)
        env.store = AuthoritativeStore()
        env.clock = NOW
        env.genesis_sk = SigningKey.generate()
        env.registrar_sk = SigningKey.generate()
        env.keys = {}
        reg = env.registration("registrar-1", "registrar", "principal-class", env.registrar_sk)
        ev = encode_event(
            DOMAIN, "first-registration", "ev-genesis", reg, False, 0,
            genesis_config_hash=sha256(b"some-other-config").digest(),
        )
        control = env.sign(env.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(env.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        with pytest.raises(RegistryError):
            initialize_genesis(env.store, env.genesis_config(), ev, control, genproof, env.clock)
        assert env.store.head_position() == 0

    def test_hybrid_bootstrap_requirement_refuses_explicitly(self):
        """A deployment requiring hybrid bootstrap gets an explicit refusal,
        never a silent classical fallback."""
        env = Harness.__new__(Harness)
        env.store = AuthoritativeStore()
        env.clock = NOW
        env.genesis_sk = SigningKey.generate()
        env.registrar_sk = SigningKey.generate()
        env.keys = {}
        reg = env.registration("registrar-1", "registrar", "principal-class", env.registrar_sk)
        ev = env.event("first-registration", "ev-genesis", reg, False, position=0,
                       config_hash=sha256(b"config").digest())
        control = env.sign(env.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(env.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        hybrid_config = TrustedGenesisConfiguration(
            config_bytes=b"config",
            genesis_verify_key=bytes(env.genesis_sk.verify_key),
            bootstrap_profile="ed25519+mldsa87-hybrid-v1",
            trust_domain=DOMAIN,
        )
        with pytest.raises(RegistryError):
            initialize_genesis(env.store, hybrid_config, ev, control, genproof, env.clock)
        assert env.store.head_position() == 0

    def test_genesis_position_must_be_zero(self):
        env = Harness.__new__(Harness)
        env.store = AuthoritativeStore()
        env.clock = NOW
        env.genesis_sk = SigningKey.generate()
        env.registrar_sk = SigningKey.generate()
        env.keys = {}
        reg = env.registration("registrar-1", "registrar", "principal-class", env.registrar_sk)
        ev = encode_event(
            DOMAIN, "first-registration", "ev-genesis", reg, False, 5,
            genesis_config_hash=sha256(b"config").digest(),
        )
        control = env.sign(env.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(env.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        with pytest.raises(RegistryError):
            initialize_genesis(env.store, env.genesis_config(), ev, control, genproof, env.clock)
        assert env.store.head_position() == 0

    def test_non_genesis_event_carrying_config_commitment_refuses(self):
        env = Harness()
        sk = SigningKey.generate()
        reg = env.registration("agent-x", "agent-presentation", "agent-class", sk)
        ev = encode_event(
            DOMAIN, "first-registration", "ev-bad-commit", reg, False,
            env.store.head_position(), genesis_config_hash=b"\x00" * 32,
        )
        control = env.sign(sk, PURPOSE_CONTROL, ev, "agent-x", 1)
        regproof = env.sign(env.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        env.tick(1)
        with pytest.raises(RegistryError):
            apply_registration_event(env.store, ev, control, regproof, None, env.clock)


class TestCorrectionAEffectiveContinuity:
    """Rotation continuity requires a currently effective predecessor:
    suspended, expired, retired or revoked predecessors all refuse, because
    a mathematically valid signature does not establish current authority
    to participate in an authority-bearing ceremony."""

    def test_suspended_predecessor_cannot_establish_continuity(self, h):
        h.setup_agent()
        h.setup_revoker()
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=h.keys["agent-7"])
        assert not r.committed and r.reason == "continuity_predecessor_not_effective"

    def test_expired_predecessor_cannot_establish_continuity(self, h):
        sk1 = SigningKey.generate()
        r, _, _ = h.register("agent-exp", "agent-presentation", "agent-class", sk=sk1,
                             vf=NOW, vu=NOW + 5000)
        assert r.committed
        h.clock = NOW + 6000  # past expiry of version 1
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-exp", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-exp:1", rel="rotation", etype="rotation", continuity_key=sk1,
                             vf=NOW + 6000, vu=NOW + 6000 + WINDOW)
        assert not r.committed and r.reason == "continuity_predecessor_not_effective"

    def test_replacement_during_suspension_leaves_suspension_intact(self, h):
        """Replacement is the recovery ceremony when continuity is impossible.
        It requires no continuity proof, but identity-level suspension is
        unconditional: the replacement keyset inherits it exactly."""
        h.setup_agent()
        h.setup_revoker()
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="replacement", etype="replacement", continuity_key=None)
        assert r.committed, f"replacement must remain available during suspension: {r.reason}"
        assert effectiveness_at(h.store, "agent-7", 2, h.store.head_position(), h.clock) == "suspended"
        # and the predecessor is retired atomically by the replacement
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "suspended"
        h.tick(1)
        r, _ = h.act("reinstatement", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        # after reinstatement only the replacement is active: v1 is retired
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "retired"
        assert effectiveness_at(h.store, "agent-7", 2, h.store.head_position(), h.clock) == "active"


class TestCorrectionBAtomicRetirement:
    """Stage 1 key-overlap policy: one keyset supersedes the previous.
    Continuity ceremonies must retire atomically; overlapping authority is
    not an unrestricted option."""

    def test_rotation_without_retirement_is_unrepresentable(self, h):
        sk2 = SigningKey.generate()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", sk2, kv=2,
                             pred="agent-7:1", rel="rotation")
        with pytest.raises(RegistryError):
            encode_event(DOMAIN, "rotation", "ev-x", reg, False, h.store.head_position())

    def test_raw_rotation_without_retirement_refused_at_application(self, h):
        """Defense in depth: even if another implementation encodes it, the
        application boundary refuses continuity ceremonies without atomic
        retirement."""
        from mandata.experimental.artifacts import encode_artifact
        from mandata.experimental.registryschemas import EVENT_SCHEMA

        h.setup_agent()
        sk2 = SigningKey.generate()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", sk2, kv=2,
                             pred="agent-7:1", rel="rotation")
        ev = encode_artifact(EVENT_SCHEMA, {
            "trust_domain": DOMAIN, "event_type": "rotation", "event_id": "ev-raw-overlap",
            "registration": reg, "retires_predecessor": False, "genesis_config_hash": None,
            "expected_position": h.store.head_position(),
        })
        control = h.sign(sk2, PURPOSE_CONTROL, ev, "agent-7", 2)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        cont = h.sign(h.keys["agent-7"], PURPOSE_CONTINUITY, ev, "agent-7", 1)
        h.tick(1)
        with pytest.raises(RegistryError):
            apply_registration_event(h.store, ev, control, regproof, cont, h.clock)

    def test_first_registration_must_not_carry_retirement(self, h):
        sk = SigningKey.generate()
        reg = h.registration("agent-fr", "agent-presentation", "agent-class", sk)
        with pytest.raises(RegistryError):
            encode_event(DOMAIN, "first-registration", "ev-x2", reg, True, h.store.head_position())

    def test_rotation_with_atomic_retirement_commits(self, h):
        h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=h.keys["agent-7"])
        assert r.committed
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "retired"
        assert effectiveness_at(h.store, "agent-7", 2, h.store.head_position(), h.clock) == "active"


class TestCorrectionCTrustedFreshnessPolicy:
    """Freshness enforcement owns its limits inside an immutable trusted
    policy object. No caller input can supply, widen or substitute them."""

    POLICY_LIMITS: ClassVar[dict] = {"presentation": 1000, "approval": 500, "dispatch": 250, "attestation": 5000}

    def policy(self):
        return TrustedFreshnessPolicy(DOMAIN, dict(self.POLICY_LIMITS))

    def test_enforcement_uses_trusted_policy_only(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        t = h.clock + 800
        assert self.policy().assess(obs, t, "presentation", "agent-7", 1)
        assert not self.policy().assess(obs, t, "dispatch", "agent-7", 1)

    def test_stale_state_cannot_be_laundered_through_any_caller_input(self, h):
        """The regression pin: there is no parameter through which a limit or
        mapping can be supplied to the enforcement method at all. 4000ms age
        refuses under approval whatever the caller prefers."""
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert not self.policy().assess(obs, h.clock + 4000, "approval", "agent-7", 1)
        assert not self.policy().assess(obs, h.clock + 6000, "attestation", "agent-7", 1)

    def test_unknown_or_uncovered_requirement_class_fails_closed(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        pol = self.policy()
        assert not pol.assess(obs, h.clock, "executive-override", "agent-7", 1)
        assert pol.assess(obs, h.clock, "presentation", "agent-7", 1)  # positive control: valid input accepted
        sparse = TrustedFreshnessPolicy(DOMAIN, {"dispatch": 100})
        assert not sparse.assess(obs, h.clock, "presentation", "agent-7", 1)

    def test_policy_construction_rejects_unknown_classes(self):
        with pytest.raises(RevocationError):
            TrustedFreshnessPolicy(DOMAIN, {"executive-override": 10})

    def test_policy_is_immutable_after_construction(self):
        limits = {"presentation": 1000}
        pol = TrustedFreshnessPolicy(DOMAIN, limits)
        limits["presentation"] = 10**9  # mutating the constructor input must not alter enforcement
        h = Harness()
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert pol.assess(obs, h.clock + 1500, "presentation", "agent-7", 1) is False
        with pytest.raises(TypeError):
            pol._limits["presentation"] = 10**9

    def test_observation_entity_binding_enforced(self, h):
        """An observation of one entity is not evidence about another."""
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        pol = self.policy()
        assert pol.assess(obs, h.clock, "presentation", "agent-7", 1)
        assert not pol.assess(obs, h.clock, "presentation", "agent-7", 2)  # wrong key version
        assert not pol.assess(obs, h.clock, "presentation", "agent-other", 1)  # wrong identity

    def test_observation_domain_binding_enforced(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        foreign = TrustedFreshnessPolicy("other-domain", {"presentation": 1000})
        assert not foreign.assess(obs, h.clock, "presentation", "agent-7", 1)

    def test_week_old_events_still_fresh_when_read_now(self, h):
        """Freshness measures authoritative observation, not event recency."""
        h.setup_agent()
        h.clock += 7 * 24 * 3600 * 1000  # a week passes with no events
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert self.policy().assess(obs, h.clock, "presentation", "agent-7", 1)


class TestIdempotentActRedelivery:
    """No-op transitions refuse, but byte-identical redelivery of an
    already-accepted act remains idempotent: the store's idempotency check
    precedes transition evaluation, exactly as the contract requires."""

    def test_redelivered_suspension_is_idempotent_not_invalid(self, h):
        h.setup_agent()
        h.setup_revoker()
        r1, act_bytes = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r1.committed
        # a NEW suspension act (different act id) refuses as invalid transition
        r2, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert not r2.committed and r2.reason == "invalid_transition"
        # byte-identical redelivery of the ORIGINAL act is idempotent
        proof = h.sign(h.revoker_sk, "revocation-act", act_bytes, "revoker-1", 1)
        h.tick(1)
        r3 = apply_act(h.store, act_bytes, proof, h.clock)
        assert r3.committed and r3.reason == "idempotent_redelivery"


class TestSuccessionIntegrity:
    """Finding 1: succession establishes a NEW identity; it can never write
    to an existing identity's history, and a revoked identity admits no
    further continuity ceremonies of any kind."""

    def test_succession_targeting_existing_identity_refuses(self, h):
        h.setup_agent()
        predator = SigningKey.generate()
        # a correctly signed succession ceremony that targets the EXISTING identity
        head_before = h.store.head_position()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=predator, kv=1,
                             pred="revoked-old-identity", rel="succession", etype="succession-registration",
                             eid="ev-predator-succession")
        assert not r.committed and r.reason == "identity_already_registered"
        assert h.store.head_position() == head_before
        # the original registration is untouched: same key, same state
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "active"
        resolution = resolve_keyset(h.store, DOMAIN, "agent-7", 1)
        assert resolution.found
        assert bytes(resolution.registration.ed25519_public_key) != bytes(predator.verify_key)

    def test_succession_of_revoked_identity_creates_new_identity(self, h):
        """The positive control: succession of a genuinely revoked identity
        under a NEW identity commits and transfers nothing."""
        h.setup_agent()
        h.setup_revoker()
        r, _ = h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        successor = SigningKey.generate()
        r, _, _ = h.register("agent-8", "agent-presentation", "agent-class", sk=successor, kv=1,
                             pred="agent-7", rel="succession", etype="succession-registration")
        assert r.committed, f"legitimate succession must remain possible: {r.reason}"

    def test_rotation_of_revoked_identity_refuses(self, h):
        h.setup_agent()
        h.setup_revoker()
        h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        head_before = h.store.head_position()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=SigningKey.generate(), kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=h.keys["agent-7"])
        assert not r.committed and r.reason == "terminal_state_revoked"
        assert h.store.head_position() == head_before

    def test_replacement_of_revoked_identity_refuses(self, h):
        h.setup_agent()
        h.setup_revoker()
        h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=SigningKey.generate(), kv=2,
                             pred="agent-7:1", rel="replacement", etype="replacement", continuity_key=None)
        assert not r.committed and r.reason == "terminal_state_revoked"


class TestApplicationBoundaryValidation:
    """Finding 2: the receiving implementation is the security boundary.
    Malformed canonical artifacts, constructed directly with the low-level
    encoder to bypass convenience validation, must refuse without touching
    authoritative state."""

    def raw_event(self, h, overrides):
        from mandata.experimental.artifacts import encode_artifact
        from mandata.experimental.registryschemas import EVENT_SCHEMA

        sk = SigningKey.generate()
        reg = h.registration("agent-raw", "agent-presentation", "agent-class", sk)
        base = {
            "trust_domain": DOMAIN, "event_type": "first-registration", "event_id": "ev-raw",
            "registration": reg, "retires_predecessor": False, "genesis_config_hash": None,
            "expected_position": h.store.head_position(),
        }
        base.update(overrides)
        return encode_artifact(EVENT_SCHEMA, base), reg, sk

    def test_unknown_event_type_refused_at_application(self, h):
        ev, _, sk = self.raw_event(h, {"event_type": "coup"})
        control = h.sign(sk, PURPOSE_CONTROL, ev, "agent-raw", 1)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        head_before = h.store.head_position()
        h.tick(1)
        with pytest.raises(RegistryError):
            apply_registration_event(h.store, ev, control, regproof, None, h.clock)
        assert h.store.head_position() == head_before

    def test_inconsistent_predecessor_relationship_refused(self, h):
        # registration claims rotation continuity but the event says first-registration
        sk = SigningKey.generate()
        reg = h.registration("agent-raw", "agent-presentation", "agent-class", sk, kv=1,
                             pred="agent-raw:0", rel="rotation")
        from mandata.experimental.artifacts import encode_artifact
        from mandata.experimental.registryschemas import EVENT_SCHEMA
        ev = encode_artifact(EVENT_SCHEMA, {
            "trust_domain": DOMAIN, "event_type": "first-registration", "event_id": "ev-raw2",
            "registration": reg, "retires_predecessor": False, "genesis_config_hash": None,
            "expected_position": h.store.head_position(),
        })
        head_before = h.store.head_position()
        h.tick(1)
        with pytest.raises(RegistryError):
            apply_registration_event(h.store, ev, b"\x00" * 100, b"\x00" * 100, None, h.clock)
        assert h.store.head_position() == head_before

    def test_unknown_act_type_refused_at_application(self, h):
        from mandata.experimental.artifacts import encode_artifact
        from mandata.experimental.registryschemas import ACT_SCHEMA

        h.setup_agent()
        act_bytes = encode_artifact(ACT_SCHEMA, {
            "trust_domain": DOMAIN, "act": "excommunicate", "act_id": "act-bogus",
            "identity": "agent-7", "key_version": None, "expected_position": h.store.head_position(),
        })
        proof = h.sign(h.revoker_sk, "revocation-act", act_bytes, "revoker-1", 1)
        head_before = h.store.head_position()
        h.tick(1)
        with pytest.raises(RevocationError):
            apply_act(h.store, act_bytes, proof, h.clock)
        assert h.store.head_position() == head_before

    def test_act_with_wrong_target_shape_refused(self, h):
        from mandata.experimental.artifacts import encode_artifact
        from mandata.experimental.registryschemas import ACT_SCHEMA

        h.setup_agent()
        # identity-suspension carrying a key version: shape violation
        act_bytes = encode_artifact(ACT_SCHEMA, {
            "trust_domain": DOMAIN, "act": "identity-suspension", "act_id": "act-shape",
            "identity": "agent-7", "key_version": 1, "expected_position": h.store.head_position(),
        })
        head_before = h.store.head_position()
        h.tick(1)
        with pytest.raises(RevocationError):
            apply_act(h.store, act_bytes, b"\x00" * 100, h.clock)
        assert h.store.head_position() == head_before

    def test_negative_or_missing_signed_position_refused(self, h):
        ev, _, _ = self.raw_event(h, {"expected_position": -1})
        head_before = h.store.head_position()
        with pytest.raises(RegistryError):
            apply_registration_event(h.store, ev, b"\x00" * 100, b"\x00" * 100, None, h.clock)
        assert h.store.head_position() == head_before


class TestSignedPredecessorBinding:
    """Finding 3, the central architectural correction: authority-changing
    artifacts are cryptographically bound to their intended predecessor
    state. A stale artifact requires fresh authorization."""

    def test_stale_reinstatement_cannot_clear_later_suspension(self, h):
        """The exact scenario from the review: reinstatement signed against
        position 10 must not apply against position 13."""
        h.setup_agent()
        h.setup_revoker()
        # position N: identity suspended
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        # reinstatement artifact signed against the CURRENT head but never submitted
        stale_pos = h.store.head_position()
        stale_act = encode_act(DOMAIN, "reinstatement", "act-stale-reinstate", "agent-7", None, stale_pos)
        stale_proof = h.sign(h.revoker_sk, "revocation-act", stale_act, "revoker-1", 1)
        # the identity is reinstated through another authorized act
        r, _ = h.act("reinstatement", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        # and suspended again
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        # the original unused artifact arrives now: it must refuse, because the
        # state it was authorized against no longer exists
        head_before = h.store.head_position()
        h.tick(1)
        r = apply_act(h.store, stale_act, stale_proof, h.clock)
        assert not r.committed and r.reason == "position_conflict"
        assert h.store.head_position() == head_before
        # and the identity is still suspended: the stale artifact cleared nothing
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "suspended"

    def test_currently_signed_reinstatement_applies(self, h):
        """Positive control: an act signed against the actual head commits."""
        h.setup_agent()
        h.setup_revoker()
        h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        r, _ = h.act("reinstatement", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        assert observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock).state == "active"

    def test_stale_registration_event_refuses(self, h):
        """The same binding applies to registration ceremonies: a rotation
        authorized against one head cannot apply after anything else commits."""
        h.setup_agent()
        pos = h.store.head_position()
        sk2 = SigningKey.generate()
        reg = h.registration("agent-7", "agent-presentation", "agent-class", sk2, kv=2,
                             pred="agent-7:1", rel="rotation")
        ev = h.event("rotation", "ev-stale-rotation", reg, True, position=pos)
        control = h.sign(sk2, PURPOSE_CONTROL, ev, "agent-7", 2)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        cont = h.sign(h.keys["agent-7"], PURPOSE_CONTINUITY, ev, "agent-7", 1)
        # something unrelated commits first, moving the head
        h.setup_revoker()
        h.tick(1)
        r = apply_registration_event(h.store, ev, control, regproof, cont, h.clock)
        assert not r.committed and r.reason == "position_conflict"

    def test_redelivery_remains_idempotent_despite_stale_position(self, h):
        """The position binding never breaks legitimate redelivery: an act
        already applied re-presented byte-identically is idempotent even
        though its signed position is now in the past."""
        h.setup_agent()
        h.setup_revoker()
        r1, act_bytes = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r1.committed
        proof = h.sign(h.revoker_sk, "revocation-act", act_bytes, "revoker-1", 1)
        h.tick(1)
        r2 = apply_act(h.store, act_bytes, proof, h.clock)
        assert r2.committed and r2.reason == "idempotent_redelivery"


class TestTimeDiscipline:
    """Finding 5: strict validation at every time-consuming boundary."""

    @pytest.mark.parametrize("bad", [True, False, -1, 1.5, float("nan"), float("inf"), float("-inf"), "now", None, 2**63])
    def test_transact_rejects_non_integer_times(self, bad):
        store = AuthoritativeStore()
        with pytest.raises((StoreError, TypeError)):
            store.transact(0, "ev", b"x", "registration-event", bad, lambda h: None)

    @pytest.mark.parametrize("bad", [True, -1, 1.5, float("nan"), float("inf")])
    def test_check_clock_rejects_invalid_times(self, bad):
        store = AuthoritativeStore()
        with pytest.raises(StoreError):
            store.check_clock(bad)

    def test_events_to_rejects_negative_and_future_positions(self, h):
        with pytest.raises(StoreError):
            h.store.events_to(-1)
        with pytest.raises(StoreError):
            h.store.events_to(h.store.head_position() + 1)
        with pytest.raises(StoreError):
            h.store.events_to(1.5)
        with pytest.raises(StoreError):
            h.store.events_to(True)

    def test_max_representable_time_accepted(self):
        store = AuthoritativeStore()
        store.check_clock(2**53 - 1)  # boundary value is valid and identical in both languages

    def test_beyond_exact_integer_range_refused(self):
        store = AuthoritativeStore()
        with pytest.raises(StoreError):
            store.check_clock(2**53)  # beyond JavaScript exact-integer range: cross-language parity fails closed

    def test_effectiveness_validates_eval_time_internally(self, h):
        """The shared effectiveness function validates its evaluation time
        so every consumer inherits strict rules, including historical
        queries that supply a retrospective time."""
        h.setup_agent()
        for bad in (True, -1, 1.5, float("nan"), float("inf"), 2**53):
            with pytest.raises(StoreError):
                effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), bad)
            fold = fold_events(h.store.events_to())
            with pytest.raises(StoreError):
                effectiveness(fold, "agent-7", 1, bad)
        # boundary and normal values still evaluate
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), NOW) == "active"
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), 2**53 - 1) == "expired"

    def test_atomic_observation_captures_consistent_head(self, h):
        """observe_effectiveness binds time and history in one capture: the
        head position in the observation is exactly the head of the history
        the state was folded from."""
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert obs.head_position == h.store.head_position()
        assert obs.observed_at_ms == h.clock
        assert obs.trust_domain == DOMAIN and obs.identity == "agent-7" and obs.key_version == 1

    def test_concurrent_observations_never_interleave_half_captures(self, h):
        import threading

        h.setup_agent()
        h.setup_revoker()
        errors = []

        def observer():
            try:
                for _ in range(50):
                    obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
                    # invariant: the observed head never exceeds the store's actual head
                    assert obs.head_position <= h.store.head_position()
            except Exception as exc:  # noqa: BLE001 - collected for assertion
                errors.append(exc)

        threads = [threading.Thread(target=observer) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors


class TestStoreReentrancyAndImmutability:
    """The store contract: authorization evaluates only the snapshot it
    receives, and snapshots share nothing mutable with authoritative history."""

    def test_entry_points_refuse_during_authorization(self):
        store = AuthoritativeStore()
        observed = {}

        def authorize(history):
            for name, call in [
                ("transact", lambda: store.transact(0, "inner", b"x", "registration-event", NOW, lambda h: None)),
                ("observe_history", lambda: store.observe_history(NOW)),
                ("events_to", lambda: store.events_to()),
                ("check_clock", lambda: store.check_clock(NOW)),
                ("head_position", lambda: store.head_position()),
                ("event_exists", lambda: store.event_exists("outer")),
            ]:
                with pytest.raises(StoreError):
                    call()
                observed[name] = True

        r = store.transact(0, "outer", b"event-bytes", "registration-event", NOW, authorize)
        assert r.committed, "the outer transaction must still commit after refused reentry attempts"
        assert len(observed) == 6
        assert store.head_position() == 1

    def test_recursive_transact_cannot_corrupt_ordering(self):
        store = AuthoritativeStore()

        def authorize(history):
            # without the guard this recursive mutation would append ahead of
            # the outer event and invert their ordering
            with pytest.raises(StoreError):
                store.transact(0, "inner", b"inner-bytes", "registration-event", NOW, lambda h: None)

        r = store.transact(0, "outer", b"outer-bytes", "registration-event", NOW, authorize)
        assert r.committed
        events = store.events_to()
        assert len(events) == 1 and events[0].event_id == "outer"

    def test_python_snapshots_are_deeply_immutable(self, h):
        h.setup_agent()
        events = h.store.events_to()
        first = events[0]
        # frozen dataclass: attribute reassignment refuses
        with pytest.raises(dataclasses.FrozenInstanceError):
            first.position = 999
        with pytest.raises(dataclasses.FrozenInstanceError):
            first.event_bytes = b"tampered"
        # bytes objects are immutable: there is no mutation API to test, and
        # the proofs mapping is an immutable proxy
        with pytest.raises(TypeError):
            first.proofs["control"] = b"tampered"
        # authoritative history is whatever it was; resolution still works
        res = resolve_keyset(h.store, DOMAIN, "agent-7", 1)
        assert res.found


class TestRoleProfilePolicy:
    """The deployment's profile requirements bind to the authoritative store
    at construction and are enforced in the authorization paths of
    authority-exercising roles. They are never a decision-time input.
    Self-revocation is exempt: it exercises no authority over others."""

    def test_construction_validation(self):
        with pytest.raises(RoleProfilePolicyError):
            TrustedRoleProfilePolicy({"not-a-role": PROFILE_ED25519})
        with pytest.raises(RoleProfilePolicyError):
            TrustedRoleProfilePolicy({"registrar": "not-a-profile"})
        policy = TrustedRoleProfilePolicy({"registrar": PROFILE_ED25519})
        assert policy.required_profile("registrar") == PROFILE_ED25519
        assert policy.required_profile("revoker") is None

    def test_store_rejects_non_policy_objects(self):
        with pytest.raises(TypeError):
            AuthoritativeStore({"registrar": PROFILE_ED25519})

    def test_application_paths_accept_no_policy_parameter(self):
        # the substitution interface itself must not exist
        import inspect

        from mandata.experimental.registry import apply_registration_event
        from mandata.experimental.revocation import apply_act

        assert "role_profile_policy" not in inspect.signature(apply_registration_event).parameters
        assert "role_profile_policy" not in inspect.signature(apply_act).parameters
        assert "policy" not in inspect.signature(apply_registration_event).parameters
        assert "policy" not in inspect.signature(apply_act).parameters

    def test_hybrid_required_refuses_classical_registrar(self):
        policy = TrustedRoleProfilePolicy({"registrar": "ed25519+mldsa87-hybrid-v1"})
        h = Harness(policy=policy)
        r, _sk, _ = h.register("agent-7", "agent-presentation", "agent-class")
        assert not r.committed and r.reason == "registrar_profile_policy_violation"
        # positive control: an unrestricted deployment commits the same ceremony
        h2 = Harness()
        r2, _sk2, _ = h2.register("agent-7", "agent-presentation", "agent-class")
        assert r2.committed

    def test_classical_required_policy_accepts_classical_registrar(self):
        h = Harness(policy=TrustedRoleProfilePolicy({"registrar": PROFILE_ED25519}))
        r, _sk, _ = h.register("agent-7", "agent-presentation", "agent-class")
        assert r.committed

    def test_policy_source_mutation_has_no_effect(self):
        requirements = {"registrar": "ed25519+mldsa87-hybrid-v1"}
        policy = TrustedRoleProfilePolicy(requirements)
        requirements["registrar"] = PROFILE_ED25519  # too late: frozen at construction
        h = Harness(policy=policy)
        r, _sk, _ = h.register("agent-7", "agent-presentation", "agent-class")
        assert not r.committed and r.reason == "registrar_profile_policy_violation"

    def test_hybrid_required_refuses_classical_revoker(self):
        h = Harness(policy=TrustedRoleProfilePolicy({"revoker": "ed25519+mldsa87-hybrid-v1"}))
        h.setup_revoker()
        h.setup_agent()
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert not r.committed and r.reason == "actor_profile_policy_violation"
        # positive control: the unrestricted deployment commits the same act
        h2 = Harness()
        h2.setup_revoker()
        h2.setup_agent()
        r2, _ = h2.act("identity-suspension", "agent-7", h2.revoker_sk, "revoker-1", 1)
        assert r2.committed

    def test_self_revocation_exempt_from_revoker_policy(self):
        h = Harness(policy=TrustedRoleProfilePolicy({"revoker": "ed25519+mldsa87-hybrid-v1"}))
        h.setup_revoker()
        sk = h.setup_agent()
        # the agent's own classical key signing its own revocation exercises
        # no authority over others: the policy does not constrain it
        r, _ = h.act("key-revocation", "agent-7", sk, "agent-7", 1, kv=1)
        assert r.committed, f"self-revocation must remain available: {r.reason}"

    def test_store_binding_is_read_only(self):
        policy = TrustedRoleProfilePolicy({"registrar": PROFILE_ED25519})
        store = AuthoritativeStore(policy)
        assert store.role_profile_policy is policy
        with pytest.raises(AttributeError):
            store.role_profile_policy = None


class TestGenesisDomainBinding:
    """Genesis establishes exactly the deployment's configured trust domain:
    the artifact does not determine it."""

    def bare_env(self):
        env = object.__new__(Harness)
        env.store = AuthoritativeStore()
        env.clock = NOW
        env.genesis_sk = SigningKey.generate()
        env.registrar_sk = SigningKey.generate()
        env.keys = {}
        return env

    def test_genesis_refuses_event_for_wrong_domain(self):
        env = self.bare_env()
        # craft a well-formed genesis event for a DIFFERENT domain
        reg = encode_registration(
            identity="registrar-1", trust_domain="other-domain", external_reference=None,
            identity_class="principal-class", role="registrar", signature_profile=PROFILE_ED25519,
            ed25519_public_key=bytes(env.registrar_sk.verify_key), mldsa87_public_key=None,
            custody_claim="test-custody", key_version=1, valid_from_ms=NOW, valid_until_ms=NOW + WINDOW,
            predecessor="", predecessor_relationship="none",
        )
        ev = encode_event("other-domain", "first-registration", "ev-genesis", reg, False, 0,
                          genesis_config_hash=sha256(b"config").digest())
        control = env.sign(env.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(env.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        # the deployment permits only DOMAIN: the artifact's claim is irrelevant
        config = TrustedGenesisConfiguration(
            config_bytes=b"config", genesis_verify_key=bytes(env.genesis_sk.verify_key),
            bootstrap_profile=PROFILE_ED25519, trust_domain=DOMAIN,
        )
        with pytest.raises(RegistryError):
            initialize_genesis(env.store, config, ev, control, genproof, env.clock)
        assert env.store.head_position() == 0

    def test_genesis_accepts_exact_configured_domain(self):
        env = self.bare_env()
        reg = env.registration("registrar-1", "registrar", "principal-class", env.registrar_sk)
        ev = env.event("first-registration", "ev-genesis", reg, False, position=0,
                       config_hash=sha256(b"config").digest())
        control = env.sign(env.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(env.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        config = TrustedGenesisConfiguration(
            config_bytes=b"config", genesis_verify_key=bytes(env.genesis_sk.verify_key),
            bootstrap_profile=PROFILE_ED25519, trust_domain=DOMAIN,
        )
        r = initialize_genesis(env.store, config, ev, control, genproof, env.clock)
        assert r.committed, f"genesis with the configured domain must commit: {r.reason}"

    def test_genesis_configuration_is_deeply_immutable(self):
        # frozen dataclass over immutable bytes: there is no mutation
        # interface, matching the ownership discipline everywhere else
        config = TrustedGenesisConfiguration(
            config_bytes=b"config", genesis_verify_key=b"\x01" * 32,
            bootstrap_profile=PROFILE_ED25519, trust_domain=DOMAIN,
        )
        with pytest.raises(dataclasses.FrozenInstanceError):
            config.trust_domain = "other-domain"
        with pytest.raises(dataclasses.FrozenInstanceError):
            config.config_bytes = b"replacement"
        assert type(config.config_bytes) is bytes
        assert type(config.genesis_verify_key) is bytes
        # constructor input mutation after construction has no effect:
        # the configuration copied defensively at construction
        source = bytearray(b"config")
        key_source = bytearray(b"\x01" * 32)
        config2 = TrustedGenesisConfiguration(
            config_bytes=bytes(source), genesis_verify_key=bytes(key_source),
            bootstrap_profile=PROFILE_ED25519, trust_domain=DOMAIN,
        )
        source[0] = 0xFF
        key_source[0] = 0xFF
        assert config2.config_bytes == b"config"
        assert config2.genesis_verify_key == b"\x01" * 32

    def test_genesis_config_requires_domain(self):
        with pytest.raises(RegistryError):
            TrustedGenesisConfiguration(
                config_bytes=b"config", genesis_verify_key=b"\x00" * 32,
                bootstrap_profile=PROFILE_ED25519, trust_domain="",
            )


class TestDomainPinningAndEvidence:
    """Finding 6: single-domain stores refuse foreign events, and every
    committed event retains the cryptographic proofs that authorized it."""

    def test_foreign_domain_registration_refused(self, h):
        sk = SigningKey.generate()
        reg = encode_registration(
            identity="foreign-agent", trust_domain="other-domain", external_reference=None,
            identity_class="agent-class", role="agent-presentation", signature_profile=PROFILE_ED25519,
            ed25519_public_key=bytes(sk.verify_key), mldsa87_public_key=None,
            custody_claim="c", key_version=1, valid_from_ms=NOW, valid_until_ms=NOW + WINDOW,
            predecessor="", predecessor_relationship="none",
        )
        ev = encode_event("other-domain", "first-registration", "ev-foreign", reg, False, h.store.head_position())
        control = h.sign(sk, PURPOSE_CONTROL, ev, "foreign-agent", 1)
        regproof = h.sign(h.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        h.tick(1)
        r = apply_registration_event(h.store, ev, control, regproof, None, h.clock)
        assert not r.committed and r.reason == "domain_violation"

    def test_foreign_domain_act_refused(self, h):
        h.setup_agent()
        h.setup_revoker()
        act_bytes = encode_act("other-domain", "identity-suspension", "act-foreign", "agent-7", None,
                               h.store.head_position())
        proof = h.sign(h.revoker_sk, "revocation-act", act_bytes, "revoker-1", 1)
        h.tick(1)
        r = apply_act(h.store, act_bytes, proof, h.clock)
        assert not r.committed and r.reason == "domain_violation"

    def test_registration_proofs_retained_with_event(self, h):
        h.setup_agent()
        events = h.store.events_to()
        agent_event = [e for e in events if b"agent-7" in e.event_bytes and e.kind == "registration-event"][-1]
        assert "control" in agent_event.proofs
        assert "registrar_authorization" in agent_event.proofs
        assert agent_event.proofs["control"]  # non-empty retained bytes
        assert agent_event.applied_at_ms >= NOW

    def test_rotation_retains_continuity_proof(self, h):
        h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=h.keys["agent-7"])
        assert r.committed
        events = h.store.events_to()
        rotation = [e for e in events if e.kind == "registration-event"][-1]
        assert rotation.proofs["continuity"] is not None

    def test_act_proofs_retained_with_event(self, h):
        h.setup_agent()
        h.setup_revoker()
        r, _ = h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        events = h.store.events_to()
        act_event = [e for e in events if e.kind == "effectiveness-act"][-1]
        assert act_event.proofs["act_authorization"]

    def test_genesis_proofs_retained(self, h):
        events = h.store.events_to()
        genesis = events[0]
        assert genesis.proofs["control"] and genesis.proofs["genesis_authorization"]

    def test_retained_proofs_are_immutable_and_copied(self, h):
        h.setup_agent()
        events = h.store.events_to()
        ev = events[-1]
        with pytest.raises(TypeError):
            ev.proofs["control"] = b"forged"


class TestObservationDomainIntegrity:
    """Acceptance point 1: the observation's domain is established from the
    authoritative store, never recorded from the caller's claim."""

    def test_wrong_domain_expectation_refused_before_observation(self, h):
        h.setup_agent()
        with pytest.raises(RevocationError):
            observe_effectiveness(h.store, "other-domain", "agent-7", 1, h.clock)

    def test_empty_store_observation_fails_closed(self):
        store = AuthoritativeStore()
        with pytest.raises(RevocationError):
            observe_effectiveness(store, DOMAIN, "anyone", 1, NOW)

    def test_observation_binds_store_pinned_domain(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        # the pinned domain comes from the store's first committed event
        assert obs.trust_domain == DOMAIN
        events = h.store.events_to()
        from mandata.experimental.trustfold import fold_events
        assert fold_events(events).domain == obs.trust_domain


class TestFreshnessIsNotEffectiveness:
    """Acceptance point 2: authority-bearing enforcement requires an active
    binding AND sufficient freshness. Neither substitutes for the other."""

    LIMITS: ClassVar[dict] = {"presentation": 1000, "approval": 500, "dispatch": 250, "attestation": 5000}

    def policy(self):
        return TrustedFreshnessPolicy(DOMAIN, dict(self.LIMITS))

    def test_fresh_but_suspended_refuses(self, h):
        h.setup_agent()
        h.setup_revoker()
        h.act("identity-suspension", "agent-7", h.revoker_sk, "revoker-1", 1)
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert obs.state == "suspended"
        assert self.policy().assess(obs, h.clock, "presentation", "agent-7", 1) is False

    def test_fresh_but_revoked_refuses(self, h):
        h.setup_agent()
        h.setup_revoker()
        h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert obs.state == "revoked"
        assert self.policy().assess(obs, h.clock, "presentation", "agent-7", 1) is False

    def test_fresh_but_expired_refuses(self, h):
        sk = SigningKey.generate()
        h.register("agent-x", "agent-presentation", "agent-class", sk=sk, vf=NOW, vu=NOW + 500)
        h.clock = NOW + 600  # past expiry, observation is fresh
        obs = observe_effectiveness(h.store, DOMAIN, "agent-x", 1, h.clock)
        assert obs.state == "expired"
        assert self.policy().assess(obs, h.clock, "presentation", "agent-x", 1) is False

    def test_fresh_but_not_yet_valid_refuses(self, h):
        sk = SigningKey.generate()
        h.register("agent-y", "agent-presentation", "agent-class", sk=sk, vf=NOW + 5000, vu=NOW + 10**7)
        obs = observe_effectiveness(h.store, DOMAIN, "agent-y", 1, h.clock)
        assert obs.state == "not_yet_valid"
        assert self.policy().assess(obs, h.clock, "presentation", "agent-y", 1) is False

    def test_active_but_stale_refuses(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert obs.state == "active"
        assert self.policy().assess(obs, h.clock + 4000, "approval", "agent-7", 1) is False

    def test_active_and_fresh_accepts(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert self.policy().assess(obs, h.clock + 400, "approval", "agent-7", 1) is True

    def test_fresh_but_retired_refuses(self, h):
        h.setup_agent()
        h.register("agent-7", "agent-presentation", "agent-class", sk=SigningKey.generate(), kv=2,
                   pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=h.keys["agent-7"])
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert obs.state == "retired"
        assert self.policy().assess(obs, h.clock, "presentation", "agent-7", 1) is False


class TestPolicyOwnership:
    """Acceptance point 3: the enforcement path admits no decision-time
    policy substitution; construction input is frozen at construction."""

    def test_constructor_input_mutation_cannot_alter_enforcement(self, h):
        limits = {"presentation": 1000}
        policy = TrustedFreshnessPolicy(DOMAIN, limits)
        limits["presentation"] = 10**9  # mutate the source mapping after construction
        h.setup_agent()
        obs = observe_effectiveness(h.store, DOMAIN, "agent-7", 1, h.clock)
        assert policy.assess(obs, h.clock + 1500, "presentation", "agent-7", 1) is False

    def test_enforcement_is_instance_method_with_no_policy_parameter(self):
        import inspect
        sig = inspect.signature(TrustedFreshnessPolicy.assess)
        # no parameter accepts a policy or a limit mapping: nothing can be
        # substituted at decision time
        for name in sig.parameters:
            assert name in ("self", "observation", "now_ms", "requirement_class", "identity", "key_version")
        # there is no module-level enforcement function accepting a policy instance
        import mandata.experimental.revocation as rev
        assert not hasattr(rev, "assess_requirement")

    def test_policy_construction_rejects_non_integer_limits(self):
        with pytest.raises(RevocationError):
            TrustedFreshnessPolicy(DOMAIN, {"presentation": 1.5})
        with pytest.raises(RevocationError):
            TrustedFreshnessPolicy(DOMAIN, {"presentation": True})
        with pytest.raises(RevocationError):
            TrustedFreshnessPolicy(DOMAIN, {"presentation": -1})
