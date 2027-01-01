"""P4/P5 joint integration conformance tests (EXPERIMENTAL).

The mutual authorization requirement is the point: no registry mutation may
accept an unauthorized, suspended, expired or revoked authority, and no act
may be authorized by a key the registry does not bind for that role. These
tests exercise the two primitives together because neither accepts alone.
"""

from hashlib import sha256

import pytest
from typing import ClassVar
from nacl.signing import SigningKey

from mandata.experimental.registry import (
    PURPOSE_AUTHORIZATION,
    PURPOSE_CONTINUITY,
    PURPOSE_CONTROL,
    RegistryError,
    apply_registration_event,
    encode_event,
    encode_registration,
    initialize_genesis,
    resolve_keyset,
    verify_registered_signature,
)
from mandata.experimental.revocation import (
    apply_act,
    assess_freshness,
    assess_requirement,
    effectiveness_at,
    encode_act,
    event_state_at,
    observe_effectiveness,
)
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload
from mandata.experimental.store import AuthoritativeStore, StoreError

NOW = 1_700_000_000_000
WINDOW = 10**9
DOMAIN = "test-domain"


class Harness:
    """A deterministic trust environment: genesis, registrar, revoker and
    helper methods, with monotonic time enforced throughout."""

    def __init__(self):
        self.store = AuthoritativeStore()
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

    def event(self, etype, eid, reg_bytes, retires=False):
        return encode_event(DOMAIN, etype, eid, reg_bytes, retires)

    def _genesis(self):
        reg = self.registration("registrar-1", "registrar", "principal-class", self.registrar_sk)
        ev = encode_event(DOMAIN, "first-registration", "ev-genesis", reg, False, genesis_config_hash=sha256(b"config").digest())
        control = self.sign(self.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(self.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        r = initialize_genesis(
            self.store, b"config", ev, control, genproof, bytes(self.genesis_sk.verify_key), self.clock
        )
        assert r.committed, f"genesis failed: {r.reason}"
        self.keys["registrar-1"] = self.registrar_sk

    def register(self, identity, role, klass, sk=None, kv=1, pred="", rel="none",
                 etype="first-registration", continuity_key=None, retires=None, vf=None, vu=None,
                 registrar_key=None, control_key=None, registrar_kv=1, registrar_identity="registrar-1"):
        sk = sk or SigningKey.generate()
        self.keys[identity] = sk
        reg = self.registration(identity, role, klass, sk, kv=kv, pred=pred, rel=rel, vf=vf, vu=vu)
        eid = f"ev-{identity}-{kv}"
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

    def act(self, act_type, target, signer_sk, signer_identity, signer_kv, kv=None, act_id=None):
        act_bytes = encode_act(DOMAIN, act_type, act_id or f"act-{act_type}-{target}-{self.clock}", target, kv)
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
        assert observe_effectiveness(h.store, "agent-7", 1, h.clock).state == "suspended"
        r2, _ = h.act("reinstatement", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r2.committed, r2.reason
        assert observe_effectiveness(h.store, "agent-7", 1, h.clock).state == "active"

    def test_revocation_terminal(self, h):
        h.setup_revoker()
        h.setup_agent()
        r, _ = h.act("identity-revocation", "agent-7", h.revoker_sk, "revoker-1", 1)
        assert r.committed
        assert observe_effectiveness(h.store, "agent-7", 1, h.clock).state == "revoked"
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
        assert observe_effectiveness(h.store, "agent-7", 1, h.clock).state == "revoked"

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
        state = observe_effectiveness(h.store, "agent-future", 1, h.clock).state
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
        assert observe_effectiveness(h.store, "agent-7", 1, h.clock).state == "revoked"
        assert effectiveness_at(h.store, "agent-7", 1, pos_before, time_before) == "active"


class TestFreshness:
    def test_observation_binds_state_position_time(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        assert obs.state == "active" and obs.observed_at_ms == h.clock
        assert obs.head_position == h.store.head_position()

    def test_stale_observation_detected(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        assert assess_freshness(obs, h.clock + 500, 1000)
        assert not assess_freshness(obs, h.clock + 1500, 1000)

    def test_old_events_fresh_observation(self, h):
        # weeks since last event but read now: fresh, per the corrected contract
        h.setup_agent()
        h.tick(10**8)
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        assert assess_freshness(obs, h.clock, 1000)


class TestGenesisConfigCommitment:
    def test_genesis_event_must_commit_to_deployment_config(self):
        """A genesis event whose config commitment does not match the
        deployment's actual configuration refuses before any state change:
        evidence consumers must be able to verify what was authorized."""
        from hashlib import sha256

        env = Harness.__new__(Harness)
        env.store = AuthoritativeStore()
        env.clock = NOW
        env.genesis_sk = SigningKey.generate()
        env.registrar_sk = SigningKey.generate()
        env.keys = {}
        reg = env.registration("registrar-1", "registrar", "principal-class", env.registrar_sk)
        ev = encode_event(
            DOMAIN, "first-registration", "ev-genesis", reg, False,
            genesis_config_hash=sha256(b"some-other-config").digest(),
        )
        control = env.sign(env.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(env.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        with pytest.raises(RegistryError):
            initialize_genesis(env.store, b"config", ev, control, genproof, bytes(env.genesis_sk.verify_key), env.clock)
        assert env.store.head_position() == 0

    def test_non_genesis_event_carrying_config_commitment_refuses(self):
        env = Harness()
        sk = SigningKey.generate()
        reg = env.registration("agent-x", "agent-presentation", "agent-class", sk)
        ev = encode_event(
            DOMAIN, "first-registration", "ev-bad-commit", reg, False,
            genesis_config_hash=b"\x00" * 32,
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
            encode_event(DOMAIN, "rotation", "ev-x", reg, False)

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
            encode_event(DOMAIN, "first-registration", "ev-x2", reg, True)

    def test_rotation_with_atomic_retirement_commits(self, h):
        h.setup_agent()
        sk2 = SigningKey.generate()
        r, _, _ = h.register("agent-7", "agent-presentation", "agent-class", sk=sk2, kv=2,
                             pred="agent-7:1", rel="rotation", etype="rotation", continuity_key=h.keys["agent-7"])
        assert r.committed
        assert effectiveness_at(h.store, "agent-7", 1, h.store.head_position(), h.clock) == "retired"
        assert effectiveness_at(h.store, "agent-7", 2, h.store.head_position(), h.clock) == "active"


class TestCorrectionCTrustedFreshnessPolicy:
    """Freshness limits come from trusted deployment policy keyed by
    requirement class. No caller input can widen them."""

    POLICY: ClassVar[dict] = {"presentation": 1000, "approval": 500, "dispatch": 250, "attestation": 5000}

    def test_enforcement_uses_policy_not_caller_input(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        # 800ms later: fresh for presentation (limit 1000), stale for dispatch (limit 250)
        t = h.clock + 800
        assert assess_requirement(obs, t, "presentation", self.POLICY)
        assert not assess_requirement(obs, t, "dispatch", self.POLICY)

    def test_stale_state_cannot_be_laundered_through_caller_generosity(self, h):
        """The regression pin: a caller holding a stale observation has no
        parameter through which a more generous limit can be supplied. The
        only inputs are the observation, the time, the class and trusted
        policy; 4000ms age is stale for approval regardless of caller
        preference."""
        h.setup_agent()
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        assert not assess_requirement(obs, h.clock + 4000, "approval", self.POLICY)
        # and even the most generous class in policy bounds it: 6000ms exceeds attestation
        assert not assess_requirement(obs, h.clock + 6000, "attestation", self.POLICY)

    def test_unknown_or_uncovered_requirement_class_fails_closed(self, h):
        h.setup_agent()
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        assert not assess_requirement(obs, h.clock, "executive-override", self.POLICY)
        assert not assess_requirement(obs, h.clock, "presentation", {})

    def test_week_old_events_still_fresh_when_read_now(self, h):
        """Freshness measures authoritative observation, not event recency."""
        h.setup_agent()
        h.clock += 7 * 24 * 3600 * 1000  # a week passes with no events
        obs = observe_effectiveness(h.store, "agent-7", 1, h.clock)
        assert obs.state == "active" or obs.state == "expired"  # depends on window; observation itself is current
        assert assess_requirement(obs, h.clock, "presentation", self.POLICY)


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
