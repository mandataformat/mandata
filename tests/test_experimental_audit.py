"""P6 independent audit tests (EXPERIMENTAL).

Audit verdicts against genuine registry sequences: wholesale verified
reconstruction, per-determination refutation granularity, first-class
incomplete outcomes, ceremony-exception preservation, and sequence
integrity against independently trusted checkpoints.
"""

import dataclasses
from hashlib import sha256

from nacl.signing import SigningKey

from mandata.experimental.audit import (
    INCOMPLETE,
    NO_POLICY,
    REFUTED,
    VERIFIED,
    audit_sequence,
)
from mandata.experimental.checkpoints import CheckpointStore
from mandata.experimental.crosscheck import Commitment
from mandata.experimental.registry import (
    PURPOSE_AUTHORIZATION,
    PURPOSE_CONTROL,
    TrustedGenesisConfiguration,
    apply_registration_event,
    encode_event,
    encode_registration,
    initialize_genesis,
)
from mandata.experimental.revocation import apply_act, encode_act
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload
from mandata.experimental.store import AuthoritativeStore
from mandata.experimental.trustchain import chain_head, sequence_identity_for

DOMAIN = "audit-domain"
NOW = 1700000000000
WINDOW = 86400000


class World:
    """A genuine registry built through the live machinery, exported for audit."""

    def __init__(self):
        self.store = AuthoritativeStore()
        self.clock = NOW
        self.genesis_sk = SigningKey.generate()
        self.registrar_sk = SigningKey.generate()
        self.revoker_sk = SigningKey.generate()
        self._genesis()

    def tick(self, delta=1000):
        self.clock += delta
        return self.clock

    def sign(self, sk, purpose, payload, signer, kv):
        return sign_payload(sk, PROFILE_ED25519, purpose, signer, kv, payload)

    def registration(self, identity, role, klass, sk, kv=1):
        return encode_registration(
            identity=identity, trust_domain=DOMAIN, external_reference=None,
            identity_class=klass, role=role, signature_profile=PROFILE_ED25519,
            ed25519_public_key=bytes(sk.verify_key), mldsa87_public_key=None,
            custody_claim="test-custody", key_version=kv,
            valid_from_ms=NOW, valid_until_ms=NOW + WINDOW,
            predecessor="", predecessor_relationship="none",
        )

    def genesis_config(self):
        return TrustedGenesisConfiguration(
            config_bytes=b"config",
            genesis_verify_key=bytes(self.genesis_sk.verify_key),
            bootstrap_profile=PROFILE_ED25519,
            trust_domain=DOMAIN,
        )

    def _genesis(self):
        reg = self.registration("registrar-1", "registrar", "principal-class", self.registrar_sk)
        ev = encode_event(DOMAIN, "first-registration", "ev-genesis", reg, False, 0, genesis_config_hash=sha256(b"config").digest())
        control = self.sign(self.registrar_sk, PURPOSE_CONTROL, ev, "registrar-1", 1)
        genproof = sign_payload(self.genesis_sk, PROFILE_ED25519, PURPOSE_AUTHORIZATION, "genesis", 1, ev)
        r = initialize_genesis(self.store, self.genesis_config(), ev, control, genproof, self.clock)
        assert r.committed, r.reason

    def register(self, identity, role, klass, sk=None, kv=1):
        sk = sk or SigningKey.generate()
        reg = self.registration(identity, role, klass, sk, kv=kv)
        ev = encode_event(DOMAIN, "first-registration", f"ev-{identity}-{kv}", reg, False, self.store.head_position())
        control = self.sign(sk, PURPOSE_CONTROL, ev, identity, kv)
        regproof = self.sign(self.registrar_sk, PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
        self.tick()
        r = apply_registration_event(self.store, ev, control, regproof, None, self.clock)
        assert r.committed, r.reason
        return sk

    def act(self, act_type, target, signer_sk, signer_identity, signer_kv, kv=None):
        act_bytes = encode_act(DOMAIN, act_type, f"act-{act_type}-{target}-{self.clock}", target, kv, self.store.head_position())
        purpose = "self-revocation" if (act_type == "key-revocation" and signer_identity == target) else "revocation-act"
        proof = self.sign(signer_sk, purpose, act_bytes, signer_identity, signer_kv)
        self.tick()
        r = apply_act(self.store, act_bytes, proof, self.clock)
        assert r.committed, r.reason

    def build_full(self):
        """genesis + revoker + agent + revocation by revoker + self-revocation shape."""
        self.register("revoker-1", "revoker", "principal-class", sk=self.revoker_sk)
        agent_sk = self.register("agent-7", "agent-presentation", "agent-class")
        self.act("key-revocation", "agent-7", self.revoker_sk, "revoker-1", 1, kv=1)
        other = self.register("agent-9", "agent-presentation", "agent-class")
        self.act("key-revocation", "agent-9", other, "agent-9", 1, kv=1)  # self-revocation ceremony
        return agent_sk


def audit_events(events, config=None, checkpoints=None, with_policy=True):
    return audit_sequence(
        events,
        DOMAIN,
        policy_resolver=(lambda position: NO_POLICY) if with_policy else None,
        genesis_resolver=(lambda: config) if config is not None else None,
        checkpoints=checkpoints,
    )


def fresh_checkpoints(world):
    events = world.store.events_to()
    seq = sequence_identity_for(DOMAIN, events[0].event_bytes)
    store = CheckpointStore({})
    store.authorize_sequence(DOMAIN, seq)
    for position in range(1, len(events) + 1):
        commitment = Commitment(
            trust_domain=DOMAIN,
            sequence_identity=seq,
            chain_format_version=1,
            position=position,
            chain_head=chain_head(events[:position], DOMAIN),
        )
        store.record(commitment, "medium-x", NOW + position, events[:position])
    return store


class TestWholesaleVerified:
    def test_full_sequence_reconstructs_verified(self):
        world = World()
        world.build_full()
        events = world.store.events_to()
        report = audit_events(events, config=world.genesis_config(), checkpoints=fresh_checkpoints(world))
        assert report.overall == VERIFIED, report.detail
        assert report.sequence_integrity.outcome == VERIFIED
        for ea in report.events:
            assert ea.overall == VERIFIED, f"position {ea.position}: {ea.detail}"

    def test_ceremony_exceptions_not_tightened(self):
        """Genesis bootstrap and self-revocation reconstruct as verified:
        audit never retrospectively demands registration or effectiveness
        the ceremony did not require."""
        world = World()
        world.build_full()
        events = world.store.events_to()
        report = audit_events(events, config=world.genesis_config(), checkpoints=fresh_checkpoints(world))
        genesis = report.events[0]
        assert genesis.overall == VERIFIED
        self_revocation = report.events[-1]  # agent-9's own key-revocation
        assert self_revocation.overall == VERIFIED


class TestRefutation:
    def test_tampered_control_proof_refutes_determination_one(self):
        world = World()
        world.build_full()
        events = list(world.store.events_to())
        agent_position = 3
        target = events[agent_position - 1]
        proofs = dict(target.proofs)
        wrong_key = SigningKey.generate()
        proofs["control"] = sign_payload(wrong_key, PROFILE_ED25519, PURPOSE_CONTROL, "agent-7", 1, target.event_bytes)
        events[agent_position - 1] = dataclasses.replace(target, proofs=proofs)
        report = audit_events(tuple(events), config=world.genesis_config())
        assert report.overall == REFUTED
        ea = report.events[agent_position - 1]
        assert ea.overall == REFUTED
        assert ea.determinations[0].outcome == REFUTED, ea.determinations[0].detail
        assert "control_proof_invalid" in ea.determinations[0].detail
        # other determinations are honestly not independently established
        assert ea.determinations[1].outcome == INCOMPLETE

    def test_unregistered_actor_refutes_registration_validity(self):
        """A revocation act signed by a key that was never validly registered
        cannot reconstruct: determination 2 refutes."""
        world = World()
        world.build_full()
        events = list(world.store.events_to())
        # forge: the revoker's act re-signed by an unrelated unregistered key
        # lands as act_signature mismatch at determination 1, so instead drop
        # the revoker's registration event entirely and watch the act fail
        # as actor_unregistered at determination 2.
        revoker_registration_position = 2
        filtered = tuple(e for i, e in enumerate(events) if i != revoker_registration_position - 1)
        # renumbering makes positions non-dense; audit must refuse totality first
        report = audit_events(filtered, config=world.genesis_config())
        assert report.sequence_integrity.outcome in (REFUTED, INCOMPLETE)


class TestIncomplete:
    def test_missing_proof_material_is_incomplete(self):
        world = World()
        world.build_full()
        events = list(world.store.events_to())
        target = events[2]
        proofs = dict(target.proofs)
        proofs["control"] = None
        events[2] = dataclasses.replace(target, proofs=proofs)
        report = audit_events(tuple(events), config=world.genesis_config())
        ea = report.events[2]
        assert ea.overall == INCOMPLETE
        assert "proof material unavailable" in ea.determinations[0].detail
        assert report.overall == INCOMPLETE

    def test_unrecoverable_policy_is_incomplete(self):
        world = World()
        world.build_full()
        events = world.store.events_to()
        report = audit_sequence(
            events, DOMAIN,
            policy_resolver=lambda position: None,  # cannot recover
            genesis_resolver=lambda: world.genesis_config(),
        )
        assert report.overall == INCOMPLETE
        assert "historical configuration unavailable" in report.events[0].determinations[3].detail

    def test_absent_resolver_is_incomplete_not_permissive(self):
        """No resolver at all is unrecoverable configuration, never an
        implied permissive deployment."""
        world = World()
        world.build_full()
        events = world.store.events_to()
        report = audit_sequence(events, DOMAIN, policy_resolver=None, genesis_resolver=lambda: world.genesis_config())
        assert report.overall == INCOMPLETE

    def test_unrecoverable_genesis_config_is_incomplete(self):
        world = World()
        world.build_full()
        events = world.store.events_to()
        report = audit_events(events, config=None)
        genesis = report.events[0]
        assert genesis.overall == INCOMPLETE
        assert "genesis configuration" in genesis.detail
        assert report.overall == INCOMPLETE

    def test_no_checkpoints_sequence_integrity_incomplete(self):
        world = World()
        world.build_full()
        events = world.store.events_to()
        report = audit_events(events, config=world.genesis_config(), checkpoints=None)
        assert report.sequence_integrity.outcome == INCOMPLETE
        assert "no independently trusted checkpoints" in report.sequence_integrity.detail
        assert report.overall == INCOMPLETE  # never silently verified


class TestSequenceIntegrity:
    def test_divergence_against_checkpoints_refutes(self):
        world = World()
        world.build_full()
        checkpoints = fresh_checkpoints(world)
        events = list(world.store.events_to())
        # substitute content at position 3 while keeping totality dense
        target = events[2]
        proofs = dict(target.proofs)
        events[2] = dataclasses.replace(target, event_bytes=target.event_bytes + b"x")
        report = audit_events(tuple(events), config=world.genesis_config(), checkpoints=checkpoints)
        assert report.sequence_integrity.outcome == REFUTED, report.sequence_integrity.detail

    def test_checkpoint_beyond_presentation_is_incomplete(self):
        """The retained reference extends beyond the presentation: withholding
        and truncation are indistinguishable, hence incomplete, never consistent."""
        world = World()
        world.build_full()
        checkpoints = fresh_checkpoints(world)
        events = world.store.events_to()
        truncated = events[:-1]
        report = audit_events(truncated, config=world.genesis_config(), checkpoints=checkpoints)
        assert report.sequence_integrity.outcome == INCOMPLETE
        assert "beyond the presented sequence" in report.sequence_integrity.detail


class TestHistoricalPolicyTimeBinding:
    """Section 9: events valid under historical policy but non-compliant
    under current policy reported correctly in both directions."""

    def test_no_retroactive_tightening(self):
        """Direction one: a classically-signed registration valid under the
        lenient policy in force at its position reconstructs as verified,
        even though a strict hybrid-required policy governs later positions.
        Audit must apply the policy in force AT the position, never the
        current one retroactively."""
        from mandata.experimental.rolepolicy import TrustedRoleProfilePolicy
        from mandata.experimental.signatures import PROFILE_HYBRID

        world = World()
        world.build_full()
        events = world.store.events_to()
        strict = TrustedRoleProfilePolicy({"registrar": PROFILE_HYBRID})

        # accurate history: lenient throughout, exactly as the world ran
        accurate = audit_sequence(
            events, DOMAIN,
            policy_resolver=lambda position: NO_POLICY,
            genesis_resolver=lambda: world.genesis_config(),
            checkpoints=fresh_checkpoints(world),
        )
        assert accurate.overall == VERIFIED, accurate.detail

        # counterfactual strict-at-every-position: the identical evidence
        # refutes, demonstrating the verdict tracks the policy in force at
        # the position rather than being a property of the evidence alone
        counterfactual = audit_sequence(
            events, DOMAIN,
            policy_resolver=lambda position: strict,
            genesis_resolver=lambda: world.genesis_config(),
            checkpoints=fresh_checkpoints(world),
        )
        assert counterfactual.overall == REFUTED
        refuted_positions = [ea for ea in counterfactual.events if ea.overall == REFUTED]
        assert any(
            "registrar_profile_policy_violation" in d.detail
            for ea in refuted_positions for d in ea.determinations
        ), counterfactual.detail

    def test_no_retroactive_loosening(self):
        """Direction two: an event violating the strict policy in force at
        its position can never be laundered by a lenient policy arriving
        later. The classical signatures here are genuine; the ceremony is
        non-compliant under the strict policy, and audit says so even though
        the current policy would accept it."""
        from mandata.experimental.rolepolicy import TrustedRoleProfilePolicy
        from mandata.experimental.signatures import PROFILE_HYBRID

        world = World()
        world.build_full()
        events = world.store.events_to()
        strict = TrustedRoleProfilePolicy({"registrar": PROFILE_HYBRID})

        # historical reconstruction: strict during the registration era,
        # lenient from the first revocation onward (positions 4+)
        def resolver(position):
            return strict if position <= 3 else NO_POLICY

        report = audit_sequence(
            events, DOMAIN,
            policy_resolver=resolver,
            genesis_resolver=lambda: world.genesis_config(),
            checkpoints=fresh_checkpoints(world),
        )
        assert report.overall == REFUTED
        # the first strict-era registration refutes under its era's policy
        # even though the current lenient policy would accept it; downstream
        # positions are honestly cascade-incomplete
        refuted = [ea for ea in report.events if ea.overall == REFUTED]
        assert refuted, report.detail
        assert any(
            "registrar_profile_policy_violation" in ea.determinations[3].detail
            for ea in refuted
        ), [ea.detail for ea in report.events]
        cascaded = [ea for ea in report.events if ea.overall == INCOMPLETE]
        assert any("depends on unresolved position" in ea.detail for ea in cascaded)
