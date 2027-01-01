#!/usr/bin/env python3
"""Generate the P4/P5 trust-layer conformance scenario vectors (EXPERIMENTAL).

One scripted deterministic operation sequence with fixed keys and fixed
timestamps. Every artifact byte, every acceptance/refusal outcome and every
post-state assertion is recorded. Both languages replay the script and must
reproduce byte-identical artifacts and identical security outcomes, per the
implementation plan's absolute parity requirements: security decisions are
never divergent.
"""

import json
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nacl.signing import SigningKey

from mandata.experimental.registry import (
    PURPOSE_AUTHORIZATION,
    PURPOSE_CONTINUITY,
    PURPOSE_CONTROL,
    TrustedGenesisConfiguration,
    apply_registration_event,
    encode_event,
    encode_registration,
    initialize_genesis,
)
from mandata.experimental.revocation import apply_act, effectiveness_at, encode_act
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload
from mandata.experimental.store import AuthoritativeStore

NOW = 1_700_000_000_000
WINDOW = 10**9
DOMAIN = "conformance-domain"
CONFIG = b"conformance-config"


def key(seed_byte: int) -> SigningKey:
    return SigningKey(bytes([seed_byte]) * 32)


SEED_BYTES = {
    "genesis": 1,
    "registrar": 2,
    "revoker": 3,
    "agent": 4,
    "agent_rotated": 5,
    "badrotator": 6,
    "agent2": 7,
    "predator": 8,
    "agent_successor": 9,
    "rawkeys": 10,
    "foreign": 11,
}
KEYS = {name: key(b) for name, b in SEED_BYTES.items()}


def sign(sk, purpose, payload, signer, kv):
    return sign_payload(sk, PROFILE_ED25519, purpose, signer, kv, payload)


def registration(identity, role, klass, sk, kv=1, vf=NOW, vu=NOW + WINDOW, pred="", rel="none"):
    return encode_registration(
        identity=identity,
        trust_domain=DOMAIN,
        external_reference=None,
        identity_class=klass,
        role=role,
        signature_profile=PROFILE_ED25519,
        ed25519_public_key=bytes(sk.verify_key),
        mldsa87_public_key=None,
        custody_claim="conformance-custody",
        key_version=kv,
        valid_from_ms=vf,
        valid_until_ms=vu,
        predecessor=pred,
        predecessor_relationship=rel,
    )


def main() -> None:
    store = AuthoritativeStore()
    clock = NOW
    steps = []

    def record(step, **data):
        entry = {"step": step, **data}
        steps.append(entry)

    # 1. genesis
    reg = registration("registrar-1", "registrar", "principal-class", KEYS["registrar"])
    ev = encode_event(
        DOMAIN, "first-registration", "ev-001-genesis", reg, False, 0,
        genesis_config_hash=sha256(CONFIG).digest(),
    )
    control = sign(KEYS["registrar"], PURPOSE_CONTROL, ev, "registrar-1", 1)
    genproof = sign(KEYS["genesis"], PURPOSE_AUTHORIZATION, ev, "genesis", 1)
    genesis_config = TrustedGenesisConfiguration(
        config_bytes=CONFIG, genesis_verify_key=bytes(KEYS["genesis"].verify_key),
        bootstrap_profile=PROFILE_ED25519, trust_domain=DOMAIN,
    )
    r = initialize_genesis(store, genesis_config, ev, control, genproof, clock)
    record(
        "genesis",
        event_hex=ev.hex(),
        control_proof_hex=control.hex(),
        genesis_proof_hex=genproof.hex(),
        outcome=r.reason,
        committed=r.committed,
    )

    # 2. revoker registration
    clock += 1000
    reg = registration("revoker-1", "revoker", "principal-class", KEYS["revoker"])
    ev = encode_event(DOMAIN, "first-registration", "ev-002-revoker", reg, False, store.head_position())
    control = sign(KEYS["revoker"], PURPOSE_CONTROL, ev, "revoker-1", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r = apply_registration_event(store, ev, control, regproof, None, clock)
    record(
        "register",
        identity="revoker-1",
        event_hex=ev.hex(),
        control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(),
        continuity_proof_hex=None,
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
    )

    # 3. agent registration
    clock += 1000
    reg = registration("agent-1", "agent-presentation", "agent-class", KEYS["agent"])
    ev = encode_event(DOMAIN, "first-registration", "ev-003-agent", reg, False, store.head_position())
    control = sign(KEYS["agent"], PURPOSE_CONTROL, ev, "agent-1", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r = apply_registration_event(store, ev, control, regproof, None, clock)
    record(
        "register",
        identity="agent-1",
        event_hex=ev.hex(),
        control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(),
        continuity_proof_hex=None,
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
    )

    # 4. rotation with continuity and retirement
    clock += 1000
    reg = registration(
        "agent-1", "agent-presentation", "agent-class", KEYS["agent_rotated"],
        kv=2, pred="agent-1:1", rel="rotation",
    )
    ev = encode_event(DOMAIN, "rotation", "ev-004-rotation", reg, True, store.head_position())
    control = sign(KEYS["agent_rotated"], PURPOSE_CONTROL, ev, "agent-1", 2)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    continuity = sign(KEYS["agent"], PURPOSE_CONTINUITY, ev, "agent-1", 1)
    r = apply_registration_event(store, ev, control, regproof, continuity, clock)
    head = store.head_position()
    record(
        "register",
        identity="agent-1",
        event_hex=ev.hex(),
        control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(),
        continuity_proof_hex=continuity.hex(),
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
        post_states=[
            {"identity": "agent-1", "key_version": 1, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-1", 1, head, clock)},
            {"identity": "agent-1", "key_version": 2, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-1", 2, head, clock)},
        ],
    )

    # 5. suspension
    clock += 1000
    act = encode_act(DOMAIN, "identity-suspension", "act-001-suspend", "agent-1", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    head = store.head_position()
    record(
        "act",
        act_hex=act.hex(),
        proof_hex=proof.hex(),
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
        post_states=[
            {"identity": "agent-1", "key_version": 2, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-1", 2, head, clock)},
        ],
    )

    # 6. reinstatement
    clock += 1000
    act = encode_act(DOMAIN, "reinstatement", "act-002-reinstate", "agent-1", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    head = store.head_position()
    record(
        "act",
        act_hex=act.hex(),
        proof_hex=proof.hex(),
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
        post_states=[
            {"identity": "agent-1", "key_version": 2, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-1", 2, head, clock)},
        ],
    )

    # 7. self key-revocation of the rotated key
    clock += 1000
    act = encode_act(DOMAIN, "key-revocation", "act-003-selfrevoke", "agent-1", 2, store.head_position())
    proof = sign(KEYS["agent_rotated"], "self-revocation", act, "agent-1", 2)
    r = apply_act(store, act, proof, clock)
    head = store.head_position()
    record(
        "act",
        act_hex=act.hex(),
        proof_hex=proof.hex(),
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
        post_states=[
            {"identity": "agent-1", "key_version": 2, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-1", 2, head, clock)},
        ],
    )

    # 8. negative: rotation continuity attempt from revoked key
    clock += 1000
    reg = registration(
        "agent-1", "agent-presentation", "agent-class", key(6),
        kv=3, pred="agent-1:2", rel="rotation",
    )
    ev = encode_event(DOMAIN, "rotation", "ev-005-badrotation", reg, True, store.head_position())
    control = sign(key(6), PURPOSE_CONTROL, ev, "agent-1", 3)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    continuity = sign(KEYS["agent_rotated"], PURPOSE_CONTINUITY, ev, "agent-1", 2)
    r = apply_registration_event(store, ev, control, regproof, continuity, clock)
    record(
        "register",
        identity="agent-1",
        event_hex=ev.hex(),
        control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(),
        continuity_proof_hex=continuity.hex(),
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
    )

    # 9. negative: unauthorized revocation by agent
    clock += 1000
    act = encode_act(DOMAIN, "identity-revocation", "act-004-unauthorized", "revoker-1", None, store.head_position())
    proof = sign(KEYS["agent_rotated"], "revocation-act", act, "agent-1", 2)
    r = apply_act(store, act, proof, clock)
    record("act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock)

    # 10. negative: identity revocation then reinstatement attempt
    clock += 1000
    act = encode_act(DOMAIN, "identity-revocation", "act-005-revoke", "agent-1", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    record("act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock)
    clock += 1000
    act = encode_act(DOMAIN, "reinstatement", "act-006-denied", "agent-1", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    head = store.head_position()
    record(
        "act",
        act_hex=act.hex(),
        proof_hex=proof.hex(),
        outcome=r.reason,
        committed=r.committed,
        at_ms=clock,
        post_states=[
            {"identity": "agent-1", "key_version": 2, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-1", 2, head, clock)},
        ],
    )

    # === adversarial conformance vectors (findings 1-3, 6) with positive controls ===

    def capture(fn, *args):
        """Apply and capture either the transaction result or the exception
        outcome: validation refusals are part of the conformance surface and
        must be identical across languages."""
        try:
            return fn(*args), None
        except Exception as exc:  # noqa: BLE001 - the exception class IS the outcome being pinned
            return None, type(exc).__name__

    # 12. positive control: fresh identity registration still commits
    clock += 1000
    reg = registration("agent-2", "agent-presentation", "agent-class", KEYS["agent2"])
    ev = encode_event(DOMAIN, "first-registration", "ev-006-agent2", reg, False, store.head_position())
    control = sign(KEYS["agent2"], PURPOSE_CONTROL, ev, "agent-2", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r = apply_registration_event(store, ev, control, regproof, None, clock)
    record(
        "register", identity="agent-2", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=None,
        outcome=r.reason, committed=r.committed, at_ms=clock,
    )

    # 13. suspend agent-2
    clock += 1000
    act = encode_act(DOMAIN, "identity-suspension", "act-007-suspend2", "agent-2", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    suspend_act_hex, suspend_proof_hex = act.hex(), proof.hex()
    record("act", act_hex=suspend_act_hex, proof_hex=suspend_proof_hex, outcome=r.reason, committed=r.committed, at_ms=clock)

    # deferred stale artifact: reinstatement authorized against THIS position but never submitted
    stale_pos = store.head_position()
    stale_act = encode_act(DOMAIN, "reinstatement", "act-008-stale", "agent-2", None, stale_pos)
    stale_proof = sign(KEYS["revoker"], "revocation-act", stale_act, "revoker-1", 1)

    # 14. positive: fresh reinstatement commits
    clock += 1000
    act = encode_act(DOMAIN, "reinstatement", "act-009-reinstate2", "agent-2", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    record("act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock)

    # 15. suspend agent-2 again
    clock += 1000
    act = encode_act(DOMAIN, "identity-suspension", "act-010-suspend2b", "agent-2", None, store.head_position())
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    record("act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock)

    # 16. adversarial: the stale reinstatement must not clear the later suspension
    clock += 1000
    r, exc = capture(apply_act, store, stale_act, stale_proof, clock)
    assert exc is None
    head = store.head_position()
    record(
        "act", act_hex=stale_act.hex(), proof_hex=stale_proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock,
        post_states=[
            {"identity": "agent-2", "key_version": 1, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-2", 1, head, clock)},
        ],
    )

    # 17. adversarial: succession ceremony targeting the EXISTING identity agent-2
    clock += 1000
    reg = registration("agent-2", "agent-presentation", "agent-class", KEYS["predator"], kv=1,
                       pred="revoked-elsewhere", rel="succession")
    ev = encode_event(DOMAIN, "succession-registration", "ev-007-succession-collision", reg, False, store.head_position())
    control = sign(KEYS["predator"], PURPOSE_CONTROL, ev, "agent-2", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r, exc = capture(apply_registration_event, store, ev, control, regproof, None, clock)
    assert exc is None
    head = store.head_position()
    record(
        "register", identity="agent-2", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=None,
        outcome=r.reason, committed=r.committed, at_ms=clock,
        post_states=[
            {"identity": "agent-2", "key_version": 1, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-2", 1, head, clock)},
        ],
    )

    # 18. adversarial: rotation of the revoked identity agent-1
    clock += 1000
    reg = registration("agent-1", "agent-presentation", "agent-class", key(12), kv=3, pred="agent-1:2", rel="rotation")
    ev = encode_event(DOMAIN, "rotation", "ev-008-revoked-rotation", reg, True, store.head_position())
    control = sign(key(12), PURPOSE_CONTROL, ev, "agent-1", 3)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    continuity = sign(KEYS["agent_rotated"], PURPOSE_CONTINUITY, ev, "agent-1", 2)
    r, exc = capture(apply_registration_event, store, ev, control, regproof, continuity, clock)
    assert exc is None
    record(
        "register", identity="agent-1", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=continuity.hex(),
        outcome=r.reason, committed=r.committed, at_ms=clock,
    )

    # 19. adversarial: replacement of the revoked identity agent-1
    clock += 1000
    reg = registration("agent-1", "agent-presentation", "agent-class", key(13), kv=3, pred="agent-1:2", rel="replacement")
    ev = encode_event(DOMAIN, "replacement", "ev-009-revoked-replacement", reg, True, store.head_position())
    control = sign(key(13), PURPOSE_CONTROL, ev, "agent-1", 3)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r, exc = capture(apply_registration_event, store, ev, control, regproof, None, clock)
    assert exc is None
    record(
        "register", identity="agent-1", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=None,
        outcome=r.reason, committed=r.committed, at_ms=clock,
    )

    # 20. adversarial: foreign-domain registration in a pinned store
    clock += 1000
    foreign_reg = encode_registration(
        identity="foreign-agent", trust_domain="other-domain", external_reference=None,
        identity_class="agent-class", role="agent-presentation", signature_profile=PROFILE_ED25519,
        ed25519_public_key=bytes(KEYS["foreign"].verify_key), mldsa87_public_key=None,
        custody_claim="conformance-custody", key_version=1, valid_from_ms=NOW, valid_until_ms=NOW + WINDOW,
        predecessor="", predecessor_relationship="none",
    )
    ev = encode_event("other-domain", "first-registration", "ev-010-foreign", foreign_reg, False, store.head_position())
    control = sign(KEYS["foreign"], PURPOSE_CONTROL, ev, "foreign-agent", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r, exc = capture(apply_registration_event, store, ev, control, regproof, None, clock)
    assert exc is None
    record(
        "register", identity="foreign-agent", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=None,
        outcome=r.reason, committed=r.committed, at_ms=clock,
    )

    # 21. adversarial: unknown event type, canonically encoded but semantically invalid.
    # Constructed directly with the artifact encoder, bypassing the convenience encoder.
    clock += 1000
    from mandata.experimental.artifacts import encode_artifact
    from mandata.experimental.registryschemas import ACT_SCHEMA, EVENT_SCHEMA
    reg = registration("agent-raw", "agent-presentation", "agent-class", KEYS["rawkeys"])
    ev = encode_artifact(EVENT_SCHEMA, {
        "trust_domain": DOMAIN, "event_type": "coup", "event_id": "ev-011-coup", "registration": reg,
        "retires_predecessor": False, "genesis_config_hash": None, "expected_position": store.head_position(),
    })
    control = sign(KEYS["rawkeys"], PURPOSE_CONTROL, ev, "agent-raw", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r, exc = capture(apply_registration_event, store, ev, control, regproof, None, clock)
    assert exc == "RegistryError"
    record(
        "register", identity="agent-raw", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=None,
        outcome=f"exception:{exc}", committed=False, at_ms=clock,
    )

    # 22. adversarial: identity-level act carrying a key version, canonically encoded
    clock += 1000
    act = encode_artifact(ACT_SCHEMA, {
        "trust_domain": DOMAIN, "act": "identity-suspension", "act_id": "act-011-shape",
        "identity": "agent-2", "key_version": 1, "expected_position": store.head_position(),
    })
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r, exc = capture(apply_act, store, act, proof, clock)
    assert exc == "RevocationError"
    record(
        "act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=f"exception:{exc}", committed=False, at_ms=clock,
    )

    # 23. adversarial: byte-identical redelivery of the committed suspension stays idempotent
    clock += 1000
    r, exc = capture(apply_act, store, bytes.fromhex(suspend_act_hex), bytes.fromhex(suspend_proof_hex), clock)
    assert exc is None
    record("act", act_hex=suspend_act_hex, proof_hex=suspend_proof_hex, outcome=r.reason, committed=r.committed, at_ms=clock)

    # 24. positive control: legitimate succession of the revoked identity agent-1 commits
    clock += 1000
    reg = registration("agent-successor", "agent-presentation", "agent-class", KEYS["agent_successor"], kv=1,
                       pred="agent-1", rel="succession")
    ev = encode_event(DOMAIN, "succession-registration", "ev-012-legit-succession", reg, False, store.head_position())
    control = sign(KEYS["agent_successor"], PURPOSE_CONTROL, ev, "agent-successor", 1)
    regproof = sign(KEYS["registrar"], PURPOSE_AUTHORIZATION, ev, "registrar-1", 1)
    r, exc = capture(apply_registration_event, store, ev, control, regproof, None, clock)
    assert exc is None
    head = store.head_position()
    record(
        "register", identity="agent-successor", event_hex=ev.hex(), control_proof_hex=control.hex(),
        registrar_proof_hex=regproof.hex(), continuity_proof_hex=None,
        outcome=r.reason, committed=r.committed, at_ms=clock,
        post_states=[
            {"identity": "agent-successor", "key_version": 1, "position": head, "eval_ms": clock,
             "effectiveness": effectiveness_at(store, "agent-successor", 1, head, clock)},
        ],
    )

    out = {
        "format": "experimental-trust-scenario-v1",
        "domain": DOMAIN,
        "start_ms": NOW,
        "window": WINDOW,
        "keys": {
            name: {"seed_hex": (bytes([SEED_BYTES[name]]) * 32).hex(), "public_hex": bytes(k.verify_key).hex()}
            for name, k in KEYS.items()
        },
        "steps": steps,
    }
    path = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-trust-scenario.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {len(steps)} steps to {path}")


if __name__ == "__main__":
    main()
