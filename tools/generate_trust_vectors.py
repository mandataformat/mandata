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


KEYS = {
    "genesis": key(1),
    "registrar": key(2),
    "revoker": key(3),
    "agent": key(4),
    "agent_rotated": key(5),
}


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
        DOMAIN, "first-registration", "ev-001-genesis", reg, False,
        genesis_config_hash=sha256(CONFIG).digest(),
    )
    control = sign(KEYS["registrar"], PURPOSE_CONTROL, ev, "registrar-1", 1)
    genproof = sign(KEYS["genesis"], PURPOSE_AUTHORIZATION, ev, "genesis", 1)
    r = initialize_genesis(store, CONFIG, ev, control, genproof, bytes(KEYS["genesis"].verify_key), clock)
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
    ev = encode_event(DOMAIN, "first-registration", "ev-002-revoker", reg, False)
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
    ev = encode_event(DOMAIN, "first-registration", "ev-003-agent", reg, False)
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
    ev = encode_event(DOMAIN, "rotation", "ev-004-rotation", reg, True)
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
    act = encode_act(DOMAIN, "identity-suspension", "act-001-suspend", "agent-1", None)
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
    act = encode_act(DOMAIN, "reinstatement", "act-002-reinstate", "agent-1", None)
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
    act = encode_act(DOMAIN, "key-revocation", "act-003-selfrevoke", "agent-1", 2)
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
    ev = encode_event(DOMAIN, "rotation", "ev-005-badrotation", reg, False)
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
    act = encode_act(DOMAIN, "identity-revocation", "act-004-unauthorized", "revoker-1", None)
    proof = sign(KEYS["agent_rotated"], "revocation-act", act, "agent-1", 2)
    r = apply_act(store, act, proof, clock)
    record("act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock)

    # 10. negative: identity revocation then reinstatement attempt
    clock += 1000
    act = encode_act(DOMAIN, "identity-revocation", "act-005-revoke", "agent-1", None)
    proof = sign(KEYS["revoker"], "revocation-act", act, "revoker-1", 1)
    r = apply_act(store, act, proof, clock)
    record("act", act_hex=act.hex(), proof_hex=proof.hex(), outcome=r.reason, committed=r.committed, at_ms=clock)
    clock += 1000
    act = encode_act(DOMAIN, "reinstatement", "act-006-denied", "agent-1", None)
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

    out = {
        "format": "experimental-trust-scenario-v1",
        "domain": DOMAIN,
        "start_ms": NOW,
        "window": WINDOW,
        "keys": {
            name: {"seed_hex": bytes([b]) * 32 .hex() if False else (bytes([b]) * 32).hex(), "public_hex": bytes(k.verify_key).hex()}
            for (name, k), b in zip(KEYS.items(), [1, 2, 3, 4, 5])
        },
        "steps": steps,
    }
    path = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-trust-scenario.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {len(steps)} steps to {path}")


if __name__ == "__main__":
    main()
