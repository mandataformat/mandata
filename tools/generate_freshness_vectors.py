"""Generate the P8 freshness golden vectors (EXPERIMENTAL).

Deterministic fixed inputs: fixed artifact content, fixed event
identities, fixed times driven through the trusted clock, and fixed
challenge nonces injected through the underscore-private conformance
module exactly as P3 injects factors. The generator drives the REAL
freshness service: every event in the file is a byte sequence the
registry committed through the authoritative store. Only randomness and
the clock are controlled, because neither is a language-divergence
surface; both implementations re-drive their real services against the
same inputs proving byte-identical canonical events and identically
digested state histories. Regeneration must be byte-identical; CI diffs
catch drift.
"""

import json
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nacl.signing import SigningKey

from mandata.experimental._conformance_freshness import mint_challenge_for_vectors
from mandata.experimental.freshness import ArtifactFacts, FreshnessService, OwningEffect
from mandata.experimental.freshnessfold import fold_freshness_events
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload, verify_payload
from mandata.experimental.store import AuthoritativeStore

DOMAIN = "freshness-vector-domain"
BASE_MS = 1700000000000
AUTHORITY_SEED = bytes.fromhex("07" * 32)

NONCES = [sha256(f"freshness-vector-nonce-{i}".encode()).digest() for i in range(1, 4)]


def vector_artifact(identity: str, *, ctx=None, scope=None, signal=None, opening=None, closing=None) -> bytes:
    """The vector artifact type: pipe-delimited facts inside the bytes,
    so extraction is honestly a function of content in both languages."""
    parts = [f"id:{identity}"]
    if ctx is not None:
        parts.append(f"ctx:{ctx}")
    if opening is not None:
        parts.append(f"open:{opening}")
    if closing is not None:
        parts.append(f"close:{closing}")
    if scope is not None:
        parts.append(f"scope:{scope}")
    if signal is not None:
        parts.append(f"sig:{signal}")
    return "|".join(parts).encode()


def extractor(artifact_bytes: bytes) -> ArtifactFacts:
    """The strict extraction composition, identically implemented in
    both languages."""
    parts = {}
    for segment in artifact_bytes.decode().split("|"):
        key, _, value = segment.partition(":")
        parts[key] = value
    return ArtifactFacts(
        artifact_identity=parts["id"],
        context_binding=parts.get("ctx") or None,
        opening_ms=int(parts["open"]) if parts.get("open") else None,
        closing_ms=int(parts["close"]) if parts.get("close") else None,
        mark_scope=parts.get("scope") or None,
        ordering_signal=int(parts["sig"]) if parts.get("sig") else None,
        retained_content=artifact_bytes,
    )


def digest_of(artifact_bytes: bytes) -> bytes:
    return sha256(artifact_bytes).digest()


def sign_digest(binding: bytes) -> dict:
    return {"authority": sign_payload(SigningKey(AUTHORITY_SEED), PROFILE_ED25519, "freshness-artifact", "test-authority", 1, binding)}


def vector_verifier(binding: bytes, proofs: dict):
    vk = SigningKey(AUTHORITY_SEED).verify_key
    proof = (proofs or {}).get("authority")
    if proof is None:
        return "no authority proof presented"
    decision = verify_payload(vk, proof, PROFILE_ED25519, "freshness-artifact", binding, expected_signer="test-authority")
    return True if decision.valid else f"signature invalid: {decision.reason}"


def state_digest(state) -> str:
    def hx(b):
        return b.hex() if b is not None else None

    registrations = sorted(
        [identity, {"content_binding": f.content_binding.hex(), "context_binding": f.context_binding, "position": f.position}]
        for identity, f in state.registrations.items()
    )
    consumptions = sorted(
        [identity, {"content_binding": f.content_binding.hex(), "context_binding": f.context_binding, "position": f.position, "authority_bearing": f.authority_bearing}]
        for identity, f in state.consumptions.items()
    )
    conflicts = sorted(
        [identity, {"conflicting_content_binding": f.conflicting_content_binding.hex(), "position": f.position, "consumption_preceded": f.consumption_preceded}]
        for identity, f in state.conflicts.items()
    )
    marks = sorted([[scope, {"signal": f.signal, "authority_bearing": f.authority_bearing}] for scope, f in state.marks.items()])
    challenges = sorted(
        [
            identity,
            {
                "verifier_identity": f.verifier_identity, "purpose": f.purpose,
                "opening_ms": f.opening_ms, "closing_ms": f.closing_ms,
                "content_binding": f.content_binding.hex(), "minted_position": f.minted_position,
                "consumed_position": f.consumed_position, "consumed_context_binding": f.consumed_context_binding,
            },
        ]
        for identity, f in state.challenges.items()
    )
    evidence = sorted(
        [
            identity,
            {"content_binding": f.content_binding.hex(), "opening_ms": f.opening_ms, "closing_ms": f.closing_ms, "position": f.position},
        ]
        for identity, f in state.evidence.items()
    )
    canonical = {
        "registrations": registrations,
        "consumptions": consumptions,
        "conflicts": conflicts,
        "marks": marks,
        "challenges": challenges,
        "evidence": evidence,
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return sha256(blob).hexdigest()


def build_scenario():
    """The scripted scenario as data. Times are explicit per step and
    drive the trusted clock; the scenario is positive-path by
    construction. Facts live inside artifact content: what the vectors
    pin is that both implementations extract, evaluate and commit
    byte-identically."""
    steps = [
        {"op": "register", "event_id": "evt-001", "artifact_identity": "artifact-1", "now_ms": BASE_MS},
        {"op": "consume", "event_id": "evt-002", "artifact_identity": "artifact-1", "context": "dispatch-1", "now_ms": BASE_MS + 100},
        {"op": "register-ctx", "event_id": "evt-003", "artifact_identity": "artifact-2", "context": "ctx-alpha", "now_ms": BASE_MS + 200},
        {"op": "consume", "event_id": "evt-004", "artifact_identity": "artifact-2", "context": "ctx-alpha", "now_ms": BASE_MS + 300},
        {"op": "register", "event_id": "evt-005", "artifact_identity": "artifact-3", "now_ms": BASE_MS + 400},
        {"op": "register-variant", "event_id": "evt-006", "artifact_identity": "artifact-3", "now_ms": BASE_MS + 500},
        {"op": "register", "event_id": "evt-007", "artifact_identity": "artifact-4", "now_ms": BASE_MS + 600},
        {"op": "consume", "event_id": "evt-008", "artifact_identity": "artifact-4", "context": "dispatch-4", "now_ms": BASE_MS + 700},
        {"op": "consume-variant", "event_id": "evt-009", "artifact_identity": "artifact-4", "context": "dispatch-4", "now_ms": BASE_MS + 800},
        {"op": "mint", "event_id": "evt-010", "verifier": "verifier-1", "purpose": "presentation", "valid_for_ms": 5000, "nonce_index": 0, "now_ms": BASE_MS + 1000},
        {"op": "consume-challenge", "event_id": "evt-011", "nonce_index": 0, "expected_verifier": "verifier-1", "expected_purpose": "presentation", "context": "proof-1", "now_ms": BASE_MS + 1100},
        {"op": "mint", "event_id": "evt-012", "verifier": "verifier-2", "purpose": "presentation", "valid_for_ms": 1000, "nonce_index": 1, "now_ms": BASE_MS + 2000},
        {"op": "consume-challenge", "event_id": "evt-013", "nonce_index": 1, "expected_verifier": "verifier-2", "expected_purpose": "presentation", "context": "proof-2", "now_ms": BASE_MS + 2999},
        {"op": "admit-evidence", "event_id": "evt-014", "evidence_identity": "evidence-1", "opening_delta": -500, "closing_delta": 1000, "now_ms": BASE_MS + 3000},
        {"op": "admit-evidence", "event_id": "evt-015", "evidence_identity": "evidence-2", "opening_delta": -2000, "closing_delta": -1000, "now_ms": BASE_MS + 3100},
        {"op": "mark", "event_id": "evt-016", "scope": "revalidation:mandate-1", "signal": 100, "now_ms": BASE_MS + 3200},
        {"op": "mark", "event_id": "evt-017", "scope": "revalidation:mandate-1", "signal": 200, "now_ms": BASE_MS + 3300},
        {"op": "mark", "event_id": "evt-018", "scope": "revocation:credential-9", "signal": 42, "now_ms": BASE_MS + 3400},
    ]
    return steps


def vector_effect(event_id):
    def authorize(snapshot, now_ms):
        return None
    return OwningEffect(
        event_id=event_id + "-effect",
        event_bytes=b"vector-owning-transition-" + event_id.encode(),
        kind="lifecycle-event",
        authorize=authorize,
        proofs=None,
    )


def execute_scenario(steps):
    store = AuthoritativeStore()
    clock_state = {"now": 0}
    service = FreshnessService(
        store, trust_domain=DOMAIN, artifact_verifier=vector_verifier,
        trusted_clock=lambda: clock_state["now"],
    )

    minted = {}
    records = []
    for step in steps:
        clock_state["now"] = step["now_ms"]
        op = step["op"]
        if op in ("register", "register-ctx", "register-variant"):
            ctx = step.get("context")
            variant = op == "register-variant"
            artifact = vector_artifact(step["artifact_identity"], ctx=ctx)
            if variant:
                artifact = artifact + b"|extra:conflicting-content"
            outcome = service.register_artifact(
                event_id=step["event_id"], artifact_bytes=artifact,
                extract_facts=extractor, proofs=sign_digest(digest_of(artifact)),
            )
        elif op in ("consume", "consume-variant"):
            artifact = vector_artifact(step["artifact_identity"])
            if op == "consume-variant":
                artifact = artifact + b"|extra:conflicting-content"
            outcome = service.consume_artifact(
                event_id=step["event_id"], artifact_bytes=artifact,
                extract_facts=extractor, context_binding=step["context"],
                proofs=sign_digest(digest_of(artifact)),
                effect=vector_effect(step["event_id"]),
            )
        elif op == "mint":
            outcome, artifact_bytes = mint_challenge_for_vectors(
                service, event_id=step["event_id"], verifier_identity=step["verifier"],
                purpose=step["purpose"], valid_for_ms=step["valid_for_ms"],
                nonce=NONCES[step["nonce_index"]],
            )
            if artifact_bytes is not None:
                minted[step["nonce_index"]] = artifact_bytes
        elif op == "consume-challenge":
            outcome = service.consume_challenge(
                event_id=step["event_id"], challenge_bytes=minted[step["nonce_index"]],
                expected_verifier=step["expected_verifier"], expected_purpose=step["expected_purpose"],
                context_binding=step["context"],
            )
        elif op == "admit-evidence":
            opening = step["now_ms"] + step["opening_delta"]
            closing = step["now_ms"] + step["closing_delta"]
            artifact = vector_artifact(step["evidence_identity"], opening=opening, closing=closing)
            outcome = service.admit_evidence(
                event_id=step["event_id"], evidence_bytes=artifact,
                extract_facts=extractor, proofs=sign_digest(digest_of(artifact)),
            ).outcome
        elif op == "mark":
            artifact = vector_artifact(f"signal-{step['signal']}", scope=step["scope"], signal=step["signal"])
            outcome = service.advance_mark(
                event_id=step["event_id"], artifact_bytes=artifact,
                extract_facts=extractor, permissibility=lambda *args: None,
                proofs=sign_digest(digest_of(artifact)),
                effect=vector_effect(step["event_id"]),
            )
        else:
            raise AssertionError(f"unknown scenario op {op}")

        if not outcome.committed and outcome.disposition != "conflict-refused":
            raise AssertionError(f"scenario step {step['event_id']} ({op}) did not commit: {outcome.refusal}")

        events = store.events_to()
        # capture every event committed since the previous step: the group
        # composition means a step commits the freshness event and the
        # owning effect together, and the vector pins both byte streams
        prior_count = sum(len(r["events"]) for r in records)
        group = list(events[prior_count:])
        state = fold_freshness_events(store.events_to())
        records.append({
            "event_id": step["event_id"],
            "events": [
                {"position": applied.position, "event_bytes_hex": applied.event_bytes.hex(), "applied_at_ms": applied.applied_at_ms, "kind": applied.kind}
                for applied in group
            ],
            "state_digest": state_digest(state),
        })
    return records


def main():
    steps = build_scenario()
    records = execute_scenario(steps)
    document = {
        "format": "experimental-freshness-vectors-v2",
        "trust_domain": DOMAIN,
        "authority_seed_hex": AUTHORITY_SEED.hex(),
        "nonces_hex": [n.hex() for n in NONCES],
        "steps": steps,
        "records": records,
    }
    out = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-freshness.json"
    out.write_text(json.dumps(document, indent=1) + "\n")
    print(f"wrote {out} with {len(records)} records")


if __name__ == "__main__":
    main()
