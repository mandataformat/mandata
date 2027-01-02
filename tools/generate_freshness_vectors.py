"""Generate the P8 freshness golden vectors (EXPERIMENTAL).

Deterministic fixed inputs: fixed artifact content seeds, fixed event
identities, fixed times and fixed challenge nonces injected through the
randomness seam. The generator drives the REAL freshness service, not a
simulation: every event in the file is a byte sequence the registry
committed through the authoritative store. Only randomness is replaced,
because randomness is not a language-divergence surface; the nonce input
for each minting is recorded in the vector file, and both implementations
re-drive their own real services against the same inputs proving
byte-identical canonical events and identically digested state histories.
Regeneration must be byte-identical; CI diffs catch drift.

The verifier composition is a deterministic content-shape rule, identical
in both languages: the vectors pin freshness semantics, not signature
verification, which the lifecycle and signature vector corpora already
pin. The scenario is positive-path by construction; negative paths are
pinned in the mirrored unit suites of both languages.
"""

import json
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandata.experimental.freshness import FreshnessService
from mandata.experimental.freshnessfold import fold_freshness_events
from mandata.experimental.store import AuthoritativeStore

DOMAIN = "freshness-vector-domain"
BASE_MS = 1700000000000
ARTIFACT_PREFIX = b"freshness-vector-artifact:"

# Fixed nonces, one per challenge minting the scenario performs, in
# execution order. These are vector INPUTS: conformance vectors pin
# construction given fixed inputs, and the confinement of deterministic
# generation to conformance tooling is exactly the discipline the
# contract requires.
NONCES = [sha256(f"freshness-vector-nonce-{i}".encode()).digest() for i in range(1, 4)]


def vector_verifier(artifact_bytes: bytes, proofs) -> object:
    """The pass-through composition of the vector run, identically
    implemented in both languages. Authentication itself is owned by the
    signature layer and pinned in its own corpus; what the freshness
    vectors pin is that both implementations evaluate the same registry
    semantics over authenticated inputs."""
    if artifact_bytes.startswith(ARTIFACT_PREFIX):
        return True
    return "artifact outside the vector trust shape"


def artifact(seed: str) -> bytes:
    return ARTIFACT_PREFIX + seed.encode()


def state_digest(state) -> str:
    """Canonical serialization of the complete fold state, hashed. The
    digest is the equivalence instrument: both languages implement this
    exact serialization in their vector harnesses, and any divergence in
    state reconstruction diverges the digest. Map keys sort; the json
    shape matches canonical-json exactly."""

    def hx(b):
        return b.hex() if b is not None else None

    registrations = sorted(
        [
            identity,
            {
                "content_binding": facts.content_binding.hex(),
                "context_binding": facts.context_binding,
                "position": facts.position,
            },
        ]
        for identity, facts in state.registrations.items()
    )
    consumptions = sorted(
        [
            identity,
            {
                "content_binding": facts.content_binding.hex(),
                "context_binding": facts.context_binding,
                "position": facts.position,
            },
        ]
        for identity, facts in state.consumptions.items()
    )
    conflicts = sorted(
        [
            identity,
            {
                "conflicting_content_binding": facts.conflicting_content_binding.hex(),
                "position": facts.position,
                "consumption_preceded": facts.consumption_preceded,
            },
        ]
        for identity, facts in state.conflicts.items()
    )
    marks = sorted([[scope, signal] for scope, signal in state.marks.items()])
    challenges = sorted(
        [
            identity,
            {
                "verifier_identity": facts.verifier_identity,
                "purpose": facts.purpose,
                "opening_ms": facts.opening_ms,
                "closing_ms": facts.closing_ms,
                "content_binding": facts.content_binding.hex(),
                "minted_position": facts.minted_position,
                "consumed_position": facts.consumed_position,
                "consumed_context_binding": facts.consumed_context_binding,
            },
        ]
        for identity, facts in state.challenges.items()
    )
    evidence = sorted(
        [
            identity,
            {
                "content_binding": facts.content_binding.hex(),
                "opening_ms": facts.opening_ms,
                "closing_ms": facts.closing_ms,
                "position": facts.position,
            },
        ]
        for identity, facts in state.evidence.items()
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
    """The scripted scenario as data. Every step carries its complete
    inputs so both languages re-drive their real services identically.
    `mint` steps reference their nonce by index into the vector file's
    nonce list. Times are explicit per step, never derived. The scenario
    is positive-path: every step commits, because what the corpus proves
    is byte-identical construction and reconstruction of committed
    history; refusal paths are unit-suite territory."""
    steps = [
        # Two-phase consumption: plain registration then consumption.
        {"op": "register", "event_id": "evt-001", "artifact_identity": "artifact-1",
         "content_seed": "content-1", "context": None, "now_ms": BASE_MS},
        {"op": "consume", "event_id": "evt-002", "artifact_identity": "artifact-1",
         "content_seed": "content-1", "context": "dispatch-1", "now_ms": BASE_MS + 100},
        # Context-bound registration consumed in its bound context.
        {"op": "register", "event_id": "evt-003", "artifact_identity": "artifact-2",
         "content_seed": "content-2", "context": "ctx-alpha", "now_ms": BASE_MS + 200},
        {"op": "consume", "event_id": "evt-004", "artifact_identity": "artifact-2",
         "content_seed": "content-2", "context": "ctx-alpha", "now_ms": BASE_MS + 300},
        # Conflict before consumption: the evidence act commits while no
        # authority effect ever exists under the identity.
        {"op": "register", "event_id": "evt-005", "artifact_identity": "artifact-3",
         "content_seed": "content-3a", "context": None, "now_ms": BASE_MS + 400},
        {"op": "register", "event_id": "evt-006", "artifact_identity": "artifact-3",
         "content_seed": "content-3b", "context": None, "now_ms": BASE_MS + 500},
        # Conflict after consumption: the original effect is preserved
        # history and the conflict record commits after it.
        {"op": "register", "event_id": "evt-007", "artifact_identity": "artifact-4",
         "content_seed": "content-4a", "context": None, "now_ms": BASE_MS + 600},
        {"op": "consume", "event_id": "evt-008", "artifact_identity": "artifact-4",
         "content_seed": "content-4a", "context": "dispatch-4", "now_ms": BASE_MS + 700},
        {"op": "consume", "event_id": "evt-009", "artifact_identity": "artifact-4",
         "content_seed": "content-4b", "context": "dispatch-4", "now_ms": BASE_MS + 800},
        # Challenge lifecycle: minting pins the window arithmetic in
        # canonical bytes, consumption pins the single-use act.
        {"op": "mint", "event_id": "evt-010", "verifier": "verifier-1", "purpose": "presentation",
         "valid_for_ms": 5000, "nonce_index": 0, "now_ms": BASE_MS + 1000},
        {"op": "consume-challenge", "event_id": "evt-011", "nonce_index": 0,
         "expected_verifier": "verifier-1", "expected_purpose": "presentation",
         "context": "proof-1", "now_ms": BASE_MS + 1100},
        # The exclusive-expiry boundary, pinned in cross-language bytes:
        # the second challenge commits its consumption at exactly
        # closing - 1, the last valid instant. One validity convention
        # diverging by a single millisecond anywhere would diverge the
        # committed history here.
        {"op": "mint", "event_id": "evt-012", "verifier": "verifier-2", "purpose": "presentation",
         "valid_for_ms": 1000, "nonce_index": 1, "now_ms": BASE_MS + 2000},
        {"op": "consume-challenge", "event_id": "evt-013", "nonce_index": 1,
         "expected_verifier": "verifier-2", "expected_purpose": "presentation",
         "context": "proof-2", "now_ms": BASE_MS + 2999},
        # Evidence admission: the attestation-intake separation pinned in
        # committed bytes. The first admission is inside its window, the
        # second arrives expired and commits anyway, because retention of
        # authentic evidence is unconditional and expiry governs exactly
        # one determination, never admission.
        {"op": "admit-evidence", "event_id": "evt-013a", "evidence_identity": "evidence-1",
         "content_seed": "settlement-observation-1", "opening_ms": BASE_MS + 2500,
         "closing_ms": BASE_MS + 4000, "now_ms": BASE_MS + 3000},
        {"op": "admit-evidence", "event_id": "evt-013b", "evidence_identity": "evidence-2",
         "content_seed": "settlement-observation-2", "opening_ms": BASE_MS + 1000,
         "closing_ms": BASE_MS + 2500, "now_ms": BASE_MS + 3100},
        # Monotonic marks: strictly exceeding advances commit in order.
        {"op": "mark", "event_id": "evt-014", "scope": "revalidation:mandate-1",
         "signal": 100, "content_seed": "signal-100", "now_ms": BASE_MS + 3200},
        {"op": "mark", "event_id": "evt-015", "scope": "revalidation:mandate-1",
         "signal": 200, "content_seed": "signal-200", "now_ms": BASE_MS + 3300},
        {"op": "mark", "event_id": "evt-016", "scope": "revocation:credential-9",
         "signal": 42, "content_seed": "signal-42", "now_ms": BASE_MS + 3400},
    ]
    return steps


def execute_scenario(steps):
    """Drive the real Python service through the scenario, recording
    every committed event's bytes and the state digest after each step.
    Refusals are scenario bugs: the vector scenario is a positive path by
    construction, and negative paths are pinned in the unit suites."""
    store = AuthoritativeStore()
    service = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=vector_verifier)

    minted = {}  # nonce index -> artifact bytes

    def randomness_factory(nonce_index):
        def source(size):
            nonce = NONCES[nonce_index]
            assert len(nonce) == size
            return nonce
        return source

    records = []
    for step in steps:
        now = step["now_ms"]
        op = step["op"]
        if op == "register":
            outcome = service.register_artifact(
                event_id=step["event_id"],
                artifact_identity=step["artifact_identity"],
                artifact_bytes=artifact(step["content_seed"]),
                context_binding=step.get("context"),
                now_ms=now,
            )
        elif op == "consume":
            outcome = service.consume_artifact(
                event_id=step["event_id"],
                artifact_identity=step["artifact_identity"],
                artifact_bytes=artifact(step["content_seed"]),
                context_binding=step["context"],
                now_ms=now,
            )
        elif op == "mint":
            outcome, artifact_bytes = service.mint_challenge(
                event_id=step["event_id"],
                verifier_identity=step["verifier"],
                purpose=step["purpose"],
                valid_for_ms=step["valid_for_ms"],
                now_ms=now,
                randomness=randomness_factory(step["nonce_index"]),
            )
            if artifact_bytes is not None:
                minted[step["nonce_index"]] = artifact_bytes
        elif op == "consume-challenge":
            outcome = service.consume_challenge(
                event_id=step["event_id"],
                challenge_bytes=minted[step["nonce_index"]],
                expected_verifier=step["expected_verifier"],
                expected_purpose=step["expected_purpose"],
                context_binding=step["context"],
                now_ms=now,
            )
        elif op == "admit-evidence":
            outcome = service.admit_evidence(
                event_id=step["event_id"],
                evidence_identity=step["evidence_identity"],
                evidence_bytes=artifact(step["content_seed"]),
                opening_ms=step["opening_ms"],
                closing_ms=step["closing_ms"],
                now_ms=now,
            ).outcome
        elif op == "mark":
            outcome = service.advance_mark(
                event_id=step["event_id"],
                mark_scope=step["scope"],
                ordering_signal=step["signal"],
                artifact_bytes=artifact(step["content_seed"]),
                now_ms=now,
                permissibility=lambda *args: None,
            )
        else:
            raise AssertionError(f"unknown scenario op {op}")

        # Positive-path precision: every step commits an event, but the
        # conflict steps report conflict-refused because the committed
        # event is evidence, never an authority effect. The registry
        # history growing is the invariant; the disposition vocabulary is
        # pinned exactly in the unit suites.
        if not outcome.committed and outcome.disposition != "conflict-refused":
            raise AssertionError(f"scenario step {step['event_id']} ({op}) did not commit: {outcome.refusal}")

        applied = store.events_to()[-1]
        state = fold_freshness_events(store.events_to())
        records.append({
            "event_id": step["event_id"],
            "position": applied.position,
            "event_bytes_hex": applied.event_bytes.hex(),
            "applied_at_ms": applied.applied_at_ms,
            "state_digest": state_digest(state),
        })
    return records


def main():
    steps = build_scenario()
    records = execute_scenario(steps)
    document = {
        "format": "experimental-freshness-vectors-v1",
        "trust_domain": DOMAIN,
        "nonces_hex": [n.hex() for n in NONCES],
        "steps": steps,
        "records": records,
    }
    out = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-freshness.json"
    out.write_text(json.dumps(document, indent=1) + "\n")
    print(f"wrote {out} with {len(records)} records")


if __name__ == "__main__":
    main()
