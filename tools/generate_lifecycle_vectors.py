"""Generate the P7 lifecycle golden vectors (EXPERIMENTAL).

Deterministic fixed inputs: fixed key seeds, fixed event identities, fixed
times, and fixed commitment blinding factors injected through the test-only
seam. The generator drives the REAL lifecycle service, not a simulation:
every event in the file is a byte sequence the production transition path
committed through the authoritative store. Only randomness is replaced,
because randomness is not a language-divergence surface; the factor input
for each correction is recorded in the vector file, and both implementations
re-drive their own real services against the same inputs proving
byte-identical canonical artifacts, byte-identical proof bytes and
identically digested state histories. Regeneration must be byte-identical;
CI diffs catch drift.
"""

import json
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nacl.signing import SigningKey

from mandata.experimental import commitments as commitments_module
from mandata.experimental.artifacts import encode_artifact
from mandata.experimental.lifecycle import FactorCustody, LifecycleService
from mandata.experimental.lifecyclefold import fold_lifecycle_events
from mandata.experimental.lifecycleschemas import APPROVAL_ARTIFACT_SCHEMA
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload, verify_payload
from mandata.experimental.store import AuthoritativeStore

DOMAIN = "lifecycle-vector-domain"
BASE_MS = 1700000000000
CUSTOMER_SEED = bytes.fromhex("aa" * 32)
RECON_SEED = bytes.fromhex("bb" * 32)

# Fixed blinding factors, one per correction the scenario performs, in
# execution order. These are vector INPUTS: conformance vectors pin
# construction given fixed inputs, which is exactly the discipline the
# pre-existing commitment vectors use.
FACTORS = [sha256(f"lifecycle-vector-factor-{i}".encode()).digest() for i in range(1, 5)]


def factor_queue_patch():
    """Install the deterministic factor seam: each create_commitment call
    consumes the next fixed factor through the same internal construction
    the production path uses, so commitment math itself is unmodified."""
    queue = list(FACTORS)
    original_create = commitments_module.create_commitment

    def deterministic_create(profile, purpose, slot, context_bytes, content_bytes):
        if not queue:
            raise AssertionError("factor queue exhausted: scenario and vector inputs diverge")
        return commitments_module._create(profile, purpose, slot, context_bytes, content_bytes, queue.pop(0))

    commitments_module.create_commitment = deterministic_create
    return original_create


def registration_key_canonical(principal: str, authority: str, instruction: str) -> str:
    enc = lambda s: f"{len(s)}:{s}"
    return f"{enc(principal)}|{enc(authority)}|{enc(instruction)}"


def state_digest(state) -> str:
    """Canonical serialization of the complete fold state, hashed. The
    digest is the equivalence instrument: both languages implement this
    exact serialization in their vector harnesses, and any divergence in
    state reconstruction diverges the digest. Map keys sort; list order is
    insertion order in both implementations."""
    def hx(b):
        return b.hex() if b is not None else None

    registrations = []
    for key, value in state.registrations.items():
        if isinstance(key, tuple):
            canonical_key = registration_key_canonical(*key)
        else:
            canonical_key = key
        registrations.append([
            canonical_key,
            {
                "original_content_commitment": hx(value.original_content_commitment),
                "recurrence_authorization": value.recurrence_authorization,
                "entitlement_identity": value.entitlement_identity,
                "origination_mode": value.origination_mode,
                "position": value.position,
            },
        ])
    registrations.sort(key=lambda entry: entry[0])

    lineages = []
    for name, lin in state.lineages.items():
        lineages.append([
            name,
            {
                "state": lin.state,
                "origination_mode": lin.origination_mode,
                "recurring": lin.recurring,
                "head_version": hx(lin.head_version),
                "head_version_number": lin.head_version_number,
                "entitlement": lin.entitlement,
                "entitlement_holder": lin.entitlement_holder,
                "halt_reason": lin.halt_reason,
                "state_entered_at_ms": lin.state_entered_at_ms,
                "position": lin.position,
                "awaiting_reconciliation": list(lin.awaiting_reconciliation),
                "occurrences": [list(entry) for entry in lin.occurrences],
            },
        ])
    lineages.sort(key=lambda entry: entry[0])

    def vkey(v):
        return v.hex() if isinstance(v, (bytes, bytearray)) else v

    versions = []
    for key, ver in state.versions.items():
        versions.append([
            vkey(key),
            {
                "lineage": ver.lineage,
                "version_number": ver.version_number,
                "predecessor": hx(ver.predecessor),
                "content_commitment": hx(ver.content_commitment),
                "retired": ver.retired,
                "position": ver.position,
            },
        ])
    versions.sort(key=lambda entry: entry[0])

    approvals = []
    for approval_id, appr in state.approvals.items():
        approvals.append([
            approval_id,
            {
                "version_binding": hx(appr.version_binding),
                "approving_authority": appr.approving_authority,
                "valid_until_ms": appr.valid_until_ms,
                "occurrence_binding": appr.occurrence_binding,
                "consumed": appr.consumed,
                "consuming_authorization": appr.consuming_authorization,
                "position": appr.position,
            },
        ])
    approvals.sort(key=lambda entry: entry[0])

    attempts = []
    for tx, att in state.attempts.items():
        attempts.append([
            tx,
            {
                "lineage": att.lineage,
                "version": hx(att.version),
                "state": att.state,
                "authorization_identity": att.authorization_identity,
                "consumed_approval": att.consumed_approval,
                "claimant": att.claimant,
                "void_cause": att.void_cause,
                "authorized_at_ms": att.authorized_at_ms,
                "position": att.position,
            },
        ])
    attempts.sort(key=lambda entry: entry[0])

    observations = [
        {
            "transaction": obs.transaction,
            "lineage": obs.lineage,
            "outcome": obs.outcome,
            "evidence_commitment": hx(obs.evidence_commitment),
            "recorded_at_ms": obs.recorded_at_ms,
            "position": obs.position,
        }
        for obs in state.observations
    ]

    canonical = {
        "registrations": registrations,
        "lineages": lineages,
        "versions": versions,
        "approvals": approvals,
        "attempts": attempts,
        "observations": observations,
        "events_folded": state.events_folded,
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return sha256(blob).hexdigest()


def make_verifier(customer_vk):
    def verifier(act_bytes: bytes, proofs: dict):
        proof = (proofs or {}).get("authority")
        if proof is None:
            return "no authority proof presented"
        decision = verify_payload(
            customer_vk, proof, PROFILE_ED25519, "lifecycle-act", act_bytes,
            expected_signer="customer-authority",
        )
        return True if decision.valid else f"signature invalid: {decision.reason}"

    return verifier


def approval_bytes(version: bytes, approval_id: str, valid_until: int, occurrence: str | None = None) -> bytes:
    return encode_artifact(
        APPROVAL_ARTIFACT_SCHEMA,
        {
            "approval_identity": approval_id,
            "trust_domain": DOMAIN,
            "version_binding": version,
            "approving_authority": "customer-authority",
            "valid_until_ms": valid_until,
            "occurrence_binding": occurrence,
        },
    )


class VectorPresentTense:
    """The vector run's present-tense composition: pass-through
    determinations, identically implemented in both languages. What the
    vectors pin is that the consumption happens inside the boundary in both
    implementations; the determination logic itself is owned elsewhere."""

    def mandate_validity(self, *, state, lineage, version, transaction, now_ms):
        return True

    def revocation_effectiveness(self, *, state, lineage, version, transaction, now_ms):
        return True

    def anchoring_assurance(self, *, state, lineage, version, transaction, now_ms):
        return True


def content(seed: str) -> bytes:
    return f"canonical-instruction:{seed}".encode()




def build_scenario():
    """The scripted scenario as data. Every step carries its complete
    inputs so both languages re-drive their real services identically.
    `correct` steps reference their factor by index into the vector file's
    factor list. Times are explicit per step, never derived."""
    steps = [
        # One-shot lineage: full happy path through supersession, execution
        # and reversal.
        {"op": "register", "event_id": "evt-001", "principal": "principal-1",
         "authority": "authority-1", "instruction": "instruction-1", "entitlement": "lineage-1",
         "recurring": False, "content_seed": "original-1", "authenticated": True, "now_ms": BASE_MS},
        {"op": "lineage", "event_id": "evt-002", "lineage": "lineage-1",
         "principal": "principal-1", "authority": "authority-1", "instruction": "instruction-1",
         "now_ms": BASE_MS + 1000},
        {"op": "correct", "event_id": "evt-003", "lineage": "lineage-1", "content_seed": "l1-v1",
         "factor_index": 0, "now_ms": BASE_MS + 2000},
        {"op": "intake", "event_id": "evt-004", "approval_id": "approval-1",
         "version_of": {"lineage": "lineage-1"}, "valid_until": BASE_MS + 10 ** 8,
         "now_ms": BASE_MS + 3000},
        {"op": "authorize", "event_id": "evt-005", "transaction": "tx-1", "lineage": "lineage-1",
         "approval_id": "approval-1", "authorization_id": "authz-tx-1",
         "now_ms": BASE_MS + 4000},
        {"op": "correct", "event_id": "evt-006", "lineage": "lineage-1", "content_seed": "l1-v2",
         "factor_index": 1, "now_ms": BASE_MS + 5000},
        # The exclusive-expiry boundary, pinned in cross-language bytes:
        # approval-2 expires at BASE_MS + 8001, and BOTH the authorization
        # consuming it and the claim re-verifying it commit at exactly
        # valid_until - 1, the last valid instant. The exact instant itself
        # and the instant after are refusal paths pinned in the mirrored
        # unit suites of both languages; what the vector corpus proves is
        # that both implementations accept at the identical final instant
        # with byte-identical events, because one validity convention
        # diverging by a single millisecond anywhere would diverge the
        # state history here.
        {"op": "intake", "event_id": "evt-007", "approval_id": "approval-2",
         "version_of": {"lineage": "lineage-1"}, "valid_until": BASE_MS + 8001,
         "now_ms": BASE_MS + 6000},
        {"op": "authorize", "event_id": "evt-008", "transaction": "tx-2", "lineage": "lineage-1",
         "approval_id": "approval-2", "authorization_id": "authz-tx-2",
         "now_ms": BASE_MS + 8000},
        {"op": "claim", "event_id": "evt-009", "transaction": "tx-2", "claimant": "dispatcher-1",
         "now_ms": BASE_MS + 8000},
        {"op": "observe", "event_id": "evt-010", "transaction": "tx-2", "outcome": "execution",
         "evidence_seed": "evidence-tx-2", "now_ms": BASE_MS + 9000},
        {"op": "execute", "event_id": "evt-011", "transaction": "tx-2", "now_ms": BASE_MS + 10000},
        {"op": "reversal", "event_id": "evt-012", "transaction": "tx-2", "now_ms": BASE_MS + 11000},
        # Recurring lineage: per-occurrence conservation.
        {"op": "register", "event_id": "evt-013", "principal": "principal-2",
         "authority": "authority-1", "instruction": "instruction-2", "entitlement": "lineage-2",
         "recurring": True, "content_seed": "original-2", "authenticated": True, "now_ms": BASE_MS + 12000},
        {"op": "lineage", "event_id": "evt-014", "lineage": "lineage-2",
         "principal": "principal-2", "authority": "authority-1", "instruction": "instruction-2",
         "now_ms": BASE_MS + 13000},
        {"op": "correct", "event_id": "evt-015", "lineage": "lineage-2", "content_seed": "l2-v1",
         "factor_index": 2, "now_ms": BASE_MS + 14000},
        {"op": "intake", "event_id": "evt-016", "approval_id": "approval-jan",
         "version_of": {"lineage": "lineage-2"}, "valid_until": BASE_MS + 10 ** 8,
         "occurrence": "2027-01", "now_ms": BASE_MS + 14500},
        {"op": "authorize", "event_id": "evt-017", "transaction": "tx-jan", "lineage": "lineage-2",
         "approval_id": "approval-jan", "authorization_id": "authz-jan", "occurrence": "2027-01",
         "now_ms": BASE_MS + 15000},
        {"op": "claim", "event_id": "evt-018", "transaction": "tx-jan", "claimant": "dispatcher-1",
         "now_ms": BASE_MS + 16000},
        {"op": "execute", "event_id": "evt-019", "transaction": "tx-jan", "now_ms": BASE_MS + 17000},
        {"op": "intake", "event_id": "evt-020", "approval_id": "approval-feb",
         "version_of": {"lineage": "lineage-2"}, "valid_until": BASE_MS + 10 ** 8,
         "occurrence": "2027-02", "now_ms": BASE_MS + 17500},
        {"op": "authorize", "event_id": "evt-021", "transaction": "tx-feb", "lineage": "lineage-2",
         "approval_id": "approval-feb", "authorization_id": "authz-feb", "occurrence": "2027-02",
         "now_ms": BASE_MS + 18000},
        # Cancellation with post-cancellation settlement observation:
        # terminal lifecycle status preserved, financial history append-only.
        {"op": "register", "event_id": "evt-022", "principal": "principal-3",
         "authority": "authority-1", "instruction": "instruction-3", "entitlement": "lineage-3",
         "recurring": False, "content_seed": "original-3", "authenticated": True, "now_ms": BASE_MS + 19000},
        {"op": "lineage", "event_id": "evt-023", "lineage": "lineage-3",
         "principal": "principal-3", "authority": "authority-1", "instruction": "instruction-3",
         "now_ms": BASE_MS + 20000},
        {"op": "correct", "event_id": "evt-024", "lineage": "lineage-3", "content_seed": "l3-v1",
         "factor_index": 3, "now_ms": BASE_MS + 21000},
        {"op": "authorize", "event_id": "evt-025", "transaction": "tx-3", "lineage": "lineage-3",
         "approval_id": None, "authorization_id": "authz-tx-3", "now_ms": BASE_MS + 22000},
        {"op": "claim", "event_id": "evt-026", "transaction": "tx-3", "claimant": "dispatcher-1",
         "now_ms": BASE_MS + 23000},
        {"op": "cancel", "event_id": "evt-027", "lineage": "lineage-3", "now_ms": BASE_MS + 24000},
        {"op": "observe", "event_id": "evt-028", "transaction": "tx-3", "outcome": "execution",
         "evidence_seed": None, "now_ms": BASE_MS + 25000},
        # The termination-versus-reconciliation correction, pinned cross-language:
        # cancelled, ineligible, awaiting reconciliation, then authenticated
        # evidence arrives. Resolution completes the dispatch and financial
        # record while the terminal lifecycle state is never overwritten.
        {"op": "execute", "event_id": "evt-029", "transaction": "tx-3", "now_ms": BASE_MS + 26000},
    ]
    return steps


def execute_scenario(steps):
    """Drive the real Python service through the scenario, recording every
    committed event's bytes, proofs and the state digest after each step.
    Refusals are scenario bugs: the vector scenario is a positive path by
    construction, and negative paths are pinned in the unit suites."""
    original_create = factor_queue_patch()
    try:
        store = AuthoritativeStore()
        custody = FactorCustody()
        customer_sk = SigningKey(CUSTOMER_SEED)
        recon_sk = SigningKey(RECON_SEED)
        verifier = make_verifier(customer_sk.verify_key)
        recon_vk = recon_sk.verify_key

        def reconciliation_verifier(*, transaction, outcome, evidence, state):
            payload = f"{transaction}:{outcome}".encode()
            decision = verify_payload(
                recon_vk, evidence, PROFILE_ED25519, "reconciliation-outcome", payload,
                expected_signer="reconciliation-authority",
            )
            return True if decision.valid else f"evidence invalid: {decision.reason}"

        service = LifecycleService(
            store, custody, trust_domain=DOMAIN, authority_verifier=verifier,
            present_tense=VectorPresentTense(), reconciliation_verifier=reconciliation_verifier,
        )

        def recon_evidence(transaction: str, outcome: str) -> bytes:
            payload = f"{transaction}:{outcome}".encode()
            return sign_payload(
                recon_sk, PROFILE_ED25519, "reconciliation-outcome", "reconciliation-authority", 1, payload
            )

        def sign(act_bytes: bytes) -> dict:
            return {
                "authority": sign_payload(
                    customer_sk, PROFILE_ED25519, "lifecycle-act", "customer-authority", 1, act_bytes
                )
            }

        records = []
        for step in steps:
            now = step["now_ms"]
            op = step["op"]
            if op == "register":
                outcome = service.register_origination(
                    event_id=step["event_id"],
                    principal_identity=step["principal"],
                    origination_authority=step["authority"],
                    instruction_identifier=step["instruction"],
                    original_content_commitment=sha256(content(step["content_seed"])).digest(),
                    recurrence_authorization=step["recurring"],
                    entitlement_identity=step["entitlement"],
                    authenticated=step["authenticated"],
                    proofs=None,
                    now_ms=now,
                    sign=sign if step["authenticated"] else None,
                )
            elif op == "lineage":
                outcome = service.register_lineage(
                    event_id=step["event_id"],
                    lineage=step["lineage"],
                    principal_identity=step["principal"],
                    origination_authority=step["authority"],
                    instruction_identifier=step["instruction"],
                    recurring=step.get("recurring", False),
                    proofs=None,
                    now_ms=now,
                )
            elif op == "correct":
                outcome = service.correct(
                    event_id=step["event_id"],
                    lineage=step["lineage"],
                    content_bytes=content(step["content_seed"]),
                    proofs=None,
                    now_ms=now,
                    sign=sign,
                )
            elif op == "intake":
                state = fold_lifecycle_events(store.events_to())
                version = state.lineages[step["version_of"]["lineage"]].head_version
                outcome = service.intake_approval(
                    event_id=step["event_id"],
                    approval_bytes=approval_bytes(
                        version, step["approval_id"], step["valid_until"], step.get("occurrence")
                    ),
                    proofs=None,
                    now_ms=now,
                    sign=sign,
                )
            elif op == "authorize":
                state = fold_lifecycle_events(store.events_to())
                version = state.lineages[step["lineage"]].head_version
                outcome = service.authorize(
                    event_id=step["event_id"],
                    transaction=step["transaction"],
                    lineage=step["lineage"],
                    version=version,
                    approval_identity=step["approval_id"],
                    authorization_identity=step["authorization_id"],
                    now_ms=now,
                    occurrence_identity=step.get("occurrence"),
                )
            elif op == "claim":
                outcome = service.claim(
                    event_id=step["event_id"],
                    transaction=step["transaction"],
                    claimant=step["claimant"],
                    now_ms=now,
                )
            elif op == "observe":
                evidence = (
                    sha256(content(step["evidence_seed"])).digest() if step.get("evidence_seed") else None
                )
                outcome = service.record_observation(
                    event_id=step["event_id"],
                    transaction=step["transaction"],
                    outcome=step["outcome"],
                    evidence_commitment=evidence,
                    now_ms=now,
                )
            elif op == "execute":
                outcome = service.apply_execution(
                    event_id=step["event_id"], transaction=step["transaction"],
                    reconciliation_evidence=recon_evidence(step["transaction"], "execution"), now_ms=now
                )
            elif op == "reversal":
                outcome = service.apply_reversal(
                    event_id=step["event_id"], transaction=step["transaction"],
                    reconciliation_evidence=recon_evidence(step["transaction"], "reversal"), now_ms=now
                )
            elif op == "cancel":
                outcome = service.cancel(
                    event_id=step["event_id"],
                    lineage=step["lineage"],
                    proofs=None,
                    now_ms=now,
                    sign=sign,
                )
            else:
                raise AssertionError(f"unknown scenario op {op}")

            if not outcome.accepted:
                raise AssertionError(f"scenario step {step['event_id']} ({op}) refused: {outcome.refusal}")

            applied = store.events_to()[-1]
            state = fold_lifecycle_events(store.events_to())
            records.append({
                "event_id": step["event_id"],
                "position": applied.position,
                "event_bytes_hex": applied.event_bytes.hex(),
                "proofs": {role: proof.hex() for role, proof in applied.proofs.items()},
                "applied_at_ms": applied.applied_at_ms,
                "state_digest": state_digest(state),
            })
        return records
    finally:
        commitments_module.create_commitment = original_create


def main():
    steps = build_scenario()
    records = execute_scenario(steps)
    document = {
        "format": "experimental-lifecycle-vectors-v1",
        "trust_domain": DOMAIN,
        "customer_seed_hex": CUSTOMER_SEED.hex(),
        "recon_seed_hex": RECON_SEED.hex(),
        "factors_hex": [f.hex() for f in FACTORS],
        "steps": steps,
        "records": records,
    }
    out = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "experimental-lifecycle.json"
    out.write_text(json.dumps(document, indent=1) + "\n")
    print(f"wrote {out} with {len(records)} records")


if __name__ == "__main__":
    main()
