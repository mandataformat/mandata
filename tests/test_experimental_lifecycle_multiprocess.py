"""P7 multi-process concurrency conformance (EXPERIMENTAL).

The contract requirement these tests demonstrate: lifecycle decisions
evaluate against authoritative persisted state, never process-local
copies, and linearization is a property of the deployment's store
serialization across PROCESSES, not merely threads. The pre-existing
parity-work limitation is directly load-bearing here: processes sharing
one store do not observe each other's in-memory state, so any lifecycle
check evaluated over process-local copies would serialize correctly per
process and diverge across them. These tests run real worker processes
against one shared SQLite-backed store and pin the conservation outcomes.
"""

import multiprocessing
import os
import tempfile

import pytest

from mandata.experimental.lifecycle import FactorCustody, LifecycleService, SqliteFactorPersistence
from mandata.experimental.lifecyclefold import fold_lifecycle_events
from mandata.experimental.sqlitestore import SqliteAuthoritativeStore

NOW = 1_700_000_000_000
DOMAIN = "multiprocess-test"

# Deterministic test keys shared across worker processes: real signature
# verification everywhere, because the actor wall is never decoration,
# not even in a serialization-focused campaign.
CUSTOMER_SEED = b"\x01" * 32


def make_verifier():
    from nacl.signing import SigningKey

    from mandata.experimental.signatures import PROFILE_ED25519, verify_payload

    vk = SigningKey(CUSTOMER_SEED).verify_key

    def verifier(act_bytes: bytes, proofs: dict):
        proof = (proofs or {}).get("authority")
        if proof is None:
            return "no authority proof presented"
        decision = verify_payload(vk, proof, PROFILE_ED25519, "lifecycle-act", act_bytes, expected_signer="customer-authority")
        return True if decision.valid else f"signature invalid: {decision.reason}"

    return verifier


def sign_as_customer(act_bytes: bytes) -> dict:
    from nacl.signing import SigningKey

    from mandata.experimental.signatures import PROFILE_ED25519, sign_payload

    return {"authority": sign_payload(SigningKey(CUSTOMER_SEED), PROFILE_ED25519, "lifecycle-act", "customer-authority", 1, act_bytes)}


class _PassingPresentTense:
    """The campaign's present-tense composition: each worker process wires
    its own, because the composition is consumed inside the serialized
    boundary and multi-process conservation is exactly what it must not
    weaken. The determinations themselves are harness stand-ins; what the
    campaign proves is that their consumption does not open a race."""

    def mandate_validity(self, *, state, lineage, version, transaction, now_ms):
        return True

    def revocation_effectiveness(self, *, state, lineage, version, transaction, now_ms):
        return True

    def anchoring_assurance(self, *, state, lineage, version, transaction, now_ms):
        return True


def make_service(store, custody_path):
    """One worker's service composition. Custody is DURABLE and shared
    across every process through one backend, which is exactly the
    production-shaped composition the custody architecture describes: the
    version-recording process persists opening material before its
    commit, and the dispatching processes recover it through the same
    durable backend, because the claim boundary now refuses dispatch
    whose mandatory custody material is unavailable. Ephemeral custody
    cannot cross a process boundary at all, which is precisely why the
    enforcement distinguishes it."""
    custody = FactorCustody(persistence=SqliteFactorPersistence(custody_path))
    return LifecycleService(
        store, custody, trust_domain=DOMAIN, authority_verifier=make_verifier(),
        present_tense=_PassingPresentTense(),
    )


def _content(seed: str) -> bytes:
    return f"canonical-instruction:{seed}".encode()


def _setup_lineage(path: str, custody_path: str) -> bytes:
    """One process plants the lineage: registration, lineage, one version,
    one approval-free authorization ready to claim. Returns the version."""
    import hashlib

    store = SqliteAuthoritativeStore(path)
    service = make_service(store, custody_path)
    commitment = hashlib.sha256(_content("original")).digest()
    assert service.register_origination(
        event_id="reg-1", principal_identity="p", origination_authority="a",
        instruction_identifier="i", original_content_commitment=commitment,
        recurrence_authorization=False, entitlement_identity="lineage-1",
        authenticated=False, proofs=None, now_ms=NOW,
    ).accepted
    assert service.register_lineage(
        event_id="lin-1", lineage="lineage-1", principal_identity="p",
        origination_authority="a", instruction_identifier="i", recurring=False,
        proofs=None, now_ms=NOW,
    ).accepted
    outcome = service.correct(event_id="ver-1", lineage="lineage-1", content_bytes=_content("v1"), proofs=None, now_ms=NOW, sign=sign_as_customer)
    assert outcome.accepted, outcome.refusal
    state = fold_lifecycle_events(store.events_to())
    version = state.lineages["lineage-1"].head_version
    assert service.authorize(
        event_id="authz-1", transaction="tx-1", lineage="lineage-1", version=version,
        approval_identity=None, authorization_identity="authz-tx-1", now_ms=NOW,
    ).accepted
    store.close()
    return version


def _claim_worker(path: str, custody_path: str, worker: int, result_queue) -> None:
    """One worker process attempting exactly one claim. Every worker races
    the same transaction; exactly one may win, ever."""
    try:
        store = SqliteAuthoritativeStore(path)
        service = make_service(store, custody_path)
        outcome = service.claim(
            event_id=f"claim-w{worker}", transaction="tx-1",
            claimant=f"worker-{worker}", now_ms=NOW + 1000,
        )
        store.close()
        result_queue.put(("claim", worker, outcome.accepted))
    except Exception as exc:  # noqa: BLE001 - process boundary evidence
        result_queue.put(("error", worker, f"{type(exc).__name__}: {exc}"))


def _authorize_worker(path: str, custody_path: str, worker: int, version: bytes, result_queue) -> None:
    """One worker process attempting a fresh authorization against the
    same one-shot lineage with no approval requirement."""
    try:
        store = SqliteAuthoritativeStore(path)
        service = make_service(store, custody_path)
        outcome = service.authorize(
            event_id=f"authz-w{worker}", transaction=f"tx-w{worker}", lineage="lineage-1",
            version=version, approval_identity=None,
            authorization_identity=f"authz-w{worker}", now_ms=NOW + 1000,
            occurrence_identity=None,
        )
        store.close()
        result_queue.put(("authorize", worker, outcome.accepted))
    except Exception as exc:  # noqa: BLE001
        result_queue.put(("error", worker, f"{type(exc).__name__}: {exc}"))


@pytest.fixture()
def store_path():
    tmp = tempfile.mkdtemp(prefix="p7-mp-")
    yield os.path.join(tmp, "shared.db")


@pytest.mark.skipif(os.name == "nt", reason="process spawn semantics differ on Windows")
class TestMultiProcessConservation:
    def test_parallel_claims_exactly_one_winner_across_processes(self):
        with tempfile.TemporaryDirectory(prefix="p7-mp-") as tmp:
            path = os.path.join(tmp, "shared.db")
            custody_path = os.path.join(tmp, "custody.db")
            _setup_lineage(path, custody_path)
            result_queue = multiprocessing.Queue()
            workers = [
                multiprocessing.Process(target=_claim_worker, args=(path, custody_path, i, result_queue))
                for i in range(4)
            ]
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=60)
            results = [result_queue.get() for _ in range(4)]
            errors = [r for r in results if r[0] == "error"]
            assert not errors, f"worker errors: {errors}"
            winners = [r for r in results if r[2] is True]
            # THE conservation property, demonstrated across processes:
            # one live claimant per attempt, however many processes race.
            assert len(winners) == 1, f"expected exactly one claim winner across processes, got {len(winners)}: {results}"
            # and the shared authoritative state agrees
            store = SqliteAuthoritativeStore(path)
            state = fold_lifecycle_events(store.events_to())
            assert state.attempts["tx-1"].state == "claimed"
            assert state.lineages["lineage-1"].entitlement == "blocked"
            store.close()

    def test_parallel_authorizations_exactly_one_entitlement_across_processes(self):
        with tempfile.TemporaryDirectory(prefix="p7-mp-") as tmp:
            path = os.path.join(tmp, "shared.db")
            custody_path = os.path.join(tmp, "custody.db")
            # plant registration, lineage and version but NO authorization:
            # the workers race to create the first one
            import hashlib

            store = SqliteAuthoritativeStore(path)
            service = make_service(store, custody_path)
            commitment = hashlib.sha256(_content("original")).digest()
            service.register_origination(
                event_id="reg-1", principal_identity="p", origination_authority="a",
                instruction_identifier="i", original_content_commitment=commitment,
                recurrence_authorization=False, entitlement_identity="lineage-1",
                authenticated=False, proofs=None, now_ms=NOW,
            )
            service.register_lineage(
                event_id="lin-1", lineage="lineage-1", principal_identity="p",
                origination_authority="a", instruction_identifier="i", recurring=False,
                proofs=None, now_ms=NOW,
            )
            service.correct(event_id="ver-1", lineage="lineage-1", content_bytes=_content("v1"), proofs=None, now_ms=NOW, sign=sign_as_customer)
            state = fold_lifecycle_events(store.events_to())
            version = state.lineages["lineage-1"].head_version
            store.close()

            result_queue = multiprocessing.Queue()
            workers = [
                multiprocessing.Process(target=_authorize_worker, args=(path, custody_path, i, version, result_queue))
                for i in range(4)
            ]
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=60)
            results = [result_queue.get() for _ in range(4)]
            errors = [r for r in results if r[0] == "error"]
            assert not errors, f"worker errors: {errors}"
            winners = [r for r in results if r[2] is True]
            # no one-shot lineage ever carries multiple simultaneously
            # exercisable entitlements, across processes, full stop
            assert len(winners) == 1, f"expected exactly one authorization winner, got {len(winners)}: {results}"
