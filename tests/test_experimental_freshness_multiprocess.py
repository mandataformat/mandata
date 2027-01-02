"""P8 multi-process concurrency conformance (EXPERIMENTAL).

The contract requirement these tests demonstrate: single-use conservation
holds across PROCESSES sharing one authoritative store, never merely
across threads, because process-local registry copies would serialize
correctly per process and diverge across them. Real worker processes
race consumption of one artifact and one challenge against one shared
SQLite-backed store, with real signature verification everywhere: the
actor wall is never decoration, not even in a serialization campaign.
"""

import multiprocessing
import tempfile

from mandata.experimental.freshness import FreshnessService
from mandata.experimental.freshnessfold import fold_freshness_events
from mandata.experimental.sqlitestore import SqliteAuthoritativeStore

DOMAIN = "freshness-multiprocess"
AUTHORITY_SEED = b"\x07" * 32


def make_verifier():
    from nacl.signing import SigningKey

    from mandata.experimental.signatures import PROFILE_ED25519, verify_payload

    vk = SigningKey(AUTHORITY_SEED).verify_key

    def verifier(artifact_bytes: bytes, proofs: dict):
        proof = (proofs or {}).get("authority")
        if proof is None:
            return "no authority proof presented"
        decision = verify_payload(vk, proof, PROFILE_ED25519, "freshness-artifact", artifact_bytes, expected_signer="test-authority")
        return True if decision.valid else f"signature invalid: {decision.reason}"

    return verifier


def sign_artifact(artifact_bytes: bytes) -> dict:
    from nacl.signing import SigningKey

    from mandata.experimental.signatures import PROFILE_ED25519, sign_payload

    return {"authority": sign_payload(SigningKey(AUTHORITY_SEED), PROFILE_ED25519, "freshness-artifact", "test-authority", 1, artifact_bytes)}


def consume_worker(path, artifact_identity, artifact_bytes, worker_index, queue):
    """One racing worker. Each process builds its own service over the
    shared store: nothing is inherited but the path, exactly the
    production shape."""
    try:
        store = SqliteAuthoritativeStore(path)
        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=make_verifier())
        out = svc.consume_artifact(
            event_id=f"consume-w{worker_index}",
            artifact_identity=artifact_identity,
            artifact_bytes=artifact_bytes,
            context_binding="race-context",
            now_ms=2_000_000 + worker_index,
            proofs=sign_artifact(artifact_bytes),
        )
        queue.put((worker_index, out.committed, out.disposition))
        store.close()
    except Exception as exc:  # noqa: BLE001 - worker failure is campaign evidence
        queue.put((worker_index, "error", f"{type(exc).__name__}: {exc}"))


def challenge_worker(path, challenge_bytes, worker_index, queue):
    try:
        store = SqliteAuthoritativeStore(path)
        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=make_verifier())
        out = svc.consume_challenge(
            event_id=f"ch-consume-w{worker_index}",
            challenge_bytes=challenge_bytes,
            expected_verifier="race-verifier",
            expected_purpose="race-purpose",
            context_binding="race-proof",
            now_ms=2_000_000 + worker_index,
        )
        queue.put((worker_index, out.committed, out.disposition))
        store.close()
    except Exception as exc:  # noqa: BLE001
        queue.put((worker_index, "error", f"{type(exc).__name__}: {exc}"))


def run_campaign(worker_target, args, workers=8, rounds=4):
    results = []
    for round_index in range(rounds):
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/store.db"
            setup_store = SqliteAuthoritativeStore(path)
            prep = worker_target.__name__ == "consume_worker"
            svc = FreshnessService(setup_store, trust_domain=DOMAIN, artifact_verifier=make_verifier())
            if prep:
                artifact_bytes = f"artifact-content-round-{round_index}".encode()
                svc.register_artifact(
                    event_id=f"intake-r{round_index}", artifact_identity="race-artifact",
                    artifact_bytes=artifact_bytes, now_ms=1_000_000,
                    proofs=sign_artifact(artifact_bytes),
                )
                extra = ("race-artifact", artifact_bytes)
            else:
                out, challenge_bytes = svc.mint_challenge(
                    event_id=f"mint-r{round_index}", verifier_identity="race-verifier",
                    purpose="race-purpose", valid_for_ms=10_000_000, now_ms=1_000_000,
                )
                assert out.committed
                extra = (challenge_bytes,)
            setup_store.close()

            queue = multiprocessing.Queue()
            processes = []
            for worker_index in range(workers):
                if prep:
                    proc_args = (path, extra[0], extra[1], worker_index, queue)
                else:
                    proc_args = (path, extra[0], worker_index, queue)
                proc = multiprocessing.Process(target=worker_target, args=proc_args)
                proc.start()
                processes.append(proc)
            for proc in processes:
                proc.join(timeout=30)
            outcomes = sorted(queue.get() for _ in range(workers))

            verify_store = SqliteAuthoritativeStore(path)
            state = fold_freshness_events(verify_store.events_to())
            if prep:
                conserved = 1 if "race-artifact" in state.consumptions else 0
            else:
                consumed = sum(1 for facts in state.challenges.values() if facts.consumed_position is not None)
                conserved = consumed
            verify_store.close()
            results.append((outcomes, conserved))
    return results


def test_consumption_conservation_across_processes():
    """Eight racing processes per round: exactly one consumption ever
    commits, every other racer resolves to redelivery or a clean refusal,
    and no worker errors. Exactly one effect in the positive test, per
    the approved implementation interpretation."""
    results = run_campaign(consume_worker, None)
    assert len(results) == 4
    for outcomes, conserved in results:
        errors = [o for o in outcomes if o[1] == "error"]
        assert not errors, f"worker errors: {errors}"
        winners = [o for o in outcomes if o[1] is True]
        assert len(winners) == 1, f"exactly one consumption commits, got {len(winners)}: {outcomes}"
        losers = [o for o in outcomes if o[1] is False]
        assert all(o[2] in ("redelivery", "refused") for o in losers), outcomes
        assert conserved == 1


def test_challenge_conservation_across_processes():
    """One challenge, eight racing consumers: at most one accepted
    presentation ever, and exactly one in the positive race."""
    results = run_campaign(challenge_worker, None)
    assert len(results) == 4
    for outcomes, conserved in results:
        errors = [o for o in outcomes if o[1] == "error"]
        assert not errors, f"worker errors: {errors}"
        winners = [o for o in outcomes if o[1] is True]
        assert len(winners) == 1, f"exactly one consumption commits, got {len(winners)}: {outcomes}"
        assert conserved == 1
def consume_loop_worker(path, artifact_identity, artifact_bytes, rounds, queue):
    """The crash target: one process committing consumption attempts in a
    tight loop against the shared store, each with a distinct identity so
    every commit is independent evidence. The parent kills the process
    with SIGKILL at an uncontrolled instant; what the test pins is what
    the STORE looks like afterwards, never the timing."""
    try:
        store = SqliteAuthoritativeStore(path)
        svc = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=make_verifier())
        for index in range(rounds):
            svc.consume_artifact(
                event_id=f"loop-consume-{index}",
                artifact_identity=f"{artifact_identity}-{index}",
                artifact_bytes=artifact_bytes,
                context_binding="crash-context",
                now_ms=3_000_000 + index,
                proofs=sign_artifact(artifact_bytes),
            )
        queue.put(("survived", rounds))
        store.close()
    except Exception as exc:  # noqa: BLE001
        try:
            queue.put(("error", f"{type(exc).__name__}: {exc}"))
        except Exception:  # noqa: BLE001,S110 - the process is dying; best-effort reporting is all there is
            pass


def test_crash_injection_atomicity_across_processes():
    """SIGKILL at uncontrolled instants inside the consumption act: after
    every kill the committed history either holds a complete act or does
    not hold it, never a third thing. The fold reconstructing without
    error is itself the proof that no partial event exists, because the
    fold fails loudly on conservation violations in history."""
    import os
    import random
    import signal
    import time

    rounds = 12
    for round_index in range(6):
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/store.db"
            setup_store = SqliteAuthoritativeStore(path)
            svc = FreshnessService(setup_store, trust_domain=DOMAIN, artifact_verifier=make_verifier())
            artifact_bytes = f"crash-artifact-{round_index}".encode()
            for index in range(rounds):
                svc.register_artifact(
                    event_id=f"crash-intake-{round_index}-{index}",
                    artifact_identity=f"crash-artifact-{round_index}-{index}",
                    artifact_bytes=artifact_bytes, now_ms=2_500_000 + index,
                    proofs=sign_artifact(artifact_bytes),
                )
            setup_store.close()

            queue = multiprocessing.Queue()
            proc = multiprocessing.Process(
                target=consume_loop_worker,
                args=(path, f"crash-artifact-{round_index}", artifact_bytes, rounds, queue),
            )
            proc.start()
            time.sleep(random.random() * 0.05)
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
            proc.join(timeout=30)

            verify_store = SqliteAuthoritativeStore(path)
            # the fold succeeding IS the atomicity proof: partial or
            # duplicated consumption history raises inside reconstruction
            state = fold_freshness_events(verify_store.events_to())
            consumed = [identity for identity in state.consumptions if identity.startswith(f"crash-artifact-{round_index}-")]
            positions = [state.consumptions[identity].position for identity in consumed]
            assert len(positions) == len(set(positions)), "two consumptions at one position: serialization violated"
            assert len(consumed) <= rounds
            for identity in consumed:
                registration = state.registrations.get(identity)
                assert registration is not None
                assert state.consumptions[identity].content_binding == registration.content_binding
                assert state.consumptions[identity].position > registration.position, (
                    "consumption preceding its registration in history: a third thing exists"
                )
            verify_store.close()

            if not queue.empty():
                status, detail = queue.get()
                assert status in ("survived",), f"worker error: {detail}"
