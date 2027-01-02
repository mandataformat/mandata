"""Multi-process conservation and conflict campaigns for P8 (EXPERIMENTAL).

Conservation across process races is extended beyond identical-artifact
races per finding 5: authenticated conflicting presentations race against
honest consumption, and transplant attempts under differing contexts race
against legitimate use. Previously committed effects must remain
preserved and later authority decisions must respect recorded conflict
state.
"""

import multiprocessing
import os
import sys
import tempfile

import pytest
from nacl.signing import SigningKey

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mandata.experimental.freshness import ArtifactFacts, FreshnessService, OwningEffect
from mandata.experimental.freshnessfold import fold_freshness_events
from mandata.experimental.signatures import PROFILE_ED25519, sign_payload, verify_payload
from mandata.experimental.sqlitestore import SqliteAuthoritativeStore

DOMAIN = "freshness-mp-domain"
AUTHORITY_SEED = b"\x07" * 32
BASE_MS = 1700000000000


class MonoClock:
    """Per-process monotone clock: each process starts at a distinct
    base and only advances, so clock continuity holds in every process
    while racers sample independently."""

    def __init__(self, start):
        self.now = start

    def __call__(self):
        value = self.now
        self.now += 1
        return value


def mp_effect(event_id):
    def authorize(snapshot, now_ms):
        return None
    return OwningEffect(event_id=event_id + "-effect", event_bytes=b"mp-transition-" + event_id.encode(), kind="lifecycle-event", authorize=authorize, proofs=None)


def extractor(artifact_bytes: bytes) -> ArtifactFacts:
    parts = {}
    for segment in artifact_bytes.decode().split("|"):
        key, _, value = segment.partition(":")
        parts[key] = value
    return ArtifactFacts(
        artifact_identity=parts["id"],
        context_binding=parts.get("ctx") or None,
    )


def verifier(binding: bytes, proofs: dict):
    vk = SigningKey(AUTHORITY_SEED).verify_key
    proof = (proofs or {}).get("authority")
    if proof is None:
        return "no authority proof"
    decision = verify_payload(vk, proof, PROFILE_ED25519, "freshness-artifact", binding, expected_signer="mp-authority")
    return True if decision.valid else "invalid"


def proofs_for(artifact_bytes: bytes) -> dict:
    import hashlib
    digest = hashlib.sha256(artifact_bytes).digest()
    return {"authority": sign_payload(SigningKey(AUTHORITY_SEED), PROFILE_ED25519, "freshness-artifact", "mp-authority", 1, digest)}


def _race_consumption_worker(db_path, artifact, context, worker_index, result_queue):
    store = SqliteAuthoritativeStore(db_path)
    clock = MonoClock(BASE_MS + 10_000 + worker_index)
    service = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=verifier, trusted_clock=clock)
    outcome = service.consume_artifact(
        event_id=f"consume-{worker_index}", artifact_bytes=artifact,
        extract_facts=extractor, context_binding=context, proofs=proofs_for(artifact), effect=mp_effect(f"consume-{worker_index}")
    )
    result_queue.put({
        "worker": worker_index,
        "disposition": outcome.disposition,
        "committed": outcome.committed,
        "refusal": outcome.refusal,
    })
    store.close()


def _race_conflict_worker(db_path, artifact, context, worker_index, result_queue):
    """One worker presents the honest artifact for consumption, the
    other presents authenticated conflicting content. Both are
    authenticated; the matrix governs whichever lands."""
    store = SqliteAuthoritativeStore(db_path)
    clock = MonoClock(BASE_MS + 10_000 + worker_index)
    service = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=verifier, trusted_clock=clock)
    if worker_index % 2 == 0:
        outcome = service.consume_artifact(
            event_id=f"honest-{worker_index}", artifact_bytes=artifact,
            extract_facts=extractor, context_binding=context, proofs=proofs_for(artifact), effect=mp_effect(f"honest-{worker_index}")
        )
        role = "honest"
    else:
        conflicting = artifact + b"|extra:conflicting-content"
        outcome = service.consume_artifact(
            event_id=f"conflict-{worker_index}", artifact_bytes=conflicting,
            extract_facts=extractor, context_binding=context, proofs=proofs_for(conflicting), effect=mp_effect(f"conflict-{worker_index}")
        )
        role = "conflict"
    result_queue.put({"worker": worker_index, "role": role, "disposition": outcome.disposition, "committed": outcome.committed})
    store.close()


def _race_context_worker(db_path, artifact, worker_index, result_queue):
    store = SqliteAuthoritativeStore(db_path)
    clock = MonoClock(BASE_MS + 10_000 + worker_index)
    service = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=verifier, trusted_clock=clock)
    context = "right" if worker_index % 2 == 0 else "wrong-transplant-attempt"
    outcome = service.consume_artifact(
        event_id=f"ctx-consume-{worker_index}", artifact_bytes=artifact,
        extract_facts=extractor, context_binding=context, proofs=proofs_for(artifact), effect=mp_effect(f"ctx-consume-{worker_index}")
    )
    result_queue.put({"worker": worker_index, "context": context, "committed": outcome.committed, "disposition": outcome.disposition})
    store.close()


def _setup_registered_store(tmp_path, artifact):
    db_path = os.path.join(tmp_path, "race.db")
    store = SqliteAuthoritativeStore(db_path)
    clock = MonoClock(BASE_MS)
    service = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=verifier, trusted_clock=clock)
    outcome = service.register_artifact(event_id="setup-registration", artifact_bytes=artifact, extract_facts=extractor, proofs=proofs_for(artifact))
    assert outcome.committed
    store.close()
    return db_path


@pytest.mark.parametrize("round_index", range(4))
def test_identical_artifact_consumption_race_conserves(round_index):
    artifact = b"id:race-artifact"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = _setup_registered_store(tmp, artifact)
        result_queue = multiprocessing.Queue()
        workers = 8
        processes = [
            multiprocessing.Process(target=_race_consumption_worker, args=(db_path, artifact, "ctx-race", index, result_queue))
            for index in range(workers)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=30)
        results = [result_queue.get(timeout=10) for _ in range(workers)]
        winners = [r for r in results if r["committed"]]
        assert len(winners) == 1, f"round {round_index}: exactly one consumption may commit, got {len(winners)}"
        losers = [r for r in results if not r["committed"]]
        for loser in losers:
            assert loser["disposition"] in ("redelivery", "refused"), f"round {round_index}: loser outcome {loser}"
        store = SqliteAuthoritativeStore(db_path)
        state = fold_freshness_events(store.events_to())
        assert len(state.consumptions) == 1
        store.close()


@pytest.mark.parametrize("round_index", range(4))
def test_authenticated_conflict_race_preserves_committed_effects(round_index):
    """Finding 5: authenticated conflicting presentations racing honest
    consumption. Exactly one outcome is possible in every interleaving:
    either the honest consumption commits first (conflict recorded after
    consumption, original effect preserved) or the conflict lands first
    (consumption blocked). In both cases at most one effect ever exists
    and the recorded conflict state governs all later decisions."""
    artifact = b"id:conflict-race-artifact"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = _setup_registered_store(tmp, artifact)
        result_queue = multiprocessing.Queue()
        workers = 8
        processes = [
            multiprocessing.Process(target=_race_conflict_worker, args=(db_path, artifact, "ctx-race", index, result_queue))
            for index in range(workers)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=30)
        results = [result_queue.get(timeout=10) for _ in range(workers)]
        honest_commits = [r for r in results if r["role"] == "honest" and r["committed"]]
        assert len(honest_commits) <= 1, f"round {round_index}: at most one honest effect, got {len(honest_commits)}"
        conflict_commits = [r for r in results if r["role"] == "conflict" and r["committed"]]
        for record in conflict_commits:
            assert record["disposition"] == "conflict-refused", "conflict evidence commits while refusing the effect"
        store = SqliteAuthoritativeStore(db_path)
        state = fold_freshness_events(store.events_to())
        consumption_count = len(state.consumptions)
        assert consumption_count <= 1
        if "conflict-race-artifact" in state.conflicts and state.conflicts["conflict-race-artifact"].consumption_preceded:
            assert consumption_count == 1, "the previously committed effect must remain preserved"
        if "conflict-race-artifact" in state.conflicts and not state.conflicts["conflict-race-artifact"].consumption_preceded:
            assert consumption_count == 0, "conflict before consumption blocks: no effect may exist"
        # later authority decisions respect the recorded conflict state
        clock = MonoClock(BASE_MS + 50_000)
        service = FreshnessService(store, trust_domain=DOMAIN, artifact_verifier=verifier, trusted_clock=clock)
        late = service.consume_artifact(
            event_id="late-consumption", artifact_bytes=artifact,
            extract_facts=extractor, context_binding="ctx-race", proofs=proofs_for(artifact), effect=mp_effect("late-consumption")
        )
        if "conflict-race-artifact" in state.conflicts and not state.conflicts["conflict-race-artifact"].consumption_preceded:
            assert not late.committed, "the recorded conflict must govern later authority decisions"
        elif consumption_count == 1:
            assert late.disposition in ("redelivery", "refused")
        store.close()


@pytest.mark.parametrize("round_index", range(4))
def test_differing_context_race_never_produces_transplant_effects(round_index):
    """Finding 5: racers presenting the registered artifact in the WRONG
    context against racers in the right context. Transplant presentations
    must never produce effects in any interleaving."""
    artifact = b"id:ctx-race-artifact|ctx:right"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = _setup_registered_store(tmp, artifact)
        result_queue = multiprocessing.Queue()
        workers = 8
        processes = [multiprocessing.Process(target=_race_context_worker, args=(db_path, artifact, index, result_queue)) for index in range(workers)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=30)
        results = [result_queue.get(timeout=10) for _ in range(workers)]
        wrong_commits = [r for r in results if r["context"] != "right" and r["committed"]]
        assert not wrong_commits, f"round {round_index}: transplant produced an effect: {wrong_commits}"
        right_commits = [r for r in results if r["context"] == "right" and r["committed"]]
        assert len(right_commits) <= 1
        store = SqliteAuthoritativeStore(db_path)
        state = fold_freshness_events(store.events_to())
        assert len(state.consumptions) <= 1
        if state.consumptions:
            consumption = next(iter(state.consumptions.values()))
            assert consumption.context_binding == "right", "the committed effect must be in the bound context only"
        store.close()
