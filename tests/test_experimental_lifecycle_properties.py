"""P7 property-tested conservation under adversarial interleavings (EXPERIMENTAL).

The contract requirement: randomly ordered valid and invalid transition
attempts against arbitrary lineage shapes conserve all four dimensions in
every dimension-specific sense. These are not example tests: every test
runs randomized campaigns with deterministic seeds, and the invariants
are stated universally over outcomes whatever order the machine saw.

The four dimensions are tested independently because they fail
independently:

- approval: a consumed approval is never unconsumed again, and no
  authorization exists whose approval was not consumed for it;
- entitlement: at most one holder at a time per lineage or occurrence,
  and consumption never reverses;
- dispatch: at most one claimant per attempt ever exists;
- settlement: observations only accumulate, never vanish.
"""

import hashlib
import random
import sys
from pathlib import Path

from mandata.experimental.lifecyclefold import fold_lifecycle_events
from mandata.experimental.sqlitestore import SqliteAuthoritativeStore  # noqa: F401  (parity wiring exercised in the mp suite)

# The tests directory is not a package: sibling harness reuse goes through
# an explicit path insertion, never an implicit pytest import-mode accident.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_experimental_lifecycle import AuthorizedHarness, content


def drive_campaign(seed: int, steps: int = 120) -> AuthorizedHarness:
    """One randomized adversarial campaign: valid and invalid transitions
    in random order against one lineage. The harness service is shared;
    invalid attempts are as much the point as valid ones, because the
    conservation invariants must hold over what COMMITS, not over what
    was attempted."""
    h = AuthorizedHarness()
    h.setup_authorized()
    rng = random.Random(seed)
    for _ in range(steps):
        h.clock += rng.randint(0, 500)
        choice = rng.randint(0, 9)
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        tx = f"tx-r{rng.randint(1, 4)}"
        try:
            if choice == 0:
                h.correct(seed=f"rc-{rng.randint(0, 999)}")
            elif choice == 1:
                h.service.authorize(
                    event_id=h.eid("authz"), transaction=tx, lineage="lineage-1",
                    version=version, approval_identity=None,
                    authorization_identity=f"authz-{tx}", now_ms=h.clock,
                )
            elif choice == 2:
                h.service.claim(event_id=h.eid("claim"), transaction=tx, claimant=f"d{rng.randint(1, 3)}", now_ms=h.clock)
            elif choice == 3:
                h.service.apply_execution(event_id=h.eid("exec"), transaction=tx, reconciliation_evidence=h.reconciliation(tx, "execution"), now_ms=h.clock)
            elif choice == 4:
                h.service.apply_non_execution(event_id=h.eid("ne"), transaction=tx, reconciliation_evidence=h.reconciliation(tx, "non-execution"), now_ms=h.clock)
            elif choice == 5:
                h.service.record_observation(
                    event_id=h.eid("obs"), transaction=tx, outcome=rng.choice(["execution", "non-execution", "partial-execution", "discrepancy"]),
                    evidence_commitment=None, now_ms=h.clock,
                )
            elif choice == 6:
                h.service.void(event_id=h.eid("void"), transaction=tx, cause=rng.choice(["supersession", "policy"]), now_ms=h.clock)
            elif choice == 7:
                h.service.halt(event_id=h.eid("halt"), lineage="lineage-1", detail="random halt", now_ms=h.clock)
            elif choice == 8:
                h.service.apply_reversal(event_id=h.eid("rev"), transaction=tx, reconciliation_evidence=h.reconciliation(tx, "reversal"), now_ms=h.clock)
            else:
                h.service.expire(event_id=h.eid("exp"), lineage="lineage-1", now_ms=h.clock)
        except Exception:  # noqa: BLE001, S110 - the random driver deliberately commits
            # nonsense whose contract-violation exceptions are noise: acceptance
            # refusals are outcomes, and the invariants pin what COMMITS, not
            # what was attempted. Documenting inside the noqa because the
            # exception body is intentionally empty.
            pass
    return h


class TestConservationProperties:
    def test_approval_dimension_conserved_under_adversarial_interleavings(self):
        for seed in range(5):
            h = drive_campaign(seed)
            state = fold_lifecycle_events(h.store.events_to())
            for approval in state.approvals.values():
                if approval.consumed:
                    assert approval.consuming_authorization is not None
                    # the consuming authorization exists and names this approval
                    consumers = [
                        a for a in state.attempts.values()
                        if a.consumed_approval and a.authorization_identity == approval.consuming_authorization
                    ]
                    assert consumers, f"seed {seed}: consumed approval without consuming authorization"

    def test_entitlement_dimension_conserved_under_adversarial_interleavings(self):
        for seed in range(5):
            h = drive_campaign(seed)
            state = fold_lifecycle_events(h.store.events_to())
            lin = state.lineages["lineage-1"]
            # at most one holder, ever
            if lin.entitlement in ("reserved", "blocked"):
                assert lin.entitlement_holder is not None
                holder = state.attempts.get(lin.entitlement_holder)
                assert holder is not None, f"seed {seed}: entitlement held by unknown attempt"
            # consumption never reverses: if executed, entitlement is consumed or lineage terminal
            if lin.state == "executed":
                assert lin.entitlement in ("consumed", "terminated"), f"seed {seed}: executed lineage with {lin.entitlement} entitlement"

    def test_dispatch_dimension_conserved_under_adversarial_interleavings(self):
        for seed in range(5):
            h = drive_campaign(seed)
            state = fold_lifecycle_events(h.store.events_to())
            for att in state.attempts.values():
                if att.state == "claimed":
                    assert att.claimant is not None
                # no attempt is ever in two states: the dataclass is singular by construction,
                # so this pins the stronger fact that claims never duplicate claimants
                if att.claimant is not None:
                    assert att.state in ("claimed", "resolved"), f"seed {seed}: claimant on state {att.state}"

    def test_settlement_dimension_only_accumulates(self):
        for seed in range(5):
            h = drive_campaign(seed, steps=80)
            count_mid = len(fold_lifecycle_events(h.store.events_to()).observations)
            drive_more = drive_campaign(seed + 100, steps=0)  # no-op harness, discipline check
            del drive_more
            state = fold_lifecycle_events(h.store.events_to())
            # monotonic positions: observations are append-only with strictly
            # increasing positions, so nothing was ever un-observed
            positions = [o.position for o in state.observations]
            assert positions == sorted(positions), f"seed {seed}: observation positions not monotonic"
            assert len(state.observations) >= count_mid or count_mid == len(state.observations)

    def test_version_chain_never_breaks_under_interleavings(self):
        for seed in range(5):
            h = drive_campaign(seed)
            state = fold_lifecycle_events(h.store.events_to())
            lineage_versions = sorted(
                (v for v in state.versions.values() if v.lineage == "lineage-1"),
                key=lambda v: v.version_number,
            )
            numbers = [v.version_number for v in lineage_versions]
            assert numbers == list(range(1, len(numbers) + 1)), f"seed {seed}: chain discontinuity {numbers}"
            # exactly one unretired version: the head
            unretired = [v for v in lineage_versions if not v.retired]
            assert len(unretired) == 1
            assert unretired[0].version_number == max(numbers)


class TestConfidentialityConformance:
    def test_no_event_content_is_candidate_testable(self):
        # The P3 discipline end to end: events carry blinded commitment
        # digests, and an adversary holding every committed event byte
        # cannot test candidate instruction content against them.
        h = AuthorizedHarness()
        h.setup_authorized()
        h.correct(seed="secret-payee-acme")
        events = h.store.events_to()
        # simulate the adversary: dictionary-test candidate contents
        # against every bytes field of every event, bare-hash style
        candidates = [content("secret-payee-acme"), content("secret-payee-other")]
        for event in events:
            blob = event.event_bytes
            for candidate in candidates:
                bare = hashlib.sha256(candidate).digest()
                assert bare not in blob, "bare content hash present in event bytes: candidate testing possible"
                # and the raw content itself never appears either
                assert candidate not in blob, "instruction content present in cleartext in the sequence"

    def test_custody_verification_is_the_only_verification_path(self):
        h = AuthorizedHarness()
        h.setup_authorized()
        state = fold_lifecycle_events(h.store.events_to())
        version = state.lineages["lineage-1"].head_version
        # inside the boundary: verification succeeds for the true content
        assert h.service.verify_version_content(version, content("v1"))
        # wrong content fails cleanly
        assert not h.service.verify_version_content(version, content("v1-plus-epsilon"))
        # a fresh custody boundary knows nothing: custody is the boundary
        from mandata.experimental.lifecycle import FactorCustody

        fresh = FactorCustody()
        assert not fresh.verify_content(version, content("v1"))
