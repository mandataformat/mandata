"""MMF v0.6 continuity-digest expiry binding: canonical issuance rounds
upward while effective expiry derives from exact issuance and rounds
downward, so two issuance timestamps can share canonical mandate bytes yet
end authority at different milliseconds. The chain digest must commit to
the derived expiry boundary, or a mutation invisible to the canonical form
could move where authority ends without breaking continuity. Regression
coverage for the review finding, including the reviewer's exact example."""

import pytest

from mandata import Bounds, Mandate
from mandata.canon import canonical_mandate_bytes, ms_ceil
from mandata.credentials import chain_digest
from mandata.enforce import LifecycleError, claim, enforce
from mandata.state import SQLiteStore


def mk(issued_at, mandate_id="exp-test", store=None):
    m = Mandate(principal="user", agent="bot",
                bounds=Bounds(max_amount=10_000_000, currency="NGN", expires_in_days=1),
                mandate_id=mandate_id, issued_at=issued_at)
    if store is not None:
        m._state = store
    return m


def test_reviewer_example_shares_canonical_bytes_but_not_expiry():
    """1000.9995 and 1001.0 both ceil to canonical issuance 1001000ms, yet
    their effective expiry boundaries differ by one millisecond."""
    a = mk(1000.9995)
    b = mk(1001.0)
    assert ms_ceil(a.issued_at) == ms_ceil(b.issued_at) == 1001000
    assert canonical_mandate_bytes(a) == canonical_mandate_bytes(b)  # identical identity
    # exact values: floor(1000999.5 + 86400000) = 87400999, floor(1001000 + 86400000) = 87401000
    assert a.expires_at_ms() == 87_400_999
    assert b.expires_at_ms() == 87_401_000
    assert b.expires_at_ms() - a.expires_at_ms() == 1  # the leak: 1ms apart


def test_chain_digest_differs_across_the_canonical_collision():
    """Same canonical bytes, different effective windows: the digests MUST
    differ, because the digest now commits to the derived expiry boundary."""
    a = mk(1000.9995)
    b = mk(1001.0)
    assert canonical_mandate_bytes(a) == canonical_mandate_bytes(b)
    assert chain_digest([a]) != chain_digest([b])


def test_sub_millisecond_mutation_breaks_continuity_end_to_end(tmp_path):
    """Authorize under issuance 1000.9995; reconstruct the mandate with
    issuance mutated to 1001.0 (canonically invisible, credential still
    verifies against identical bytes). Dispatch must refuse
    AUTHORITY_CONTINUITY because the effective expiry moved."""
    db = tmp_path / "exp.db"
    store = SQLiteStore(db)
    original = mk(1000.9995, store=store)
    d = enforce(original, "ibrahim", 500000, "NGN", tx_id="TX-EXP", at=2000.0)
    assert d.allowed
    mutated = mk(1001.0, mandate_id=original.mandate_id, store=store)
    assert canonical_mandate_bytes(mutated) == canonical_mandate_bytes(original)
    with pytest.raises(LifecycleError, match="authority chain no longer matches"):
        claim(mutated, "TX-EXP", "ibrahim", 500000, "NGN", at=2001.0)


def test_unmutated_reconstruction_still_dispatches(tmp_path):
    """Control: identical issuance reconstructs the identical window and the
    identical digest, so legitimate restarts are unaffected."""
    db = tmp_path / "exp2.db"
    store = SQLiteStore(db)
    original = mk(1000.9995, store=store)
    d = enforce(original, "ibrahim", 500000, "NGN", tx_id="TX-EXP2", at=2000.0)
    assert d.allowed
    reconstructed = mk(1000.9995, mandate_id=original.mandate_id, store=store)
    assert chain_digest([reconstructed]) == chain_digest([original])
    tx = claim(reconstructed, "TX-EXP2", "ibrahim", 500000, "NGN", at=2001.0)
    assert tx.status == "CLAIMED"


def test_effective_window_is_what_the_digest_commits():
    """Mutation in the OTHER direction (window shrinking) is equally caught:
    continuity binds the exact boundary, not merely its monotonicity."""
    a = mk(1001.0)
    b = mk(1000.9995)
    assert chain_digest([a]) != chain_digest([b])
    # and a mutation large enough to change the ceil obviously still differs
    c = mk(1001.5)
    assert canonical_mandate_bytes(c) != canonical_mandate_bytes(a)
    assert chain_digest([c]) != chain_digest([a])
