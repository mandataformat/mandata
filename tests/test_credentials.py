import time

from nacl.signing import SigningKey

from mandata import Bounds, Mandate
from mandata.credentials import issue_credential, verify_credential


def make():
    key = SigningKey.generate()
    m = Mandate(
        principal="user:alice",
        agent="agent:bot",
        bounds=Bounds(max_amount=500, currency="GBP", allowed_payees=["store.example"]),
        issued_at=float(int(time.time()) - 60),
    )
    return key, m, issue_credential(m, key)


def test_valid_credential_verifies():
    key, m, cred = make()
    ok, reason = verify_credential(cred, m, key.verify_key.encode().hex())
    assert ok and reason == "credential valid"


def test_rejects_forged_signature():
    key, m, _cred = make()
    other = SigningKey.generate()
    forged = issue_credential(m, other)  # signed by a different key
    ok, reason = verify_credential(forged, m, key.verify_key.encode().hex())
    assert not ok and "unexpected key" in reason


def test_rejects_wrong_agent():
    key, m, cred = make()
    m2 = Mandate(
        principal="user:alice",
        agent="agent:evil",
        bounds=m.bounds,
        mandate_id=m.mandate_id,
        issued_at=m.issued_at,
    )
    ok, reason = verify_credential(cred, m2, key.verify_key.encode().hex())
    assert not ok and "different agent" in reason


def test_rejects_altered_bounds():
    key, m, cred = make()
    tampered = Mandate(
        principal="user:alice",
        agent="agent:bot",
        bounds=Bounds(max_amount=999999, currency="GBP", allowed_payees=["store.example"]),
        mandate_id=m.mandate_id,
        issued_at=m.issued_at,
    )
    ok, reason = verify_credential(cred, tampered, key.verify_key.encode().hex())
    assert not ok and "bounds altered" in reason


def test_rejects_expired():
    key, m, cred = make()
    future = time.time() + 31 * 86400
    ok, reason = verify_credential(cred, m, key.verify_key.encode().hex(), at=future)
    assert not ok and "expired" in reason


class TestTimestampBoundarySemantics:
    """MMF v0.6 timestamp rules, pinned exactly: floored verification clock,
    exclusive expiry boundary, ceiled issuance normalization. Exact
    integer-second inputs convert exactly; fractional inputs normalize in the
    authority-contracting direction only."""

    def mk(self, issued_at):
        key = SigningKey.generate()
        m = Mandate(principal="p", agent="a", mandate_id="tb",
                    issued_at=issued_at, bounds=Bounds(1000, "USD", expires_in_days=30))
        return key, m, issue_credential(m, key)

    def test_exact_integer_second_issuance_valid_from_that_instant(self):
        key, m, cred = self.mk(1700000000.0)
        vk = key.verify_key.encode().hex()
        ok, why = verify_credential(cred, m, vk, at=1700000000.0)
        assert ok, f"exact integer-second issuance converts exactly, no dead zone: {why}"

    def test_fractional_issuance_rejects_within_ceiling_dead_zone(self):
        """The reviewer's example verbatim: signed issuance 1001ms (ceiled
        from 1000.2ms), verification at actual 1000.2ms floors to 1000ms and
        must reject. This is the conservative direction: never valid before
        the signed issuance boundary."""
        key, m, cred = self.mk(1.0002)
        vk = key.verify_key.encode().hex()
        ok, why = verify_credential(cred, m, vk, at=1.0002)
        assert not ok and "not yet valid" in why
        ok, why = verify_credential(cred, m, vk, at=1.002)
        assert ok, f"after the ceiled boundary the credential is live: {why}"

    def test_expiry_boundary_exclusive(self):
        key, m, cred = self.mk(1700000000.0)
        vk = key.verify_key.encode().hex()
        exp_sec = cred.expires_at_ms / 1000
        ok, _ = verify_credential(cred, m, vk, at=exp_sec)
        assert not ok, "at the exact expiry millisecond the credential is invalid"
        ok, _ = verify_credential(cred, m, vk, at=exp_sec - 0.5)
        assert ok, "before expiry the credential is valid"

    def test_verification_clock_floored_not_ceiled(self):
        """At 1ms-before-expiry plus 0.9ms, a ceiled clock would land on the
        expiry boundary and reject; the floored clock must accept."""
        key, m, cred = self.mk(1700000000.0)
        vk = key.verify_key.encode().hex()
        probe = (cred.expires_at_ms - 1) / 1000 + 0.0009
        ok, why = verify_credential(cred, m, vk, at=probe)
        assert ok, f"floored clock keeps the final valid millisecond valid: {why}"

    def test_hostile_decimal_context_cannot_influence_conversion(self):
        """Canonical conversion is exact Fraction arithmetic: ambient decimal
        context manipulation cannot shift any authority boundary, the defect
        class documented in the monetary work."""
        import decimal
        key, m, cred = self.mk(1700000000.0)
        vk = key.verify_key.encode().hex()
        decimal.getcontext().prec = 4
        try:
            ok1, _ = verify_credential(cred, m, vk, at=1700000001.0)
        finally:
            decimal.getcontext().prec = 28
        assert ok1

    def test_non_finite_and_bool_timestamps_rejected(self):
        import pytest as _pytest

        from mandata.canon import ms_floor
        for bad in (float("nan"), float("inf"), True):
            with _pytest.raises((TypeError, ValueError)):
                ms_floor(bad)
