"""Conformance-vector construction interfaces for P8 (EXPERIMENTAL, internal).

Deterministic nonce injection exists ONLY for shared conformance vectors.
This module is underscore-private, is never re-exported through the
experimental package interface, and its name is deliberately greppable so
that no production-path usage can go unnoticed, exactly the separation
discipline P3 established for deterministic factors. Deterministic nonces
in production would defeat the unpredictability the challenge construction
depends on.
"""

from __future__ import annotations


def mint_challenge_for_vectors(service, *, event_id: str, verifier_identity: str, purpose: str, valid_for_ms: int, nonce: bytes) -> tuple:
    """Mint a challenge with a caller-supplied deterministic nonce.
    Restricted to vector generation and conformance testing: the real
    service's minting path and commit machinery execute unmodified, and
    only the nonce choice differs."""

    def fixed_randomness(size: int) -> bytes:
        if len(nonce) != size:
            raise AssertionError("the conformance nonce must match the canonical nonce size")
        return nonce

    return service._mint_challenge_impl(
        event_id=event_id,
        verifier_identity=verifier_identity,
        purpose=purpose,
        valid_for_ms=valid_for_ms,
        randomness=fixed_randomness,
    )
