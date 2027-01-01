"""Conformance-vector construction interfaces (EXPERIMENTAL, internal).

Deterministic factor injection exists ONLY for shared conformance vectors.
This module is underscore-private, is never re-exported through the
experimental package interface, and its name is deliberately greppable so
that no production-path usage can go unnoticed. Deterministic factors in
production would defeat the randomization the construction depends on.
"""

from __future__ import annotations

from .commitments import CommitmentOpening, _create


def create_commitment_for_vectors(
    profile: str,
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
    factor: bytes,
) -> CommitmentOpening:
    """Create a commitment with a caller-supplied deterministic factor.
    Restricted to vector generation and conformance testing."""
    return _create(profile, purpose, slot, context_bytes, content_bytes, factor)
