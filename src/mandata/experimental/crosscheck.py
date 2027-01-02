"""P6 cross-check comparison (EXPERIMENTAL).

The five-valued comparison of the approved contract. Commitments here mean
the comparable content of anchors and observations: trust domain, sequence
identity, chain format version, position and chain head. The outcomes:

- consistent: extension verified, or trivial equality.
- divergent: demonstrated cryptographic impossibility of one append-only
  history (extension failed, or same-position head mismatch).
- regressive: the later-presented commitment covers a lower position than
  the earlier recorded one for the same sequence identity.
- incomparable: different domains, sequence identities or format versions.
  Comparisons across versions never happen silently.
- insufficient_evidence: the sequence content needed for extension
  verification could not be obtained or does not itself recompute to the
  later commitment. Failure to obtain evidence is never divergence,
  because absence of content is an availability fact, not a cryptographic
  one; it fails closed wherever consistency is required.

The extension rule. Growth is expected in an append-only sequence, so
different positions are not inherently inconsistent. Given an earlier
commitment (N1, H1) and a later one (N2, H2) with N2 greater, consistency
requires the presented longer sequence to recompute to H2 at N2 AND to H1
at the prefix N1. Verifying both halves matters: a sequence honestly
extending H1 but not committing to H2 is not evidence about the
relationship between the commitments, only about the content supplied.
"""

from __future__ import annotations

import dataclasses

from .trustchain import ChainError, chain_head

CONSISTENT = "consistent"
DIVERGENT = "divergent"
REGRESSIVE = "regressive"
INCOMPARABLE = "incomparable"
INSUFFICIENT = "insufficient_evidence"

OUTCOMES = (CONSISTENT, DIVERGENT, REGRESSIVE, INCOMPARABLE, INSUFFICIENT)


class CrossCheckError(ValueError):
    """Malformed comparison inputs. Verification outcomes are values;
    malformed input to the comparison itself is a caller defect."""


@dataclasses.dataclass(frozen=True)
class Commitment:
    """The comparable content of an anchor or observation: exactly the five
    fields the authenticated context binds, extracted from authenticated
    bytes only. Construction validates shape; provenance is the caller's
    responsibility (anchors carry medium authentication, observations carry
    observer provenance, and the checkpoint layer records which)."""

    trust_domain: str
    sequence_identity: bytes
    chain_format_version: int
    position: int
    chain_head: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.trust_domain, str) or not self.trust_domain:
            raise CrossCheckError("commitments require a non-empty trust domain")
        if not isinstance(self.sequence_identity, bytes) or len(self.sequence_identity) != 32:
            raise CrossCheckError("commitments require a 32-byte sequence identity")
        if isinstance(self.chain_format_version, bool) or not isinstance(self.chain_format_version, int) or self.chain_format_version < 1:
            raise CrossCheckError("commitments require a positive integer chain format version")
        if isinstance(self.position, bool) or not isinstance(self.position, int) or self.position < 1:
            raise CrossCheckError("commitments require a positive integer position")
        if not isinstance(self.chain_head, bytes) or len(self.chain_head) != 32:
            raise CrossCheckError("commitments require a 32-byte chain head")


def commitment_from_anchor_context(context: dict) -> Commitment:
    """Extract from a strictly decoded anchor context. The context comes
    from authenticated bytes by construction of the anchor decoder, so the
    provenance rule holds structurally."""
    return Commitment(
        trust_domain=context["trust_domain"],
        sequence_identity=context["sequence_identity"],
        chain_format_version=context["chain_format_version"],
        position=context["position"],
        chain_head=context["chain_head"],
    )


@dataclasses.dataclass(frozen=True)
class Comparison:
    outcome: str
    detail: str


def compare_commitments(earlier: Commitment, later: Commitment, events=None) -> Comparison:
    """Compare two commitments under the extension rule.

    events, when extension verification is needed, is the presented longer
    history as chain-consumable event objects in position order. Its absence
    or insufficiency is insufficient evidence, never divergence."""
    if not isinstance(earlier, Commitment) or not isinstance(later, Commitment):
        raise CrossCheckError("comparisons require validated commitments")
    if (
        earlier.trust_domain != later.trust_domain
        or earlier.sequence_identity != later.sequence_identity
        or earlier.chain_format_version != later.chain_format_version
    ):
        return Comparison(INCOMPARABLE, "commitments differ in domain, sequence identity or format version")
    if later.position < earlier.position:
        return Comparison(REGRESSIVE, "the presented commitment covers a lower position than the recorded one")
    if later.position == earlier.position:
        if later.chain_head == earlier.chain_head:
            return Comparison(CONSISTENT, "identical commitments")
        return Comparison(DIVERGENT, "equal positions with different heads: proof of equivocation")
    # later.position > earlier.position: extension verification required.
    if events is None:
        return Comparison(INSUFFICIENT, "no sequence content supplied for extension verification")
    events = tuple(events)
    if len(events) < later.position:
        return Comparison(INSUFFICIENT, "the supplied sequence does not reach the later position")
    try:
        if chain_head(events[: later.position], earlier.trust_domain) != later.chain_head:
            return Comparison(
                INSUFFICIENT,
                "the supplied content does not recompute to the later commitment: "
                "no evidence about the relationship exists, and manipulation of the "
                "comparison input is indistinguishable from honest unavailability",
            )
        if chain_head(events[: earlier.position], earlier.trust_domain) != earlier.chain_head:
            return Comparison(
                DIVERGENT,
                "the later history does not extend the earlier commitment: "
                "the two cannot describe one append-only history",
            )
    except ChainError as exc:
        return Comparison(INSUFFICIENT, f"the supplied content is not a valid dense sequence: {exc}")
    return Comparison(CONSISTENT, "extension verified")
