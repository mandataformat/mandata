"""EXPERIMENTAL — the stage-1 shared trust and cryptographic foundation.

Nothing in this package is production behavior. Following the ``mandata.pq``
precedent: importing ``mandata`` never loads this package, nothing in the
production enforcement path references it, and disabled-experimental
operation is byte-identical to frozen v0.6.0, enforced by the regression
baseline gate on every branch. The primitives here implement the
consolidated experimental implementation plan (spec/drafts/
mmf-experimental-implementation-plan.md) under the confidentiality and
key-custody architecture (spec/drafts/mmf-confidentiality-custody-architecture.md).
"""
