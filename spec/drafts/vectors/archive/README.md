# Historical conformance vectors

This directory preserves superseded conformance vectors exactly as they
existed when implementations were tested against them. Nothing here is
part of the active conformance suite; the archive exists because
independent conformance work has already taken place against these
revisions, and silently replacing the record of what was tested would
destroy audit history.

## intent-core-pre-scope-correction.json

The intent/confirm/refund draft vectors as they stood before the removal
of `confirm_unscoped`. Vector G04 in this file encodes the unscoped-parking
behavior that was subsequently identified as an authorization bypass (a
parked transaction whose scope was never established could be confirmed
into a claimable authorization, because confirmation neither re-evaluates
nor binds missing context). Any conformance claim made against this
revision should be read with that defect in mind: an implementation
passing G04-as-archived implements the vulnerable behavior.

Superseded by the corrected `../intent-core.json`, in which G04 encodes
the corrected resolution path: missing scope context denies
SCOPE_UNVERIFIED unconditionally, and completing it means a fresh
evaluation carrying complete context.

The same preservation principle will apply to the credential vectors
(spec/vectors/credential.json, C01) when the v0.6 canonical-form revision
lands: the pre-revision vectors will be archived against their
specification version rather than overwritten.
