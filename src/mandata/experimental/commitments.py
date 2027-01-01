"""P3: randomized blinded confidential commitments (EXPERIMENTAL).

The construction of the merged confidentiality and key-custody architecture
(spec/drafts/mmf-confidentiality-custody-architecture.md): no deployment-wide
commitment key exists. A commitment is the SHA-256 digest of the P1-canonical
bytes of a commitment preimage, and the blinding factor is the sole
randomization and capability anchor.

The preimage, itself a P1 artifact:

    profile     string   commitment algorithm profile, e.g. "sha256-commitment-v1"
    purpose     string   the artifact purpose, e.g. "dispatch-authorization"
    slot        string   the protected field, e.g. "destination"
    context     bytes    P1 canonical bytes of the purpose-specific context artifact
    content     bytes    canonical bytes of the protected content
    factor      bytes    32 bytes of cryptographically secure randomness

Because every binding dimension is inside the hashed bytes by construction,
a commitment transplanted across purposes, slots, contexts or profiles
cannot recompute. Verification is independent recomputation, never trust in
presentation.

Two truths this module does not hide. First, possession of commitment plus
factor enables candidate testing against that commitment scope: recomputing
a guess is cheap, and a match confirms it. The 256-bit factor is what makes
testing without the factor infeasible even for low-entropy content; nothing
protects content once the factor is exposed. Second, recomputation
consistency is not authority: a successful recompute against a
claimant-supplied commitment proves the opening matches THAT commitment and
nothing more. Authority comes only from comparison against the commitment
the principal actually authorized, which is what verify_dispatch_commitment
takes as its trusted input. The later lifecycle integration establishes
which commitment is authoritative; this primitive never pretends to.

Factor custody contract. Factors are sensitive key-like material. They are
generated inside create_commitment from the system CSPRNG and are never
accepted as parameters in the production interface. CommitmentOpening
redacts the factor from all public representations; redaction is defence in
depth against accidental disclosure in logs and diagnostics, NOT an
access-control boundary against arbitrary in-process code. Deliberate factor
reuse is the governed exception the architecture permits only where public
equality verification is the property being purchased; after a shared
factor is disclosed, the commitments of that reuse group are not
independently confidential but exactly as exposed as the group is wide.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import secrets

from .artifacts import ArtifactError, ArtifactSchema, decode_artifact, encode_artifact

# --- profiles -------------------------------------------------------------------
#
# The closed profile registry. SHA-256 is the deployment-originated profile
# under the trusted-committer assumption of the architecture, recorded in
# the format version. Profiles are never silently upgraded: a commitment
# verifies under its own original profile, and expected_profile is a
# mandatory parameter everywhere, so the presented commitment never selects
# the security requirement.

_PROFILE_HASHES = {
    "sha256-commitment-v1": hashlib.sha256,
    # SHA-384 exists as a registered profile so rotation conformance is real:
    # commitments verify under their original profile forever, and policy
    # selects the profile for new authorization. Per the architecture,
    # artifact classes requiring 128-bit generic quantum collision
    # resistance (externally originated commitments in particular) evaluate
    # SHA-384 or SHA-512; this registration is what makes that evaluation
    # implementable rather than theoretical.
    "sha384-commitment-v1": hashlib.sha384,
}

FACTOR_BYTES = 32  # 256 bits of CSPRNG randomness per commitment

# --- schemas --------------------------------------------------------------------

PREIMAGE_SCHEMA = ArtifactSchema(
    "commitment-preimage",
    1,
    (
        ("profile", "string"),
        ("purpose", "string"),
        ("slot", "string"),
        ("context", "bytes"),
        ("content", "bytes"),
        ("factor", "bytes"),
    ),
)

# The one context schema defined at primitive level: dispatch authorization.
# Further purposes register further schemas as the integration stages need
# them; the registry below is what makes context binding meaningful rather
# than merely present.
DISPATCH_CONTEXT_SCHEMA = ArtifactSchema(
    "dispatch-context",
    1,
    (
        ("mandate_id", "string"),
        ("transaction_id", "string"),
        ("identity", "string"),
    ),
)

# Explicit mapping from (purpose, slot) to the context schema and version
# the commitment requires. Unknown purpose/slot pairs fail closed: there is
# no default context shape, because an inappropriate context silently
# accepted is a binding that means nothing.
CONTEXT_REQUIREMENTS = {
    ("dispatch-authorization", "destination"): DISPATCH_CONTEXT_SCHEMA,
}

_ARTIFACT_REGISTRY = {
    (PREIMAGE_SCHEMA.artifact_type, PREIMAGE_SCHEMA.version): PREIMAGE_SCHEMA,
    (
        DISPATCH_CONTEXT_SCHEMA.artifact_type,
        DISPATCH_CONTEXT_SCHEMA.version,
    ): DISPATCH_CONTEXT_SCHEMA,
}


class CommitmentError(ValueError):
    """Malformed input, unknown profile, or context binding failure."""


def encode_context(schema: ArtifactSchema, values: dict) -> bytes:
    """Canonical bytes of a purpose-specific commitment context. The context
    is structured data, never a concatenated string: identity domains are
    typed fields, inheriting P1 strictness."""
    return encode_artifact(schema, values)


def _validate_context_binding(purpose: str, slot: str, context_bytes: bytes) -> None:
    """Fail closed unless the context bytes decode strictly against exactly
    the schema this (purpose, slot) pair requires. Unknown purposes,
    malformed bytes and wrong-schema contexts all reject: the binding must
    be meaningful, not merely present."""
    required = CONTEXT_REQUIREMENTS.get((purpose, slot))
    if required is None:
        raise CommitmentError(
            f"no context schema registered for commitment purpose/slot "
            f"({purpose!r}, {slot!r}): unknown pairs fail closed"
        )
    try:
        schema, _ = decode_artifact(context_bytes, _ARTIFACT_REGISTRY)
    except ArtifactError as exc:
        raise CommitmentError(
            f"commitment context is not valid canonical structure: {exc}"
        ) from exc
    if schema != required:
        raise CommitmentError(
            f"commitment purpose/slot ({purpose!r}, {slot!r}) requires context schema "
            f"{required.artifact_type!r} v{required.version}, got "
            f"{schema.artifact_type!r} v{schema.version}"
        )


def _preimage_bytes(
    profile: str,
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
    factor: bytes,
) -> bytes:
    """Canonical bytes of the commitment preimage. Shared by creation and
    recomputation so the two directions can never diverge."""
    return encode_artifact(
        PREIMAGE_SCHEMA,
        {
            "profile": profile,
            "purpose": purpose,
            "slot": slot,
            "context": bytes(context_bytes),
            "content": bytes(content_bytes),
            "factor": bytes(factor),
        },
    )


@dataclasses.dataclass(frozen=True)
class CommitmentOpening:
    """The created commitment and its opening material. The factor is
    redacted from every public representation: repr, str and the dataclass
    default string conversion show nothing sensitive. Redaction is defence
    in depth against accidental disclosure, not access control: in-process
    code with the object can reach the factor, which is why the factor must
    be passed to confidential storage and then dropped, never carried in
    long-lived structures, evidence exports, exception messages or logs."""

    commitment: bytes
    purpose: str
    slot: str
    profile: str
    _context: bytes = dataclasses.field(repr=False)
    _content: bytes = dataclasses.field(repr=False)
    _factor: bytes = dataclasses.field(repr=False)

    @property
    def factor(self) -> bytes:
        """Internal cryptographic access to the opening factor. Named as a
        property so accidental inclusion in representations stays impossible
        while authorized confidential storage can retrieve it explicitly."""
        return self._factor

    @property
    def content(self) -> bytes:
        """Internal access to the protected content, for authorized
        confidential storage and recomputation. The content is confidential
        material exactly as the factor is: concealing the factor while
        leaking the destination would defeat the objective, so content is
        redacted from every representation with the same discipline."""
        return self._content

    @property
    def context(self) -> bytes:
        """Internal access to the canonical context bytes, for authorized
        storage and recomputation."""
        return self._context

    def __repr__(self) -> str:
        return (
            f"CommitmentOpening(commitment={self.commitment.hex()[:16]}..., "
            f"purpose={self.purpose!r}, slot={self.slot!r}, profile={self.profile!r}, "
            "content=<redacted>, factor=<redacted>)"
        )


def _validate_inputs(
    profile: str,
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
    factor: bytes,
) -> None:
    if profile not in _PROFILE_HASHES:
        raise CommitmentError(
            f"unknown commitment profile {profile!r}: profiles are a closed registry "
            "and unknown profiles fail closed"
        )
    if not isinstance(purpose, str) or not purpose or not isinstance(slot, str) or not slot:
        raise CommitmentError("commitment purpose and slot must be non-empty strings")
    if not isinstance(context_bytes, bytes) or not isinstance(content_bytes, bytes):
        raise TypeError("commitment context and content must be bytes")
    if not isinstance(factor, bytes) or len(factor) != FACTOR_BYTES:
        raise CommitmentError(f"commitment factor must be exactly {FACTOR_BYTES} bytes")
    _validate_context_binding(purpose, slot, context_bytes)


def _create(
    profile: str,
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
    factor: bytes,
) -> CommitmentOpening:
    """Shared construction path; the only difference between the public and
    conformance entry points is who chooses the factor."""
    _validate_inputs(profile, purpose, slot, context_bytes, content_bytes, factor)
    preimage = _preimage_bytes(profile, purpose, slot, context_bytes, content_bytes, factor)
    digest = _PROFILE_HASHES[profile](preimage).digest()
    return CommitmentOpening(
        commitment=digest,
        _context=bytes(context_bytes),
        _content=bytes(content_bytes),
        purpose=purpose,
        slot=slot,
        profile=profile,
        _factor=bytes(factor),
    )


def create_commitment(
    profile: str,
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
) -> CommitmentOpening:
    """Create a randomized blinded commitment. The factor is generated
    inside this function from the system CSPRNG and is never parameterizable
    in the production interface: random generation makes accidental factor
    collision negligible, not impossible, and nothing here pretends
    otherwise."""
    return _create(
        profile, purpose, slot, context_bytes, content_bytes, secrets.token_bytes(FACTOR_BYTES)
    )


def recompute_commitment(
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
    factor: bytes,
    *,
    expected_profile: str,
) -> bytes:
    """The raw opening-math primitive: what commitment does this opening
    produce under the expected profile.

    This answers exactly one question. It does NOT establish authority: an
    untrusted claimant can produce a fresh commitment for substituted
    content and present a matching opening whose recomputation succeeds.
    Authority comes only from comparison against the commitment the
    principal actually authorized, which is what
    verify_dispatch_commitment performs. expected_profile is mandatory so
    the presented material never selects the security requirement.

    Profile migration is not a downgrade path: verifying historical evidence
    under its original SHA-256 profile is an evidence-review decision, and
    authorizing new commitments under SHA-256 where current policy requires
    SHA-384 is a policy violation this interface cannot prevent but also
    never performs implicitly — the caller must name the expectation every
    time, so the two decisions can never blur into one another."""
    if expected_profile not in _PROFILE_HASHES:
        raise CommitmentError(
            f"unknown commitment profile {expected_profile!r}: verification fails closed"
        )
    _validate_inputs(expected_profile, purpose, slot, context_bytes, content_bytes, factor)
    preimage = _preimage_bytes(
        expected_profile, purpose, slot, context_bytes, content_bytes, factor
    )
    return _PROFILE_HASHES[expected_profile](preimage).digest()


@dataclasses.dataclass(frozen=True)
class VerifyDecision:
    """The outcome of dispatch commitment verification. valid is the only
    field a caller should act on; reason exists for evidence and diagnosis.
    A mismatch is a decision, never an exception: callers must not be able
    to catch-and-continue past a refusal."""

    valid: bool
    reason: str  # "match", "commitment_mismatch"


def verify_dispatch_commitment(
    trusted_commitment: bytes,
    purpose: str,
    slot: str,
    context_bytes: bytes,
    content_bytes: bytes,
    factor: bytes,
    *,
    expected_profile: str,
) -> VerifyDecision:
    """Recompute the opening and compare against the TRUSTED commitment: the
    one from the authorization record, never the one the claimant presents.

    The three cases that define correct behavior:

      correct authorized commitment and unchanged dispatch content: match
      authorized commitment copied onto substituted content: mismatch
      fresh attacker-generated commitment for substituted content: mismatch
      against the original trusted commitment, even though the attacker's
      opening is internally consistent

    Copying a commitment for genuinely unchanged content and the correct
    context is not inherently invalid; the failure condition is copied
    commitment plus substitution. Comparison is constant-time."""
    if expected_profile not in _PROFILE_HASHES:
        raise CommitmentError(
            f"unknown commitment profile {expected_profile!r}: verification fails closed"
        )
    expected_len = _PROFILE_HASHES[expected_profile]().digest_size
    if not isinstance(trusted_commitment, bytes) or len(trusted_commitment) != expected_len:
        raise CommitmentError(
            f"trusted commitment malformed: expected exactly {expected_len} bytes for "
            f"{expected_profile!r}, got "
            f"{len(trusted_commitment) if isinstance(trusted_commitment, bytes) else type(trusted_commitment).__name__}. "
            "A malformed trusted commitment indicates a corrupted authorization "
            "record and fails loudly rather than silently mismatching"
        )
    recomputed = recompute_commitment(
        purpose,
        slot,
        context_bytes,
        content_bytes,
        factor,
        expected_profile=expected_profile,
    )
    if hmac.compare_digest(recomputed, bytes(trusted_commitment)):
        return VerifyDecision(True, "match")
    return VerifyDecision(False, "commitment_mismatch")
