"""P2: domain-separated artifact signatures (EXPERIMENTAL).

Nothing here signs raw payload bytes. Signatures cover a signature
preimage, itself a P1 artifact, so everything the signature means is inside
the signed bytes: profile, purpose, signer, key_version and payload. The
transferable signature artifact is detached: it carries the mirrored scalar
fields and the payload HASH, never the payload, so confidential content is
not duplicated into public-facing artifacts and verification reconstructs
the preimage from independently supplied canonical payload bytes.

The separation of responsibilities, stated because everything depends on
it. P2 authenticates the signed identity and key reference: it establishes
that whoever signed controlled the private key and committed to a specific
signer identity and key version. P4 establishes whether that identity and
key are registered and authorized. P5 establishes whether that authority
remains valid. Successful P2 verification is NEVER sufficient authorization
by itself, and this module's documentation says so at every boundary.

Cryptographic validity, malformed input and policy refusal are three
distinct outcomes here. Malformed bytes raise ArtifactError through P1
strictness. Unknown or mismatched profiles are policy refusals returned as
decisions, never exceptions. A mathematically invalid signature is a
decision, never an exception, because callers must not be able to
catch-and-continue past a rejection.

No custom cryptographic arithmetic exists in this module. Composition for
hybrid profiles is two independent library-verified signatures over one
canonical preimage: Ed25519 through PyNaCl, ML-DSA-87 through the
cryptography package exactly as the mandata.pq machinery uses it. Ed25519
non-malleability is conditional on scalar validation in verification
implementations (RFC 8032), so conformance does not assume PyNaCl and
node:crypto enforce identical adversarial-input restrictions: the tests
establish what each rejects.
"""

from __future__ import annotations

import dataclasses
import hashlib

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .artifacts import (
    MAX_ARTIFACT_BYTES,
    ArtifactError,
    ArtifactSchema,
    decode_artifact,
    encode_artifact,
)

try:
    from cryptography.exceptions import InvalidSignature as _PQInvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey

    _HAS_MLDSA = True
except ImportError:  # pragma: no cover - depends on installed cryptography version
    _HAS_MLDSA = False

# --- profiles -------------------------------------------------------------------
#
# The closed profile registry. The hybrid profile composes exactly the
# cryptographic components the mandata.pq machinery uses, inside the
# experimental signature domain: existing production signatures do not
# become valid experimental signatures merely because the algorithms match,
# because the preimage structure, format constants and artifact types are
# disjoint. Profile identifiers are explicit and never abbreviated.

PROFILE_ED25519 = "ed25519-v1"
PROFILE_HYBRID = "ed25519+mldsa87-hybrid-v1"
PROFILES = (PROFILE_ED25519, PROFILE_HYBRID)

# --- schemas --------------------------------------------------------------------

PREIMAGE_SCHEMA = ArtifactSchema(
    "signature-preimage",
    1,
    (
        ("profile", "string"),
        ("purpose", "string"),
        ("signer", "string"),
        ("key_version", "int"),
        ("payload", "bytes"),
    ),
)

ARTIFACT_SCHEMA = ArtifactSchema(
    "signature-artifact",
    1,
    (
        ("profile", "string"),
        ("purpose", "string"),
        ("signer", "string"),
        ("key_version", "int"),
        ("payload_hash", "bytes"),
        ("signature", "bytes"),
        ("pq_signature", "bytes?"),
    ),
)

_REGISTRY = {
    (PREIMAGE_SCHEMA.artifact_type, PREIMAGE_SCHEMA.version): PREIMAGE_SCHEMA,
    (ARTIFACT_SCHEMA.artifact_type, ARTIFACT_SCHEMA.version): ARTIFACT_SCHEMA,
}

# ML-DSA context parameter binding experimental signatures to their domain
_PQ_CONTEXT = b"MMF-EXP-SIG-1"

# Exact component sizes, validated before any backend invocation so malformed
# cryptographic material is a controlled refusal rather than a backend
# exception escaping the decision interface. Ed25519 signatures per RFC 8032;
# ML-DSA-87 sizes per FIPS 204.
ED25519_SIGNATURE_BYTES = 64
MLDSA87_SIGNATURE_BYTES = 4627
MLDSA87_PUBLIC_KEY_BYTES = 2592

# Signed payloads are canonical artifact bytes, so no legitimate payload
# exceeds the P1 artifact bound. Enforced before any hashing or encoding:
# resource limits come before expensive processing, always.
MAX_PAYLOAD_BYTES = MAX_ARTIFACT_BYTES


def _validate_payload(payload_bytes) -> bytes:
    """Validate the payload ONCE and capture the byte representation used
    throughout the operation. bytes() is a conversion constructor, not a
    type check: bytes(1000) is a thousand zero bytes, so conversion before
    validation would reintroduce the representation-confusion class P1
    eliminated. The size bound is enforced before hashing or copying."""
    if not isinstance(payload_bytes, bytes):
        raise TypeError("signed payload must be bytes")
    if len(payload_bytes) > MAX_PAYLOAD_BYTES:
        raise ArtifactError(
            "payload exceeds the canonical artifact size bound: payloads are canonical "
            "artifact bytes and no legitimate artifact approaches this size"
        )
    return payload_bytes


def _validate_identity_metadata(purpose: str, signer: str, key_version: int) -> None:
    """Signed identity metadata invariants, enforced identically in signing
    and verification: a correct signer never produces artifacts violating
    them, so violations in verification mean hand-crafted input and fail as
    malformed input rather than as verification decisions."""
    if not isinstance(purpose, str) or not purpose:
        raise ArtifactError("signature purpose must be a non-empty string")
    if not isinstance(signer, str) or not signer:
        raise ArtifactError("signer identity must be a non-empty string")
    if not isinstance(key_version, int) or isinstance(key_version, bool) or key_version < 1:
        raise ArtifactError("key version must be a positive integer within the safe range")


def _preimage_bytes(
    profile: str, purpose: str, signer: str, key_version: int, payload: bytes
) -> bytes:
    """Canonical bytes of the signed preimage. Shared by signing and
    verification so the two directions can never diverge."""
    return encode_artifact(
        PREIMAGE_SCHEMA,
        {
            "profile": profile,
            "purpose": purpose,
            "signer": signer,
            "key_version": key_version,
            "payload": bytes(payload),
        },
    )


def sign_payload(
    signing_key: SigningKey,
    profile: str,
    purpose: str,
    signer: str,
    key_version: int,
    payload_bytes: bytes,
    *,
    pq_signing_key=None,
) -> bytes:
    """Sign canonical payload bytes, producing a detached signature artifact.

    profile selects the composition: ed25519-v1 signs with the classical key
    alone and pq_signing_key must be None; the hybrid profile requires
    pq_signing_key and produces two independent signatures over the
    identical preimage bytes. signer and key_version are inside the signed
    preimage, so relabeling either invalidates the signature
    mathematically."""
    if profile not in PROFILES:
        raise ArtifactError("unknown signature profile: profiles are a closed registry")
    if profile == PROFILE_HYBRID:
        if pq_signing_key is None:
            raise ArtifactError("hybrid profile requires the pq signing key explicitly")
        if not _HAS_MLDSA:
            raise ArtifactError("ML-DSA-87 support unavailable: install mandata[pq]")
    elif pq_signing_key is not None:
        raise ArtifactError("classical profile forbids a pq signing key: composition is exact")
    if not isinstance(signing_key, SigningKey):
        raise ArtifactError("classical signing key must be an Ed25519 key: composition is exact")
    if profile == PROFILE_HYBRID and not isinstance(pq_signing_key, MLDSA87PrivateKey):
        raise ArtifactError(
            "hybrid profile requires an ML-DSA-87 signing key exactly: no other algorithm "
            "or parameter set can produce an artifact labeled with this profile"
        )
    _validate_identity_metadata(purpose, signer, key_version)
    payload_bytes = _validate_payload(payload_bytes)
    preimage = _preimage_bytes(profile, purpose, signer, key_version, payload_bytes)
    signature = signing_key.sign(preimage).signature
    pq_signature = None
    if profile == PROFILE_HYBRID:
        pq_signature = pq_signing_key.sign(preimage, _PQ_CONTEXT)
    return encode_artifact(
        ARTIFACT_SCHEMA,
        {
            "profile": profile,
            "purpose": purpose,
            "signer": signer,
            "key_version": key_version,
            "payload_hash": hashlib.sha256(bytes(payload_bytes)).digest(),
            "signature": signature,
            "pq_signature": pq_signature,
        },
    )


@dataclasses.dataclass(frozen=True)
class VerifyDecision:
    """The outcome of verification. valid is the only field a caller acts
    on. signer and key_version are populated ONLY after successful
    cryptographic verification: they are the authenticated identity and key
    reference P4 consumes, and returning them for failed verifications would
    let unauthenticated claims flow into authorization decisions. reason is
    machine-readable for evidence."""

    valid: bool
    reason: str
    signer: str | None = None
    key_version: int | None = None


def verify_payload(
    verify_key: VerifyKey,
    artifact_bytes: bytes,
    expected_profile: str,
    purpose: str,
    payload_bytes: bytes,
    *,
    pq_verify_key=None,
    expected_signer: str | None = None,
    expected_key_version: int | None = None,
) -> VerifyDecision:
    """Verify a detached signature artifact against independently supplied
    canonical payload bytes.

    Decision order, each step fail-closed: strict decode; profile recognized
    in the closed registry; presented profile equals expected_profile (the
    artifact never selects the security requirement: a valid classical
    signature where hybrid is required rejects here); composition shape
    matches the profile exactly (classical artifacts carrying a pq
    signature reject, hybrid artifacts missing one reject); scalar mirror
    equality; payload hash binding; cryptographic verification of each
    required component independently.

    Successful verification means the keyholder signed this payload under
    this identity reference for this purpose. It does NOT mean the signer
    was authorized: that is P4/P5's question, and the authenticated signer
    and key_version returned here are exactly the inputs it needs."""
    if expected_profile not in PROFILES:
        raise ArtifactError("unknown expected profile: verification fails closed")
    if not isinstance(verify_key, VerifyKey):
        raise ArtifactError("classical verify key must be an Ed25519 key: composition is exact")
    schema, fields = decode_artifact(artifact_bytes, _REGISTRY)
    if schema != ARTIFACT_SCHEMA:
        raise ArtifactError("not a signature-artifact of the supported version")

    def reject(reason: str) -> VerifyDecision:
        return VerifyDecision(False, reason)

    presented = fields["profile"]
    if presented not in PROFILES:
        return reject("profile_unknown")
    if presented != expected_profile:
        return reject("profile_mismatch")
    if presented == PROFILE_ED25519 and fields["pq_signature"] is not None:
        return reject("composition_mismatch")
    if presented == PROFILE_HYBRID and fields["pq_signature"] is None:
        return reject("pq_missing")
    if fields["purpose"] != purpose:
        return reject("purpose_mismatch")
    if expected_signer is not None and fields["signer"] != expected_signer:
        return reject("signer_mismatch")
    if expected_key_version is not None and fields["key_version"] != expected_key_version:
        return reject("key_version_mismatch")
    _validate_identity_metadata(purpose, fields["signer"], fields["key_version"])
    payload_bytes = _validate_payload(payload_bytes)
    if hashlib.sha256(payload_bytes).digest() != fields["payload_hash"]:
        return reject("payload_mismatch")
    preimage = _preimage_bytes(
        presented, purpose, fields["signer"], fields["key_version"], payload_bytes
    )
    # Component lengths are validated BEFORE backend invocation: PyNaCl
    # raises ValueError (not BadSignatureError) for wrong-length signatures,
    # and backend exceptions must never escape the decision interface.
    # Malformed components are a distinct controlled refusal from
    # mathematically invalid signatures in both languages.
    if len(fields["signature"]) != ED25519_SIGNATURE_BYTES:
        return reject("signature_malformed")
    try:
        verify_key.verify(preimage, fields["signature"])
    except (BadSignatureError, ValueError):
        return reject("bad_signature")
    if presented == PROFILE_HYBRID:
        if pq_verify_key is None:
            return reject("pq_key_required")
        if not _HAS_MLDSA:
            # Controlled refusal, never a NameError from the failed optional
            # import, and never a silent fallback to classical-only
            # verification: the hybrid requirement does not disappear when
            # the backend does.
            return reject("pq_backend_unavailable")
        if len(fields["pq_signature"]) != MLDSA87_SIGNATURE_BYTES:
            return reject("pq_signature_malformed")
        if not isinstance(pq_verify_key, bytes) or len(pq_verify_key) != MLDSA87_PUBLIC_KEY_BYTES:
            return reject("pq_key_malformed")
        try:
            MLDSA87PublicKey.from_public_bytes(pq_verify_key).verify(
                fields["pq_signature"], preimage, _PQ_CONTEXT
            )
        except (_PQInvalidSignature, ValueError, TypeError):
            return reject("pq_invalid")
    return VerifyDecision(True, "valid", signer=fields["signer"], key_version=fields["key_version"])
