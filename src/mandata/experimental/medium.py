"""Provider-neutral anchoring medium interface (EXPERIMENTAL).

The medium is the external commitment boundary: whatever infrastructure
timestamps and retains commitments, behind one narrow interface. Core
contract obligations:

- The medium never sees event content. It receives the canonical
  trust-anchor-context bytes, a commitment artifact, nothing else.
- The medium's proof is opaque bytes at this layer. Its structure and
  validation rules are the medium integration's own, because RFC 3161
  tokens, transparency-log inclusion proofs and witness cosignatures share
  no format. What the core contract fixes is the interface shape and the
  assurance semantics, never the wire format.
- Unavailability is a distinct operational condition, never a validation
  outcome: a medium that cannot be reached raises MediumUnavailable, while
  a medium that responds with a malformed or unverifiable proof returns
  proof bytes that fail validation. Conflating the two destroys exactly
  the diagnosability section 7 of the contract requires.

InMemoryMedium is the deterministic reference integration used by the
conformance batteries: it signs receipts with a fixed ed25519 key over a
domain-separated canonical form, timestamps from an injected time source
(never wall-clock, so tests are deterministic), deduplicates identical
commitments idempotently, and can be scripted to fail for fault injection.
It provides externally-retained-commitment assurance only: no witness
capabilities, which makes it the honest floor of the assurance model.
"""

from __future__ import annotations

import hashlib

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from ..canon import canonical_bytes, entry, v_bytes, v_int, v_string

RECEIPT_SEPARATOR = "MMF-TEST-MEDIUM-RECEIPT-v1"


class MediumError(ValueError):
    """Malformed medium interactions at the integration boundary."""


class MediumUnavailable(Exception):
    """The medium cannot be reached or cannot serve the request. Operational
    unavailability, distinct from invalid proofs: callers composing the
    outage table depend on the distinction."""


def receipt_preimage(medium_identity: str, commitment: bytes, timestamp_ms: int) -> bytes:
    """The canonical domain-separated form the reference medium signs."""
    return canonical_bytes(
        [
            entry("separator", *v_string(RECEIPT_SEPARATOR)),
            entry("medium_identity", *v_string(medium_identity)),
            entry("commitment", *v_bytes(commitment)),
            entry("timestamp_ms", *v_int(timestamp_ms)),
        ]
    )


def encode_receipt(medium_identity: str, commitment: bytes, timestamp_ms: int, signature: bytes) -> bytes:
    """Self-describing proof bytes: the signed fields plus the signature,
    in one canonical form, so validation needs no out-of-band context."""
    return canonical_bytes(
        [
            entry("separator", *v_string(RECEIPT_SEPARATOR)),
            entry("medium_identity", *v_string(medium_identity)),
            entry("commitment", *v_bytes(commitment)),
            entry("timestamp_ms", *v_int(timestamp_ms)),
            entry("signature", *v_bytes(signature)),
        ]
    )


def decode_receipt(proof: bytes) -> dict:
    """Strict parse of reference-medium proof bytes. This is an internal
    helper for the reference integration's own validation, not a general
    parser: malformed structure raises MediumError."""
    fields = {}
    pos = 0
    while pos < len(proof):
        # minimal strict lp parsing: length digits, colon, bytes
        colon = proof.index(b":", pos)
        name_len = int(proof[pos:colon])
        name = proof[colon + 1 : colon + 1 + name_len].decode()
        p2 = colon + 1 + name_len
        colon2 = proof.index(b":", p2)
        tag_len = int(proof[p2:colon2])
        tag = proof[colon2 + 1 : colon2 + 1 + tag_len]
        p3 = colon2 + 1 + tag_len
        colon3 = proof.index(b":", p3)
        val_len = int(proof[p3:colon3])
        value = proof[colon3 + 1 : colon3 + 1 + val_len]
        pos = colon3 + 1 + val_len
        fields[name] = (tag, value)
    required = ("separator", "medium_identity", "commitment", "timestamp_ms", "signature")
    if tuple(fields.keys()) != required:
        raise MediumError("receipt structure incomplete or out of order")
    return fields


class InMemoryMedium:
    """Deterministic reference anchoring medium.

    identity: the medium's public identity string, carried in anchor
    artifacts. signing_key: ed25519 key the medium signs receipts with;
    validation uses the corresponding verify key. time_source: callable
    returning integer milliseconds, injected so tests are deterministic
    and outage scripting is possible. Retains every accepted commitment
    with its proof, because the medium's own retention is the canonical
    independently-authenticated retrieval mechanism of section 8.1."""

    def __init__(self, identity: str, signing_key: SigningKey, time_source) -> None:
        if not isinstance(identity, str) or not identity:
            raise MediumError("media require non-empty identities")
        self.identity = identity
        self._signing_key = signing_key
        self._verify_key = signing_key.verify_key
        self._time_source = time_source
        self._retained: dict[bytes, bytes] = {}
        self._available = True

    def set_available(self, available: bool) -> None:
        """Test harness hook for outage scripting."""
        self._available = available

    def submit(self, commitment: bytes, now_ms: int | None = None) -> bytes:
        """Timestamp and sign a commitment. Idempotent: re-submission of a
        byte-identical commitment returns the original proof rather than
        erroring or duplicating, because crash recovery re-submits and
        duplicate anchoring of the same commitment is benign by contract."""
        if not self._available:
            raise MediumUnavailable("the anchoring medium is unreachable")
        if not isinstance(commitment, bytes) or not commitment:
            raise MediumError("commitments must be non-empty bytes")
        if commitment in self._retained:
            return self._retained[commitment]
        stamp = self._time_source() if now_ms is None else now_ms
        if isinstance(stamp, bool) or not isinstance(stamp, int) or stamp < 0:
            raise MediumError("the medium's own time source must produce integer milliseconds")
        preimage = receipt_preimage(self.identity, commitment, stamp)
        signature = bytes(self._signing_key.sign(preimage).signature)
        proof = encode_receipt(self.identity, commitment, stamp, signature)
        self._retained[commitment] = proof
        return proof

    def retrieve(self, commitment: bytes) -> bytes | None:
        """Independent retrieval: the medium's own retention, the canonical
        reference-of-trust external to the store operator's boundary."""
        if not self._available:
            raise MediumUnavailable("the anchoring medium is unreachable")
        return self._retained.get(commitment)

    def validate_proof(self, commitment: bytes, proof: bytes) -> bool:
        """Signature verification over the receipt's signed fields, plus
        structural and binding checks: the receipt must be well-formed,
        must commit the exact commitment bytes presented, must carry this
        medium's identity, and the signature must verify with this medium's
        key. A proof for a different commitment or medium is invalid, never
        merely unverifiable."""
        try:
            fields = decode_receipt(proof)
        except (MediumError, ValueError, IndexError):
            return False
        if fields["separator"][1] != RECEIPT_SEPARATOR.encode():
            return False
        if fields["medium_identity"][1] != self.identity.encode():
            return False
        if fields["commitment"][1] != commitment:
            return False
        try:
            timestamp_ms = int(fields["timestamp_ms"][1])
        except ValueError:
            return False
        preimage = receipt_preimage(self.identity, commitment, timestamp_ms)
        try:
            self._verify_key.verify(preimage, bytes(fields["signature"][1]))
        except (BadSignatureError, ValueError, TypeError):
            return False
        return True

    def proof_timestamp_ms(self, commitment: bytes, proof: bytes) -> int | None:
        """The authenticated timestamp carried by a proof, or None when the
        proof is structurally unusable. This is an extraction helper for
        proofs ALREADY validated through validate_proof: it performs no
        signature verification itself. The value is integrity-protected
        because it sits inside the medium-signed receipt bytes, so recording
        times derived from it cannot be rewritten by the operator without
        invalidating the proof that gives the anchor its force."""
        try:
            fields = decode_receipt(proof)
        except (MediumError, ValueError, IndexError):
            return None
        if fields["commitment"][1] != commitment:
            return None
        try:
            value = int(fields["timestamp_ms"][1])
        except ValueError:
            return None
        return value if value >= 0 else None

    def verify_key_hex(self) -> str:
        return self._verify_key.encode().hex()

    @staticmethod
    def commitment_digest(commitment: bytes) -> bytes:
        """Convenience for integrations that index by digest."""
        return hashlib.sha256(commitment).digest()
