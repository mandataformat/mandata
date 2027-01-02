"""Hash-chained evidence log — every gate decision and lifecycle event is appended and linked.

Integrity comes from the hash chain; authenticity from an optional gate
signing key (each record's hash is signed with Ed25519); protection against
truncation and wholesale rewriting from external anchoring (``anchoring.py``).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import threading
import time

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .models import EVENTS, EvidenceRecord, lp_fields

# Domain separation for destination evidence commitments: the commitment
# purpose and version are part of the committed bytes, so a commitment can
# never be confused with a hash over the same fields for another purpose.
DEST_COMMITMENT_DOMAIN = "MMF-DEST-COMMIT-v1"


def destination_commitment(
    key: bytes,
    mandate_id: str,
    tx_id: str,
    payee: str,
    namespace: str,
    account: str,
) -> str:
    """Keyed commitment to a canonical destination identity, for evidence records.

    HMAC-SHA256 over the domain-separated, length-prefixed canonical form of
    the mandate identity, transaction identity and destination triple. The
    identity binding is load-bearing: a commitment valid for one transaction
    verifies against no other, so commitments cannot be transplanted between
    records, and repeated payments to the same account under different
    transaction identities produce unlinkable commitments. The same
    transaction's decision and claim records therefore carry the identical
    commitment — the consistency property audit verifies — while distinct
    transactions never collide.

    The key matters as much as the hash: account numbers are low-entropy and
    predictable, so an unkeyed hash is enumerable — anyone holding exported
    evidence could grind through candidate account numbers and recover the
    endpoint. With a keyed commitment the exported evidence binds the
    destination without disclosing it. Verification is independent but
    authorized: the principal or gate operator discloses the commitment key
    to an auditor through the same channel that authorizes audit access, and
    the auditor verifies commitments without the evidence itself revealing
    anything.

    The canonical encoding is the nested length-prefixed form — no delimiter
    exists for payee, namespace or account text to collide with.
    """
    msg = lp_fields(DEST_COMMITMENT_DOMAIN, mandate_id, tx_id, payee, namespace, account)
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


class EvidenceLog:
    """Append-only chain of enforcement records; each record hashes its predecessor.

    Pass ``signing_key`` (the gate's Ed25519 key) to sign every record;
    ``verify_chain(public_key=...)`` then also proves each record was written
    by that gate.

    Pass ``store`` (a ``StateStore`` implementing ``append_evidence`` /
    ``evidence_records``, e.g. ``SQLiteStore``) to persist each record inside
    the same transaction as the gate's state and ledger updates: decision,
    reservation and evidence then commit — or roll back — atomically, so a
    crash cannot leave a decided transaction without its mandatory record
    (MMF §5.2). Existing records are loaded on construction.
    """

    GENESIS = "0" * 64

    def __init__(
        self,
        signing_key: SigningKey | None = None,
        store=None,
        commitment_key: bytes | None = None,
    ) -> None:
        self.records: list[EvidenceRecord] = []
        self._lock = threading.Lock()
        self._signing_key = signing_key
        self._store = store
        # Symmetric key for destination evidence commitments (draft). Gate
        # configuration, like the signing key: the same key must back every
        # log instance across restarts for commitments to stay verifiable.
        # Without it no commitments are written and exported evidence does
        # not bind destinations — a documented deployment deficiency, never
        # a silent fallback to unkeyed hashing.
        if commitment_key is not None and (
            not isinstance(commitment_key, bytes) or len(commitment_key) < 32
        ):
            # A weak key defeats the anti-enumeration purpose the key
            # exists for: short or empty keys are brute-forceable, which
            # is the same exposure as unkeyed hashing with extra steps.
            # Generate with os.urandom(32) or stronger, store with the
            # same care as the gate signing key.
            raise ValueError(
                "commitment_key must be at least 32 random bytes — "
                "generate with os.urandom(32); a weak key defeats the "
                "anti-enumeration protection it exists for"
            )
        self.commitment_key = commitment_key
        if store is not None and hasattr(store, "evidence_records"):
            self.records = store.evidence_records()

    @property
    def public_key(self) -> str | None:
        """Hex verify key of the gate signing key, if records are signed."""
        return self._signing_key.verify_key.encode().hex() if self._signing_key else None

    @property
    def head_hash(self) -> str:
        return self.records[-1].hash if self.records else self.GENESIS

    def append(
        self,
        mandate_id: str,
        agent: str,
        payee: str,
        amount: int | None,
        allowed: bool,
        check: str,
        timestamp: float | None = None,
        detail: str = "",
        tx_id: str = "",
        event: str = "DECISION",
        currency: str = "",
        status: str = "",
        reference: str = "",
        clamped: bool = False,
        requested_amount: int | None = None,
        effective_cap: int | None = None,
        artifact_digest: str = "",
        destination_commitment: str = "",
        anchor_digest: str = "",
    ) -> EvidenceRecord:
        if event not in EVENTS:
            raise ValueError(f"unknown evidence event {event!r}")
        with self._lock:
            record = EvidenceRecord(
                mandate_id=mandate_id,
                agent=agent,
                payee=payee,
                amount=amount,
                allowed=allowed,
                check=check,
                timestamp=time.time() if timestamp is None else timestamp,
                prev_hash=self.head_hash,
                detail=detail,
                reference=reference,
                tx_id=tx_id,
                event=event,
                currency=currency,
                status=status,
                clamped=clamped,
                requested_amount=requested_amount,
                effective_cap=effective_cap,
                artifact_digest=artifact_digest,
                destination_commitment=destination_commitment,
                anchor_digest=anchor_digest,
            )
            if self._signing_key is not None:
                sig = self._signing_key.sign(record.hash.encode()).signature.hex()
                record = dataclasses.replace(record, signature=sig)
            if self._store is not None:
                if hasattr(self._store, "append_evidence"):
                    # Called by the gate inside store.atomic(): the row joins
                    # the open transaction, so it commits with the decision.
                    self._store.append_evidence(record)
                self.records.append(record)
            else:
                self.records.append(record)
        return record

    def verify_chain(self, anchored_head: str | None = None, public_key: str | None = None) -> bool:
        """Recompute every record hash and check each link.

        Detects modification, insertion, deletion, or reordering of any record
        that has a successor. On its own a hash chain cannot detect removal of
        the most recent records (tail truncation) or an edit to the final
        record; pass ``anchored_head`` — a head hash previously published to
        an external anchor — to also require that the chain still contains
        that point, which detects truncation or rewriting up to the anchor.

        Pass ``public_key`` (the gate's hex verify key) to also require that
        every record carries a valid signature by that key (authenticity).
        """
        verifier = VerifyKey(bytes.fromhex(public_key)) if public_key else None
        prev = self.GENESIS
        seen_anchor = anchored_head is None or anchored_head == self.GENESIS
        for rec in self.records:
            if rec.prev_hash != prev:
                return False
            prev = rec.hash
            if verifier is not None:
                try:
                    verifier.verify(prev.encode(), bytes.fromhex(rec.signature))
                except (BadSignatureError, ValueError, TypeError):
                    return False
            if prev == anchored_head:
                seen_anchor = True
        return seen_anchor
