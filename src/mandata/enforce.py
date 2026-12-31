"""The mandate gate — deterministic enforcement evaluated BEFORE settlement.

Lifecycle (MMF §5.3–5.4): ``enforce()`` decides a transaction identified by
``tx_id`` and, on allow, reserves its amount against every mandate in the
delegation chain (status AUTHORIZED). The rail adapter then calls
``settle()`` once funds move, or ``void()`` if they never will, which
releases the reservation. Retrying ``enforce()`` with the same ``tx_id``
returns the original decision without re-evaluating or reserving again.
"""

from __future__ import annotations

import dataclasses
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager

from .credentials import CREDENTIAL_FORMAT, chain_digest
from .evidence import EvidenceLog, destination_commitment
from .models import Decision, Mandate, _is_finite_number
from .money import MAX_AMOUNT, is_minor_amount
from .state import (
    AUTHORIZED,
    CLAIMED,
    DENIED,
    PENDING_CONFIRM,
    SETTLED,
    VOIDED,
    TxRecord,
)

_DEFAULT_LOG = EvidenceLog()


class LifecycleError(ValueError):
    """An invalid settlement-lifecycle transition (unknown tx, settle after void, ...)."""


def _check_scalars(**fields) -> None:
    """Refuse request strings that cannot enter canonical serialization.

    Every string bound for a canonical field MUST be a Unicode scalar
    sequence (MMF §5.6): an unpaired surrogate or a non-string is malformed
    input, rejected before evaluation — no decision and no evidence record.
    Recorded unchecked, such a value could never be serialized and would
    fail every subsequent chain hash instead.
    """
    for name, value in fields.items():
        if value is None:
            continue
        if not isinstance(value, str):
            raise TypeError(f"{name} must be a string, got {value!r}")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as e:
            raise ValueError(f"{name} is not a Unicode scalar sequence: {value!r}") from e


def enforce(
    mandate: Mandate,
    payee: str,
    amount: int,
    currency: str | None = None,
    at: float | None = None,
    evidence_log: EvidenceLog | None = None,
    store=None,
    registry=None,
    hooks=(),
    credential=None,
    principal_key: str | None = None,
    clock: Callable[[], float] = time.time,
    tx_id: str | None = None,
    merchant_category: str | None = None,
    merchant_geo: str | None = None,
    action_kind: str | None = None,
    context_hash: str | None = None,
    destination_namespace: str | None = None,
    destination_account: str | None = None,
) -> Decision:
    """Evaluate a proposed transaction against its mandate (MMF §5).

    ``amount`` is an integer in minor units of the mandate currency (see
    ``mandata.money.to_minor``); anything else denies as ``NON_POSITIVE``.

    ``tx_id`` identifies the payment attempt and makes the call idempotent:
    a repeat with the same ``tx_id`` and the same request returns the
    original decision (``replayed=True``) and reserves nothing; a repeat with
    a different request denies as ``TX_CONFLICT``. Production callers MUST
    supply a stable ``tx_id`` (for example the rail's idempotency key); if
    omitted a random one is generated and retries cannot be recognized.

    Time: the gate's own ``clock`` is authoritative. ``at`` exists for
    conformance vectors and replay; production callers MUST NOT pass a
    timestamp supplied by the agent.

    Credential binding: pass ``credential`` and ``principal_key`` to make the
    gate verify the principal's signature first (check ``CREDENTIAL``).

    Every call appends exactly one evidence record (event ``DECISION`` or
    ``REPLAY``). Optional ``hooks`` are callables invoked with the Decision.
    """
    at = clock() if at is None else at
    if not _is_finite_number(at):
        raise ValueError(f"evaluation time must be a finite number, got {at!r}")
    log = evidence_log or _DEFAULT_LOG
    tx_id = tx_id or uuid.uuid4().hex
    # Malformed request strings are refused before any evaluation or ledger
    # access (MMF §5.6): they could never be canonicalized into evidence.
    _check_scalars(
        tx_id=tx_id, payee=payee, currency=currency,
        merchant_category=merchant_category, merchant_geo=merchant_geo,
        action_kind=action_kind,
        destination_namespace=destination_namespace,
        destination_account=destination_account,
        context_hash=context_hash,
        mandate_id=mandate.mandate_id, agent=mandate.agent,
    )
    chain, chain_error = mandate.resolve_chain()
    ledger = store or mandate._state
    stored_amount = amount if is_minor_amount(amount) else None

    with _serialized(chain, store):
        # The ledger lookup is the FIRST authoritative operation inside the
        # store transaction (MMF §5.3). Chain resolution before the locks is
        # pure — links are immutable once delegate() sets them — but we
        # re-resolve inside the serialization and fail closed if the chain
        # identity changed, so a replay can never be shadowed by graph edits.
        prior = ledger.get_tx(tx_id)
        if prior is None:
            # Authoritative resolution applies to NEW transactions only: a
            # decided tx_id (replay or conflict) never depends on the
            # current chain. The lock set was planned from the preliminary
            # resolution; an identity change means link immutability was
            # violated, so fail closed rather than acquire further locks.
            chain2, chain2_err2 = mandate.resolve_chain()
            if [n.mandate_id for n in (chain2 or [])] != [n.mandate_id for n in chain]:
                chain_error = chain_error or chain2_err2 or "delegation chain mutated during evaluation"
                chain = chain2 or [mandate]
        elif prior.status == PENDING_CONFIRM and _confirm_expired(mandate, prior, at):
            # Lazy TTL: a pending confirmation whose window closed is voided
            # the first time any operation touches it (MMF confirm draft).
            _void_pending(mandate, chain, ledger, log, prior, at)
        replayed = False
        replay_dispatchable = True
        # Record fields: a denial and every non-clamped outcome carry the
        # requested amount; a clamped decision carries the effective amount
        # plus the request and the cap applied (MMF v0.5 draft §6).
        rec_amount, rec_clamped, rec_requested, rec_cap = stored_amount, False, None, None
        if prior is not None and prior.same_request(
            mandate.mandate_id, payee, stored_amount, currency,
            merchant_category=merchant_category, merchant_geo=merchant_geo,
            action_kind=action_kind,
            destination_namespace=destination_namespace,
            destination_account=destination_account,
        ):
            prior = ledger.get_tx(tx_id)  # reflect a just-applied TTL void
            check, allowed, status, replayed = prior.check, prior.allowed, prior.status, True
            detail, event = f"idempotent replay of {tx_id} ({prior.status})", "REPLAY"
            if status == VOIDED and prior.check == "CONFIRM":
                allowed = False
            # Historical authorization versus currently executable authority:
            # the replay faithfully reports the original decision, but a
            # migration-blocked or chain-mismatched row must not read as
            # dispatchable merely because the same request was re-presented.
            if allowed and status in (AUTHORIZED, PENDING_CONFIRM):
                block = _provenance_block(prior, chain)
                if block is not None:
                    replay_dispatchable = False
                    detail += f"; historical only: {block[1]}, fresh authorization required"
            # A replay returns the stored decision — including the cap that
            # applied at decision time, not a re-resolved one (MMF v0.5 §7).
            if prior.clamped:
                rec_amount = prior.effective_amount
                rec_clamped = True
                rec_requested = prior.requested_amount
                rec_cap = prior.effective_cap
        elif prior is not None:
            check, allowed, status, event = "TX_CONFLICT", False, DENIED, "DECISION"
            detail = f"tx_id {tx_id} was already used for a different request"
        elif chain_error is not None:
            check, allowed, status, event = "INVALID_CHAIN", False, DENIED, "DECISION"
            detail = chain_error
            ledger.put_tx(
                TxRecord(
                    tx_id,
                    mandate.mandate_id,
                    payee,
                    stored_amount,
                    currency,
                    allowed,
                    check,
                    status,
                    merchant_category=merchant_category,
                    merchant_geo=merchant_geo,
                    action_kind=action_kind,
                    destination_namespace=destination_namespace,
                    destination_account=destination_account,
                )
            )
        else:
            allowed, check, detail, eff_amount, eff_cap = _evaluate(
                mandate,
                chain,
                payee,
                amount,
                currency,
                at,
                store,
                registry,
                credential,
                principal_key,
                merchant_category,
                merchant_geo,
                action_kind,
                ledger,
                log,
                destination_namespace=destination_namespace,
                destination_account=destination_account,
            )
            event = "DECISION"
            # A confirm-scoped transaction passed every hard bound but parks
            # awaiting the principal: allowed, yet not claimable until
            # confirm() transitions it to AUTHORIZED.
            status = (
                PENDING_CONFIRM if check == "CONFIRM"
                else AUTHORIZED if allowed else DENIED
            )
            if allowed:
                for node in chain:
                    # The effective amount is reserved on every chain node —
                    # a clamped spend never reserves the unbounded request
                    # (MMF v0.5 draft §8).
                    (store or node._state).record(node.mandate_id, at, eff_amount, tx_id)
            if allowed and eff_cap is not None:
                rec_amount = eff_amount
                rec_clamped = True
                rec_requested = stored_amount
                rec_cap = eff_cap
            # Credential provenance of the authorization (MMF v0.6): the
            # format the decision was verified under, or "" for an
            # uncredentialed decision, plus the canonical digest of the full
            # authority chain at decision time. Dispatch re-verifies both, so
            # a pre-v0.6 or mutated-and-resigned authority cannot carry this
            # authorization forward.
            ledger.put_tx(
                TxRecord(
                    tx_id,
                    mandate.mandate_id,
                    payee,
                    stored_amount,
                    currency,
                    allowed,
                    check,
                    status,
                    clamped=rec_clamped,
                    requested_amount=rec_requested,
                    effective_amount=rec_amount if rec_clamped else None,
                    effective_cap=rec_cap,
                    decided_at=at,
                    credential_format=CREDENTIAL_FORMAT if credential is not None else "",
                    chain_digest=chain_digest(chain),
                    merchant_category=merchant_category,
                    merchant_geo=merchant_geo,
                    action_kind=action_kind,
                    destination_namespace=destination_namespace,
                    destination_account=destination_account,
                )
            )
        # Destination evidence commitment (draft): the gate — the trusted
        # boundary — commits the canonical destination identity into a
        # dedicated HASHED field of the record. (The advisory detail string
        # is not covered by the chain hash, so anything carrying a security
        # commitment must live in canonical fields.) The commitment binds
        # the mandate and transaction identity as well as the triple, so it
        # cannot be transplanted between transactions and repeated payments
        # to the same account stay unlinkable, while the same transaction's
        # decision and claim records carry the identical commitment — the
        # consistency audit verifies. Keyed HMAC because predictable account
        # numbers make unkeyed hashes enumerable; auditors verify with a key
        # disclosed through the channel authorizing audit access. Computed
        # uniformly for every decision-shaped record carrying complete
        # destination context — authorizations, denials, replays and
        # conflicts alike — so audit never depends on which branch produced
        # the record. Absence of a commitment where destination context was
        # carried means the deployment configured no key: that is an audit
        # limitation, never independent destination evidence.
        rec_dest_commitment = ""
        if (
            destination_namespace is not None
            and destination_account is not None
            and log.commitment_key is not None
        ):
            rec_dest_commitment = destination_commitment(
                log.commitment_key, mandate.mandate_id, tx_id, payee,
                destination_namespace, destination_account,
            )
        record = log.append(
            mandate_id=mandate.mandate_id,
            agent=mandate.agent,
            payee=payee,
            amount=rec_amount,
            allowed=allowed,
            check=check,
            timestamp=at,
            detail=detail,
            tx_id=tx_id,
            event=event,
            reference=context_hash or "",
            currency=currency or "",
            status=status,
            clamped=rec_clamped,
            requested_amount=rec_requested,
            effective_cap=rec_cap,
            destination_commitment=rec_dest_commitment,
        )

    decision = Decision(
        allowed=allowed,
        reason=detail,
        evidence=record,
        check=check,
        tx_id=tx_id,
        payee=payee,
        amount=rec_amount,
        currency=currency,
        replayed=replayed,
        status=status,
        dispatchable=allowed and replay_dispatchable,
        clamped=rec_clamped,
        requested_amount=rec_requested,
        effective_amount=rec_amount if rec_clamped else None,
        effective_cap=rec_cap,
    )
    for hook in hooks:
        hook(decision)
    return decision


def _provenance_block(tx, chain) -> str | None:
    """The migration and continuity dimension of an authorization, shared by
    claim() and the replay path: returns the blocking cause or None when the
    authorization's provenance is currently executable.

    A pre-v0.6 row carries unknown provenance, and unknown is never
    dispatchable: a corrected credential presented now cannot retroactively
    legitimize a decision made under the vulnerable format. A row whose
    authority chain no longer matches cannot dispatch either, even when the
    mutated authority was honestly re-signed, because the authorization was
    granted under different authority (MMF v0.6 migration rules)."""
    if tx.credential_format is None or tx.chain_digest is None:
        return "MIGRATION_REQUIRED", "authorization predates credential provenance recording"
    if tx.credential_format not in ("", CREDENTIAL_FORMAT):
        return "MIGRATION_REQUIRED", "authorization carries an unsupported credential format"
    if chain_digest(chain) != tx.chain_digest:
        return "AUTHORITY_CONTINUITY", "authority chain no longer matches the authorization"
    return None


def claim(
    mandate: Mandate,
    tx_id: str,
    payee: str,
    amount: int,
    currency: str | None = None,
    merchant_category: str | None = None,
    merchant_geo: str | None = None,
    action_kind: str | None = None,
    destination_namespace: str | None = None,
    destination_account: str | None = None,
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
    registry=None,
    principal_key: str | None = None,
) -> TxRecord:
    """Atomically claim an AUTHORIZED transaction for dispatch (MMF §5.5).

    Exactly one worker can move a transaction from AUTHORIZED to CLAIMED:
    the transition verifies that the instruction about to be submitted
    matches the stored request (payee, amount, currency, and the scope
    context the decision was made under), then claims it in the same
    serialized step. Context equality is strict, exactly like the payee
    binding: an authorization recorded with merchant context cannot be
    claimed without it or under altered context, because the instruction
    being dispatched would no longer be the one that was authorized
    (request identity, issue #74). Concurrent dispatchers cannot both succeed —
    the loser raises ``LifecycleError`` and MUST NOT submit. After a
    successful claim, invoke the rail idempotently on ``tx_id``, then call
    ``settle()`` or ``void()`` with its outcome.

    This is the settlement-half of idempotency: ``enforce()`` guarantees a
    request is not authorized twice; ``claim()`` guarantees an authorization
    is not dispatched twice.

    Revocation is re-verified at claim time (MMF §5.4): an authorization
    granted before a mandate was revoked MUST NOT be dispatched afterward —
    the kill switch has to reach the dispatch point, not just new
    evaluations. ``settle`` and ``void`` are unaffected: they record rail
    facts, not grant new authority.

    Raises LifecycleError for unknown, denied, already claimed, settled or
    voided transactions, or when the instruction does not match the stored
    request.
    """
    at = clock() if at is None else at
    log = evidence_log or _DEFAULT_LOG
    _check_scalars(
        tx_id=tx_id, payee=payee, currency=currency,
        merchant_category=merchant_category, merchant_geo=merchant_geo,
        action_kind=action_kind,
        destination_namespace=destination_namespace,
        destination_account=destination_account,
        mandate_id=mandate.mandate_id, agent=mandate.agent,
    )
    chain, chain_error = mandate.resolve_chain()
    if chain_error is not None:
        raise LifecycleError(chain_error)
    ledger = store or mandate._state
    with _serialized(chain, store):
        tx = ledger.get_tx(tx_id)
        if (
            tx is not None
            and tx.mandate_id == mandate.mandate_id
            and tx.status == PENDING_CONFIRM
            and _confirm_expired(mandate, tx, at)
        ):
            _void_pending(mandate, chain, ledger, log, tx, at)
            tx = ledger.get_tx(tx_id)
        err = cause = None
        if tx is None or tx.mandate_id != mandate.mandate_id:
            err = f"unknown transaction {tx_id} for mandate {mandate.mandate_id}"
            cause = "UNKNOWN_TX"
        elif tx.status != AUTHORIZED:
            err = f"cannot claim {tx_id}: status is {tx.status}, not AUTHORIZED"
            cause = "STATUS"
        elif (block := _provenance_block(tx, chain)) is not None:
            cause, why = block
            err = f"cannot claim {tx_id}: {why}; fresh authorization required"
        elif (tx.payee, tx.authorized_amount, tx.currency) != (payee, amount, currency):
            # Claim binds the EFFECTIVE amount (MMF v0.5 draft §8): on a
            # clamped authorization the requested amount cannot bind.
            err = (
                f"instruction ({payee!r}, {amount!r}, {currency!r}) does not bind to "
                f"authorized transaction {tx_id} ({tx.payee!r}, {tx.authorized_amount!r}, {tx.currency!r})"
            )
            cause = "BINDING"
        elif (tx.merchant_category, tx.merchant_geo, tx.action_kind,
              tx.destination_namespace, tx.destination_account) != (
            merchant_category, merchant_geo, action_kind,
            destination_namespace, destination_account
        ):
            # Scope context binds at dispatch exactly like the payee tuple:
            # the rail instruction must be the request that was authorized,
            # not a re-dressed one (request identity, issue #74). The
            # destination pair binds here for the strongest reason of all:
            # the dispatch destination IS the payment endpoint, so a
            # mismatch here is money leaving for the wrong account.
            err = (
                # As with the DESTINATION denial: no raw endpoint values in
                # either direction. This message would disclose not only the
                # attempted account but the originally authorized one — the
                # most sensitive value in the system — into evidence and
                # logs. The check code carries the semantics; operational
                # comparison of the two requests happens in protected
                # channels, not here.
                f"instruction context does not bind to authorized transaction {tx_id}: "
                "the dispatch context must reproduce the authorized request exactly "
                "(scope context and destination endpoint mismatch)"
            )
            cause = "BINDING"
        elif (
            tx.identity_version < 1
            and any(
                node.bounds.merchant_categories or node.bounds.geo_scope
                or node.bounds.action_kinds or node.bounds.allowed_destinations
                for node in chain
            )
        ) or (
            tx.identity_version < 2
            and any(node.bounds.allowed_destinations for node in chain)
        ):
            # Legacy-migration fail-closed (issues #74, #68): a pre-identity
            # row's NULL context cannot be distinguished between "the request
            # carried none" and "context influenced the decision but was
            # never recorded". The generations are dimension-aware: version 0
            # rows predate scope identity entirely; version 1 rows recorded
            # merchant/geo/action-kind context but predate the destination
            # columns, so their NULL destination is exactly as ambiguous.
            # On a scope-declaring chain the second case is
            # security-relevant, so the authorization cannot dispatch: the
            # caller must re-present the request under a fresh tx_id and
            # obtain an identity-aware decision. Scope-free chains are
            # unaffected because context could not have influenced their
            # decisions. Rows in terminal or post-claim states never reach
            # this branch.
            if tx.identity_version < 1:
                dimension = "scope context"
            else:
                dimension = "destination context"
            err = (
                f"transaction {tx_id} was authorized before request identity covered "
                f"{dimension} and the chain declares scope bounds; its context "
                "provenance is unknowable. Re-present the request under a new tx_id "
                "for a fresh identity-aware authorization"
            )
            cause = "LEGACY_IDENTITY"
        elif any(
            (node.bounds.merchant_categories and tx.merchant_category is None)
            or (node.bounds.geo_scope and tx.merchant_geo is None)
            or (node.bounds.action_kinds and tx.action_kind is None)
            or (node.bounds.allowed_destinations
                and (tx.destination_namespace is None or tx.destination_account is None))
            for node in chain
        ):
            # Trust-boundary validation: on a chain declaring a scope
            # dimension, a current-generation row missing that dimension's
            # context cannot legitimately exist — missing context denies at
            # evaluation, so the row was either written by code with the
            # unscoped-confirmation bypass or corrupted after the fact.
            # Either way the restriction was never established, and dispatch
            # must not proceed on it. This guard is independent of how the
            # record arose; it validates at the last honest checkpoint.
            err = (
                f"transaction {tx_id} lacks scope context the chain requires "
                "— the restriction was never established for this authorization. "
                "Re-present the request under a new tx_id with complete context"
            )
            cause = "SCOPE_INCOMPLETE"
        else:
            for node in chain:
                if node.revoked:
                    err = f"{_label(node, mandate)} revoked — authorization cannot be dispatched"
                    cause = "REVOKED"
                    break
            if err is None:
                for node in chain:
                    if node.is_expired(at):
                        err = f"{_label(node, mandate)} expired — cannot dispatch"
                        cause = "EXPIRED"
                        break
            recovered = (
                _recovered_signals(chain, log, principal_key) if principal_key else {}
            )
            if err is None:
                for node in chain:
                    interval = node.bounds.revalidate_after_days
                    if interval is not None and at > (
                        max(
                            node.revalidated_at or node.issued_at,
                            recovered.get(node.mandate_id, 0.0),
                        )
                    ) + interval * 86400:
                        err = f"{_label(node, mandate)} requires revalidation — cannot dispatch"
                        cause = "REVALIDATION"
                        break
            if err is None and registry is not None:
                for node in chain:
                    try:
                        if registry.is_revoked(node.mandate_id):
                            err = f"{_label(node, mandate)} revoked (registry) — cannot dispatch"
                            cause = "REVOKED_REGISTRY"
                            break
                    except Exception as exc:  # noqa: BLE001 — fail closed on registry faults
                        err = f"revocation registry unavailable ({exc.__class__.__name__})"
                        cause = "REGISTRY"
                        break
        if err is not None:
            # A rejected claim is security evidence: a binding mismatch is
            # exactly the T6 substitution signal, and a duplicate claim is
            # the double-dispatch attempt the slot exists to stop.
            # Normative cause: <OP>:<CAUSE> — two conforming implementations
            # rejecting the same attempt produce identical records (MMF §5.6).
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=payee,
                amount=amount if is_minor_amount(amount) else None,
                allowed=False,
                check=f"CLAIM:{cause}",
                timestamp=at,
                detail=err,
                tx_id=tx_id,
                event="REJECTED",
                currency=currency or "",
                status="",
            )
        else:
            tx = dataclasses.replace(tx, status=CLAIMED)
            ledger.put_tx(tx)
            # The claim record commits to the same canonical destination
            # identity as the decision record, computed from the stored
            # authorization (which the binding comparison just proved equal
            # to the dispatch instruction) and bound to the same mandate and
            # transaction identity, so the two commitments are identical for
            # exactly one transaction and no other. An auditor verifies
            # consistency across the two records without either disclosing
            # the account.
            claim_dest_commitment = ""
            if (
                tx.destination_namespace is not None
                and tx.destination_account is not None
                and log.commitment_key is not None
            ):
                claim_dest_commitment = destination_commitment(
                    log.commitment_key, mandate.mandate_id, tx_id, tx.payee,
                    tx.destination_namespace, tx.destination_account,
                )
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=tx.payee,
                amount=tx.authorized_amount,
                allowed=True,
                check=tx.check,
                timestamp=at,
                detail=f"{tx_id} claimed for dispatch",
                tx_id=tx_id,
                event="CLAIM",
                currency=tx.currency or "",
                status=CLAIMED,
                destination_commitment=claim_dest_commitment,
            )
    if err is not None:
        raise LifecycleError(err)
    return tx


def settle(
    mandate: Mandate,
    tx_id: str,
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> TxRecord:
    """Mark an AUTHORIZED or CLAIMED transaction as SETTLED (funds moved).

    Idempotent: settling an already-settled transaction returns it unchanged.
    Raises LifecycleError for unknown, denied or voided transactions.
    """
    return _transition(mandate, tx_id, SETTLED, evidence_log, store, at, clock)


def void(
    mandate: Mandate,
    tx_id: str,
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
    cancellation: str | None = None,
    verify_cancellation: Callable[[str, TxRecord], bool] | None = None,
) -> TxRecord:
    """Release an AUTHORIZED or CLAIMED transaction that will never settle.

    Its reserved amount is returned to every mandate in the chain; the
    velocity slot is retained — velocity counts authorizations issued, so an
    authorize-and-void cycle cannot evade the rate limit (MMF §5.1).

    Voiding a CLAIMED transaction releases budget while a payment may be in
    flight, so it is a reconciliation action requiring a ``cancellation``
    reference: a non-empty identifier of the authoritative confirmation that
    the rail did not execute and cannot subsequently execute the
    instruction — a rail decline response ID, an adapter verdict, or a
    reconciliation record from a trusted source (MMF §5.4). The reference is
    hashed into the VOID evidence record's ``detail`` field, so *what*
    justified releasing the reservation is itself auditable. An uncertain
    in-flight outcome MUST stay CLAIMED — releasing the reservation early
    would let spend escape the budget. The claim slot is permanently
    consumed either way, so a retry uses a new ``tx_id``.

    Idempotent for already-voided transactions. A SETTLED transaction cannot
    be voided: refunds are a rail concern (MMF §8).
    """
    return _transition(
        mandate, tx_id, VOIDED, evidence_log, store, at, clock, cancellation, verify_cancellation
    )


def _transition(
    mandate, tx_id, target, evidence_log, store, at, clock, cancellation=None,
    verify_cancellation=None,
) -> TxRecord:
    at = clock() if at is None else at
    log = evidence_log or _DEFAULT_LOG
    _check_scalars(
        tx_id=tx_id, cancellation=cancellation,
        mandate_id=mandate.mandate_id, agent=mandate.agent,
    )
    chain, chain_error = mandate.resolve_chain()
    if chain_error is not None:
        raise LifecycleError(chain_error)
    ledger = store or mandate._state
    with _serialized(chain, store):
        tx = ledger.get_tx(tx_id)
        # a transaction of another mandate is UNKNOWN_TX: its stored fields
        # must never be copied into this mandate's evidence (MMF §5.6)
        own = tx if tx is not None and tx.mandate_id == mandate.mandate_id else None
        err = cause = None
        op = "SETTLE" if target == SETTLED else "VOID"
        if tx is None or tx.mandate_id != mandate.mandate_id:
            err = f"unknown transaction {tx_id} for mandate {mandate.mandate_id}"
            cause = "UNKNOWN_TX"
        elif tx.status == target:
            return tx  # idempotent repeat: unchanged, no evidence
        elif target == SETTLED and tx.status != CLAIMED:
            # Settle records that the rail executed — only reachable via the
            # claim slot. An AUTHORIZED transaction was never dispatched, so
            # it cannot settle; it can only be claimed or voided.
            err = f"cannot settle {tx_id}: status is {tx.status}, not CLAIMED"
            cause = "STATUS"
        elif target == VOIDED and tx.status not in (AUTHORIZED, CLAIMED):
            err = f"cannot void {tx_id}: status is {tx.status}"
            cause = "STATUS"
        elif target == VOIDED and tx.status == CLAIMED and not cancellation:
            err = (
                f"cannot void claimed transaction {tx_id} without authoritative "
                "confirmation the rail did not execute — an uncertain in-flight "
                "outcome stays CLAIMED"
            )
            cause = "CANCELLATION"
        elif target == VOIDED and tx.status == CLAIMED and verify_cancellation is not None:
            # Optional validation by the trusted component named in MMF §5.4:
            # the reference must bind to THIS transaction's rail instruction.
            # A verifier fault is a failed validation — fail closed.
            try:
                bound = bool(verify_cancellation(cancellation, tx))
            except Exception:  # noqa: BLE001 — a verifier fault never releases a reservation
                bound = False
            if not bound:
                err = (
                    f"cancellation reference for {tx_id} failed validation — the "
                    "reservation stays held while the in-flight outcome is unconfirmed"
                )
                cause = "CANCELLATION"
        if err is not None:
            # Rejected transitions are security evidence too (R6): a settle
            # attempt on a denied or voided transaction is exactly the kind
            # of event an audit exists to catch.
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=own.payee if own is not None else "",
                amount=own.amount if own is not None else None,
                allowed=False,
                check=f"{op}:{cause}",
                timestamp=at,
                detail=err,
                tx_id=tx_id,
                event="REJECTED",
                currency=own.currency if own is not None else "",
                status="",
            )
        else:
            if target == VOIDED:
                for node in chain:
                    (store or node._state).release(node.mandate_id, tx_id)
            tx = dataclasses.replace(tx, status=target)
            ledger.put_tx(tx)
            if target == SETTLED:
                # Resolved reservations age out of the budget window like any
                # completed spend; unresolved ones keep consuming budget.
                for node in chain:
                    (store or node._state).resolve(node.mandate_id, tx_id)
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=tx.payee,
                amount=tx.authorized_amount,
                allowed=True,
                check=tx.check,
                timestamp=at,
                detail=f"{tx_id} {target.lower()}",
                tx_id=tx_id,
                event="SETTLE" if target == SETTLED else "VOID",
                reference=cancellation or "",
                currency=tx.currency or "",
                status=target,
            )
    if err is not None:
        raise LifecycleError(err)
    return tx


def confirm(
    mandate: Mandate,
    tx_id: str,
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> TxRecord:
    """Principal acceptance of a PENDING_CONFIRM transaction (MMF confirm draft).

    Transitions the parked decision to AUTHORIZED; its reservation was held
    since the decision, so confirmation grants dispatch authority without
    re-evaluating bounds — the envelope was proven at decision time. A
    confirmation that arrives after ``confirm_ttl_seconds`` finds the
    transaction already voided and raises ``LifecycleError``.
    """
    return _confirm_transition(mandate, tx_id, AUTHORIZED, evidence_log, store, at, clock)


def reject(
    mandate: Mandate,
    tx_id: str,
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> TxRecord:
    """Principal refusal of a PENDING_CONFIRM transaction (MMF confirm draft).

    Releases the reservation on every chain node and marks the transaction
    DENIED — the tx_id stays consumed, so a rejected instruction cannot be
    resurrected by replaying the original request.
    """
    return _confirm_transition(mandate, tx_id, DENIED, evidence_log, store, at, clock)


def _confirm_transition(mandate, tx_id, target, evidence_log, store, at, clock) -> TxRecord:
    at = clock() if at is None else at
    log = evidence_log or _DEFAULT_LOG
    _check_scalars(tx_id=tx_id, mandate_id=mandate.mandate_id, agent=mandate.agent)
    chain, chain_error = mandate.resolve_chain()
    if chain_error is not None:
        raise LifecycleError(chain_error)
    ledger = store or mandate._state
    op = "CONFIRM" if target == AUTHORIZED else "REJECT"
    with _serialized(chain, store):
        tx = ledger.get_tx(tx_id)
        err = cause = None
        if tx is None or tx.mandate_id != mandate.mandate_id:
            err = f"unknown transaction {tx_id} for mandate {mandate.mandate_id}"
            cause = "UNKNOWN_TX"
        elif tx.status == PENDING_CONFIRM and _confirm_expired(mandate, tx, at):
            _void_pending(mandate, chain, ledger, log, tx, at)
            err = (
                f"cannot {op.lower()} {tx_id}: confirmation window expired "
                "— transaction auto-voided"
            )
            cause = "EXPIRED"
        elif tx.status != PENDING_CONFIRM:
            err = f"cannot {op.lower()} {tx_id}: status is {tx.status}, not PENDING_CONFIRM"
            cause = "STATUS"
        elif target == AUTHORIZED and (tx.credential_format is None or tx.chain_digest is None
                                       or tx.credential_format not in ("", CREDENTIAL_FORMAT)
                                       or chain_digest(chain) != tx.chain_digest):
            # A legacy or discontinuous parked record cannot become authorized
            # through confirmation either: the migration rules apply to every
            # path that grants dispatch authority, not only claim(). Rejecting
            # (target DENIED) stays available regardless — abandoning an
            # authorization is always safe.
            err = (
                f"cannot confirm {tx_id}: authorization predates credential "
                "provenance recording or its authority chain has changed; "
                "fresh evaluation required"
            )
            cause = "MIGRATION_REQUIRED"
        elif target == AUTHORIZED and any(
            (node.bounds.merchant_categories and tx.merchant_category is None)
            or (node.bounds.geo_scope and tx.merchant_geo is None)
            or (node.bounds.action_kinds and tx.action_kind is None)
            or (node.bounds.allowed_destinations
                and (tx.destination_namespace is None or tx.destination_account is None))
            for node in chain
        ):
            # Confirmation grants dispatch authority without re-evaluation,
            # which is coherent only because the parked envelope was fully
            # proven at decision time. A record missing context the chain
            # requires was never proven: it predates the fail-closed scope
            # corrections or was written through the unscoped-confirmation
            # bypass. Confirming it would grant dispatch authority over a
            # restriction that was never established, so it cannot be
            # confirmed — the resolution is a fresh evaluation carrying the
            # context under proper request identity, not approval of the
            # unproven record.
            err = (
                f"cannot confirm {tx_id}: the record lacks scope context the chain "
                "requires — the restriction was never established. Re-present the "
                "request with complete context for a fresh evaluation"
            )
            cause = "SCOPE_INCOMPLETE"
        if err is not None:
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=tx.payee if tx is not None and tx.mandate_id == mandate.mandate_id else "",
                amount=tx.amount if tx is not None and tx.mandate_id == mandate.mandate_id else None,
                allowed=False,
                check=f"{op}:{cause}",
                timestamp=at,
                detail=err,
                tx_id=tx_id,
                event="REJECTED",
                currency=tx.currency if tx is not None and tx.mandate_id == mandate.mandate_id else "",
                status="",
            )
        else:
            if target == DENIED:
                for node in chain:
                    (store or node._state).release(node.mandate_id, tx.tx_id)
            # A rejection voids the authorization itself: the stored decision
            # flips to not-allowed so replays can never echo a live grant.
            tx = dataclasses.replace(tx, status=target, allowed=target == AUTHORIZED)
            ledger.put_tx(tx)
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=tx.payee,
                amount=tx.authorized_amount,
                allowed=target == AUTHORIZED,
                check=tx.check if target == AUTHORIZED else "CONFIRM:REJECTED",
                timestamp=at,
                detail=(
                    f"{tx_id} confirmed by principal"
                    if target == AUTHORIZED
                    else f"{tx_id} rejected by principal — reservation released"
                ),
                tx_id=tx_id,
                event="CONFIRM" if target == AUTHORIZED else "REJECTED",
                currency=tx.currency or "",
                status=target,
            )
    if err is not None:
        raise LifecycleError(err)
    return tx


def _authenticate_evidence_artifact(rec, key: str):
    """Reconstruct and fully authenticate the signed instruction embedded in
    a REVALIDATED evidence record. The existence of the artifact commitment
    is not the verification of it: the embedded artifact must match the
    record's hashed reference and artifact_digest, and its signature must
    verify against the verifier-pinned principal key, before anything it
    says may influence an authority decision. Raises LifecycleError on any
    failure — unauthenticatable evidence is never silently treated as
    absent, because the rewind protection would then silently depend on the
    attacker not corrupting the store."""
    import json

    from .revalidation import (
        RevalidationInstruction,
        artifact_digest_for,
        revalidation_id_for,
        verify_revalidation_signature,
    )
    try:
        artifact = json.loads(rec.detail)
        instr = RevalidationInstruction(
            revalidation_id=artifact["revalidation_id"],
            mandate_id=artifact["mandate_id"],
            principal=artifact["principal"],
            revalidated_at=float(artifact["revalidated_at"]),
            instruction_expires_at=float(artifact["instruction_expires_at"]),
            signature=artifact["signature"],
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise LifecycleError(
            "unauthenticatable revalidation evidence: unparseable artifact"
        ) from exc
    if instr.revalidation_id != revalidation_id_for(
        instr.mandate_id, instr.principal, instr.revalidated_at,
        instr.instruction_expires_at,
    ) or rec.reference != instr.revalidation_id:
        raise LifecycleError(
            "unauthenticatable revalidation evidence: id commitment mismatch"
        )
    if instr.mandate_id != rec.mandate_id:
        raise LifecycleError(
            "unauthenticatable revalidation evidence: instruction is for a "
            "different mandate than the record carrying it"
        )
    if artifact_digest_for(instr) != rec.artifact_digest:
        raise LifecycleError(
            "unauthenticatable revalidation evidence: artifact commitment mismatch"
        )
    if not verify_revalidation_signature(instr, key):
        raise LifecycleError(
            "unauthenticatable revalidation evidence: invalid signature"
        )
    return instr


def _recovered_signals(chain, log, key: str) -> dict:
    """Newest authenticated principal signal per mandate in the authority
    chain being evaluated, from the evidence chain — the durable part of
    revalidation state. Records for mandates outside the chain are not
    theirs to judge: a shared log holds many principals' evidence, and
    authenticating a stranger's valid record against this key would reject
    genuine evidence and break isolation. Empty when no key is pinned,
    because no signed revalidation could ever have been applied."""
    if not key:
        return {}
    principals = {node.mandate_id: node.principal for node in chain}
    signals: dict[str, float] = {}
    for rec in log.records:
        if rec.event != "REVALIDATED" or rec.mandate_id not in principals:
            continue
        instr = _authenticate_evidence_artifact(rec, key)
        if instr.principal != principals[rec.mandate_id]:
            raise LifecycleError(
                "unauthenticatable revalidation evidence: instruction is from "
                "a different principal than the mandate it renews"
            )
        signals[rec.mandate_id] = max(
            signals.get(rec.mandate_id, 0.0), instr.revalidated_at
        )
    return signals


def revalidate(
    mandate: Mandate,
    instruction=None,
    expected_public_key: str = "",
    evidence_log: EvidenceLog | None = None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> None:
    """Apply a principal-signed revalidation instruction (draft §2.3.1).

    Revalidation extends effective spending authority, so the renewal is an
    artifact signed by the principal, not a bare call. Seven checks run in
    the spec'd order; any failure raises ``LifecycleError`` with the stable
    reason string the draft names, and nothing is recorded — a rejected
    revalidation leaves no evidence because it changed no state.
    """
    from .revalidation import verify_revalidation_signature

    now = clock() if at is None else at
    if (
        mandate.bounds.revalidate_after_days is None
        and mandate.bounds.decay_halflife_days is None
    ):
        raise LifecycleError(
            f"mandate {mandate.mandate_id} declares neither "
            "revalidate_after_days nor decay_halflife_days"
        )
    if instruction is None:
        raise LifecycleError(
            "revalidation requires a principal-signed instruction (draft 2.3.1)"
        )

    # 1. mandate live
    if mandate.revoked:
        raise LifecycleError("mandate revoked")
    if mandate.expires_at is not None and now > mandate.expires_at:
        raise LifecycleError("mandate expired")
    # 2. signature, against the verifier-pinned key only
    if not verify_revalidation_signature(instruction, expected_public_key):
        raise LifecycleError("invalid revalidation signature")
    # 3. binding — to this mandate, to this principal, and internally: the
    # content-addressed id must be the digest of the content it names, or the
    # evidence chain would commit to an identifier that says nothing about
    # what was authorised.
    if instruction.mandate_id != mandate.mandate_id:
        raise LifecycleError("instruction is for a different mandate")
    if instruction.principal != mandate.principal:
        raise LifecycleError("instruction is from a different principal")
    from .revalidation import revalidation_id_for
    if instruction.revalidation_id != revalidation_id_for(
        instruction.mandate_id,
        instruction.principal,
        instruction.revalidated_at,
        instruction.instruction_expires_at,
    ):
        raise LifecycleError("revalidation id does not match instruction content")
    # 4. no post-dating
    if instruction.revalidated_at > now:
        raise LifecycleError("revalidation post-dated")
    # 5. freshness
    if now > instruction.instruction_expires_at:
        raise LifecycleError("revalidation instruction expired")
    # Every state-dependent check is evaluated inside the lock, atomically
    # with the evidence append and the state update: read outside, revocation
    # could land between check and update, and two different valid
    # instructions could both pass monotonicity against the same stale signal
    # — the last writer winning rather than the newer one. The linearisation
    # point of the revalidation is inside this critical section: a revocation
    # that lands before it is observed here and rejects; one that lands after
    # it applies to an already-renewed mandate, which is the correct ordering.
    log = evidence_log or _DEFAULT_LOG
    with mandate._lock:
        # 1 (state-dependent half). revocation is mutable; expiry is not
        if mandate.revoked:
            raise LifecycleError("mandate revoked")
        # One scan serves both state-dependent checks: the evidence chain is
        # the replay registry AND the durable record of past signals. The
        # in-memory revalidated_at flag does not survive a restart; the chain
        # does. Monotonicity is therefore measured against the later of the
        # flag and the newest signal the chain carries — otherwise an older
        # validly-signed instruction could rewind the clock across a restart.
        replayed = False
        chain_signal = 0.0
        for rec in log.records:
            if rec.event != "REVALIDATED" or rec.mandate_id != mandate.mandate_id:
                continue
            if getattr(rec, "reference", "") == instruction.revalidation_id:
                replayed = True
                continue
            # every other record's timestamp counts only after the embedded
            # instruction is authenticated against its commitments and the
            # pinned key — corruption raises rather than silently vanishing
            instr = _authenticate_evidence_artifact(rec, expected_public_key)
            if instr.principal != mandate.principal:
                raise LifecycleError(
                    "unauthenticatable revalidation evidence: instruction is "
                    "from a different principal than the mandate it renews"
                )
            chain_signal = max(chain_signal, instr.revalidated_at)
        # 6. monotonicity
        current_signal = max(mandate.revalidated_at or mandate.issued_at, chain_signal)
        if instruction.revalidated_at <= current_signal:
            raise LifecycleError("revalidation not newer than current signal")
        # 7. uniqueness — the evidence chain is the replay registry. With
        # content-addressed ids this fires only on a digest collision (or a
        # non-conforming signer); exact re-application is already excluded by
        # monotonicity. It stays as the collision backstop.
        if replayed:
            raise LifecycleError("revalidation replayed")
        # Evidence before state: if the append fails, nothing is applied and
        # no authority is silently extended without its record. The reverse
        # order could leave the mandate renewed with no evidence of who
        # authorised it — the exact gap this design exists to close.
        from .revalidation import artifact_digest_for, instruction_json
        log.append(
            mandate_id=mandate.mandate_id,
            agent=mandate.agent,
            payee="",
            amount=None,
            allowed=True,
            check="REVALIDATED",
            timestamp=now,
            detail=instruction_json(instruction),
            tx_id="",
            event="REVALIDATED",
            currency="",
            status="",
            reference=instruction.revalidation_id,
            artifact_digest=artifact_digest_for(instruction),
        )
        mandate.revalidated_at = instruction.revalidated_at


def refund(
    mandate: Mandate,
    tx_id: str,
    amount: int,
    reason: str = "",
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> TxRecord:
    """Record a post-settlement reversal against a SETTLED transaction.

    Refunds are rail facts (MMF §8) but the evidence chain is incomplete
    without them: a settled-and-refunded spend must audit differently from
    one that stood. Cumulative refunds cannot exceed the authorized amount;
    the transaction stays SETTLED (the reversal appends, it does not erase).
    """
    return _post_settlement(mandate, tx_id, "REFUND", evidence_log, store, at, clock,
                            amount=amount, detail=reason)


def dispute(
    mandate: Mandate,
    tx_id: str,
    reason: str = "",
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> TxRecord:
    """Open a dispute on a SETTLED or CLAIMED transaction (MMF confirm draft)."""
    return _post_settlement(mandate, tx_id, "DISPUTE", evidence_log, store, at, clock,
                            detail=reason)


def resolve_dispute(
    mandate: Mandate,
    tx_id: str,
    outcome: str = "",
    evidence_log: EvidenceLog | None = None,
    store=None,
    at: float | None = None,
    clock: Callable[[], float] = time.time,
) -> TxRecord:
    """Close an open dispute; ``outcome`` records how it was resolved."""
    return _post_settlement(mandate, tx_id, "DISPUTE", evidence_log, store, at, clock,
                            detail=outcome, resolving=True)


def _post_settlement(
    mandate, tx_id, op, evidence_log, store, at, clock,
    amount=None, detail="", resolving=False,
) -> TxRecord:
    at = clock() if at is None else at
    log = evidence_log or _DEFAULT_LOG
    _check_scalars(
        tx_id=tx_id, detail=detail,
        mandate_id=mandate.mandate_id, agent=mandate.agent,
    )
    chain, chain_error = mandate.resolve_chain()
    if chain_error is not None:
        raise LifecycleError(chain_error)
    ledger = store or mandate._state
    with _serialized(chain, store):
        tx = ledger.get_tx(tx_id)
        own = tx if tx is not None and tx.mandate_id == mandate.mandate_id else None
        err = cause = None
        if own is None:
            err = f"unknown transaction {tx_id} for mandate {mandate.mandate_id}"
            cause = "UNKNOWN_TX"
        elif op == "REFUND":
            if own.status != SETTLED:
                err = f"cannot refund {tx_id}: status is {own.status}, not SETTLED"
                cause = "STATUS"
            elif not is_minor_amount(amount):
                err = f"refund amount {amount!r} is not a positive integer in minor units"
                cause = "AMOUNT"
            else:
                cap = own.authorized_amount or 0
                if own.refunded_amount + amount > cap:
                    err = (
                        f"refund {amount} would exceed settled amount {cap} "
                        f"(already refunded {own.refunded_amount})"
                    )
                    cause = "AMOUNT"
        elif resolving:
            if own.dispute_state != "OPEN":
                err = f"cannot resolve dispute on {tx_id}: no open dispute"
                cause = "DISPUTE"
        else:
            if own.status not in (SETTLED, CLAIMED):
                err = f"cannot dispute {tx_id}: status is {own.status}"
                cause = "STATUS"
            elif own.dispute_state != "":
                err = f"cannot dispute {tx_id}: dispute already {own.dispute_state.lower()}"
                cause = "DISPUTE"
        if err is not None:
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=own.payee if own is not None else "",
                amount=amount if is_minor_amount(amount) else (own.amount if own else None),
                allowed=False,
                check=f"{op}:{cause}",
                timestamp=at,
                detail=err,
                tx_id=tx_id,
                event="REJECTED",
                currency=own.currency if own is not None else "",
                status="",
            )
        else:
            if op == "REFUND":
                tx = dataclasses.replace(own, refunded_amount=own.refunded_amount + amount)
            else:
                tx = dataclasses.replace(
                    own, dispute_state="RESOLVED" if resolving else "OPEN"
                )
            ledger.put_tx(tx)
            check = (
                "REFUND" if op == "REFUND"
                else "DISPUTE:RESOLVED" if resolving else "DISPUTE:OPEN"
            )
            log.append(
                mandate_id=mandate.mandate_id,
                agent=mandate.agent,
                payee=tx.payee,
                amount=amount if op == "REFUND" else tx.authorized_amount,
                allowed=True,
                check=check,
                timestamp=at,
                detail=detail or f"{tx_id} {check.lower().replace(':', ' ')}",
                tx_id=tx_id,
                event=op,
                currency=tx.currency or "",
                status=tx.status,
            )
    if err is not None:
        raise LifecycleError(err)
    return tx


@contextmanager
def _serialized(chain: list[Mandate], store) -> Iterator[None]:
    """Hold every chain lock (root first: no deadlock) and every store's
    atomic section, so check-and-record is serializable across threads and,
    for shared stores such as SQLite, across processes."""
    with ExitStack() as stack:
        for node in reversed(chain):
            stack.enter_context(node._lock)
        stores = [store] if store is not None else []
        if store is None:
            for node in reversed(chain):
                if all(node._state is not s for s in stores):
                    stores.append(node._state)
        for s in stores:
            stack.enter_context(s.atomic())
        yield


def _label(node: Mandate, mandate: Mandate) -> str:
    return "mandate" if node is mandate else f"ancestor mandate {node.mandate_id}"


def _spend(node: Mandate, store, at: float, window_days: int | None) -> tuple[int, int]:
    # A None window means "all recorded history" (the accumulated total).
    since = 0.0 if window_days is None else at - window_days * 86400
    return (store or node._state).spend(node.mandate_id, since)


def _evaluate(
    mandate, chain, payee, amount, currency, at, store, registry, credential, key,
    merchant_category=None, merchant_geo=None, action_kind=None, ledger=None, log=None,
    destination_namespace=None, destination_account=None,
):
    """Return (allowed, check_id, advisory_detail, effective_amount, effective_cap).

    First failure wins (MMF §5). ``effective_amount``/``effective_cap`` are
    set only when the leaf's ``clamp`` bound authorized an over-cap request
    at the cap; every later check then evaluates the effective amount, and a
    denial that follows records the requested amount, unclamped (MMF v0.5
    draft §4, §6). A decision allowed under a confirm bound returns check
    ``CONFIRM`` — the caller parks it PENDING_CONFIRM rather than AUTHORIZED.
    """
    if credential is not None or key is not None:
        if credential is None or key is None:
            return False, "CREDENTIAL", "credential and principal_key must both be supplied", None, None
        from .credentials import verify_credential

        creds = credential if isinstance(credential, dict) else {mandate.mandate_id: credential}
        for node in chain:
            node_credential = creds.get(node.mandate_id)
            if node_credential is None:
                return False, "CREDENTIAL", f"no credential supplied for {_label(node, mandate)}", None, None
            ok, why = verify_credential(node_credential, node, key, at=at)
            if not ok:
                return False, "CREDENTIAL", f"{_label(node, mandate)}: {why}", None, None

    if registry is not None:
        for node in chain:
            try:
                revoked = registry.is_revoked(node.mandate_id)
            except Exception as exc:  # noqa: BLE001 — fail closed: any registry fault denies
                return (
                    False,
                    "REVOKED_REGISTRY",
                    f"revocation registry unavailable ({exc.__class__.__name__})",
                    None,
                    None,
                )
            if revoked:
                return False, "REVOKED_REGISTRY", f"{_label(node, mandate)} revoked (registry)", None, None

    for node in chain:
        if node.revoked:
            return False, "REVOKED", f"{_label(node, mandate)} revoked", None, None

    for node in chain:
        if node.is_expired(at):
            return False, "EXPIRED", f"{_label(node, mandate)} expired", None, None

    # Renewal state is recovered from the authenticated evidence chain, not
    # process memory: after a restart the in-memory flag is gone, and a
    # mandate renewed before the restart must keep the benefit of that
    # renewal — while forged evidence raises rather than granting it.
    recovered = _recovered_signals(chain, log, key) if log is not None else {}

    for node in chain:
        interval = node.bounds.revalidate_after_days
        if interval is not None:
            signal = max(
                node.revalidated_at or node.issued_at,
                recovered.get(node.mandate_id, 0.0),
            )
            if at > signal + interval * 86400:
                return (
                    False,
                    "REVALIDATION_REQUIRED",
                    (
                        f"{_label(node, mandate)} has not been revalidated for "
                        f"{interval}d — principal signal required"
                    ),
                    None,
                    None,
                )

    if not is_minor_amount(amount):
        return False, "NON_POSITIVE", f"amount {amount!r} is not a positive integer in minor units", None, None

    # MMF v0.5 draft §3: the cap that applies at decision time is the minimum
    # over the resolved chain. Under §6 attenuation this is the leaf's
    # max_amount; the min keeps the rule correct if bounds ever tighten in
    # place. Only the leaf's clamp can turn the breach into an authorization —
    # ancestors' clamp values are ignored (leaf governs).
    cap = min(node.bounds.max_amount for node in chain)
    eff_amount = amount
    eff_cap = None
    if amount > cap:
        if not mandate.bounds.clamp:
            return False, "CAP_EXCEEDED", f"amount {amount} exceeds cap {cap}", None, None
        eff_amount = cap
        eff_cap = cap

    for node in chain:
        if currency != node.bounds.currency:
            return (
                False,
                "CURRENCY",
                f"currency {currency!r} outside mandate ({node.bounds.currency})"
                if currency
                else "transaction currency is required",
                None,
                None,
            )

    for node in chain:
        if node.bounds.allowed_payees and payee not in node.bounds.allowed_payees:
            return False, "PAYEE", f"payee '{payee}' not in allowed set", None, None

    # Operation-kind scope (MMF operation-kind draft): when a mandate
    # declares the permitted operation kinds, the rail must supply the
    # request's kind. Missing context fails closed as SCOPE_UNVERIFIED,
    # unconditionally: scope restrictions are hard authority boundaries
    # and an unbound confirmation cannot establish the missing context
    # (the unscoped-parking path was removed as an authorization bypass;
    # completing the context means a fresh evaluation). A supplied kind
    # outside the declared set denies as ACTION_KIND. Evaluated before the
    # merchant envelope: operation kind is the coarsest scope dimension.
    for node in chain:
        if node.bounds.action_kinds:
            if action_kind is None:
                return (
                    False,
                    "SCOPE_UNVERIFIED",
                    (
                        f"{_label(node, mandate)} declares action_kinds "
                        "but the request carries no action_kind context"
                    ),
                    None,
                    None,
                )
            elif action_kind not in node.bounds.action_kinds:
                return (
                    False,
                    "ACTION_KIND",
                    f"operation kind {action_kind!r} outside {_label(node, mandate)} scope",
                    None,
                    None,
                )

    # Destination-account scope (MMF destination-account draft): when a
    # mandate declares permitted destinations, the rail must supply the
    # request's resolved endpoint identity. Missing or incomplete context
    # fails closed as SCOPE_UNVERIFIED, unconditionally — destination is
    # a hard authority boundary and confirmation must not substitute for
    # establishing that the requested endpoint is permitted. A supplied
    # triple outside the declared set denies as
    # DESTINATION. The binding is the structured triple (payee, namespace,
    # account): a different account for the same payee and the same account
    # under a different payee are both substitutions, denied identically.
    # What the gate cannot see: whether a permitted destination was the one
    # the customer intended — that remains an intent-binding question.
    for node in chain:
        if node.bounds.allowed_destinations:
            if destination_namespace is None or destination_account is None:
                return (
                    False,
                    "SCOPE_UNVERIFIED",
                    (
                        f"{_label(node, mandate)} declares allowed_destinations "
                        "but the request carries no complete destination context"
                    ),
                    None,
                    None,
                )
            elif (payee, destination_namespace, destination_account) not in {
                tuple(e) for e in node.bounds.allowed_destinations
            }:
                return (
                    False,
                    "DESTINATION",
                    # No raw endpoint values in the detail: denial text flows
                    # into evidence records, decision reasons and downstream
                    # logging, and the keyed-commitment confidentiality model
                    # is pointless if the rejection paths disclose what the
                    # commitments protect. The check code carries the
                    # semantics; operational diagnosis uses the protected
                    # channels, not the evidence chain.
                    f"destination for payee {payee!r} outside {_label(node, mandate)} permitted set",
                    None,
                    None,
                )

    # Intent scope (MMF confirm draft): when a mandate declares the merchant
    # envelope, the rail must supply it. Missing context fails closed as
    # SCOPE_UNVERIFIED, unconditionally (see operation-kind scope above).
    for node in chain:
        if node.bounds.merchant_categories:
            if merchant_category is None:
                return (
                    False,
                    "SCOPE_UNVERIFIED",
                    (
                        f"{_label(node, mandate)} declares merchant_categories "
                        "but the request carries no merchant_category context"
                    ),
                    None,
                    None,
                )
            elif merchant_category not in node.bounds.merchant_categories:
                return (
                    False,
                    "CATEGORY",
                    f"merchant category {merchant_category!r} outside {_label(node, mandate)} scope",
                    None,
                    None,
                )
    for node in chain:
        if node.bounds.geo_scope:
            if merchant_geo is None:
                return (
                    False,
                    "SCOPE_UNVERIFIED",
                    (
                        f"{_label(node, mandate)} declares geo_scope "
                        "but the request carries no merchant_geo context"
                    ),
                    None,
                    None,
                )
            elif not _geo_in_scope(merchant_geo, node.bounds.geo_scope):
                return (
                    False,
                    "GEO",
                    f"merchant location {merchant_geo!r} outside {_label(node, mandate)} geo_scope",
                    None,
                    None,
                )

    for node in chain:
        limit = node.bounds.velocity_limit
        if limit and _spend(node, store, at, 1)[0] >= limit:
            return False, "VELOCITY", f"{_label(node, mandate)} velocity limit {limit} reached", None, None

    for node in chain:
        budget = node.bounds.total_budget
        if budget is not None:
            _, spent = _spend(node, store, at, node.bounds.budget_window_days)
            # Checked arithmetic (MMF §3.1): an accumulated total beyond
            # 2^53-1 is outside the exact-representation bound — fail safe.
            if spent + eff_amount > MAX_AMOUNT or spent + eff_amount > budget:
                return False, "BUDGET", f"{_label(node, mandate)} budget {budget} would be exceeded", None, None

    # Confirm scope (leaf governs, like clamp): every hard bound passed, so
    # park for the principal when a soft threshold fires. Confirmation is
    # coherent for these triggers because the parked transaction is fully
    # scoped: the envelope was proven at decision time. There is no
    # unscoped-parking trigger — see the scope checks above.
    b = mandate.bounds
    # Confidence decay (MMF decay draft): the effective confirm threshold
    # halves once per halflife period since the last principal signal —
    # integer shifts keep the rule deterministic. At zero every positive
    # amount parks: authority degrades to "ask about everything".
    eff_confirm_above = b.confirm_above
    decay_periods = 0
    if b.decay_halflife_days is not None and b.confirm_above is not None:
        signal = max(
            mandate.revalidated_at or mandate.issued_at,
            recovered.get(mandate.mandate_id, 0.0),
        )
        decay_periods = max(
            0, int((at - signal) // (b.decay_halflife_days * 86400))
        )
        eff_confirm_above = b.confirm_above >> decay_periods
    if eff_confirm_above is not None and eff_amount > eff_confirm_above:
        decay_note = (
            f" (decayed from {b.confirm_above} over {decay_periods} halflife"
            f"{'s' if decay_periods != 1 else ''})"
            if decay_periods else ""
        )
        return (
            True,
            "CONFIRM",
            (
                f"amount {eff_amount} exceeds confirm_above {eff_confirm_above}"
                f"{decay_note} — parked for principal confirmation"
            ),
            eff_amount,
            eff_cap,
        )
    if b.confirm_new_payee and not _seen_payee(mandate, ledger, payee):
        return (
            True,
            "CONFIRM",
            f"first payment to payee '{payee}' — parked for principal confirmation",
            eff_amount,
            eff_cap,
        )

    if eff_cap is not None:
        return (
            True,
            "CAP_EXCEEDED",
            f"amount {amount} exceeds cap {eff_cap} — clamped to {eff_amount}",
            eff_amount,
            eff_cap,
        )
    return True, "WITHIN", "within mandate", eff_amount, None


def _geo_in_scope(merchant_geo: str, scope) -> bool:
    """ISO 3166 match: a subdivision ("US-OR") matches a country scope entry
    ("US") and an exact entry ("US-OR"); a country-level context never
    satisfies a subdivision-level scope entry."""
    for entry in scope:
        if merchant_geo == entry:
            return True
        if "-" not in entry and merchant_geo.startswith(entry + "-"):
            return True
    return False


def _seen_payee(mandate: Mandate, ledger, payee: str) -> bool:
    """Whether this mandate has an allowed transaction to ``payee`` on record.
    A ledger that cannot answer reports False — a new payee is the
    conservative answer, never the permissive one."""
    try:
        return bool(ledger.seen_payee(mandate.mandate_id, payee))
    except Exception:  # noqa: BLE001 — fail closed on ledger faults
        return False


def _confirm_expired(mandate: Mandate, tx: TxRecord, at: float) -> bool:
    """Whether a PENDING_CONFIRM transaction outlived its decision window."""
    return at > tx.decided_at + mandate.bounds.confirm_ttl_seconds


def _void_pending(mandate, chain, ledger, log, tx: TxRecord, at: float) -> None:
    """Auto-void a pending confirmation whose TTL expired (caller holds the
    serialization): releases the reservation on every chain node and writes
    the VOID record that makes the lapse auditable."""
    store = ledger if ledger is not mandate._state else None
    for node in chain:
        (store or node._state).release(node.mandate_id, tx.tx_id)
    ledger.put_tx(dataclasses.replace(tx, status=VOIDED, allowed=False))
    log.append(
        mandate_id=mandate.mandate_id,
        agent=mandate.agent,
        payee=tx.payee,
        amount=tx.authorized_amount,
        allowed=False,
        check="CONFIRM:EXPIRED",
        timestamp=at,
        detail=f"{tx.tx_id} confirmation window expired — auto-voided",
        tx_id=tx.tx_id,
        event="VOID",
        currency=tx.currency or "",
        status=VOIDED,
    )
