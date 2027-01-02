"""Persistent mandate state — spend tracking and the transaction ledger.

The enforcement gate is only as strong as its counters: if velocity limits or
spend caps live in process memory, restarting the agent resets them. StateStore
abstracts where that state lives. It holds two things:

- spend rows ``(mandate_id, ts, amount, tx_id)`` — one per mandate in the
  chain for every authorized transaction; voiding releases them;
- the transaction ledger ``tx_id -> TxRecord`` — what the gate decided for
  each transaction identifier, and its settlement status (MMF §5.3–5.4).
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

# Settlement lifecycle of a transaction (MMF §5.4). CLAIMED is the dispatch
# state: exactly one worker may claim an authorization before submitting it
# to the rail, so concurrent dispatchers cannot settle the same approval twice.
# PENDING_CONFIRM parks a confirm-scoped decision awaiting the principal;
# it holds its reservation but cannot be claimed.
AUTHORIZED, CLAIMED, SETTLED, VOIDED, DENIED, PENDING_CONFIRM = (
    "AUTHORIZED",
    "CLAIMED",
    "SETTLED",
    "VOIDED",
    "DENIED",
    "PENDING_CONFIRM",
)


@dataclass(frozen=True)
class TxRecord:
    """The stored request plus the decision the gate recorded for it.

    ``amount`` is the **requested** amount — request equality (MMF §5.3) is
    evaluated on it. When ``clamped`` is true the authorized instruction is
    ``effective_amount``, resolved against ``effective_cap`` at decision time
    (MMF v0.5 draft); ``claim`` binds to that amount, not the requested one.
    """

    tx_id: str
    mandate_id: str
    payee: str
    amount: int | None
    currency: str | None
    allowed: bool
    check: str
    status: str
    clamped: bool = False
    requested_amount: int | None = None
    effective_amount: int | None = None
    effective_cap: int | None = None
    # Gate decision time — drives the PENDING_CONFIRM TTL auto-void.
    decided_at: float = 0.0
    # Post-settlement bookkeeping (MMF intent/confirm/refund draft):
    # cumulative refunded amount in minor units and the dispute marker
    # ("", "OPEN", "RESOLVED") for a settled transaction.
    refunded_amount: int = 0
    dispute_state: str = ""
    # Evaluation context the decision was made under (MMF intent-scope
    # draft). Part of request identity: a retry carrying different context
    # is a different request, denied as TX_CONFLICT rather than replayed —
    # the scope dimensions are meaningless if the description they
    # constrained can be swapped after the fact. NULL/None means the
    # request carried no such context; identity treats it as a value, so
    # adding context on retry is a substitution too.
    merchant_category: str | None = None
    merchant_geo: str | None = None
    # Operation kind the request carried (MMF operation-kind draft). Part of
    # request identity for exactly the reason category and geo are: an
    # authorization recorded for a transfer must not replay for, or dispatch
    # as, an airtime purchase under the same tx_id.
    action_kind: str | None = None
    # Destination-account identity the request carried (MMF destination-
    # account draft): the rail-resolved endpoint as a (namespace, account)
    # pair, never an agent-supplied label. Part of request identity for
    # exactly the reason the other context is: an authorization recorded
    # for one destination must not replay for, or dispatch as, a payment
    # to another under the same tx_id, including adding or removing the
    # destination on retry.
    destination_namespace: str | None = None
    destination_account: str | None = None
    # 0 = written before request identity covered scope context (a legacy
    # migration row: NULL context is ambiguous between "the request carried
    # none" and "context was never recorded"). 1 = written by identity-aware
    # code covering merchant/geo/action-kind context, but predating the
    # destination columns — NULL destination is exactly as ambiguous as any
    # version-0 NULL. 2 = written by destination-aware code, NULL meaningfully
    # means no context in every dimension. The distinctions are load-bearing
    # at claim time only for scope-declaring chains; see enforce.claim().
    identity_version: int = 2
    # Credential provenance of the authorization (MMF v0.6): the canonical
    # credential format the decision was verified under, "" when the decision
    # was uncredentialed, None only in rows written before this column existed.
    # None means unknown, and unknown is never dispatchable: a pre-upgrade
    # authorization cannot be legitimized after the fact by the arrival of a
    # corrected credential. ``chain_digest`` is the canonical digest of the
    # full authority chain at decision time; dispatch re-verifies continuity
    # so authority mutated and re-signed after the decision cannot carry the
    # old authorization forward.
    credential_format: str | None = None
    chain_digest: str | None = None

    @property
    def authorized_amount(self) -> int | None:
        """The amount the rail instruction must carry (effective when clamped)."""
        return self.effective_amount if self.clamped else self.amount

    def same_request(
        self,
        mandate_id: str,
        payee: str,
        amount,
        currency,
        merchant_category: str | None = None,
        merchant_geo: str | None = None,
        action_kind: str | None = None,
        destination_namespace: str | None = None,
        destination_account: str | None = None,
    ) -> bool:
        return (
            self.mandate_id,
            self.payee,
            self.amount,
            self.currency,
            self.merchant_category,
            self.merchant_geo,
            self.action_kind,
            self.destination_namespace,
            self.destination_account,
        ) == (
            mandate_id,
            payee,
            amount,
            currency,
            merchant_category,
            merchant_geo,
            action_kind,
            destination_namespace,
            destination_account,
        )


class StateStore(Protocol):
    """Where spend rows and the transaction ledger live."""

    def record(self, mandate_id: str, timestamp: float, amount: int, tx_id: str) -> None: ...
    def release(self, mandate_id: str, tx_id: str) -> None: ...

    def resolve(self, mandate_id: str, tx_id: str) -> None: ...
    def spend(self, mandate_id: str, since: float) -> tuple[int, int]:
        """Return (transaction_count, total_amount) since `since`."""
        ...

    def get_tx(self, tx_id: str) -> TxRecord | None: ...
    def put_tx(self, tx: TxRecord) -> None: ...
    def seen_payee(self, mandate_id: str, payee: str) -> bool:
        """True when the ledger holds a prior allowed transaction from this
        mandate to this payee — feeds the confirm_new_payee rule. Optional;
        stores that cannot answer conservatively report False."""
        return False

    def transactions(self, mandate_id: str) -> list:
        """All ledger records for a mandate — feeds render_receipt. Optional."""
        return []

    def atomic(self):
        """Context manager making check-and-record serializable for this store."""
        ...

    def append_evidence(self, record) -> None:
        """Durable stores persist an evidence record inside the current
        ``atomic()`` transaction, so state, ledger and evidence commit — or
        roll back — together (MMF §5.2). Optional."""
        ...

    def evidence_records(self) -> list:
        """Load persisted evidence records in chain order. Optional."""
        ...


class InMemoryStore:
    """Process-memory store. Atomicity comes from the gate's chain locks."""

    def __init__(self) -> None:
        self._records: dict[str, list[tuple[float, int, str]]] = {}
        self._txs: dict[str, TxRecord] = {}
        self._lock = threading.RLock()

    @contextmanager
    def atomic(self) -> Iterator[None]:
        with self._lock:
            yield

    def record(self, mandate_id: str, timestamp: float, amount: int, tx_id: str) -> None:
        with self._lock:
            self._records.setdefault(mandate_id, []).append(
                (timestamp, amount, tx_id, False, False)
            )

    def release(self, mandate_id: str, tx_id: str) -> None:
        with self._lock:
            rows = self._records.get(mandate_id, [])
            self._records[mandate_id] = [
                (ts, a, tid, True if tid == tx_id else rel, res)
                for ts, a, tid, rel, res in rows
            ]

    def resolve(self, mandate_id: str, tx_id: str) -> None:
        """Mark a transaction's reservations resolved (settled)."""
        with self._lock:
            rows = self._records.get(mandate_id, [])
            self._records[mandate_id] = [
                (ts, a, tid, rel, True if tid == tx_id else res)
                for ts, a, tid, rel, res in rows
            ]

    def spend(self, mandate_id: str, since: float) -> tuple[int, int]:
        """(issued authorizations in window, outstanding reserved amount).

        Velocity counts every authorization issued — released ones included:
        a voided payment still consumed an authorization slot, so rapid
        authorize-and-void cycling cannot evade the rate limit. Budget counts
        unreleased reservations in the window, PLUS unresolved open
        reservations at any age: a claim that outlives its window is still
        money possibly committed, and must keep consuming budget until it is
        settled or voided (MMF §5.1).
        """
        with self._lock:
            rows = self._records.get(mandate_id, [])
        issued = outstanding = 0
        for ts, a, _, rel, res in rows:
            if ts >= since:
                issued += 1
                if not rel:
                    outstanding += a
            elif not rel and not res:
                outstanding += a
        return issued, outstanding

    def get_tx(self, tx_id: str) -> TxRecord | None:
        with self._lock:
            return self._txs.get(tx_id)

    def put_tx(self, tx: TxRecord) -> None:
        with self._lock:
            self._txs[tx.tx_id] = tx

    def seen_payee(self, mandate_id: str, payee: str) -> bool:
        with self._lock:
            return any(
                tx.mandate_id == mandate_id and tx.payee == payee and tx.allowed
                for tx in self._txs.values()
            )

    def transactions(self, mandate_id: str) -> list:
        with self._lock:
            return [tx for tx in self._txs.values() if tx.mandate_id == mandate_id]


class SQLiteStore:
    """File-backed store — counters and ledger survive restarts and are shared
    across processes.

    ``atomic()`` opens a ``BEGIN IMMEDIATE`` transaction, which SQLite
    serializes across every process using the same file, so concurrent gates
    in different processes cannot jointly exceed a bound.
    """

    def __init__(self, path: str | Path, timeout: float = 30.0) -> None:
        self._conn = sqlite3.connect(
            str(path), check_same_thread=False, isolation_level=None, timeout=timeout
        )
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS spend "
            "(mandate_id TEXT, ts REAL, amount INTEGER, tx_id TEXT, "
            "released INTEGER NOT NULL DEFAULT 0, "
            "resolved INTEGER NOT NULL DEFAULT 0)"
        )
        # Upgrade older databases: existing rows predate lifecycle
        # resolution tracking; mark spend resolved iff its transaction
        # already reached a terminal state.
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(spend)")}
        if "resolved" not in cols:
            self._conn.execute(
                "ALTER TABLE spend ADD COLUMN resolved INTEGER NOT NULL DEFAULT 0"
            )
            self._conn.execute(
                "UPDATE spend SET resolved = 1 WHERE tx_id IN "
                "(SELECT tx_id FROM txs WHERE status IN ('SETTLED','VOIDED','DENIED'))"
            )
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(spend)")}
        if "tx_id" not in cols:  # migrate a pre-0.4 store
            self._conn.execute("ALTER TABLE spend ADD COLUMN tx_id TEXT")
        if "released" not in cols:  # migrate a pre-0.4.2 store
            self._conn.execute("ALTER TABLE spend ADD COLUMN released INTEGER NOT NULL DEFAULT 0")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_spend ON spend(mandate_id, ts)")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS txs (tx_id TEXT PRIMARY KEY, mandate_id TEXT, "
            "payee TEXT, amount INTEGER, currency TEXT, allowed INTEGER, check_id TEXT, "
            "status TEXT)"
        )
        tcols = {r[1] for r in self._conn.execute("PRAGMA table_info(txs)")}
        for col, ddl in (
            ("clamped", "INTEGER NOT NULL DEFAULT 0"),
            ("requested_amount", "INTEGER"),
            ("effective_amount", "INTEGER"),
            ("effective_cap", "INTEGER"),
            ("decided_at", "REAL NOT NULL DEFAULT 0"),
            ("refunded_amount", "INTEGER NOT NULL DEFAULT 0"),
            ("dispute_state", "TEXT NOT NULL DEFAULT ''"),
            ("merchant_category", "TEXT"),
            ("merchant_geo", "TEXT"),
            ("action_kind", "TEXT"),
            ("destination_namespace", "TEXT"),
            ("destination_account", "TEXT"),
            ("identity_version", "INTEGER NOT NULL DEFAULT 0"),
            ("credential_format", "TEXT"),
            ("chain_digest", "TEXT"),
        ):  # migrate a pre-0.5 store
            if col not in tcols:
                self._conn.execute(f"ALTER TABLE txs ADD COLUMN {col} {ddl}")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS evidence ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT, tx_id TEXT, "
            "mandate_id TEXT, agent TEXT, payee TEXT, amount INTEGER, "
            "currency TEXT, allowed INTEGER, check_id TEXT, status TEXT, "
            "ts REAL, prev_hash TEXT, hash TEXT, detail TEXT, reference TEXT, signature TEXT)"
        )
        ecols = {r[1] for r in self._conn.execute("PRAGMA table_info(evidence)")}
        for col in ("currency", "status"):  # migrate a pre-0.4.2 store
            if col not in ecols:
                self._conn.execute(f"ALTER TABLE evidence ADD COLUMN {col} TEXT")
        for col, ddl in (
            ("clamped", "INTEGER NOT NULL DEFAULT 0"),
            ("requested_amount", "INTEGER"),
            ("effective_cap", "INTEGER"),
        ):  # migrate a pre-0.5 store
            if col not in ecols:
                self._conn.execute(f"ALTER TABLE evidence ADD COLUMN {col} {ddl}")
        if "artifact_digest" not in ecols:  # migrate a store predating signed revalidation
            self._conn.execute("ALTER TABLE evidence ADD COLUMN artifact_digest TEXT")
        if "destination_commitment" not in ecols:  # migrate a store predating destination binding
            self._conn.execute("ALTER TABLE evidence ADD COLUMN destination_commitment TEXT")
        if "anchor_digest" not in ecols:  # migrate a store predating P6 trust anchoring
            self._conn.execute("ALTER TABLE evidence ADD COLUMN anchor_digest TEXT")
        self._lock = threading.RLock()
        self._depth = 0

    @contextmanager
    def atomic(self) -> Iterator[None]:
        with self._lock:
            outer = self._depth == 0
            if outer:
                self._conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if outer:
                    self._conn.execute("ROLLBACK")
                raise
            self._depth -= 1
            if outer:
                self._conn.execute("COMMIT")

    def record(self, mandate_id: str, timestamp: float, amount: int, tx_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO spend (mandate_id, ts, amount, tx_id, resolved) VALUES (?, ?, ?, ?, 0)",
                (mandate_id, timestamp, amount, tx_id),
            )

    def release(self, mandate_id: str, tx_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE spend SET released = 1 WHERE mandate_id = ? AND tx_id = ?",
                (mandate_id, tx_id),
            )

    def resolve(self, mandate_id: str, tx_id: str) -> None:
        """Mark a transaction's reservations resolved (settled)."""
        with self._lock:
            self._conn.execute(
                "UPDATE spend SET resolved = 1 WHERE mandate_id = ? AND tx_id = ?",
                (mandate_id, tx_id),
            )

    def spend(self, mandate_id: str, since: float) -> tuple[int, int]:
        """(issued authorizations in window, outstanding reserved amount).

        Velocity counts every authorization issued — released ones included
        (MMF §5.1: a voided payment still consumed an authorization slot);
        budget counts only unreleased reservations.
        """
        with self._lock:
            count, total = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN released = 0 "
                "THEN amount ELSE 0 END), 0) FROM spend "
                "WHERE mandate_id = ? AND ts >= ?",
                (mandate_id, since),
            ).fetchone()
        return count, int(total)

    def get_tx(self, tx_id: str) -> TxRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT tx_id, mandate_id, payee, amount, currency, allowed, check_id, "
                "status, clamped, requested_amount, effective_amount, effective_cap, "
                "decided_at, refunded_amount, dispute_state, merchant_category, merchant_geo, "
                "action_kind, destination_namespace, destination_account, "
                "identity_version, credential_format, chain_digest "
                "FROM txs WHERE tx_id = ?",
                (tx_id,),
            ).fetchone()
        if row is None:
            return None
        return TxRecord(*row[:5], bool(row[5]), row[6], row[7],
                        bool(row[8]), row[9], row[10], row[11],
                        row[12], row[13], row[14] or "",
                        merchant_category=row[15], merchant_geo=row[16],
                        action_kind=row[17], destination_namespace=row[18],
                        destination_account=row[19], identity_version=row[20],
                        credential_format=row[21], chain_digest=row[22])

    def put_tx(self, tx: TxRecord) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO txs "
                "(tx_id, mandate_id, payee, amount, currency, allowed, check_id, "
                "status, clamped, requested_amount, effective_amount, effective_cap, "
                "decided_at, refunded_amount, dispute_state, merchant_category, merchant_geo, "
                "action_kind, destination_namespace, destination_account, identity_version, "
                "credential_format, chain_digest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tx.tx_id,
                    tx.mandate_id,
                    tx.payee,
                    tx.amount,
                    tx.currency,
                    int(tx.allowed),
                    tx.check,
                    tx.status,
                    int(tx.clamped),
                    tx.requested_amount,
                    tx.effective_amount,
                    tx.effective_cap,
                    tx.decided_at,
                    tx.refunded_amount,
                    tx.dispute_state,
                    tx.merchant_category,
                    tx.merchant_geo,
                    tx.action_kind,
                    tx.destination_namespace,
                    tx.destination_account,
                    tx.identity_version,
                    tx.credential_format,
                    tx.chain_digest,
                ),
            )

    def seen_payee(self, mandate_id: str, payee: str) -> bool:
        with self._lock:
            (n,) = self._conn.execute(
                "SELECT COUNT(*) FROM txs WHERE mandate_id = ? AND payee = ? AND allowed = 1",
                (mandate_id, payee),
            ).fetchone()
        return n > 0

    def transactions(self, mandate_id: str) -> list:
        with self._lock:
            ids = [
                r[0]
                for r in self._conn.execute(
                    "SELECT tx_id FROM txs WHERE mandate_id = ?", (mandate_id,)
                )
            ]
            return [tx for tx_id in ids if (tx := self.get_tx(tx_id)) is not None]

    def append_evidence(self, record) -> None:
        """Insert one evidence row inside the caller's ``atomic()`` transaction.

        Called by ``EvidenceLog`` while the gate holds ``BEGIN IMMEDIATE``, so
        the ledger, the reservation and the evidence commit or roll back as
        one operation — a crash cannot leave a decision without its record.
        """
        with self._lock:
            self._conn.execute(
                "INSERT INTO evidence (event, tx_id, mandate_id, agent, payee, "
                "amount, currency, allowed, check_id, status, ts, prev_hash, "
                "hash, detail, reference, signature, clamped, requested_amount, "
                "effective_cap, artifact_digest, destination_commitment, anchor_digest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.event,
                    record.tx_id,
                    record.mandate_id,
                    record.agent,
                    record.payee,
                    record.amount,
                    record.currency,
                    int(record.allowed),
                    record.check,
                    record.status,
                    record.timestamp,
                    record.prev_hash,
                    record.hash,
                    record.detail,
                    record.reference,
                    record.signature,
                    int(record.clamped),
                    record.requested_amount,
                    record.effective_cap,
                    record.artifact_digest or "",
                    record.destination_commitment or "",
                    record.anchor_digest or "",
                ),
            )

    def evidence_records(self) -> list:
        """Reload persisted evidence records in insertion (chain) order."""
        from .models import EvidenceRecord

        with self._lock:
            rows = self._conn.execute(
                "SELECT event, tx_id, mandate_id, agent, payee, amount, currency, "
                "allowed, check_id, status, ts, prev_hash, detail, reference, signature, "
                "clamped, requested_amount, effective_cap, artifact_digest, "
                "destination_commitment, anchor_digest FROM evidence ORDER BY seq"
            ).fetchall()
        return [
            EvidenceRecord(
                mandate_id=r[2],
                agent=r[3],
                payee=r[4],
                amount=r[5],
                currency=r[6] or "",
                allowed=bool(r[7]),
                check=r[8],
                status=r[9] or "",
                timestamp=r[10],
                prev_hash=r[11],
                detail=r[12] or "",
                reference=r[13] or "",
                tx_id=r[1],
                event=r[0],
                signature=r[14] or "",
                clamped=bool(r[15]),
                requested_amount=r[16],
                effective_cap=r[17],
                artifact_digest=r[18] or "",
                destination_commitment=r[19] or "",
                anchor_digest=r[20] or "",
            )
            for r in rows
        ]


__all__ = [
    "AUTHORIZED",
    "CLAIMED",
    "DENIED",
    "PENDING_CONFIRM",
    "SETTLED",
    "VOIDED",
    "InMemoryStore",
    "SQLiteStore",
    "StateStore",
    "TxRecord",
]
