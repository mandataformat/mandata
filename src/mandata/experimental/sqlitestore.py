"""SQLite backing for the authoritative store contract (EXPERIMENTAL).

The in-memory reference store proves the contract's semantics in one
process. Multi-worker conformance is a deployment property, not a process
accident: the contract requires lifecycle decisions to evaluate against
authoritative persisted state shared across processes, and demonstrating
that requires a backing real infrastructure can replicate. SQLite is the
reference backing for exactly the reason the production system uses it:
BEGIN IMMEDIATE acquires the database write lock at transaction start,
so concurrent writers across processes linearize under the database's own
serialization, and the evaluation-plus-append discipline of the contract
holds across process boundaries exactly as it holds across threads.

The contract mapping, stated so any backing can be checked against it:

- positions: the events table is position-keyed, dense 1-based, and the
  head is COUNT(*); insertion of position N+1 inside the write transaction
  is the atomic commit point.
- atomicity: evaluation and insertion happen inside one BEGIN IMMEDIATE
  transaction. No interleaving exists in which a competing writer commits
  between evaluation and append, because the write lock is held for the
  whole transaction and SQLite serializes writers absolutely.
- idempotency: event_id is UNIQUE. Re-delivery of byte-identical content
  reports idempotent success; conflicting content under the same identity
  refuses regardless of positions.
- immutability: applied events are never updated or deleted by this
  implementation; there is no update path in the interface at all.
- time: max observed time persists in the metadata table, so clock
  rollback detection survives process restart exactly as the contract's
  trusted-time discipline requires.
- evidence: proofs persist as role-keyed rows beside their events.

This backing is reference infrastructure for conformance demonstration,
not a production database design. Deployment backings must provide the
same contract semantics; the conformance suite pins them.
"""

from __future__ import annotations

import sqlite3
import threading
from types import MappingProxyType

from .store import AppliedEvent, StoreError, TransactResult, validate_time_ms

_SCHEMA = """
CREATE TABLE IF NOT EXISTS mmf_store_events (
    position INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    event_bytes BLOB NOT NULL,
    applied_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mmf_store_proofs (
    position INTEGER NOT NULL,
    role TEXT NOT NULL,
    proof BLOB,
    PRIMARY KEY (position, role)
);
CREATE TABLE IF NOT EXISTS mmf_store_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""

_ADMITTED_KINDS = ("registration-event", "effectiveness-act", "lifecycle-event", "freshness-event")


class SqliteAuthoritativeStore:
    """The SQLite backing, providing the same contract surface the
    in-memory reference provides: transact, events_to, head_position,
    check_clock, observe_history, event_exists. Independent connections
    in independent processes sharing one database file linearize exactly
    as the contract requires, which is the property the multi-process
    conformance campaign demonstrates."""

    def __init__(self, path: str, role_profile_policy=None) -> None:
        if not isinstance(path, str) or not path:
            raise StoreError("the backing requires a database path")
        self._path = path
        self._role_profile_policy = role_profile_policy
        # One connection per store object, thread-serialized locally;
        # cross-process serialization is the database's own write lock.
        # isolation_level=None gives explicit transaction control, which
        # the contract's evaluate-then-commit discipline requires.
        self._conn = sqlite3.connect(path, isolation_level=None, timeout=30.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._lock = threading.Lock()

    @property
    def role_profile_policy(self):
        return self._role_profile_policy

    def close(self) -> None:
        self._conn.close()

    def _max_observed(self) -> int:
        row = self._conn.execute("SELECT value FROM mmf_store_meta WHERE key='max_observed_ms'").fetchone()
        return row[0] if row else 0

    def head_position(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM mmf_store_events").fetchone()
            return row[0]

    def check_clock(self, now_ms: int) -> None:
        validate_time_ms(now_ms)
        with self._lock:
            if now_ms < self._max_observed():
                raise StoreError(
                    "evaluation time precedes a prior authoritative observation: detected "
                    "clock rollback fails closed"
                )

    def _load_events(self, position: int | None = None) -> tuple:
        sql = "SELECT position, event_id, kind, event_bytes, applied_at_ms FROM mmf_store_events ORDER BY position"
        rows = self._conn.execute(sql).fetchall()
        events = []
        for pos, event_id, kind, event_bytes, applied_at in rows:
            proof_rows = self._conn.execute(
                "SELECT role, proof FROM mmf_store_proofs WHERE position=?", (pos,)
            ).fetchall()
            proofs = {role: (bytes(p) if p is not None else None) for role, p in proof_rows}
            events.append(
                AppliedEvent(
                    position=pos,
                    event_id=event_id,
                    event_bytes=bytes(event_bytes),
                    kind=kind,
                    proofs=MappingProxyType(proofs),
                    applied_at_ms=applied_at,
                )
            )
        if position is not None:
            events = events[:position]
        return tuple(events)

    def events_to(self, position: int | None = None) -> tuple:
        with self._lock:
            if position is not None:
                if isinstance(position, bool) or not isinstance(position, int):
                    raise StoreError("positions must be integers")
                if position < 0 or position > self.head_position():
                    raise StoreError("position outside the authoritative history")
            return self._load_events(position)

    def observe_history(self, now_ms: int) -> tuple:
        validate_time_ms(now_ms)
        with self._lock:
            prior = self._max_observed()
            if now_ms < prior:
                raise StoreError(
                    "evaluation time precedes a prior authoritative observation: detected "
                    "clock rollback fails closed"
                )
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)",
                    (max(prior, now_ms),),
                )
                events = self._load_events()
                self._conn.execute("COMMIT")
                return events
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def event_exists(self, event_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM mmf_store_events WHERE event_id=?", (event_id,)
            ).fetchone()
            return row is not None

    def transact(
        self,
        expected_position: int,
        event_id: str,
        event_bytes: bytes,
        kind: str,
        now_ms: int,
        authorize,
        proofs: dict | None = None,
    ) -> TransactResult:
        """The single mutation path, serialized across processes by the
        database write lock itself. The authorization evaluation reads the
        event history INSIDE the write transaction: BEGIN IMMEDIATE has
        already excluded every competing writer, so the snapshot the
        callback evaluates is exactly the history the append commits
        against, and no interleaving can exist between the two."""
        validate_time_ms(now_ms)
        if isinstance(expected_position, bool) or not isinstance(expected_position, int) or expected_position < 0:
            raise StoreError("expected position must be a non-negative integer")
        if not isinstance(event_id, str) or not event_id:
            raise StoreError("events require a non-empty unique event identity")
        if kind not in _ADMITTED_KINDS:
            raise StoreError("unknown event kind: the store admits registry, effectiveness and lifecycle events only")
        if not isinstance(event_bytes, bytes):
            raise TypeError("event bytes must be bytes")
        proof_copy = {}
        for role, proof in (proofs or {}).items():
            if not isinstance(role, str) or not role:
                raise StoreError("proof roles must be non-empty strings")
            proof_copy[role] = bytes(proof) if proof is not None else None

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                prior_time = self._max_observed()
                if now_ms < prior_time:
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, self._count(), "clock_rollback")
                existing = self._conn.execute(
                    "SELECT event_bytes FROM mmf_store_events WHERE event_id=?", (event_id,)
                ).fetchone()
                if existing is not None:
                    head = self._count()
                    if bytes(existing[0]) == event_bytes:
                        self._conn.execute("COMMIT")
                        return TransactResult(True, head, "idempotent_redelivery")
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, head, "event_conflict")
                head = self._count()
                if expected_position != head:
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, head, "position_conflict")
                snapshot = self._load_events()
                refusal = authorize(snapshot)
                if refusal is not None:
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, head, refusal)
                position = head + 1
                self._conn.execute(
                    "INSERT INTO mmf_store_events (position, event_id, kind, event_bytes, applied_at_ms) VALUES (?, ?, ?, ?, ?)",
                    (position, event_id, kind, event_bytes, now_ms),
                )
                for role, proof in proof_copy.items():
                    self._conn.execute(
                        "INSERT INTO mmf_store_proofs (position, role, proof) VALUES (?, ?, ?)",
                        (position, role, proof),
                    )
                self._conn.execute(
                    "INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)",
                    (max(prior_time, now_ms),),
                )
                self._conn.execute("COMMIT")
                return TransactResult(True, position, "committed")
            except sqlite3.Error:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def transact_group(
        self,
        expected_position: int,
        items: tuple,
        time_source,
        authorize,
    ) -> TransactResult:
        """The multi-event atomic mutation path, serialized across
        processes by the database write lock. One SQL transaction commits
        every item or none: the composition primitive owning layers use
        when a transition and its freshness facts must conserve together.

        Time is established INSIDE the serialization: the trusted clock
        is sampled inside BEGIN IMMEDIATE, before evaluation, and the
        single sample governs authorization, continuity and the recorded
        application time of every item alike. authorize receives the
        snapshot and the boundary time: authorize(snapshot, now_ms)."""
        if isinstance(expected_position, bool) or not isinstance(expected_position, int) or expected_position < 0:
            raise StoreError("expected position must be a non-negative integer")
        if not isinstance(items, (tuple, list)) or not items:
            raise StoreError("a transaction group requires at least one item")
        if not callable(time_source):
            raise StoreError("the trusted time source must be callable")
        if not callable(authorize):
            raise StoreError("the authorization evaluation must be callable")
        prepared = []
        seen_ids = set()
        for item in items:
            event_id = item["event_id"]
            event_bytes = item["event_bytes"]
            kind = item["kind"]
            proofs = item.get("proofs")
            if not isinstance(event_id, str) or not event_id:
                raise StoreError("events require a non-empty unique event identity")
            if event_id in seen_ids:
                raise StoreError("duplicate event identity within a transaction group")
            seen_ids.add(event_id)
            if kind not in _ADMITTED_KINDS:
                raise StoreError("unknown event kind: the store admits registry, effectiveness, lifecycle and freshness events only")
            if not isinstance(event_bytes, bytes):
                raise TypeError("event bytes must be bytes")
            proof_copy = {}
            for role, proof in (proofs or {}).items():
                if not isinstance(role, str) or not role:
                    raise StoreError("proof roles must be non-empty strings")
                proof_copy[role] = bytes(proof) if proof is not None else None
            prepared.append((event_id, bytes(event_bytes), kind, proof_copy))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                sample = time_source()
                validate_time_ms(sample)
                now_ms = sample
                prior_time = self._max_observed()
                if now_ms < prior_time:
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, self._count(), "clock_rollback")
                existing_count = 0
                all_identical = True
                for event_id, event_bytes, _kind, _proofs in prepared:
                    row = self._conn.execute(
                        "SELECT event_bytes FROM mmf_store_events WHERE event_id=?", (event_id,)
                    ).fetchone()
                    if row is not None:
                        existing_count += 1
                        if bytes(row[0]) != event_bytes:
                            all_identical = False
                if existing_count:
                    head = self._count()
                    if existing_count == len(prepared) and all_identical:
                        self._conn.execute(
                            "INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)",
                            (max(prior_time, now_ms),),
                        )
                        self._conn.execute("COMMIT")
                        return TransactResult(True, head, "idempotent_redelivery")
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, head, "event_conflict")
                head = self._count()
                if expected_position != head:
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, head, "position_conflict")
                self._conn.execute(
                    "INSERT OR REPLACE INTO mmf_store_meta (key, value) VALUES ('max_observed_ms', ?)",
                    (max(prior_time, now_ms),),
                )
                snapshot = self._load_events()
                refusal = authorize(snapshot, now_ms)
                if refusal is not None:
                    self._conn.execute("ROLLBACK")
                    return TransactResult(False, head, refusal)
                for offset, (event_id, event_bytes, kind, proof_copy) in enumerate(prepared, start=1):
                    position = head + offset
                    self._conn.execute(
                        "INSERT INTO mmf_store_events (position, event_id, kind, event_bytes, applied_at_ms) VALUES (?, ?, ?, ?, ?)",
                        (position, event_id, kind, event_bytes, now_ms),
                    )
                    for role, proof in proof_copy.items():
                        self._conn.execute(
                            "INSERT INTO mmf_store_proofs (position, role, proof) VALUES (?, ?, ?)",
                            (position, role, proof),
                        )
                self._conn.execute("COMMIT")
                return TransactResult(True, head + len(prepared), "committed")
            except sqlite3.Error:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM mmf_store_events").fetchone()[0]
