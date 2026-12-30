"""Human-readable receipts — a mandate and its evidence in plain language.

The evidence chain is machine-verifiable but not machine-*readable* for the
principal who granted the authority. ``render_receipt`` answers "what was my
agent allowed to do, and what did it actually do" — the question the 45% of
consumers who do not yet trust agent payments are really asking.
"""

from __future__ import annotations

from .evidence import EvidenceLog
from .money import from_minor
from .state import PENDING_CONFIRM


def render_receipt(mandate, evidence_log: EvidenceLog | None = None, ledger=None) -> str:
    """Render a mandate's bounds and transaction history as plain text.

    Transactions are read from ``ledger`` (or the mandate's own state) via
    ``transactions()`` if the store exposes it; otherwise only the bounds
    section is emitted. Evidence records for the mandate, when an
    ``EvidenceLog`` is passed, are summarized after the transaction list.
    """
    b = mandate.bounds
    def money(minor):
        return f"{from_minor(minor, b.currency)} {b.currency}"
    lines = [
        "MANDATE RECEIPT",
        f"  mandate:   {mandate.mandate_id}",
        f"  principal: {mandate.principal}",
        f"  agent:     {mandate.agent}",
        f"  cap:       {money(b.max_amount)} per transaction",
        f"  currency:  {b.currency}",
    ]
    if b.total_budget is not None:
        lines.append(
            f"  budget:    {money(b.total_budget)} per {b.budget_window_days}d"
        )
    if b.allowed_payees:
        lines.append(f"  payees:    {', '.join(b.allowed_payees)}")
    if b.merchant_categories:
        lines.append(f"  categories: {', '.join(b.merchant_categories)}")
    if b.action_kinds:
        lines.append(f"  operations: {', '.join(b.action_kinds)}")
    if b.geo_scope:
        lines.append(f"  geo:       {', '.join(b.geo_scope)}")
    confirms = []
    if b.confirm_above is not None:
        confirms.append(f"over {money(b.confirm_above)}")
    if b.confirm_new_payee:
        confirms.append("first payment to a new payee")
    if b.confirm_unscoped:
        confirms.append("missing scope context")
    if confirms:
        lines.append(f"  confirm:   ask before {'; '.join(confirms)}")
    if b.revalidate_after_days is not None:
        lines.append(f"  renew:     every {b.revalidate_after_days}d")
    lines.append(
        f"  status:    {'REVOKED' if mandate.revoked else 'active'}"
    )

    txs = _transactions(mandate, ledger)
    if txs:
        lines.append("TRANSACTIONS")
        for tx in txs:
            amt = money(tx.authorized_amount) if tx.authorized_amount else "-"
            line = f"  {tx.status:<15} {amt:>12}  {tx.payee}  ({tx.check})"
            if tx.refunded_amount:
                line += f"  refunded {money(tx.refunded_amount)}"
            if tx.dispute_state:
                line += f"  dispute {tx.dispute_state.lower()}"
            if tx.status == PENDING_CONFIRM:
                line += "  awaiting principal confirmation"
            lines.append(line)

    if evidence_log is not None:
        records = [r for r in evidence_log.records if r.mandate_id == mandate.mandate_id]
        if records:
            lines.append(f"EVIDENCE    {len(records)} records")
            for r in records:
                lines.append(
                    f"  {r.event:<11} {r.check:<18} {r.tx_id[:12] or '-':<12} {r.detail}"
                )
    return "\n".join(lines)


def _transactions(mandate, ledger) -> list:
    store = ledger if ledger is not None else mandate._state
    if hasattr(store, "transactions"):
        try:
            return store.transactions(mandate.mandate_id)
        except Exception:  # noqa: BLE001 — a store that cannot list degrades to bounds-only
            return []
    return []
