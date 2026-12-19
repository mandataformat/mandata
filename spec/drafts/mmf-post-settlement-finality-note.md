# Design note: the post-settlement finality family

**Status:** design note, not normative. Frames upcoming v0.5+ work.
**Date:** December 2026.

## 1. The observation

MMF's lifecycle treats `SETTLED` as terminal: the rail confirmed funds moved,
the reservation stays counted, and refunds/disputes are recorded as evidence
without changing state. That is correct for genuinely final rails. But on many
production rails, settlement is not final — it is merely the moment money first
moves:

- **ACH (US):** a debit can be returned for insufficient funds within roughly
  two banking days (R01), or as unauthorized up to 60 days after settlement for
  consumer accounts (R10).
- **Cards:** chargebacks reverse settled transactions weeks or months later.
- **SEPA:** direct-debit returns and refunds have their own multi-week windows.
- **Even pre-settlement,** an outcome can be unknown: the processor timed out,
  the acknowledgement never arrived, and the instruction may or may not execute.

The family these cases form has one shape: **finality is a gradient, not a
state.** A payment is not truly final until the rail says so — and different
rails say so at different times, through different mechanisms, with different
evidence.

## 2. Family members and what MMF already pins

| # | Case | Status in MMF |
|---|------|---------------|
| F1 | Outcome unknown pre-settlement (processor timeout) | **Specified** — v0.5 §5.4: stays CLAIMED until reconciliation; void requires validated cancellation reference; vectors L30, P06 |
| F2 | Retry semantics after uncertainty | **Specified** — same-tx_id replay, new logical submission forbidden without authoritative reconciliation (v0.5 §5.4) |
| F3 | Post-settlement refund / dispute events | **Specified** — §5.8.6 post-settlement evidence, no state change |
| F4 | Rail-initiated reversal of a SETTLED payment (bank return, chargeback) | **Open** — today expressible only as a generic dispute; no first-class semantics |
| F5 | Budget accounting on reversal | **Open** — does reversed spend restore capacity? |
| F6 | Retention of evidence tied to the rail's reversibility window | **Open** — deployment/adapter concern, needs a normative hook |

## 3. The design questions F4–F6 raise

### 3.1 Is a return a state change or an evidence event?

Two candidate treatments:

**(a) Evidence-only (minimal change).** A return is recorded as a
post-settlement evidence event (`RETURN` record, linked to the original
transaction's chain), with no lifecycle transition — mirroring refund/dispute.
The reservation stays counted unless separately voided.

**(b) First-class reversal (accounting semantics).** A validated return moves
the transaction to a terminal `RETURNED` state and **restores budget capacity**
on every chain member — because the spend never economically completed.

The accounting question is the crux. The budget exists to protect the
principal's money; if the money comes back, continuing to count it is
over-conservative but safe, while restoring it is economically accurate but
introduces a new trust dependency: *who says the return is real?* The answer
must reuse the discipline already built for cancellation references — a return
MUST be attested through an authoritative, transaction-bound, verifiable
reference, not a caller assertion. A premature or fabricated "return" would
otherwise become a budget-laundering primitive: spend, claim reversal, spend
again.

Leaning: **(b), but strictly gated** — capacity restoration requires the same
reference discipline as voiding a CLAIMED transaction, and the reference is
recorded in the hashed evidence field exactly as cancellation references are.
Velocity slots are never restored (velocity is an attempt-rate control, not an
economic one — consistent with §5.1 void semantics).

### 3.2 What belongs in core versus adapters?

- **Core spec:** the RETURN event type, its evidence record shape, the
  reference requirements (transaction-bound, authoritative, verifiable,
  retained), the budget-restoration rule, the replay/conflict rules.
- **Adapters:** rail-specific return codes (R01/R10 and their NACHA/SEPA/FPS
  analogues), reversal windows, the mechanism by which the adapter learns of
  returns (webhook, reconciliation file, polling), and validation of references
  against the rail. Same split as the existing AP2/x402 adapters: core defines
  meaning, adapters define expression.
- **Deployment/operational:** evidence retention policy — records must be
  retained at least as long as the rail's reversibility window (and any
  regulatory requirement). Early simulation results (community contribution,
  scoping in progress) suggest return-window retention matches full retention
  for traceability at roughly half the storage — the normative hook should make
  the window configurable per rail, not fixed.

### 3.3 Relationship to agent evidence records

A return is exactly the moment the question "whose fault was this?" gets asked.
If the evidence chain carries not only what was authorized but what the agent
checked before acting (optional agent evidence records linked through
`context_hash`, as proposed in community discussion), responsibility allocation
after a return becomes answerable from evidence rather than assertion. This is
the bridge between the lifecycle work and the liability questions the survey
leaves open — and a natural benchmark dimension: measure whether returns can be
traced to the correct party.

## 4. Proposed work order

1. Community scoping issue (expected) — bank-return lifecycle scenarios and
   conformance vector shapes, grounded in production rail experience.
2. Decide 3.1 (evidence-only vs gated reversal) in that issue, publicly.
3. Vector drafts for the chosen treatment, including negative vectors:
   fabricated/unbound return references MUST NOT restore capacity; replay of a
   return reference across transactions MUST NOT validate.
4. Reference implementation + TS port, byte-identical as always.
5. Adapter-facing documentation of the rail-mapping contract (first instance:
   ACH return codes and windows).

## 5. Explicitly out of scope (for now)

- Card network chargeback reason codes (larger ontology; start with bank
  debit returns where the community contribution is grounded).
- Dispute *resolution* workflows beyond recording outcomes (already partially
  covered by §5.8.6).
- Any relaxation of the cancellation-reference discipline for pre-settlement
  voids — that invariant is settled and this note extends it, never weakens it.
