# Quickstart: zero to a tamper-evident gated payment in 10 minutes

This tutorial walks the full lifecycle end to end: install, issue a mandate,
enforce a transaction, claim and settle it, and audit the evidence chain.
Every step shows its expected output so you can check your work. Copy-paste
each block as you go.

Requires Python 3.10+. TypeScript users: the same lifecycle exists in the
`@mandataformat/mandata` npm package with byte-identical evidence output —
see `ts/README.md`.

## 1. Install (1 minute)

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install mandata
```

## 2. Issue a mandate (2 minutes)

A mandate is the principal's grant of bounded authority to an agent. Amounts
are integers in minor units (pence for GBP); `to_minor` converts decimal
strings exactly and refuses anything it would have to round.

```python
from mandata import Bounds, Mandate, to_minor

mandate = Mandate(
    principal="user:alice",
    agent="agent:shopbot",
    bounds=Bounds(
        max_amount=to_minor("200.00", "GBP"),   # no single payment above £200
        currency="GBP",
        allowed_payees=["tesco.com", "skyscanner.com"],
        expires_in_days=30,
        velocity_limit=3,                        # at most 3 payments per window
        total_budget=to_minor("450.00", "GBP"),  # £450 total over the window
        budget_window_days=30,
    ),
)
print("mandate id:", mandate.mandate_id[:16], "...")
```

```
mandate id: 6feb4ddb11424941 ...        # yours will differ — ids are random
```

The mandate says: *this agent may pay tesco.com or skyscanner.com, at most
£200 per payment, at most 3 payments, at most £450 in total over 30 days.*
Everything outside that envelope should be impossible — not because the agent
is well-behaved, but because the gate refuses it.

## 3. First decisions (2 minutes)

`enforce()` is the deterministic gate. Every call produces a verdict — and an
evidence record, whether the answer is yes or no.

```python
from mandata import Bounds, EvidenceLog, Mandate, enforce, to_minor

log = EvidenceLog()
mandate = Mandate(
    principal="user:alice",
    agent="agent:shopbot",
    bounds=Bounds(
        max_amount=to_minor("200.00", "GBP"),
        currency="GBP",
        allowed_payees=["tesco.com", "skyscanner.com"],
        expires_in_days=30,
        velocity_limit=3,
        total_budget=to_minor("450.00", "GBP"),
        budget_window_days=30,
    ),
)

attempts = [
    ("tesco.com", "49.99", "order-1"),      # inside every bound
    ("tesco.com", "600.00", "order-2"),     # over the per-payment cap
    ("evil-payee.io", "10.00", "order-3"),  # payee not in the allowed set
]

for payee, amount, tx_id in attempts:
    d = enforce(mandate, payee, to_minor(amount, "GBP"), currency="GBP",
                evidence_log=log, tx_id=tx_id)
    verdict = "ALLOWED" if d.allowed else "DENIED "
    print(f"{verdict} {payee:15} £{amount:>7}  [{d.check}] {d.reason}")
```

```
ALLOWED tesco.com       £  49.99  [WITHIN] within mandate
DENIED  tesco.com       £ 600.00  [CAP_EXCEEDED] amount 60000 exceeds cap 20000
DENIED  evil-payee.io   £  10.00  [PAYEE] payee 'evil-payee.io' not in allowed set
```

Three things to notice. The denial is machine-readable (`CAP_EXCEEDED`,
`PAYEE` — stable check identifiers, not prose). The `tx_id` is caller-chosen:
repeating the same `tx_id` replays the stored decision instead of reserving
twice, which is what makes retries safe. And all three attempts — including
the denials — are now in the evidence chain.

## 4. The lifecycle: enforce → claim → settle (3 minutes)

Authorization alone moves no money. A transaction walks a lifecycle, and each
step is recorded:

```
enforce → AUTHORIZED ──claim──▶ CLAIMED ──settle──▶ SETTLED
```

`claim` is the critical step: it consumes the transaction's **single dispatch
slot**. Exactly one successful claim exists per transaction — this is what
turns "the agent asked twice" into "the rail was told at most once".

```python
from mandata import Bounds, EvidenceLog, Mandate, claim, enforce, settle, to_minor

log = EvidenceLog()
mandate = Mandate(
    principal="user:alice",
    agent="agent:shopbot",
    bounds=Bounds(
        max_amount=to_minor("200.00", "GBP"),
        currency="GBP",
        allowed_payees=["tesco.com", "skyscanner.com"],
        expires_in_days=30,
        velocity_limit=3,
        total_budget=to_minor("450.00", "GBP"),
        budget_window_days=30,
    ),
)

# 1. the agent proposes; the gate decides
d = enforce(mandate, "skyscanner.com", to_minor("149.00", "GBP"),
            currency="GBP", evidence_log=log, tx_id="order-1")
print("enforce:", "ALLOWED" if d.allowed else "DENIED", f"[{d.check}]")

# 2. only an allowed transaction can be claimed — the single dispatch slot
claim(mandate, "order-1", "skyscanner.com", to_minor("149.00", "GBP"),
      currency="GBP", evidence_log=log)
print("claim:   dispatched to the rail (exactly-once slot consumed)")

# 3. the rail executes; settlement is recorded against the same tx_id
#    (the rail here is a stand-in — see examples/mock_rail.py for the full pattern)
settle(mandate, "order-1", evidence_log=log)
print("settle:  rail confirmed, evidence appended")

# what happens if the agent tries to double-dip the same order?
try:
    claim(mandate, "order-1", "skyscanner.com", to_minor("149.00", "GBP"),
          currency="GBP", evidence_log=log)
    print("re-claim: allowed?! — this must never happen")
except Exception as e:
    print("re-claim: refused —", type(e).__name__)
```

```
enforce: ALLOWED [WITHIN]
claim:   dispatched to the rail (exactly-once slot consumed)
settle:  rail confirmed, evidence appended
re-claim: refused — LifecycleError
```

## 5. Audit the evidence (2 minutes)

Every decision and transition appends a hash-chained record — each one hashes
its predecessor, so rewriting any record breaks the chain behind it.

```python
from mandata import Bounds, EvidenceLog, Mandate, claim, enforce, settle, to_minor, from_minor

log = EvidenceLog()
mandate = Mandate(
    principal="user:alice", agent="agent:shopbot",
    bounds=Bounds(max_amount=to_minor("200.00", "GBP"), currency="GBP",
                  allowed_payees=["tesco.com", "skyscanner.com"], expires_in_days=30,
                  velocity_limit=3, total_budget=to_minor("450.00", "GBP"),
                  budget_window_days=30),
)

d = enforce(mandate, "skyscanner.com", to_minor("149.00", "GBP"),
            currency="GBP", evidence_log=log, tx_id="order-1")
claim(mandate, "order-1", "skyscanner.com", to_minor("149.00", "GBP"),
      currency="GBP", evidence_log=log)
settle(mandate, "order-1", evidence_log=log)
enforce(mandate, "evil-payee.io", to_minor("10.00", "GBP"),
        currency="GBP", evidence_log=log, tx_id="order-2")

print("chain valid:", log.verify_chain())
for r in log.records:
    verdict = "ALLOW" if r.allowed else "DENY "
    amt = from_minor(r.amount, "GBP") if r.amount else "-"
    print(f"  {r.event:<9} {verdict} {(r.payee or '-'):16} £{amt:>7}  [{r.check}]  {r.hash[:12]}…")
```

```
chain valid: True
  DECISION  ALLOW skyscanner.com   £ 149.00  [WITHIN]  6f02d3ced88a…
  CLAIM     ALLOW skyscanner.com   £ 149.00  [WITHIN]  4f758915bf4d…
  SETTLE    ALLOW skyscanner.com   £ 149.00  [WITHIN]  e7ab3acf5edd…
  DECISION  DENY  evil-payee.io    £  10.00  [PAYEE]  12ac51618a88…
```

(Your hashes will differ — they cover the exact timestamp and mandate id.
What matters is that `verify_chain()` recomputes every link and confirms the
chain is intact.)

Now the point of the construction. Records are immutable objects, but suppose
someone with access to the log rewrites history — edits the first record in
place, keeping every other record untouched:

```python
# continuing the session above — same `log` object
import dataclasses

log.records[0] = dataclasses.replace(log.records[0], check="WITHIN-TAMPERED")
print("chain valid after rewriting the first record:", log.verify_chain())
```

```
chain valid after rewriting the first record: False
```

The altered record no longer hashes to what its successor stored as
`prev_hash`, and the chain exposes the edit. Note the boundary honestly: a
hash chain detects modification of any record that has a successor, but
cannot by itself detect deletion of the most recent records — that is what
external anchoring is for (see `docs/architecture.md`).

## Where next

- `examples/end_to_end.py` — the full loop including a compromised agent and
  remote revocation, against a mock rail
- `docs/mandate-model.md` — the schema: how intent becomes an enforceable,
  provable constraint
- `docs/conformance.md` — run the conformance corpus against your own
  implementation; "two gates behave identically" as a checkable fact
- `spec/mmf-v0.3.24.md` — the normative specification everything above is
  derived from
