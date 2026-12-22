# Mandata Architecture

Mandata implements the bounded-autonomy mandate chain identified in the parent
survey as missing from production agentic-payment systems:

```
principal → agent → credential → transaction → evidence
```

![The mandate gate in operation: bounded mandate signed by the principal, deterministic evaluation of every payment proposal, verdicts authorized, parked or denied — all recorded in the evidence chain](media/gate.gif)

## What happens when an agent tries to pay

The animation above compresses the full lifecycle. Expanded, every payment
proposal travels the same six steps:

1. **Issuance.** The principal signs a mandate — amount cap, payee allowlist,
   currency, geography, velocity, expiry — with an Ed25519 credential. From
   this moment the rules are fixed: the agent can *use* the mandate but cannot
   alter it, because any modification invalidates the signature.
2. **Proposal.** The agent calls `enforce()` with a payee, an amount and a
   `tx_id`. This is the only door. Nothing reaches a payment rail except
   through it.
3. **Hygiene before judgment.** Malformed input — a non-string payee, an
   unpaired surrogate, a non-positive or non-integer amount — is refused
   *before evaluation*. Such requests produce no decision and no evidence
   record at all, because a value that cannot enter canonical serialization
   must never enter the audit chain.
4. **The gate decides, deterministically.** Valid requests are evaluated
   against the mandate's bounds: amount within cap, payee allowlisted,
   geography in scope, velocity headroom remaining, mandate unexpired and
   unrevoked. No model inference, no probability — the same inputs always
   produce the same verdict. Three outcomes:
   - **DENIED** — the payment never touches a rail. The refusal itself is
     recorded, because an audit log that only stores successes is not an
     audit log.
   - **PENDING_CONFIRM** — amounts above the confirmation threshold are
     parked and the principal is asked. Parked authority auto-voids on its
     TTL: silence is never consent.
   - **AUTHORIZED** — the amount is *reserved* against the mandate's budget
     and velocity counters (and every ancestor's, across delegation chains),
     so two concurrent agents cannot spend the same headroom twice.
5. **Settlement is the rail's business, accounting is ours.** Only now does
   the rail adapter move money — AP2, x402, card networks. When funds move it
   calls `settle()`; if they never will, `void()` releases the reservation.
   Mandata never holds or moves value; it decides, records and accounts.
6. **Every verdict becomes evidence.** The decision — allow or deny — is
   appended to the hash-chained log: decisions and hashes only, never
   credentials or payment details. Retrying `enforce()` with the same
   `tx_id` returns the original verdict without re-evaluating or reserving
   again, so retries are safe and replays are impossible.

The result is the property the whole design exists for: at any moment, for
any payment, anyone can answer *what was allowed, by whom, under which
mandate — and what was refused* — from the evidence chain alone.

## Components

| Module | Role |
|--------|------|
| `models.Mandate` | The grant: who (principal) empowers whom (agent) under what `Bounds` |
| `models.Bounds` | The envelope: amount cap, currency, payee allowlist, expiry, daily velocity |
| `enforce` | The gate: deterministic allow/reject evaluated *before* settlement |
| `evidence.EvidenceLog` | Append-only, hash-chained record of every decision — including rejections |

![The layered system view: user-facing agents propose, the Mandata control layer enforces signed rules before money moves, authorization protocols carry the proof, payment rails settle, merchants are never part of the decision](media/stack.gif)

## Design rules

1. **Deterministic gate.** The enforcement check contains no probabilistic
   decision-making; agent uncertainty is handled *above* the gate (intent
   formation), never inside it. Mirroring the survey's core result: the closer
   to settlement, the less agency a transaction can safely carry.
2. **Rejections are evidence.** A refused transaction is recorded in the same
   chain as an allowed one — an audit log that only stores successes is not an
   audit log.
3. **No secrets in the log.** Evidence records carry decisions and hashes, never
   credentials or payment details.
4. **Revocation first.** `mandate.revoke()` takes effect at the next `enforce()`
   call — revocation must be faster than the transaction.

## Roadmap alignment

- Ed25519 credential signing (bind mandate → agent cryptographically)
- Revocation registry with transaction-speed lookup
- AP2 / x402 adapters mapping protocol mandates onto `Bounds`
