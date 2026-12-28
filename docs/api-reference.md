# API reference

The full public surface, grouped by the job each part does — in the order a
real integration touches it. Everything is importable from `mandata` unless a
module path is noted.

```python
import mandata
mandata.__version__   # "0.4.24"
```

## 1. Setup: slips and money values

### `Bounds` — the permitted envelope

Every limit lives here. Malformed bounds are rejected at construction: a
mandate that cannot be evaluated is never created.

```python
from mandata import Bounds, to_minor

bounds = Bounds(
    max_amount=to_minor("500.00", "GBP"),    # cap per transaction, minor units
    currency="GBP",
    allowed_payees=["store.example"],        # empty = any payee
    expires_in_days=30,
    velocity_limit=3,                        # tx/day; 0 = unlimited
    total_budget=to_minor("2000.00", "GBP"), # cumulative cap, minor units
    budget_window_days=30,
)
```

### `Mandate` — the grant

Binds a principal to an agent under bounds.

```python
from mandata import Mandate

mandate = Mandate(principal="user:alice", agent="agent:shop-bot", bounds=bounds)
mandate.mandate_id     # unique id (uuid hex)
mandate.expires_at     # timestamp it dies (issued_at + expires_in_days)
mandate.is_expired()   # bool
mandate.revoke()       # kill-switch; takes effect at the next enforce()
mandate.chain()        # this mandate plus resolved ancestors
```

### `to_minor` / `from_minor` / `register_currency` — integer money

Amounts are always integers in the currency's minor unit — floats lose
pennies and are rejected by the gate.

```python
from mandata import to_minor, from_minor, register_currency

to_minor("12.99", "GBP")     # 1299
from_minor(1299, "GBP")      # "12.99"
register_currency("KWD", 3)  # teach the gate a non-standard exponent
```

## 2. The gate: the transaction lifecycle

### `enforce(mandate, payee, amount, currency=None, *, at=None, evidence_log=None, store=None, registry=None, hooks=(), credential=None, principal_key=None, tx_id=None, merchant_category=None, merchant_geo=None, context_hash=None) -> Decision`

The checkpoint. Evaluates the proposed transaction against the mandate (and
its delegation chain) in spec order and returns a `Decision`. Call it before
money moves. With `tx_id`, retries are idempotent: a repeated request replays
the stored decision rather than re-evaluating.

Draft additions (spec/drafts/mmf-intent-confirm-refund-proposal.md):
`merchant_category`/`merchant_geo` carry the rail's merchant context for
`merchant_categories`/`geo_scope` bounds — absent context fails closed
(`SCOPE_UNVERIFIED`) or parks under `confirm_unscoped`. `context_hash`
rides the evidence record's `reference` field, binding the decision to a
digest of the instruction context without affecting the verdict.

```python
d = enforce(mandate, "store.example", 4999, "GBP",
            tx_id="order-1", evidence_log=log)

d.allowed    # bool
d.check      # "WITHIN" or the denial check id ("CAP_EXCEEDED", "PAYEE",
             # "EXPIRED", "REVOKED", "VELOCITY", "BUDGET", "NON_POSITIVE",
             # "REVOKED_REGISTRY", "REGISTRY", ...; draft: "CATEGORY",
             # "GEO", "SCOPE_UNVERIFIED", "REVALIDATION_REQUIRED",
             # "CONFIRM")
d.status     # "AUTHORIZED", "DENIED" or "PENDING_CONFIRM" (draft)
d.replayed   # True if tx_id was previously decided — no new reservation
```

### `claim(mandate, tx_id, payee, amount, currency=None, *, evidence_log=None, store=None, at=None)`

Takes the single dispatch slot for an AUTHORIZED transaction — exactly one
worker may submit it to the rail — and binds the rail instruction to the
approval (payee/amount/currency must match or it rejects `CLAIM:BINDING`).

```python
claim(mandate, "order-1", "store.example", 4999, "GBP")
```

### `settle(mandate, tx_id, *, evidence_log=None, store=None, at=None)`

Marks a CLAIMED transaction SETTLED: funds moved, spend counted. Idempotent.

```python
settle(mandate, "order-1")
```

### `void(mandate, tx_id, *, cancellation=None, verify_cancellation=None, evidence_log=None, store=None, at=None)`

Releases an unresolved reservation — the budget comes back, the velocity
slot does not (authorizations issued still count, so authorize/void cycling
cannot evade the rate limit). Voiding a CLAIMED transaction requires a
cancellation reference.

```python
void(mandate, "order-1", cancellation="rail-cancel-ref-42")
```

Illegal transitions (settle a denied tx, claim a claimed tx, settle an
AUTHORIZED one, ...) raise `LifecycleError`.

### `confirm(mandate, tx_id, *, evidence_log=None, store=None, at=None)` / `reject(...)` — draft

Principal resolution of a `PENDING_CONFIRM` transaction: `confirm()`
promotes it to AUTHORIZED (the reservation was held since the decision,
so no re-evaluation); `reject()` releases the reservation and marks it
DENIED. A window past `Bounds.confirm_ttl_seconds` (default 24h)
auto-voids on the next touch.

```python
d = enforce(mandate, "new-vendor.example", 45_000, "USD",
            merchant_category="7011", merchant_geo="US-OR", tx_id="req-2")
d.status            # "PENDING_CONFIRM" — inside bounds, awaiting the human
confirm(mandate, "req-2")   # or: reject(mandate, "req-2")
```

### `revalidate(mandate, *, evidence_log=None, at=None)` — draft

Fresh principal signal. Required when `revalidate_after_days` is set and
the last signal has aged out (`REVALIDATION_REQUIRED`); also resets the
`decay_halflife_days` clock — decay halves the effective `confirm_above`
once per period, so standing authority asks more as it ages.

### `refund(mandate, tx_id, amount, reason="")` / `dispute(mandate, tx_id, reason="")` / `resolve_dispute(mandate, tx_id, outcome="")` — draft

Post-settlement evidence bound to the original tx_id. `refund` requires
SETTLED and cumulative refunds cannot exceed the settled amount;
`dispute` opens a marker on a SETTLED or CLAIMED transaction and
`resolve_dispute` closes it. The transaction stays SETTLED — the
reversal appends, it does not erase.

### `render_receipt(mandate, evidence_log=None, ledger=None) -> str` — draft

Plain-language "what the agent was allowed to do and what it did" —
bounds in words, transaction list with statuses, evidence summary. The
trust artifact for principals who will never read a hash chain.

## 3. Delegation

### `delegate(parent, sub_agent, bounds, *, at=None) -> Mandate`

Issues a child mandate whose bounds must be a non-widening subset of the
parent's in every dimension — wider cap, different currency, extra payees,
higher velocity, higher budget, longer life are all rejected at creation.
Enforcement on the child evaluates the whole chain; revoking any ancestor
stops every descendant.

```python
from mandata import delegate

child = delegate(mandate, "agent:errand-bot", Bounds(
    max_amount=to_minor("100.00", "GBP"), currency="GBP",
    allowed_payees=["store.example"], expires_in_days=7,
))
```

## 4. Revocation registries

### `InMemoryRegistry()` / `HTTPRegistry(url)` / `RevocationRegistry` (protocol)

A shared blacklist consulted at transaction speed. `HTTPRegistry` fails
closed: an unreachable registry denies rather than guesses.

```python
from mandata import InMemoryRegistry, HTTPRegistry

reg = HTTPRegistry("https://revocations.internal")
reg.revoke(mandate.mandate_id)
enforce(mandate, "store.example", 4999, "GBP", registry=reg)
```

## 5. Evidence

### `EvidenceLog(signing_key=None, store=None)` — the hash-chained receipt book

Passed to `enforce`/`claim`/`settle`/`void`, every decision appends a
`EvidenceRecord` sealed to its predecessor — including denials.

```python
from mandata import EvidenceLog

log = EvidenceLog(signing_key=key)   # optional Ed25519 per-record signature
log.head_hash                        # fingerprint of the chain tip
log.verify_chain()                   # False → tampered history
```

### `anchor(log, service_url)` / `verify_anchor(log, anchor_obj)` — external notarization

Stamps the chain head with an external timestamping service so history
cannot be backdated even by the operator. Import from `mandata.anchoring`.

```python
from mandata.anchoring import anchor, verify_anchor
a = anchor(log, "https://notary.example.com")
assert verify_anchor(log, a)
```

## 6. Credentials

### `issue_credential(mandate, signing_key)` / `verify_credential(credential, mandate, expected_public_key)` / `bounds_hash(mandate)`

A portable Ed25519 proof that this agent holds these bounds under this
mandate — verifiable offline against the principal's public key.
Import from `mandata.credentials`.

```python
from mandata.credentials import issue_credential, verify_credential

cred = issue_credential(mandate, principal_signing_key)
ok, reason = verify_credential(cred, mandate, expected_public_key=pub)
# fails: wrong key, wrong mandate, wrong agent, altered bounds, expired
```

## 7. Plumbing

| Symbol | Purpose |
|--------|---------|
| `InMemoryStore()` | Transaction state for single-process use (the default) |
| `SQLiteStore(path)` | Durable transaction state for production |
| `StateStore` | Protocol for custom stores |
| `rail_idempotency_key(gate_id, tx_id)` | Idempotency key to hand the rail so a retried submit cannot double-charge |
| `Decision` | `enforce` result: `.allowed`, `.check`, `.status`, `.replayed`, `.binds(payee, amount, currency)` |
| `EvidenceRecord` | A receipt: `.canonical_payload()`, `.hash()`, `.reason` |
| `TxRecord` | A transaction entry: tx_id plus lifecycle status |
| `CHECKS` / `EVENTS` | The normative check ids and event types |
| `canonical_number(x)` | Spec-exact number formatting used in hashing |
| `LifecycleError` | Raised for illegal lifecycle transitions |

## 8. End to end

```python
from mandata import (Bounds, EvidenceLog, Mandate, claim, enforce,
                     rail_idempotency_key, settle, to_minor)

log = EvidenceLog()
mandate = Mandate(
    principal="alice", agent="shop-bot",
    bounds=Bounds(max_amount=to_minor("500.00", "GBP"), currency="GBP",
                  allowed_payees=["store.example"]))

d = enforce(mandate, "store.example", 4999, "GBP", tx_id="o1", evidence_log=log)
if d.allowed:
    claim(mandate, "o1", "store.example", 4999, "GBP", evidence_log=log)
    rail.pay(4999, idempotency_key=rail_idempotency_key("gate-1", "o1"))
    settle(mandate, "o1", evidence_log=log)

assert log.verify_chain()   # every step above is provable
```

Deeper material: [mandate-model.md](mandate-model.md) for the schema,
[architecture.md](architecture.md) for module roles,
[conformance.md](conformance.md) for the vector corpus, and
[examples/](../examples/) for runnable flows.

## 6. [experimental] Post-quantum hybrid signing — `mandata.pq`

**Experimental.** Opt-in `MMF-PQ-HYBRID-1` profile (Ed25519 + ML-DSA-87, both
required), specified in `spec/drafts/mmf-pq-profile-proposal.md`. Install with
`pip install "mandata[pq]"`; importing `mandata` never loads it. TypeScript:
the `@mandataformat/mandata/pq` subpath (zero added dependencies; requires
Node >= 24.8). Nothing here changes classic credentials or the frozen corpus.

### `issue_credential(mandate, signing_key, pq_key) -> PQCredential`

Principal signs a hybrid credential: Ed25519 and ML-DSA-87 over the same
profile-prefixed payload. Production signing is hedged — neither production
library exposes a deterministic mode. Key derivation from a 32-byte seed is
deterministic (`keypair_from_seed`), so public keys reproduce byte-for-byte
across implementations.

### `verify_credential(credential, mandate, expected_public_key, expected_pq_public_key, at=None)`

AND verification — both components must verify. `verify_any_credential(...)`
adds the verifier-side `min_profile` policy: under a hybrid requirement, a
credential without a valid PQ component is rejected with the distinct reason
`PROFILE_DOWNGRADE` rather than a generic bad signature.

### `sign_checkpoint(head_hash, record_count, pq_key, timestamp=None)` / `verify_checkpoint(...)` / `verify_checkpoint_coverage(checkpoint, records)`

Evidence checkpoints: the gate signs the chain head with ML-DSA-87 as a
separate artifact (not an evidence record), so history a checkpoint covers
cannot be rewritten even with a forged classical key. `checkpoint_due(...)`
implements the decided cadence — on anchor, or every 1,000 records or 24
hours; cadence is an operator choice, not a conformance requirement.

Conformance: `spec/drafts/vectors/pq-*.json`, including frozen
cross-verification fixtures each implementation signs for the other.
