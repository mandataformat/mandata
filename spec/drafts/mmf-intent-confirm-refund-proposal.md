# Proposal: intent scope, CONFIRM verdict, and post-settlement evidence

**Status:** draft for discussion — not yet normative
**Target:** next spec minor (v0.4.x line or v0.5 alongside clamp)
**Motivation:** field evidence from production agentic commerce —
Tiffany Johnson (CPO, NMI), "Why Agentic Commerce Needs More Than a
Checkout Button" (Unite.AI, Dec 2026): an agent asked to book "a good
hotel in Portland under $300" booked a $275 hotel in Portland, *Maine*
instead of Portland, Oregon. Valid merchant, authorized credential,
within budget — and completely wrong. Authorization ≠ intent.

## 1. The gap, mapped

Current `Bounds`: `max_amount`, `currency`, `allowed_payees`,
`expires_in_days`, `velocity_limit`, `total_budget`, `budget_window_days`,
`clamp`. The gate's decision space is binary: allowed / denied. Lifecycle
ends at SETTLED or VOID.

| Observation (Johnson, NMI) | Today | Gap |
|---|---|---|
| Semantic intent can be wrong while the transaction is valid | Bounds constrain transaction parameters only | No intent-scope fields |
| "Know when to ask rather than assume" | Binary allowed/denied | No third verdict; within-envelope ambiguity executes |
| Preferences drift ("liked it 6 months ago") | Hard expiry + revocation | No soft re-validation signal |
| Wrong purchases become returns and disputes | Lifecycle ends at SETTLED | No refund/dispute evidence records |
| 45% of consumers don't trust agent purchases | Machine-facing evidence only | No human-readable receipt |

## 2. Proposed deltas

### 2.1 Intent-scope bounds (new `Bounds` fields, all optional)

- `merchant_categories: tuple[str, ...] = ()` — ISO 18245 MCC codes or
  rail-native category labels; non-empty ⇒ merchant category must match
- `geo_scope: tuple[str, ...] = ()` — ISO 3166-1 alpha-2 merchant
  countries (or subdivisions, e.g. `US-OR`); non-empty ⇒ merchant
  jurisdiction must match

The Portland-Maine case is a `geo_scope={"US-OR"}` denial — deterministic,
no NLP. Evaluation inputs come from the rail/cart (category and merchant
country are already present on card and AP2 messages), passed to
`enforce()` as optional context; absent context against a set bound ⇒
fail closed (deny, cause `SCOPE_UNVERIFIED`).

New check IDs: `CATEGORY` (MCC mismatch), `GEO` (jurisdiction mismatch),
`SCOPE_UNVERIFIED` (bound set, context absent).

### 2.2 The CONFIRM verdict (three-valued decision)

`Bounds.confirm_above: int | None = None` — soft cap in minor units:
`amount > confirm_above` (but ≤ `max_amount`) ⇒ `decision.status =
CONFIRM`, not AUTHORIZED.
`Bounds.confirm_new_payee: bool = False` — first-seen payee within the
allowlist ⇒ CONFIRM.
`Bounds.confirm_unscoped: bool = True` — when intent-scope bounds are set
but the request carries no category/geo context ⇒ CONFIRM (rather than
SCOPE_UNVERIFIED denial; lets under-instrumented rails ask instead of
fail).

Semantics:
- A CONFIRM decision reserves nothing; it produces `PENDING` evidence
  (`DECISION CONFIRM` record) and is not claimable.
- `confirm(mandate, tx_id)` — principal acknowledgment — transitions the
  stored authorization to AUTHORIZED and appends `CONFIRMED` evidence
  naming the confirming principal.
- `reject(mandate, tx_id)` — principal refusal — writes `DENIED` evidence
  and consumes the tx_id (no retry under the same key).
- Timeout: a CONFIRM decision that ages past `confirm_ttl` (default
  24h) auto-voids to `EXPIRED_CONFIRM`; no reservation ever held, so
  nothing leaks.
- Delegation: `confirm_above` attenuates like every bound (sub-agent may
  lower, never raise).

### 2.3 `revalidate_after_days: int | None = None`

Distinct from `expires_in_days`: mandate remains valid but
`enforce()`/ `claim()` return `REVALIDATION_REQUIRED` once
`at > last_principal_signal + revalidate_after_days`. `revalidate(mandate)`
records a fresh principal signal (evidence: `REVALIDATED`). Answers
preference drift without revoking and reissuing mandates.

### 2.4 Post-settlement evidence: `refund()` and `dispute()`

- `refund(mandate, tx_id, amount, reason=None)` — requires SETTLED;
  appends `REFUND` evidence binding the original tx_id, the refunded
  minor-unit amount, and optional reason code. Partial refunds allowed;
  cumulative refunds ≤ settled amount, else `LifecycleError`.
- `dispute(mandate, tx_id, reason)` — requires SETTLED or CLAIMED;
  appends `DISPUTE` evidence (open marker). `resolve_dispute(tx_id,
  outcome)` closes it.
- Neither mutates budget (a refunded settlement stays settled for
  accounting truth; the REFUND record carries the reversal — matching
  how ledgers actually work).

### 2.5 Human-readable receipt

`render_receipt(mandate, evidence) -> str` — plain-language "what my
agent was allowed to do / what it did" summary: bounds in words, each
decision + lifecycle step + confirmations + refunds. This is the
trust artifact for the 45%: the same evidence chain, rendered for the
principal instead of the auditor.

### 2.6 AP2 adapter extension

Current `from_intent_mandate` drops AP2's intent semantics — it gates on
merchant+total only, which is exactly the Portland-Maine hole. Extend:

- `IntentMandate.natural_language_description` / `intent` ⇒ mapped to
  expected scope parameters the caller may encode as
  `merchant_categories`/`geo_scope`
- CartMandate merchant MCC + merchant country ⇒ passed as evaluation
  context to `enforce()`
- `confirm_unscoped` interacts with AP2's "human present vs absent"
  signal where available

## 3. Conformance vector plan

- Geo/category allow/mismatch/absent-context (V-GEO/CAT/SCOPE set)
- CONFIRM trigger by each rule; confirm→authorized→claim happy path;
  reject consumes tx_id; TTL auto-void; PENDING not claimable
- `confirm_above` attenuation on delegation (tighten-only)
- REFUND requires SETTLED; partial sums ≤ settled; DISPUTE open/close
  ordering; evidence hash continuity across post-settlement records
- `revalidate_after` boundary (equal vs past), REVALIDATED evidence
- Negative vectors: re-claim after confirm-TTL expiry; dispute on
  AUTHORIZED; refund exceeding settled amount

## 4. Backwards compatibility

All new bounds default off/empty ⇒ existing mandates and all 92/115
vectors unchanged. CONFIRM is opt-in per-mandate (no `confirm_*` bound
set ⇒ verdict space stays binary). Post-settlement records extend the
chain without changing prior-record hashes (append-only, same canonical
rules).

## 5. Open questions

- Should `geo_scope` resolve at merchant *jurisdiction* (incorporation)
  or *transaction* location (terminal)? Cards give the latter; AP2 the
  former. Proposal: evaluate whichever the rail supplies, tagged in
  evidence as `geo_source`.
- CONFIRM TTL units: wall-clock seconds vs mandate-relative — prefer
  absolute seconds (consistent with `issued_at` arithmetic).
- Receipt format: single canonical text or caller-templated? Canonical
  text keeps receipts comparable across deployments.
