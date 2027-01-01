# Proposal: intent scope, CONFIRM verdict, and post-settlement evidence

**Status:** draft for discussion — not yet normative. §§2.1–2.7, 2.9,
2.10 and 2.12 are implemented in the Python reference (unreleased;
TypeScript port pending ratification) — `pytest
tests/test_intent_confirm_refund.py tests/test_action_kind_scope.py
tests/test_request_identity.py tests/test_destination_binding.py`
exercises every rule herein.
**Target:** next spec minor (v0.4.x line or v0.5 alongside clamp)
**Motivation:** the authorization-vs-intent gap observed in production
agentic commerce. A canonical failure mode: an agent asked to book "a
good hotel in Portland under $300" completes a $275 booking in Portland,
*Maine* when the principal meant Portland, Oregon. Valid merchant,
authorized credential, within budget — and completely wrong.
Authorization ≠ intent.

## 1. The gap, mapped

Current `Bounds`: `max_amount`, `currency`, `allowed_payees`,
`expires_in_days`, `velocity_limit`, `total_budget`, `budget_window_days`,
`clamp`. The gate's decision space is binary: allowed / denied. Lifecycle
ends at SETTLED or VOID.

| Field observation | Today | Gap |
|---|---|---|
| Semantic intent can be wrong while the transaction is valid | Bounds constrain transaction parameters only | No intent-scope fields |
| "Know when to ask rather than assume" | Binary allowed/denied | No third verdict; within-envelope ambiguity executes |
| Preferences drift ("liked it 6 months ago") | Hard expiry + revocation | No soft re-validation signal |
| Agents should grow less confident as preference signals age | Validity is binary until expiry | No confidence decay — a stale mandate authorizes as freely as a fresh one |
| Disputes need to "reconstruct how the purchase decision was reached" | Evidence records the what (payee, amount, verdict) | No binding between the decision and the instruction context the agent acted on |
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

An earlier revision of this draft carried `confirm_unscoped`, parking
requests that omitted declared scope context for principal confirmation.
It is removed as an authorization bypass: confirmation grants dispatch
authority without re-evaluation and neither collects nor binds the
missing context, so a scope restriction could progress all the way to a
claimable transaction without ever being established. Missing scope
context denies `SCOPE_UNVERIFIED` unconditionally; completing it means a
fresh evaluation carrying the context under proper request identity.
Context-collecting clarification is a separate design (#81/#89), and it
must produce a fresh, properly bound request rather than approve an
unproven one. Confirmation remains coherent for amount and new-payee
triggers because those parked transactions are fully scoped: the
envelope was proven at decision time.

Semantics:
- A CONFIRM decision HOLDS its reservation against every chain member
  while parked — this is load-bearing, not a detail: without it, an
  agent could park unlimited value in parallel pending transactions and
  defeat the budget entirely. The reservation releases on reject(),
  expiry auto-void or settlement-path resolution. The decision produces
  `PENDING` evidence (`DECISION CONFIRM` record) and is not claimable
  until confirmed. (An earlier revision of this paragraph said the
  opposite; it was wrong about the implementation and about the
  financial guarantee, which is the second of those that matters.)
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

### 2.3.1 Revalidation is a signed instruction, not a bare call

Revalidation extends effective spending authority — it restores decayed
confirmation thresholds and renews stale mandates — so it receives the
same security treatment as granting authority in the first place. A bare
`revalidate(mandate)` carries nothing that identifies its caller: the
party the decay constrains could, if it reached the call, reset the decay
it is meant to suffer, and a `REVALIDATED` record would establish only
that revalidation occurred, not who authorised it. The instruction is
therefore an artifact, signed by the principal:

```
lp_fields("MMF-REVALIDATION-1", revalidation_id, mandate_id, principal,
          revalidated_at, instruction_expires_at)
```

| Field | Meaning |
|---|---|
| `revalidation_id` | content-addressed identifier: `rv_` + the full SHA-256 hex of `lp_fields("MMF-REVALIDATION-1", mandate_id, principal, revalidated_at, instruction_expires_at)`. Because the id is a digest of everything the instruction asserts, the evidence chain's hashed `reference` field commits to the content of what was authorised — not to a random nonce. The signature is deliberately excluded from the id digest: the id identifies the authorised content, while the artifact commitment below binds the complete signed instruction. These are distinct properties, and neither relies on signature uniqueness — deterministic signing describes how a conforming signer behaves, not what a verifier can establish about a presented signature |
| `mandate_id` | the mandate this instruction renews — message binding. Mandates are immutable artifacts, so the identifier pins the version: any change of terms is a reissuance under a new id, never an edit in place |
| `principal` | MUST equal `mandate.principal` |
| `revalidated_at` | the fresh principal-signal time, chosen at signing |
| `instruction_expires_at` | freshness window: the instruction is presentable only until this time |
| `signature` | Ed25519 over the canonical fields, verified against the principal's trusted key — the same pinning model as credentials |

`revalidate(mandate, instruction, expected_public_key)` MUST verify, in
this order:

1. **Mandate live.** Not revoked, not expired — revalidating a dead
   mandate is meaningless.
2. **Signature.** The instruction signature verifies against the
   verifier-pinned principal Ed25519 key. Keys are trust inputs from
   verifier configuration, never from the instruction itself.
3. **Binding.** `mandate_id` and `principal` match the mandate exactly, and
   the recomputed content-addressed `revalidation_id` equals the instruction's
   — an id lifted onto different content is rejected as `revalidation id does
   not match instruction content` before any state check runs.
4. **No post-dating.** `revalidated_at ≤ now` — a principal cannot zero
   out future decay by signing a signal dated ahead of time.
5. **Freshness.** `now ≤ instruction_expires_at` — the instruction is a
   short-lived delivery artifact, not a standing capability.
6. **Monotonicity.** `revalidated_at` strictly exceeds the mandate's
   current signal time — a genuinely signed but older instruction cannot
   rewind the decay clock once a newer signal has landed. The current
   signal is the later of the in-memory `revalidated_at` (or `issued_at`)
   and the newest signal the evidence chain carries for this mandate:
   the chain is durable across restarts while the flag is not, so the
   rewind protection MUST NOT depend on process memory.

**Authenticated recovery.** A chain-carried signal counts only after the
embedded instruction is authenticated: the artifact must parse, its
recomputed content id must match both the artifact and the record's
`reference`, the recomputed artifact digest must match the record's
`artifact_digest`, and the signature must verify against the verifier-
pinned principal key. The existence of a cryptographic commitment is not
the verification of it. A `REVALIDATED` record that fails authentication
MUST NOT influence any authority decision, and MUST NOT be silently
treated as absent — the operation fails closed, because silently dropping
unauthenticatable evidence would let store corruption weaken monotonicity
to exactly the rewind it exists to prevent. The same recovered signal
feeds every consumer of renewal state — enforcement staleness, confidence
decay and dispatch — so a mandate renewed before a restart keeps the
benefit of that renewal, while forged evidence cannot manufacture it.
Deployments that pin no principal key cannot apply signed revalidation at
all, so the absence of a key correctly means there is nothing to recover.
Key rotation interacts with this rule and is future work: artifacts
signed under a retired key will fail authentication until the rotation
profile defines how historical keys remain verifiable.

**Identity binding and principal isolation.** Authentication also binds
identity: the mandate named inside the signed instruction must equal the
mandate the evidence record claims, and the principal inside the
instruction must equal the mandate's own principal — a genuine renewal
for one mandate contributes nothing to another, however valid its
signature. Recovery is scoped to the authority chain under evaluation:
a shared evidence log holds many principals' records, and records for
mandates outside the chain are not this evaluation's to judge — scanning
them against this chain's pinned key would reject genuine evidence and
break the isolation between principals sharing infrastructure. (Within a
chain, the single pinned key authenticates every node, matching the
credential model's existing one-key-per-evaluation shape; cross-principal
delegation chains are beyond both models today.)
7. **Uniqueness.** `revalidation_id` appears in no prior `REVALIDATED`
   record for this mandate — the evidence chain is the replay registry.
   With content-addressed ids, exact re-application is already excluded by
   monotonicity and id-copying by the binding check, so in a conforming
   implementation this fires only on a digest collision or a non-conforming
   signer. It stays as the collision backstop.

**Atomicity.** The state-dependent checks — revocation, monotonicity,
uniqueness — MUST be evaluated atomically with the evidence append and the
state update. Read outside such a critical section, revocation could land
between check and update, and two different valid instructions could both
pass monotonicity against the same stale signal, the last writer winning
rather than the newer one. The linearisation point of a revalidation is
inside the critical section: a revocation observed there rejects; one
landing after applies to an already-renewed mandate, which is the correct
ordering. `revoke()` itself MUST be synchronised on the same lock, so
revocation and revalidation serialise in a total order rather than merely
racing an unsynchronised flag write; whichever enters its critical section
first linearises first. The evidence append MUST precede the state update, so a
persistence failure leaves nothing applied — the reverse order could renew
the mandate with no record of who authorised it, the exact gap this design
exists to close.

The `REVALIDATED` evidence record binds the authorisation verifiably, in
two parts. `reference` carries the content-addressed `revalidation_id`, and
the record's `artifact_digest` carries the full SHA-256 of the complete
canonical signed instruction — `lp_fields("MMF-REVALIDATION-1",
revalidation_id, mandate_id, principal, revalidated_at,
instruction_expires_at, signature)`. Both are hashed into the record, so the
chain commits byte-for-byte to the artifact as presented: replacing any bit
of it, content or signature, is detectable regardless of how the signature
was produced. The advisory `detail` carries the complete signed instruction
as canonical JSON (sorted keys, numbers in canonical form), so an assessor
needs nothing outside the chain: parse the artifact, recompute the id and
the artifact digest and compare both against the record, then verify the
signature over the canonical payload against the pinned principal key. The
chain then establishes *who authorised the renewal, at what
principal-signed time* — not merely that renewal occurred. The assessor
still needs the trusted principal key and an authenticated chain head from
independent sources; the evidence binds the artifact, it does not conjure
the trust anchors.

The same caller-anonymity argument applies to every principal-side act
in this draft — `confirm()` and `reject()` append evidence *naming* the
principal rather than proving them. The signed-instruction mechanism
generalises to those acts unchanged; revalidation is specified first
because decay makes it the one the constrained party profits from
forging. PQ signing of instructions follows the credential profile when
that profile is adopted.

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

### 2.6 Confidence decay (`decay_halflife_days: int | None = None`)

The operative principle: *the most useful thing an agent can know about
a preference is how old it is* — a well-behaved agent grows less
confident as its preference signals age, asking instead of assuming.
`revalidate_after_days` is a step function (valid → stale); decay is
the gradient underneath it.

Mechanism — decay reuses the CONFIRM machinery rather than adding a new
verdict: the leaf's `confirm_above` threshold **halves once per
halflife period** elapsed since the last principal signal
(`revalidated_at` or `issued_at`):

```
periods = age_days // decay_halflife_days
effective_confirm_above = confirm_above >> periods   # >>  = ÷2 per period
```

All integer arithmetic, deterministic across implementations. A fresh
mandate with `confirm_above = £400` confirms only big spend; after one
halflife it asks at £200, after two at £100 — and when the threshold
decays to zero every transaction parks for confirmation. Standing
authority thus *asks more as it ages* instead of silently authorizing
yesterday's preferences. `revalidate()` resets the decay clock along
with the staleness signal, so renewal restores full thresholds in one
signal. Requires `confirm_above` to be set; no-op otherwise.

### 2.7 Intent-context binding (`context_hash`)

Disputes need to "reconstruct how the purchase decision was reached"
without every participant seeing the consumer's full AI conversation.
The gate can carry the link: `enforce(..., context_hash=None)` lets the
caller commit a digest of the instruction context the agent acted on —
SHA-256 over the cart contents, the natural-language instruction, or
the agent's plan-state serialization, chosen by the integrating layer.

Semantics:

- Advisory, not evaluative: `context_hash` never changes the verdict —
  it rides the evidence record's existing `reference` field, so the
  canonical payload and hash-chain rules are untouched.
- Request equality is unchanged (mandate/payee/amount/currency); two
  requests differing only in context still replay idempotently.
- In a dispute the artifact behind the hash — the instruction, the cart —
  can be produced by whichever party holds it and verified against the
  chain: provable linkage between *what the agent was trying to do* and
  *what the gate authorized*, with no conversation content on-chain.

This answers the dispute-reconstruction problem — *which party holds
enough of the transaction detail to explain what actually happened* —
without moving any conversation content: the hash is the distributed
claim-check on context each participant can present.

### 2.8 AP2 adapter extension

Current `from_intent_mandate` drops AP2's intent semantics — it gates on
merchant+total only, which is exactly the Portland-Maine hole. Extend:

- `IntentMandate.natural_language_description` / `intent` ⇒ mapped to
  expected scope parameters the caller may encode as
  `merchant_categories`/`geo_scope`
- CartMandate merchant MCC + merchant country ⇒ passed as evaluation
  context to `enforce()`
- AP2's "human present vs absent" signal, where available, informs the
  integration's own confirmation policy; it cannot relax scope
  verification, which is mandatory whenever scope is declared

### 2.9 Operation-kind scope (`action_kinds`)

**Status: implemented in the Python reference (unreleased draft);
`pytest tests/test_action_kind_scope.py` exercises every rule.**

`Bounds.action_kinds: tuple[str, ...] = ()` — rail-native operation kind
labels ("transfer", "buy_airtime", "pay_bill", "purchase"). Non-empty ⇒
the request must carry a matching `action_kind` evaluation context.
Absent context fails closed (`SCOPE_UNVERIFIED`); a supplied kind
outside the declared set denies as
`ACTION_KIND`. Evaluation order: payee, then operation kind, then the
merchant envelope, then velocity and budget — operation kind is the
coarsest scope dimension, so its failure wins first. Chain evaluation is
per-node like the other scope fields: a child cannot escape the ancestor
envelope by declaring wider kinds (enforced at evaluation; delegation-time
validation of the draft scope fields is a separate hardening question,
tracked for the ratification pass).

**Motivating measurement** (`evaluation/intent_binding/`): in the replay
of Yola's intent-failure benchmark against the unchanged gate, wrong
airtime purchases proposed against transfer instructions satisfied every
dimension the gate could see; the only denials were payee-allowlist
accidents of namespace, at an 8.6% false-block cost on correct payments.

**Measured limits — read before relying on this field.** Operation-kind
scope is an envelope dimension, not intent verification. A flat
`action_kinds` set binds kinds to the mandate, not kinds to payees: in a
mandate permitting both "transfer" and "buy_airtime", an airtime
substitution against a transfer instruction still passes, because both
the kind and the payee are individually in scope. The dimension catches
out-of-scope-kind failures only when the delegation legitimately excludes
the kind (a transfer-only payments mandate) — a real and useful deployment
shape, but a conditional one. Binding a proposed operation against what
the customer actually instructed is the intent-verification layer
(GitHub issues #67-#72, IB-02/IB-04 of the 30 December review pack);
this field is the mandate-side surface that layer composes with, not a
substitute for it.

Request identity (section 2.10) covers `action_kind` from the first
implementation: an authorization recorded for one operation kind neither
replays for nor dispatches as another under the same tx_id, at the gate
and at claim, and the legacy migration fail-closed rule treats
action-kind declarations exactly like the merchant envelope.

### 2.10 Request identity includes evaluation context

**Status: implemented in the Python reference (unreleased draft);
`pytest tests/test_request_identity.py` exercises every rule.**

Idempotency identity (§5.3 of the base spec) covers `(mandate_id, payee,
amount, currency)`. Once scope context can influence a decision, that
tuple is no longer the whole request: a retry reusing a `tx_id` with the
same payee/amount/currency but altered or dropped `merchant_category` /
`merchant_geo` / `action_kind` context is a materially different
instruction and MUST
deny as `TX_CONFLICT` rather than replay the original decision. Identity
is strict in both directions and independent of whether the mandate
declares scope bounds: the context is part of the payment description a
decision is about, regardless of whether a particular mandate reads it.
Denied decisions are equally binding — altering context cannot launder a
denial into re-evaluation.

The same binding extends to dispatch: `claim()` verifies the instruction
against the stored scope context exactly as it does the payee tuple, so
an authorization recorded under one merchant context cannot be dispatched
under another. `context_hash` remains advisory evidence (§2.7) and is
deliberately outside request identity; whether instruction binding
belongs inside identity is a question for the intent-binding layer
(issues #69-#71), not this rule.

Backwards compatibility: requests that carry no scope context are
byte-identical in behaviour to v0.3.24 — replay and conflict semantics
are unchanged on the frozen surface.

**Migration of pre-identity stores.** Legacy rows carry NULL context,
which is ambiguous between "the request carried none" and "context
influenced the decision but was never recorded" — the draft scope
features shipped in the Python package before identity covered them, so
the second case can exist in principle in long-lived SQLite stores. Rows
therefore carry an `identity_version` (0 for migrated rows, 1 for
identity-aware writes). The policy is precise about where the ambiguity
is security-relevant: on chains declaring scope bounds, a version-0
authorization cannot be claimed — the caller re-presents the request
under a fresh tx_id for an identity-aware decision; on scope-free chains
legacy rows are unaffected, because context could not have influenced
their decisions either way. Replay semantics for legacy rows are
unchanged (a context-free retry replays; a context-carrying retry
conflicts), with the enforcement point deliberately at claim: replay can
reveal nothing new, but dispatch is where substitution would become a
payment. In-flight authorizations are typically minutes old, so the
expected blast radius of the re-authorization requirement is empty in
practice; it exists for correctness of the worst case, not the expected
one.
### 2.11 Confirmation security invariants (normative for any CONFIRM mechanism)

**Status: requirements, established before the implementation they
constrain. Every confirmation mechanism in this draft family — the
current soft-threshold CONFIRM, and any future transaction-specific or
intent-bound confirmation — MUST satisfy all four. A mechanism that
cannot violates the invariant, not the other way round.**

1. **No self-approval.** The proposing agent cannot approve its own
   interpretation. Confirmation authority originates outside the agent:
   the principal, or a verifier the principal's deployment anchors.
   Evidence of confirmation MUST identify the confirming party, and the
   gate MUST treat agent-originated confirmation as absent. A compromised
   or merely overconfident agent is the threat model's center; a control
   it can satisfy by assertion is not a control.

2. **Whole-instruction binding.** Confirmation binds to the complete
   transaction instruction, not to a subset of it. What the principal
   approves and what the gate enforces MUST be the same object: payee,
   amount, currency, and every evaluation-context dimension the decision
   depends on, with the substitution resistance of section 2.10 applying
   through authorisation, replay, claim and dispatch. Approval of
   "something like this" is approval of nothing.

3. **No authority amplification.** Confirmation answers "is this the
   payment the principal meant"; it never answers "may the agent spend
   more". A confirmed transaction is still evaluated against every hard
   bound, expiry, revocation, velocity and budget, at confirmation time
   and again at claim. Confirmation MUST NOT lift a cap, widen a scope,
   revive an expired or revoked mandate, or convert a denial into an
   authorization. Where confirmation and denial both apply, denial wins.

4. **Invalidation on change.** Any material change to a confirmed
   instruction — amount, payee, currency, scope context, or the
   instruction revision it was read back from — invalidates the
   confirmation. The changed instruction is a new instruction requiring
   its own. Confirmation artifacts MUST NOT be replayable across
   transactions, sessions or revisions, and staleness MUST fail closed.

These invariants are the contract the conformance suite measures: each
carries negative vectors (self-signed approval, partial-instruction
approval, confirmation overriding cap or revocation, edited-after-approval
execution, cross-transaction replay), and a release that cannot produce
them green does not ship. They are stated before the intent-binding
design (issues #69-#71, IB-02/IB-04 of the review correspondence) so
that the design is constrained by them rather than retrofitted to them.

### 2.12 Destination-account binding (`allowed_destinations`)

**Status: implemented in the Python reference (unreleased draft);
`pytest tests/test_destination_binding.py` exercises every rule.
TypeScript port pending ratification; no cross-implementation
conformance is claimed until shared vectors exist.**

`Bounds.allowed_destinations: tuple[tuple[str, str, str], ...] = ()` —
structured triples `(payee, namespace, account)`, empty meaning
unrestricted. The triple structure is deliberate and security-relevant:
no concatenated canonical string exists anywhere in the mechanism, so
there is no delimiter for payee, namespace or account text to collide
with. The three concepts the field distinguishes:

- **payee** — the mandate-namespace payee identity, the same string
  `allowed_payees` constrains;
- **namespace** — an opaque rail-defined string uniquely qualifying the
  account space. Account numbers are not unique across banks, networks
  or jurisdictions, so the network/institution qualification is part of
  the identity itself, not a hint. Rails define their own namespace
  values (a network identifier, a network-plus-institution code); the
  gate compares them as opaque strings and never parses them;
- **account** — the stable account identifier within the namespace,
  never a display alias. Aliases resolve to stable identifiers in the
  rail integration, upstream of the gate.

Non-empty ⇒ the request must carry `destination_namespace` and
`destination_account` evaluation context resolving the actual payment
endpoint. Incomplete context fails closed (`SCOPE_UNVERIFIED`)
unconditionally — destination is a hard authority boundary and
confirmation must not substitute for establishing that the requested
endpoint is permitted. A supplied triple outside the declared set
denies as `DESTINATION`. The binding is payee-aware by construction: an
entry authorizing account A for payee X authorizes nothing for payee Y,
and a different account belonging to the same payee is a substitution
denied identically — the failure family of ACC-E17 in the Yola
benchmark, where the payee was legitimate and the account was not.

**Endpoint authenticity is an integration requirement, and it is not
established by the gate.** The context supplied to `enforce()` MUST be
the rail-resolved endpoint identity, not an agent-supplied label: an
enforcement decision over a label the agent chose freely is a decision
over nothing. `claim()` binds the destination pair exactly like the
payee tuple, so the instruction submitted to the rail must be the
request that was authorized — a mismatch at claim means money would
leave for the wrong account, and that is precisely where the binding is
strongest. But claim-time binding proves only consistency: that the
destination at dispatch equals the destination at authorization. It
does not independently prove that the destination identifier
corresponds to the actual account receiving the money. That final
guarantee is the rail integration's responsibility: the integration
must resolve endpoint identity faithfully at evaluation time and
execute against exactly that endpoint at settlement. Where the rail
itself resolves an alias at execution time, the resolution must happen
before evaluation, not after. Request identity covers both fields:
adding, dropping or changing a destination under the same tx_id
conflicts as TX_CONFLICT, at the gate and across restarts, and legacy
rows fail closed on destination-declaring chains exactly as for the
other scope dimensions.

**Lifecycle validation.** Request identity generations are
dimension-aware: records written before destination identity was
captured (identity versions 0 and 1) fail closed at claim on
destination-declaring chains, exactly as version-0 records already did
for the earlier scope dimensions. Independently of generation, `claim()`
revalidates completeness at the dispatch boundary: a record missing
context the chain requires cannot dispatch, however it arose, because
the restriction was never established for it. `confirm()` applies the
same validation before granting dispatch authority — confirmation of an
unproven record is refused, and the resolution in every such case is a
fresh evaluation carrying complete context, never approval of the
incomplete one.

**Evidence commitment.** Decision and claim records carry a keyed
commitment to the canonical destination identity in a dedicated
canonical field (`destination_commitment`), computed by the gate — the
trusted boundary — as HMAC-SHA256 over the domain-separated,
length-prefixed form of the mandate identity, transaction identity and
destination triple. Three properties are load-bearing. First, the field
is covered by the record hash: the advisory detail string is deliberately
outside the chain's canonical form, so anything carrying a security
commitment must live in canonical fields — removal or substitution of
the commitment invalidates the record hash exactly like any other
canonical field tampering. Second, the mandate and transaction identity
are inside the HMAC: a commitment valid for one transaction verifies
against no other, so commitments cannot be transplanted between records,
and the commitment itself does not correlate repeated payments to the
same account — parties without the key cannot use it to link transactions
by endpoint. (The precision matters: transaction records remain linkable
through everything else they contain; the commitment merely adds no
account-correlation channel of its own.) The same transaction's decision
and claim records carry the identical value — the consistency property
audit verifies. Third, the key exists because account numbers are
low-entropy: an unkeyed hash would be enumerable by anyone holding
exported evidence. Verification is independent but authorized — the
principal or gate operator discloses the commitment key to auditors
through the same channel that authorizes audit access.

Serialization compatibility must be stated precisely. Both digests are
conditionally appended with explicit domain tags, so a record carrying
NEITHER digest serializes byte-identically to its pre-commitment form:
every conformance vector and every production chain, none of which carry
either digest, is unaffected and remains verifiable. The boundary is
exactly that and no wider: a record carrying an artifact digest produced
before the digests were domain-tagged would re-hash differently under
the tagged form. That break is acceptable because signed revalidation is
unreleased draft surface that has never shipped in any versioned
artifact, but it is a real break in form and must not be misrepresented
as compatibility. The same discipline applies to any future canonical
field: conditional serialization preserves history only for records that
do not carry the new field.

Two trust properties must be stated rather than assumed. An HMAC is
symmetric: any party holding the commitment key can produce any
commitment, so the commitment provides no non-repudiation against key
holders — the evidence's independence derives from the gate signature
and external anchoring trust model, not from the HMAC. And the key is
deployment configuration with no rotation support in this draft: a
changed key makes prior commitments unverifiable and produces visibly
discontinuous evidence rather than silently matching evidence, which is
the correct failure shape but an operational dead end for in-flight
audit. Key versioning, rotation, scoped auditor access and continuity
enforcement are #71/#83 follow-up design work. Keys must be generated
with os.urandom(32) or stronger and protected like the gate signing key;
the implementation rejects shorter keys because a weak key is the same
exposure as unkeyed hashing with extra steps.

**Audit limitation, stated explicitly.** A log without a configured key
writes no commitment, and there is no fallback to unkeyed hashing. The
absence of a commitment MUST NOT be interpreted as independently
verified destination evidence: it means the deployment cannot demonstrate
destination binding through the evidence chain at all. Deployments
treating destination evidence as load-bearing must configure the key
and protect it like the gate signing key. The complete evidence
mechanism (including how commitments compose with whole-instruction
binding) remains #71/#83 design work; this draft-stage commitment is
the audit floor, not the ceiling.

**Measured limits — read before relying on this field.** Destination
binding establishes whether an account is permitted, never whether it
was the account the customer intended for this payment. When two
accounts are both legitimately authorized — a customer's own savings
and current accounts, both of a landlord's accounts — the gate cannot
choose between them, because authorization is not intent. That remains
the intent-verification layer's problem (#81-#83, #88), and evaluation
of this mechanism must not claim otherwise.

## 3. Conformance vector plan

- Geo/category allow/mismatch/absent-context (V-GEO/CAT/SCOPE set)
- CONFIRM trigger by each rule; confirm→authorized→claim happy path;
  reject consumes tx_id; TTL auto-void; PENDING not claimable
- `confirm_above` attenuation on delegation (tighten-only)
- Decay: effective confirm threshold at 0/1/2 halflife periods;
  threshold-decayed-to-zero parks every transaction; `revalidate()`
  restores the original threshold
- `context_hash` recorded on DECISION/REPLAY evidence; identical
  requests with different contexts still replay; context absent ⇒
  `reference` stays empty (v0.3.24-identical record)
- REFUND requires SETTLED; partial sums ≤ settled; DISPUTE open/close
  ordering; evidence hash continuity across post-settlement records
- `revalidate_after` boundary (equal vs past), REVALIDATED evidence
- Negative vectors: re-claim after confirm-TTL expiry; dispute on
  AUTHORIZED; refund exceeding settled amount
- Operation-kind allow/mismatch/absent-context fail-closed;
  ancestor-envelope narrowing; first-failure ordering against the
  merchant envelope (V-ACTION set, when vectors are cut)
- Confirmation invariant vectors (V-CONFIRM-SEC set): self-originated
  approval rejected; partial-instruction binding rejected; confirmation
  cannot override cap, expiry or revocation; edited-after-confirmation
  execution denied; cross-transaction confirmation replay denied

## 4. Backwards compatibility

All new bounds default off/empty ⇒ existing mandates and all 92/115
vectors unchanged. CONFIRM is opt-in per-mandate (no `confirm_*` bound
set ⇒ verdict space stays binary). Post-settlement records extend the
chain without changing prior-record hashes (append-only, same canonical
rules).

## 5. Resolved design decisions

- **`geo_scope` semantics — resolved: transaction location.** The check
  evaluates the merchant's transacting location as the rail reports it
  (terminal country / cart `merchant_country`), not the entity's
  jurisdiction of incorporation. Rationale: intent scope exists to catch
  *where the purchase physically happens* — the Portland case is a
  location error, not an incorporation error. Rails that only expose
  jurisdiction should map it to the same field; the field's name
  (`merchant_geo`) is deliberately semantics-agnostic.
- **CONFIRM TTL — resolved: absolute seconds** from `decided_at`
  (`confirm_ttl_seconds`, default 86400), consistent with `issued_at`
  arithmetic used by expiry and revalidation.
- **Receipt format — resolved: single canonical text.** Receipts are
  comparable across deployments only if the format is fixed; caller
  templating would fragment the trust artifact it exists to provide.
- **Real-time balance signals — deferred.** An `INSUFFICIENT_FUNDS`
  check would duplicate `total_budget` unless the rail supplies live
  balance, and balance truth belongs to the account layer, not the
  mandate layer. Revisit if AP2/x402 expose a signed balance attestation.
- **`context_hash` provenance — resolved: presence, not recipe.** The
  spec mandates that the digest, when supplied, is carried verbatim in
  evidence `reference`; what it covers (cart, instruction, plan state)
  is deployment-specific. Interop matters for the hash's *existence*,
  not its pre-image — two verifiers never need the same artifact to
  confirm a decision was bound to *some* declared context.
