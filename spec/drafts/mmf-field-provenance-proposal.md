# Proposal: field provenance for transaction parameters

**Status:** draft for discussion, not normative. Nothing herein is implemented. This document is the design surface for issue #69; implementation waits for the design to settle, and the confirmation security invariants of the intent-confirm draft section 2.11 constrain every mechanism proposed here. Revision 3 resolves the second design review: required-mode parking is split into two pending states with mandatory distinct resolution semantics, independence is specified over authenticated identities rather than declared strings, principal-default establishment is distinguished from permission, the provenance policy enters the signed canonical representation, pending-state resource bounds are specified, and the security constraints of the deferred open questions are pinned.
**Motivation:** Yola (2026), *Valid but Not Intended* (doi:10.5281/zenodo.25795714). The paper's most important single sentence: once the agent has settled on a payee, an amount and a kind of payment, **a detail that it supplied looks exactly like a detail that the customer stated.** Ambiguity is visible in the message and invisible in the transaction. 14 of 16 wrong payments in the benchmark came from scenarios where the correct action was to ask first. That finding motivates this research; it is not evidence of this mechanism's effectiveness, and no evaluation of the mechanism may present it as such. Effectiveness claims wait for the independent measurement programme in section 13.

**Governing principle.** Provenance may constrain execution authority, verification may establish evidence about an interpretation, and confirmation may authorise within established policy. None may substitute for the security obligations of the others. Every mechanism below is checked against this sentence.

## 1. The gap, stated precisely

The enforcement surface treats every transaction parameter as equally authoritative. `enforce()` receives payee, amount, currency, action kind and destination as bare values. Nothing in the request, the decision or the evidence chain can represent the difference between a value the customer explicitly stated and a value the agent inferred, guessed or defaulted, and nothing distinguishes a claim about that difference from independently established evidence of it. Three consequences follow:

1. **No trigger surface.** The existing confirmation triggers fire on amount size and payee novelty. Both are blind to the substitution family the benchmark measures: a NGN 5 transfer to a payee the customer settles every month triggers neither, however uncertain the amount was. The property that should provoke the question is not the value of the parameter but where the parameter came from and what evidence supports that account.
2. **No audit distinction.** After a wrong payment, the evidence chain cannot distinguish an agent that flagged its uncertainty upstream from an agent that never does. The two failure shapes are behaviorally different agents and forensically identical transactions.
3. **No substrate for the clarification layer.** Issues #81 (when must execution halt and ask) and #89 (the clarification lifecycle state machine) both presuppose a representation of which parameters are in doubt. That representation does not exist. This document designs it; the decision logic that consumes it is deliberately out of scope here.

**Terminology.** The word "provenance" already carries a distinct meaning in this codebase: the credential provenance of an authorization record (MMF v0.6) is the canonical format the decision was verified under, a security property of the gate's own records. This proposal concerns the origin of transaction parameters as declared by the integrating layer. To keep the two apart unambiguously, this document uses **field provenance** throughout, and any implementation must do the same. The two never interact: one describes how authority was verified, the other describes how a parameter value was chosen.

## 2. Threat model and trust architecture, before any mechanism

The house discipline of the intent-confirm draft applies: the threat model comes first, and no mechanism below may violate the confirmation invariants of section 2.11.

**Provenance claims are self-reported and the gate cannot verify them.** The gate sees values, not the conversation that produced them. A confidently wrong agent, the threat model's center, can mislabel inference as statement, and nothing the gate computes can catch it doing so. This is not a limitation to be engineered around; it is the boundary of what a deterministic gate can mean.

**The orthogonality principle.** Because of that boundary, this design treats the origin of a value and the verification of that origin as separate, independent dimensions, always. A declaration of origin is a claim by whichever party made it. Verification is evidence produced by a different party. The central rule: **no party can verify its own declaration, and an agent cannot elevate its own interpretation to independently verified status through self-attestation.** Verification status begins at unverified for every field of every request and changes only through evidence this design specifies. Origin claims are never rewritten by verification; the original declaration stands in the record exactly as made, and verification accretes beside it. The audit questions "what was claimed, by whom" and "what was independently established, by whom" have separate answers, and collapsing them is the failure shape this architecture exists to prevent.

**Independence is a property of authenticated identities, not declared strings.** The self-attestation prohibition is meaningless if enforced by comparing a self-asserted declaring-party label against an authenticated verifier key: the declaring party can misrepresent its identity, and the comparison passes trivially. This design therefore distinguishes three identity tiers:

| Identity | Trust basis |
|---|---|
| declared provenance attribution | self-reported metadata, recorded for forensic value, never load-bearing for independence |
| authenticated submitting party | the identity of the component that submitted the request, established by the trusted integration or authenticated execution context |
| verifying party | cryptographically authenticated through pinned keys |

Independence between proposer and verifier MUST be assessed over the second and third tiers, never the first. This does not make Mandata an identity provider. It makes Mandata specify what the integration must establish: deployments claiming the verification tier's assurance MUST operate an authenticated submission path (the harness knows which component submitted each request, whether by channel separation, authenticated transport or execution-context attestation), and MUST pin verifier keys under explicit configuration recording which identities are independent of which. Where the submission path is unauthenticated, independence cannot be established, and evidence MUST record that fact rather than imply otherwise: a verification artifact consumed under unauthenticated submission is evidence of what a pinned key signed, not evidence of independence from the actual proposer. The degradation is honest, visible and auditable; the alternative is a security property that exists only in documentation.

**What survives the self-report assumption:**

1. **Structural legibility.** The control plane gains a faithful representation of what was declared, by whom, and what was independently verified.
2. **A trigger surface for honest integrations.** An integrating layer that labels provenance faithfully obtains enforcement consequences for exactly the benchmark's failure family.
3. **Post-hoc distinction.** Because declarations are bound into the evidence chain, an agent that habitually marks inference as inference is forensically distinguishable from one that never does. Provenance does not make the wrong agent honest; it makes the honest agent's honesty provable and the wrong agent's silence measurable.
4. **A verification tier that is not self-reported.** Where independent verification exists under an authenticated submission path, its evidence is cryptographic rather than asserted. This is the only tier of this design that does not rest on the declarer's honesty, and it is only as strong as the verifier and the independence of the submission path.

**What does not survive, stated plainly:** any deployment in which the agent and its integration are adversarial rather than merely wrong, and no independent verifier is configured, gains nothing at decision time. This mechanism must not be described, in evaluation or in documentation, as verifying that the customer stated anything. It records what was declared and by whom, binds verification that genuinely independent parties produce, and makes both immutable.

## 3. The provenance record

Each material field carries a record with six dimensions:

| Dimension | Content | Trust |
|---|---|---|
| value | the parameter value itself (₦5,000) | enforcement input, as today |
| declared origin | one of the origin values below | claim, self-reported |
| declaring party | the component or party making the claim | self-asserted metadata, per section 2 |
| verification status | unverified or verified | never settable by declaration |
| evidence reference | commitment to the verification artifact, when verified | cryptographically bound |
| verifying party | the independent verifier or principal-keyed instruction, when verified | cryptographically authenticated |

### 3.1 Origin values

| Value | Meaning |
|---|---|
| `customer_stated` | the value appeared in the customer's own instruction, or was confirmed by the customer in clarification, as declared by the declaring party |
| `agent_inferred` | the value was produced by the agent's interpretation: inferred, guessed, extracted from ambiguous text, or chosen among alternatives the customer did not disambiguate |
| `integration_default` | the value was filled in by the integrating layer or the platform, neither stated by the customer nor established by authenticated principal policy |
| `principal_default` | the value is established, not merely permitted, by authenticated principal policy (section 5) |

### 3.2 The field set

Provenance attaches to the parameters a customer speaks about: payee, amount, currency, action kind, and the destination account with its namespace as one unit. Merchant category and merchant geo are excluded: they are rail-reported facts about the merchant, not customer-spoken parameters, and their truth is the rail integration's responsibility. The field set is closed rather than open, because an extensible-by-default set invites declarations over parameters the policy logic does not understand, producing decoration rather than signal.

### 3.3 API representation

`enforce()` gains one optional structured argument, `field_provenance`, a mapping from field name to a declaration structure carrying origin and declaring party, restricted to the closed field set. Unknown keys, unknown values, or provenance attached to a parameter absent from the request are malformed input, rejected before evaluation. Verification status is never part of this argument: it is not declarable, full stop. Verification enters only through the channels of section 7. The TypeScript port and shared vectors follow ratification, per house discipline; no cross-implementation conformance is claimed before shared vectors exist.

## 4. The provenance policy: signed, monotone, precisely leveled

### 4.1 Three modes

| Mode | Behaviour |
|---|---|
| `disabled` (default) | provenance is not consumed at all. Existing enforcement behaviour is preserved exactly |
| `advisory` | declarations and their absence are recorded in evidence, without enforcement consequence |
| `required` | per-field requirement levels are enforced; unmet requirements produce provenance-pending outcomes per section 6 |

### 4.2 Requirement levels and their exact assurance properties

Within the policy, each field of the closed set carries one of the following levels. The assurance column is normative: it states what satisfaction of the level does and does not establish, and no deployment, document or interface may represent a level as stronger than its row.

| Level | Satisfied by | Assurance |
|---|---|---|
| `none` (default) | anything | no requirement |
| `declared` | any declaration present for the field | labeling discipline only; establishes nothing about truth |
| `stated` | declared origin `customer_stated` or `principal_default` | a self-reported claim exists; explicitly NOT authenticated evidence of any customer statement |
| `verified` | verification evidence per section 7 | independent authenticated evidence exists, bound to the exact value and instruction |

The precision matters most at the boundary between `stated` and `verified`: a self-reported `customer_stated` label satisfies `stated` and nothing stronger. A deployment that requires authenticated evidence of a customer statement MUST configure `verified`; representing `stated` as sufficient for that purpose is a category error this specification prohibits, because the label is exactly what a mislabeling agent controls.

### 4.3 The policy is authority-bearing and signed

Everything in the provenance policy that affects authorization is authority-bearing in the sense of the v0.6 field-classification registry, and MUST be incorporated into the signed canonical representation of the mandate: the policy mode, the per-field requirement levels, the trusted verifier restrictions (which pinned verifier identities may satisfy `verified`, per field or per policy), and the resolution rules of this document insofar as they are configurable. This requirement is stated now, before implementation, because the remediation of issue #106 established what happens when enforcement-relevant configuration lives outside the signed surface: a credential can remain valid over authority materially different from what the principal signed. The provenance policy is authority; it is signed as authority. Attenuation is monotone: a child mandate may strengthen the mode (disabled to advisory to required, in that order only), raise a field's requirement level, narrow the verifier set, or add requirements the parent lacks, and may never weaken any of them.

**No runtime override exists.** There is no mechanism by which a transaction, a confirmation, a verifier or an agent can set aside the policy for one payment. The principal who owns the policy changes it the way all authority changes here: by reissuing the mandate, an immutable-artifact act that leaves the prior policy and its evidence intact. Permitted resolution rules, where configurable, are themselves part of the signed policy, so an override-shaped configuration is at least the principal's signed choice rather than a runtime improvisation.

## 5. Principal defaults: establishment, not permission

A value matching a signed mandate proves consistency with the principal's authorised configuration. It does not prove how the agent derived the value, and it does not prove the customer intended that value in this transaction. `principal_default` is therefore recognised only where authenticated policy actually establishes the applicable default, and the establishment test is strict: **the policy must fix the value, not merely permit it.**

- A mandate denominated in a single currency establishes that currency for every transaction under it, because no other value is possible within the authority. Currency is the canonical established default in the current model.
- A permission set never establishes a default. A mandate (current or future) permitting several currencies establishes nothing about which one applies to a given payment; permission is not establishment, and a `principal_default` declaration over a merely-permitted value is malformed input, rejected.
- Where the mandate constrains nothing about a field, `principal_default` is never valid for it.

Three questions this design keeps strictly separate, because collapsing them is the confusion the reviewer identified:

| Question | Answered by |
|---|---|
| is the value permitted? | the mandate envelope, as today |
| is its source established? | provenance origin, with `principal_default` the sole gate-checkable value |
| is it the value the customer intended? | nothing in the deterministic gate; intent verification is the research layer above this one |

`integration_default`, by contrast, satisfies the `declared` level only. A value the platform filled in is evidence of nothing but platform behavior, and treating it as equivalent to a principal's signed choice would re-open the substitution channel for exactly the parameters the customer least often states. No blanket currency exemption exists anywhere in this design: currency is a field like any other, protected precisely to the extent its origin is established.

## 6. Two pending states: confirmation cannot substitute for evidence

This section resolves the merge-blocking finding of the second review. The contradiction in revision 2 ran: missing required provenance parks the transaction; verification evidence cannot un-park it; only `confirm()` and `reject()` transition parked transactions; therefore confirmation can authorize a transaction whose required provenance was never established, and the provenance policy collapses into "the principal can be asked". That is the `confirm_unscoped` shape one level up: confirmation substituting for an obligation the policy imposed. The resolution is a mandatory distinction between two pending states. The state names are illustrative; the security distinction is not.

| State | Meaning | Ordinary confirmation can authorize? |
|---|---|---|
| PENDING_CONFIRM | all policy requirements satisfied; principal approval outstanding (amount-threshold, new-payee triggers) | yes |
| PENDING_PROVENANCE | required provenance missing or insufficient | no |
| PENDING_CLARIFICATION | the instruction itself requires clarification (#81/#89 surface) | no |
| AUTHORIZED | applicable requirements satisfied | already authorized |

**PENDING_PROVENANCE resolution.** A transaction in provenance-pending state cannot become authorized through `confirm()`, full stop. The resolution is always: satisfy the provenance policy and perform a properly bound re-evaluation. Concretely, the integration or clarification flow produces the missing evidence (faithful declarations where `stated` suffices, verification artifacts where `verified` is required, principal-keyed instructions where the principal acts), and the request is evaluated fresh under a fresh transaction identity, because provenance is inside request identity and the material content of the request has changed. The original provenance-pending record never executes. It ages to expiry under its TTL or is cancelled, and in either case the evidence chain retains it exactly as recorded.

**Why PENDING_PROVENANCE holds no reservation.** Approval-pending decisions hold their reservation against every chain member, and must, because they plausibly become authorized and parallel parking would otherwise defeat the budget. Provenance-pending decisions can never become authorized at all: their resolution is a fresh evaluation, which reserves atomically at that time. A reservation held by a record that cannot execute is pure cost with no protective function, so this design does not hold one. The decision removes most of the denial-of-service surface examined in section 10 by construction rather than by mitigation, and the invariant is worth stating: reservations exist only against decisions that can themselves dispatch.

**Coordination, not a new lifecycle.** These states are specified as security semantics only. Their integration into a coherent lifecycle state machine, including PENDING_CLARIFICATION and the transitions between halted, clarified, corrected, cancelled and confirmed instructions, is #89's design surface, and the trigger logic that decides when inference requires halting is #81's. This document deliberately does not introduce an independent lifecycle; it constrains the one those issues produce. An implementation of this layer before #89 MUST implement the two-state distinction and the no-confirmation-substitution rule even if the richer states do not yet exist, because the distinction is a security property, not a refinement.

**Confirmation remains coherent for what it is.** PENDING_CONFIRM is untouched: the envelope was proven, the transaction is fully determined and policy-satisfied, and the principal's act is approval of a complete object. The four invariants of section 2.11 bind both states, and the whole-instruction requirement now extends to the disclosure rules of section 11.

## 7. Verification evidence: binding, independence, no execution entitlement

Verification moves a field's verification status from unverified to verified through two channels, and only two:

1. **Independent verification artifacts.** A verifier distinct from the proposer produces a signed artifact. Its cryptographic binding is pinned here even though its exact format is deferred: the canonical form is a versioned, length-prefixed, content-addressed structure in the signed-instruction family, binding at minimum the mandate identity, the instruction or transaction identity, the field name, the exact value verified, the declared origin being assessed, the verification outcome, the verifier's identity, a freshness window, and the proposer identity as established through the verifier's authenticated channel. The signature verifies against keys pinned in verifier configuration, never keys carried by the artifact. What the verifier attests is its own evidence gathering, outside this layer: comparing the value against the customer's literal message tokens in a channel it controls, checking a payee against payment history, or applying the comprehension-verification comparison the paper proposes. Composition with external confirmation authority is #82's design surface; this document specifies the artifact's binding and consumption, and the binding requirements above are not deferrable.
2. **Principal-keyed instructions.** A signed instruction from the principal, in the revalidation-artifact family, establishing what the customer stated. The principal is not the proposer, so independence holds structurally, and no stronger evidence exists than the customer's own authenticated statement.

**Rules binding both channels:**

- **Verification never rewrites origin.** The declaration stands exactly as first made. Verification accretes as separate evidence records referencing the instruction; disagreement between claim and evidence is itself the auditable signal.
- **Verification creates no execution entitlement.** A verification artifact arriving after a decision does not alter it, un-park it, or create a new execution opportunity. Verification influences decisions only when presented at evaluation time as part of the request; presented later, it is evidence for audit and for re-presentation. The only acts that transition an approval-pending decision remain `confirm()` and `reject()`, and nothing transitions a provenance-pending decision to authorized at all.
- **Independence is assessed over authenticated identities.** The verifier MUST be distinct from the proposer as established per section 2, not merely distinctly named. Artifacts signed under a key pinned for the proposer's own authenticated identity are rejected; where the submission path is unauthenticated, the artifact's consumption is recorded with independence unestablished.
- **Artifacts bind the exact value.** Verification of "the amount" is verification of ₦5,000, not of amounts in general. A verified field whose value later differs is unverified, which falls out of the binding rather than requiring a rule.
- **Artifacts are part of request identity.** A decision made on the basis of verification evidence must not replay for a request lacking it, nor the reverse, because the evidence is part of what the decision was about.

## 8. Provenance inside request identity, and the supersession guarantee

Provenance declarations are part of request identity: a retry under the same transaction identity carrying different provenance for any field, including adding or dropping a declaration, denies as `TX_CONFLICT` rather than replaying. The argument, established in the first review round: outside identity, the trigger's effect depends on first-presentation labeling, which the agent controls, and the mechanism is decorative. Identity is strict in both directions and independent of whether the mandate configures a provenance policy. Identity versioning extends to version 3 with the established migration discipline: rows written before identity covered provenance are ambiguous, so on policy-configured chains they cannot dispatch and the resolution is re-presentation under a fresh transaction identity.

**The supersession guarantee, stated as a requirement on #89.** A material clarification produces a fresh transaction identity and fresh evaluation, and the superseded instruction must not remain independently executable. When a correction is recorded referencing a prior instruction, the prior instruction's authorization, if any exists, must be voided or consumed atomically with the correction's recording, so there is never a moment when both the superseded and the corrected instruction can execute. The customer correcting an amount must be shown what they are correcting from and to, or the misreading family survives inside the clarification machinery itself. This requirement is carried explicitly into #89.

## 9. Evidence: declarations and verification are bound, not annotated

Provenance declarations and verification references enter canonical, hashed record fields rather than advisory detail text. The properties being purchased are non-repudiation of the declaration and integrity of the verification association. Encoding constraints, following the established discipline:

- **Conditional serialization.** Records carrying no provenance serialize byte-identically to their pre-draft form. The boundary is exactly that and no wider.
- **Length-prefixed, closed enumerations.** The encoding is a canonical list of per-field structures in fixed field order, with origin, verification status, declaring party and verifying party as tagged values. No free text enters the canonical form.
- **No keying of declarations.** Provenance values are enumerations with no secrecy concern. Verification references are content-addressed digests of the artifacts, committing byte-for-byte as with revalidation artifacts.
- **Combination invariants.** Provenance appears only on DECISION, REPLAY and CLAIM records. Post-decision verification registrations are their own event type referencing the transaction, so the chain preserves the order of claim and evidence rather than rewriting either. The exact record shape is deferred, but its security constraints are not: the record must bind the artifact digest, the transaction identity, the field, the outcome and the verifier identity, and it must be append-only.

## 10. Pending-state resource constraints

A compromised or merely broken agent could repeatedly produce transactions with insufficient provenance, and without explicit constraints the parking mechanism becomes a denial-of-service instrument against the principal's own spending authority. The constraints, coordinated with #89 and specified as requirements here:

1. **Bounded pending duration.** Every pending record carries a TTL (the existing `confirm_ttl_seconds` discipline); expiry is automatic, terminal for the record, and evidenced.
2. **Reservation treatment.** Provenance-pending records hold no reservation, per section 6. Approval-pending records hold reservations exactly as today, bounded by the budget they reserve against: the reservation-exhaustion surface of approval-pending is therefore exactly the budget itself, no worse.
3. **Duplicate pending suppression.** Re-presenting materially identical insufficient requests under fresh transaction identities MUST NOT accumulate unbounded pending state. The exact mechanism (per-chain concurrent-pending caps, identity-of-insufficiency deduplication) is #89's to design; the requirement is stated here: pending state per chain is bounded, the bound is part of the signed policy or gate configuration, and reaching it fails closed for new parks while never affecting hard authorization paths.
4. **Safe cancellation and supersession.** `reject()` releases and consumes; supersession voids atomically per section 8. Cancellation of a pending record invalidates that record's identity only, never the underlying payment possibility: the principal may always issue a genuinely new instruction.
5. **Evidence retention.** Expiry, rejection and cancellation never remove or alter records. The append-only chain retains every pending decision and its resolution, because the pattern of parking is itself the audit signal: an agent that parks constantly is exactly the agent the evidence exists to expose.

## 11. The readback distinguishes claims from verified facts

Provenance disclosures must not present agent-declared provenance as independently established provenance. The normative requirements for any confirmation or disclosure surface:

```
Illustrative payment confirmation          ₦5,000

Recipient                Ibrahim Isa       (independently verified)
Amount                   ₦5,000            (agent inferred, unverified)
Currency                 NGN               (mandate default)

The amount was inferred by the agent rather than explicitly stated
in your instruction. Please verify it before authorising.
```

First, every provenance label carries its epistemic status inline: claims appear as claims, named with their declaring party or its category; "independently verified" appears only where verification evidence exists. Second, unverified outcome-affecting inference produces a plain-language caution. Third, where a transaction is provenance-pending, the disclosure MUST NOT frame the decision as a routine approval: the principal is being asked to participate in evidence production (clarification), and presenting it as a simple yes-or-no confirmation recreates the rubber-stamp channel inside the human. This disclosure discipline is the interface between this design and the AgentHCE research programme on authority disclosure, comprehension and appropriate reliance; whether people understand these disclosures is measurement dimension 5 of section 13, not an assumption.

## 12. Measured limits: read before relying on this mechanism

1. **Declared provenance verifies nothing.** It records claims. An adversarial or confidently wrong integration can label every inference as customer-stated, and absent a configured `verified` requirement no decision will ever differ.
2. **The verified tier is only as strong as the verifier and the submission path.** Independent verification moves trust, it does not create it. A verifier that rubber-stamps everything is detectable in aggregate evidence but not preventable at decision time, and where the submission path is unauthenticated, independence itself is unestablished.
3. **Protection is opt-in twice.** The mandate must configure the policy and the integration must declare provenance, or nothing changes.
4. **Honest labeling is genuinely hard.** Inconsistent labeling degrades the aggregate signal without any visible failure. Measurement dimensions 3 and 4 exist for exactly this.
5. **Provenance is not the comprehension-verification component.** The paper's proposed comparison of the transaction proposal against the customer's own words is outside the deterministic gate by design. The verification artifact is exactly its output shape.
6. **Aggregate signal requires volume.** A single transaction's labels prove only what was declared, never what was true.
7. **Confirmation friction is a cost, not a detail.** A policy configured more strictly than the deployment's risk justifies trains principals to rubber-stamp, recreating the mislabeling failure inside the human. Note the interaction this design deliberately avoids: because provenance-pending cannot resolve through confirmation, rubber-stamping approvals cannot bypass it, which is precisely why the two-state distinction of section 6 is security-critical rather than architectural taste.

## 13. Acceptance criteria and evaluation

### 13.1 Adversarial conformance scenarios

The following scenarios are acceptance criteria for any implementation, becoming conformance vectors in both implementations before ratification. The first ten are from the design review; the final two are added by the resolution of section 6.

| Scenario | Required outcome |
|---|---|
| Legacy integration supplies no provenance | existing behaviour preserved (policy disabled) |
| Agent omits provenance required by mandate policy | automated dispatch prevented; the outcome is provenance-pending, and omitting the declaration never satisfies the requirement |
| Agent labels an inferred amount as customer-stated | the declaration is recorded as a claim; verification status remains unverified; a `verified` requirement is not satisfied |
| Agent presents its own verification assessment | rejected: artifacts signed under the proposer's own authenticated identity cannot establish verification |
| Provenance changes under the same transaction identity | TX_CONFLICT or an explicit lifecycle transition; never silent replacement |
| Clarification materially changes the amount | fresh evaluation under a fresh transaction identity; the superseded instruction cannot execute |
| Currency comes from authenticated principal policy | legitimate `principal_default` recognised where the policy establishes the value; `principal_default` over a merely-permitted value rejected as malformed |
| Valid provenance accompanies an out-of-scope payment | deterministic enforcement still denies; provenance never laundered authority |
| Verifier is unavailable | requirements depending on verification cannot be satisfied; resolution follows the signed policy's resolution rules, and ordinary confirmation does not substitute |
| Provenance assessment changes after authorization | no additional execution entitlement; the original decision stands and the assessment accretes as audit evidence |
| Confirmation attempted on a provenance-pending transaction | refused: no authorization results, and the attempt is evidenced |
| Repeated provenance-insufficient presentations | pending state per chain remains bounded; hard authorization paths are never impeded |

### 13.2 Independent evaluation dimensions

1. Detection of genuinely ambiguous instructions: the ask-first family becoming visible to enforcement.
2. Unnecessary intervention on correct instructions: false parking cost on transactions never in doubt.
3. Sensitivity to dishonest provenance declarations: what the mechanism does and does not catch when labels lie, measured rather than asserted.
4. Effects of missing provenance: adoption-path behavior, including partial declaration.
5. Human comprehension of provenance disclosures: whether the claim-versus-verified distinction is actually understood, the AgentHCE measurement surface.
6. Confirmation friction and abandonment: interruption cost, rubber-stamping behavior, drop-off.
7. Residual unintended payments after intervention: the outcome that matters, measured end to end.

The benchmark's 14-of-16 finding motivates this research. It must not be presented as evidence of protection effectiveness before this evaluation is conducted, in any document, evaluation or release note.

## 14. Open questions with pinned security constraints

The following remain open. Their formats and mechanisms are deferrable; the constraints stated here are not.

1. **Verifier artifact canonical form.** Open: whether artifacts version their own format family or extend the revalidation envelope. Pinned: the binding contents of section 7, versioned length-prefixed canonicalization, content addressing, and pinned-key verification. Must be resolved before implementation.
2. **Post-decision verification event type.** Open: exact record shape. Pinned: the constraints of section 9.
3. **Multi-verifier quorum.** Open: whether `verified` may require multiple independent verifiers. Pinned: any quorum configuration is signed policy, monotone under delegation, and independence between quorum members is assessed over authenticated identities exactly as for a single verifier.
4. **Declaring-party vocabulary.** Open: free-form labels versus a closed enumeration of stack positions. Pinned: whichever is chosen, the vocabulary is never load-bearing for independence, and evidence consumers can distinguish self-asserted attribution from authenticated identity.
5. **Confidence-decay composition.** Open: whether provenance requirements strengthen as the mandate ages. Pinned: any such composition is signed policy, monotone under delegation, and decay can never weaken a requirement below its floor at issuance.

## 15. Backwards compatibility

The policy defaults to disabled, in which case provenance is not consumed and behavior is byte-identical on every dimension including evidence serialization. Advisory mode adds evidence annotation only. Required mode is the principal's explicit signed choice, configured per mandate and attenuating safely through delegation. Adoption is at the principal's pace rather than the integration's.

## 16. Relationship to the research programme

This layer is substrate. #81 consumes it to decide when inference requires halting, and PENDING_CLARIFICATION is the state surface that consumption produces. #89 designs the lifecycle these security semantics constrain, and carries the atomic-supersession requirement of section 8 and the resource constraints of section 10. #82 designs who may verify and confirm where the principal is not the confirmer, consuming the artifact shape of section 7. #83 could eventually bind declarations to instruction text, closing part of the self-report gap stated honestly here as open. The measurement instrument is the Yola benchmark and its author's forthcoming clarification-trigger study, extended by the dimensions of section 13: the correct evaluation is whether the ask-first failure family becomes visible to enforcement at acceptable friction cost with honest and dishonest labeling measured separately, not whether any transaction is provably intended, which no deterministic gate can establish.
