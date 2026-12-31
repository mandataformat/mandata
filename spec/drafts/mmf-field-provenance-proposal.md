# Proposal: field provenance for transaction parameters

**Status:** draft for discussion, not normative. Nothing herein is implemented. This document is the design surface for issue #69; implementation waits for the design to settle, and the confirmation security invariants of the intent-confirm draft section 2.11 constrain every mechanism proposed here. Revision 4 resolves the document-level review of revision 3: verification requirements are proposition-qualified with explicit assessment outcomes, verification validity is re-evaluated at the confirmation and dispatch boundaries, unauthenticated submission is barred from satisfying independent verification, supersession is specified per lifecycle state with instruction identity distinct from transaction identity, and the backwards-compatibility contract is made internally consistent across enforcement behaviour, evidence serialization and credential encoding. The final review added three clarifications: chain-wide enforcement makes explicit that a disabled-mode child never cancels an ancestor requirement, registry changes require security review with conformance vectors for every declared implication, and a replacement whose predecessor claim won the race remains blocked until authoritative settlement reconciliation.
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

Independence between proposer and verifier MUST be assessed over the second and third tiers, never the first. This does not make Mandata an identity provider. It makes Mandata specify what the integration must establish: deployments claiming the verification tier's assurance MUST operate an authenticated submission path (the harness knows which component submitted each request, whether by channel separation, authenticated transport or execution-context attestation), and MUST pin verifier keys under explicit configuration recording which identities are independent of which. **Enforcement consequence, stated unconditionally: an authenticated verifier artifact received through an unauthenticated proposer path may be retained as evidence, but MUST NOT satisfy any policy requirement for independently verified provenance.** Where the submission path is unauthenticated, independence is unestablished, the artifact cannot discharge `verified` requirements, and evidence records the consumption and the deficiency together rather than implying otherwise.

The same discipline governs the principal's own instructions. A principal-keyed instruction is structurally independent of the proposer only when it originates through a trusted authority path the proposing agent cannot control: if the agent can reach the signing interface, invoke the principal's key, or shape what the principal is shown before signing, the independence is compromised at exactly the point it matters. Deployments must therefore treat the principal's signing path as part of the trusted base, and this document's reliance on principal-keyed instructions as verification evidence assumes that path. One further precision, because the distinction matters for evaluation honesty: a principal-keyed instruction is strong evidence of authorisation or of a stated value. It is not, by itself, proof of comprehension. Whether the principal understood what they approved is the human-factors question the AgentHCE programme measures, not a property the signature establishes.

**What survives the self-report assumption:**

1. **Structural legibility.** The control plane gains a faithful representation of what was declared, by whom, and what was independently verified.
2. **A trigger surface for honest integrations.** An integrating layer that labels provenance faithfully obtains enforcement consequences for exactly the benchmark's failure family.
3. **Post-hoc distinction.** Because declarations are bound into the evidence chain, an agent that habitually marks inference as inference is forensically distinguishable in the record from one that never does. The evidence proves what was recorded, subject to the evidence trust model of signatures and anchoring; it does not prove that any declaration was true, and honesty is never established, only the difference in recorded behavior.
4. **A verification tier that is not self-reported.** Where independent verification exists under an authenticated submission path, its evidence is cryptographic rather than asserted. This is the only tier of this design that does not rest on the declarer's honesty, and it is only as strong as the verifier, the proposition verified, and the independence of the submission path.

**What does not survive, stated plainly:** any deployment in which the agent and its integration are adversarial rather than merely wrong, and no independent verifier is configured, gains nothing at decision time. This mechanism must not be described, in evaluation or in documentation, as verifying that the customer stated anything. It records what was declared and by whom, binds verification that genuinely independent parties produce, and makes both immutable.

## 3. The provenance record

Each material field carries a record with these dimensions:

| Dimension | Content | Trust |
|---|---|---|
| value | the parameter value itself (₦5,000) | enforcement input, as today |
| declared origin | one of the origin values below | claim, self-reported |
| declaring party | the component or party making the claim | self-asserted metadata, per section 2 |
| verification status | unverified or verified | never settable by declaration |
| verification target | the proposition the evidence assesses, when verified | cryptographically bound |
| assessment outcome | supported, contradicted or inconclusive | cryptographically bound |
| evidence reference | commitment to the verification artifact, when verified | cryptographically bound |
| verifying party | the independent verifier or principal-keyed instruction, when verified | cryptographically authenticated |

The verification target and assessment outcome are not refinements; they are the content of what verification means, and section 4.2 makes them part of the requirement itself.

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

## 4. The provenance policy: signed, monotone, proposition-qualified

### 4.1 Three modes

| Mode | Behaviour |
|---|---|
| `disabled` (default) | provenance is not consumed at all. Existing enforcement behaviour is preserved exactly (section 15 states the full contract) |
| `advisory` | declarations are validated, recorded and bound to request identity, without policy enforcement |
| `required` | per-field requirements are enforced; unmet requirements produce provenance-pending outcomes per section 6 |

### 4.2 Requirement levels, propositions and exact assurance properties

Verification is never generic. An artifact assesses a specific proposition about a specific value, and the proposition determines what is established. These are different propositions, all genuinely verifiable, none implying the next:

- the recipient exists
- the recipient appears in the customer's payment history
- the recipient was explicitly named by the customer
- the recipient is the intended recipient of this payment

A verifier checking payment history has not verified that the customer intended this payment, and a policy that requires "verification" without naming the proposition has specified nothing. Requirement levels are therefore proposition-qualified. Within the policy, each field of the closed set carries one of:

| Level | Satisfied by | Assurance |
|---|---|---|
| `none` (default) | anything | no requirement |
| `declared` | any declaration present for the field | labeling discipline only; establishes nothing about truth |
| `stated` | declared origin `customer_stated` or `principal_default` | a self-reported claim exists; explicitly NOT authenticated evidence of any customer statement |
| `verified[P]` | verification evidence per section 7 assessing proposition P with outcome `supported` | independent authenticated evidence of proposition P exists, bound to the exact value and instruction |

Propositions are drawn from a closed registry, versioned alongside this specification, each entry naming the proposition precisely enough that two independent verifiers assess the same statement. Illustrative initial entries: `value-customer-specified` (the customer explicitly specified this exact value in their instruction), `payee-customer-named` (the customer explicitly named this payee), `payee-in-history` (the payee appears in the customer's prior payment history), `endpoint-registered` (the destination endpoint is registered to the named payee). The registry may declare implication relations where they genuinely hold and are conservative, stated explicitly per pair; absent a declared implication, no proposition satisfies a requirement for another. Notably absent from every registry entry, by design: "the customer intended this payment". Intent is outside the deterministic gate, and no proposition identifier may smuggle it back in.

**Only positive, current, policy-relevant assessments satisfy.** A `verified[P]` requirement is satisfied exclusively by an artifact that is validly signed, independent per section 2, current at the boundary where it is checked per section 7, assessing exactly proposition P (or one the registry declares implying P), and reporting outcome `supported`. A signed artifact reporting `contradicted` or `inconclusive` satisfies nothing, however valid its signature: signature validity establishes who said something, never that what they said is favorable. A `contradicted` outcome is evidence against the transaction's alignment and MUST surface in evidence and disclosure as such; whether active contradiction hard-denies or merely prevents automated dispatch is a policy dimension this draft leaves to implementation review, with the pinned constraint that contradiction can never be silently ignored.

**Attenuation preserves propositions, not merely levels.** Because verification is proposition-qualified, `verified` is not automatically stronger than `stated` or than another `verified`: a child requiring `verified[payee-in-history]` where the parent required `verified[payee-customer-named]` has weakened the assurance while raising the enumeration. Attenuation is therefore defined over (level, proposition) pairs: a child may raise a level, add requirements, or require additional propositions, and may substitute a proposition only with one the registry declares implying the parent's. Anything else is weakening and forbidden. This closes the delegation channel in which attenuation tightens the form of the policy while hollowing its content.

### 4.3 The policy is authority-bearing and signed

Everything in the provenance policy that affects authorization is authority-bearing in the sense of the v0.6 field-classification registry, and MUST be incorporated into the signed canonical representation of the mandate: the policy mode, the per-field requirement levels with their propositions, the trusted verifier restrictions, and the resolution rules of this document insofar as they are configurable. The remediation of issue #106 established what happens when enforcement-relevant configuration lives outside the signed surface, and the provenance policy is exactly such configuration. Attenuation is monotone per section 4.2.

**Credential format versioning.** Introducing signed policy fields changes the canonical mandate representation, and that change MUST NOT silently alter the cryptographic contract the v0.5.0 release established. The requirements, stated before any implementation: mandates carrying provenance policy are credentialed under a new explicit credential format version; verification remains single-version with no legacy fallback, per the v0.6 discipline; no verification path exists under which a provenance-policy-bearing mandate verifies in a format that omits its policy (the downgrade shape); credentials of the v0.6 format remain valid for mandates carrying no provenance policy; and the migration discipline for mixed-version deployments follows the reissue model v0.6 established. The format version introduction is part of the implementation plan, not a detail to be discovered during it.

**Chain-wide enforcement.** Provenance policy composes across the delegation chain exactly as every other authority dimension does: the effective policy at evaluation is the chain-wide composition, strictest-first. A child mandate operating in disabled provenance mode never disables, dilutes or bypasses a provenance requirement imposed by any ancestor, because attenuation permits only strengthening. The leaf's mode is the strongest mode in the chain; every ancestor's per-field requirements apply at evaluation regardless of what the leaf declares; and a delegation attempting to weaken inherited provenance requirements is invalid under the monotone rule of section 4.2. This is not a special rule for provenance but the application of the chain's existing attenuation discipline to a new authority dimension, stated explicitly because the disabled default makes the escape shape easy to miss: disabled is the absence of a policy choice by this mandate, never the cancellation of someone else's.

**No runtime override exists.** There is no mechanism by which a transaction, a confirmation, a verifier or an agent can set aside the policy for one payment. The principal who owns the policy changes it the way all authority changes here: by reissuing the mandate, an immutable-artifact act that leaves the prior policy and its evidence intact. Permitted resolution rules, where configurable, are themselves part of the signed policy.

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

The mandatory distinction between pending states. The state names are illustrative; the security distinction is not.

| State | Meaning | Ordinary confirmation can authorize? |
|---|---|---|
| PENDING_CONFIRM | all policy requirements satisfied; principal approval outstanding (amount-threshold, new-payee triggers) | yes |
| PENDING_PROVENANCE | required provenance missing or insufficient | no |
| PENDING_CLARIFICATION | the instruction itself requires clarification (#81/#89 surface) | no |
| AUTHORIZED | applicable requirements satisfied | already authorized |

**PENDING_PROVENANCE resolution.** A transaction in provenance-pending state cannot become authorized through `confirm()`, full stop. The resolution is always: satisfy the provenance policy and perform a properly bound re-evaluation. Concretely, the integration or clarification flow produces the missing evidence (faithful declarations where `stated` suffices, verification artifacts where `verified` is required, principal-keyed instructions where the principal acts), and the request is evaluated fresh under a fresh transaction identity, because provenance is inside request identity and the material content of the request has changed. The original provenance-pending record never executes. It ages to expiry under its TTL or is cancelled, and in either case the evidence chain retains it exactly as recorded.

**The reservation invariant, refined.** Reservations are held against decisions that may acquire dispatch authority, or have already consumed dispatch authority with unresolved financial exposure. Records that can never acquire dispatch authority hold no reservation. Approval-pending decisions hold reservations because they plausibly become authorized and parallel parking would otherwise defeat the budget. Claimed transactions hold their exposure until settlement resolves, as today. Provenance-pending decisions can never become authorized at all: their resolution is a fresh evaluation, which reserves atomically at that time, against the budget as it then stands. The refinement matters precisely in the claimed case: authority already consumed is not a pending reservation but unresolved exposure, and both forms of financial commitment are accounted, neither double-counted nor dropped.

**Coordination, not a new lifecycle.** These states are specified as security semantics only. Their integration into a coherent lifecycle state machine, including PENDING_CLARIFICATION and the transitions between halted, clarified, corrected, cancelled and confirmed instructions, is #89's design surface, and the trigger logic that decides when inference requires halting is #81's. This document deliberately does not introduce an independent lifecycle; it constrains the one those issues produce. An implementation of this layer before #89 MUST implement the two-state distinction and the no-confirmation-substitution rule even if the richer states do not yet exist, because the distinction is a security property, not a refinement.

**Confirmation remains coherent for what it is.** PENDING_CONFIRM is untouched: the envelope was proven, the transaction is fully determined and policy-satisfied, and the principal's act is approval of a complete object. The four invariants of section 2.11 bind both states, and the whole-instruction requirement now extends to the disclosure rules of section 11.

## 7. Verification evidence: propositions, validity windows, dispatch-boundary revalidation

Verification moves a field's verification status from unverified to verified through two channels, and only two:

1. **Independent verification artifacts.** A verifier distinct from the proposer produces a signed artifact. Its cryptographic binding is pinned here even though its exact format is deferred: the canonical form is a versioned, length-prefixed, content-addressed structure in the signed-instruction family, binding at minimum the mandate identity, the instruction identity, the transaction identity it is presented with, the field name, the exact value verified, the declared origin being assessed, the proposition assessed, the assessment outcome (`supported`, `contradicted` or `inconclusive`), the verifier's identity, the proposer identity as established through the verifier's authenticated channel, a validity window (not-before and not-after), and a revocation reference. The signature verifies against keys pinned in verifier configuration, never keys carried by the artifact.
2. **Principal-keyed instructions.** A signed instruction from the principal, in the revalidation-artifact family, establishing what the customer stated, originating through a trusted authority path per section 2. The principal is not the proposer, so independence holds where that path is genuinely outside the agent's control, and no stronger evidence exists than the customer's own authenticated statement. It is evidence of authorisation or stated value, never proof of comprehension.

**Rules binding both channels:**

- **Verification never rewrites origin.** The declaration stands exactly as first made. Verification accretes as separate evidence records referencing the instruction; disagreement between claim and evidence is itself the auditable signal.
- **Verification creates no execution entitlement.** A verification artifact arriving after a decision does not alter it, un-park it, or create a new execution opportunity. Verification influences decisions only when presented at evaluation time as part of the request; presented later, it is evidence for audit and for re-presentation. The only acts that transition an approval-pending decision remain `confirm()` and `reject()`, and nothing transitions a provenance-pending decision to authorized at all.
- **Only positive, policy-relevant assessments satisfy.** Per section 4.2: outcome `supported`, exactly the required proposition or a declared implicant, valid signature, established independence, currency at the boundary of use. Everything else satisfies nothing.
- **Independence is assessed over authenticated identities.** The verifier MUST be distinct from the proposer as established per section 2, not merely distinctly named. Artifacts signed under a key pinned for the proposer's own authenticated identity are rejected, and artifacts arriving over an unauthenticated submission path are retained as evidence but satisfy no `verified` requirement, per section 2.
- **Artifacts bind the exact value.** Verification of "the amount" is verification of ₦5,000, not of amounts in general. A verified field whose value later differs is unverified, which falls out of the binding rather than requiring a rule.
- **Artifacts are part of request identity.** A decision made on the basis of verification evidence must not replay for a request lacking it, nor the reverse, because the evidence is part of what the decision was about.

**Validity is temporal, and dispatch re-checks it.** A verification artifact's validity window can expire, and artifacts can be revoked, between authorization and dispatch. Consider: verification succeeds at 10:00 and the transaction authorizes; the validity window ends at 10:05; dispatch is attempted at 10:06. The authorization is a historical fact and is never rewritten or erased. But executability is a present-tense question, and this design answers it the way the authority-continuity machinery of v0.6 answers it for the mandate chain: **where a `verified` requirement was satisfied at authorization, the confirmation and dispatch boundaries re-validate the evidence.** At `confirm()` and at `claim()`, the gate MUST re-check, for every verification artifact the decision depends on: the validity window covers the current time, the artifact is not revoked under the verifier's revocation mechanism, the artifact binding matches the mandate, instruction, transaction, field and value exactly, and the verifier remains within the signed policy's trusted restrictions. Failure of any check refuses the boundary operation; the resolution is fresh evaluation with current evidence, never dispatch on stale assurance. This inherits the temporal-validity discipline of the #88 threat model, and the revocation mechanism constraint is pinned here even though its format is deferred: verification artifacts MUST be revocable by their verifier before expiry, the gate MUST consult the revocation channel at the same boundaries, and unavailability of the revocation channel fails closed for transactions depending on it. Deployments intolerant of that dependency choose shorter validity windows or fresher evidence; they do not get silence.

## 8. Provenance inside request identity, instruction identity, and supersession

Provenance declarations are part of request identity: a retry under the same transaction identity carrying different provenance for any field, including adding or dropping a declaration, denies as `TX_CONFLICT` rather than replaying. The argument, established in the first review round: outside identity, the trigger's effect depends on first-presentation labeling, which the agent controls, and the mechanism is decorative. Identity is strict in both directions and independent of whether the mandate configures a provenance policy, subject to the mode contract of section 15. Identity versioning extends to version 3 with the established migration discipline.

**Instruction identity is distinct from transaction identity.** A transaction identity names one payment attempt; an instruction identity names the authenticated instruction the attempt serves. The distinction is load-bearing in both directions. Materially clarified or corrected instructions produce fresh transaction identities, but they reference the same underlying instruction lineage, and the lifecycle must be able to tell the lineage apart from independent instructions. Conversely, and this is the security-critical direction: a fresh transaction identity MUST NOT provide unlimited independent executions against what is one instruction. Unless the instruction is explicitly recurring, it is one-shot: at most one execution may ever complete against it, however many transaction identities reference it. The gate therefore tracks execution state per instruction identity, not only per transaction identity. The instruction identity is supplied by the integration and authenticated to the standard the deployment can support, with the honest limitation stated: an integration that mints arbitrary fresh instruction identities can circumvent one-shot tracking, which is exactly why whole-instruction binding (#83) is the layer that eventually authenticates instruction identity cryptographically. Until then the mechanism is defense-in-depth over honest integrations, and budget bounds remain the hard backstop for dishonest ones.

**Supersession is state-dependent, and correction is never proof of non-execution.** The atomic-supersession requirement stands, but "void or consume" is not always possible, and the treatment depends on where the superseded instruction's transaction actually is:

| Previous instruction state | Required treatment |
|---|---|
| provenance-pending | terminal cancellation of the pending record; fresh evaluation of the correction permitted |
| approval-pending | cancel and release the reservation atomically with the correction's recording |
| authorized, unclaimed | invalidate the authorization atomically before the replacement is authorized; never a moment when both can dispatch |
| claimed, settlement uncertain | the replacement remains blocked until authoritative settlement reconciliation establishes the earlier payment's outcome: the correction does not authorize a second execution while the first instruction's outcome is unresolved, because money may already be moving, and "the claim probably did not land" is not a basis for dispatching another. Where the claim won the race, the correction's execution path waits on settlement truth, not on the absence of evidence of settlement |
| settled | the correction is a separate, explicitly authorised operation (a refund or a new payment), never a mutation of what already settled |

A correction MUST NEVER be interpreted as proof that the earlier payment did not execute. The customer saying "sorry, 15k" does not recall money; it only constrains what happens next, and what happens next depends on ground truth the lifecycle must establish, not assume. The concurrency shape is explicit conformance surface: a claim and a correction racing against the same instruction must serialize so that exactly one outcome is possible, either the claim lands first and the correction becomes a post-settlement operation, or the correction lands first and the claim refuses. These requirements are carried explicitly into #89, including the concurrency tests.

## 9. Evidence: what the chain commits to

Provenance declarations and verification references enter canonical, hashed record fields rather than advisory detail text. The canonical surface for provenance-bearing records includes, per field: declared origin, declaring party as self-asserted attribution, the authenticated submitting identity where one is established (distinct from the self-asserted label, because the two answer different questions), verification status, verification target, assessment outcome, evidence reference, verifying party, and whether independence was established. Precision about what this purchases: hash-chaining binds content integrity, so removal or substitution of these fields invalidates record hashes exactly like any other canonical tampering. Non-repudiation in the strong sense is NOT a property of hashing alone: it depends on the gate's authenticated signatures over the records and on the external anchoring trust model, and this document claims integrity from the chain and non-repudiation only to the extent those anchors provide it. Equally, this design does not assume provenance content is free of confidentiality implications: verifying-party identities, submitting identities and artifact references can be sensitive in multi-principal deployments, and whether some positions require keyed commitments in the destination-commitment style rather than plaintext enumerations is an implementation-time decision this document flags rather than prejudges. The constraint that is not negotiable: anything load-bearing for verification MUST live where removal invalidates the hash, whatever its confidentiality treatment.

Encoding constraints, following the established discipline:

- **Conditional serialization.** Records carrying no provenance serialize byte-identically to their pre-draft form. The boundary is exactly that and no wider.
- **Length-prefixed, closed enumerations.** The encoding is a canonical list of per-field structures in fixed field order, with origin, verification status, proposition, outcome and party values as tagged values. No free text enters the canonical form.
- **Combination invariants.** Provenance appears only on DECISION, REPLAY and CLAIM records. Post-decision verification registrations are their own event type referencing the transaction, so the chain preserves the order of claim and evidence rather than rewriting either. The exact record shape is deferred, but its security constraints are not: the record must bind the artifact digest, the transaction identity, the field, the proposition, the outcome and the verifier identity, and it must be append-only.

## 10. Pending-state resource constraints

A compromised or merely broken agent could repeatedly produce transactions with insufficient provenance, and without explicit constraints the parking mechanism becomes a denial-of-service instrument against the principal's own spending authority. The constraints, coordinated with #89 and specified as requirements here:

1. **Bounded pending duration.** Every pending record carries a TTL (the existing `confirm_ttl_seconds` discipline); expiry is automatic, terminal for the record, and evidenced.
2. **Reservation treatment.** Per the refined invariant of section 6: provenance-pending records hold no reservation; approval-pending records hold reservations bounded by the budget itself; claimed transactions carry their unresolved exposure as today.
3. **Duplicate pending suppression.** Re-presenting materially identical insufficient requests under fresh transaction identities MUST NOT accumulate unbounded pending state. The exact mechanism (per-chain concurrent-pending caps, identity-of-insufficiency deduplication) is #89's to design; the requirement is stated here: pending state per chain is bounded, the bound is part of the signed policy or gate configuration, and reaching it refuses new parks. The refusal of new parks never blocks hard authorization paths directly, but this document does not claim the resource question closes there: storage growth from evidence records, verification-artifact validation cost and evidence-generation cost remain exhaustion surfaces even with bounded pending counts, and the honest statement is that bounding pending state bounds one surface, not all of them.
4. **Safe cancellation and supersession.** `reject()` releases and consumes; supersession follows the state-dependent rules of section 8. Cancellation of a pending record invalidates that record's identity only, never the underlying payment possibility: the principal may always issue a genuinely new instruction.
5. **Evidence retention.** Expiry, rejection and cancellation never remove or alter records. The append-only chain retains every pending decision and its resolution, because the pattern of parking is itself the audit signal: an agent that parks constantly is exactly the agent the evidence exists to expose.

## 11. The readback distinguishes claims from verified facts

Provenance disclosures must not present agent-declared provenance as independently established provenance, and must not present even the agent's self-deprecating claims as fact: the agent's report of inference is itself a report. The normative requirements for any confirmation or disclosure surface:

```
Illustrative payment confirmation          ₦5,000

Recipient                Ibrahim Isa       (independently verified)
Amount                   ₦5,000            (reported as agent-inferred, unverified)
Currency                 NGN               (mandate default)

The agent reports that it inferred this amount rather than reading
it in your instruction. Please verify it before authorising.
```

First, every provenance label carries its epistemic status inline: claims appear as reported claims, named with their declaring party or its category; "independently verified" appears only where verification evidence exists. Second, unverified outcome-affecting inference produces a plain-language caution phrased as what it is, the agent's own account. Third, where a transaction is provenance-pending, the disclosure MUST NOT frame the decision as a routine approval: the principal is being asked to participate in evidence production (clarification), and presenting it as a simple yes-or-no confirmation recreates the rubber-stamp channel inside the human. This disclosure discipline is the interface between this design and the AgentHCE research programme on authority disclosure, comprehension and appropriate reliance; whether people understand these disclosures is measurement dimension 5 of section 13, not an assumption.

## 12. Measured limits: read before relying on this mechanism

1. **Declared provenance verifies nothing.** It records claims. An adversarial or confidently wrong integration can label every inference as customer-stated, and absent a configured `verified` requirement no decision will ever differ.
2. **The verified tier is only as strong as the verifier, the proposition and the submission path.** Independent verification moves trust, it does not create it. A verifier assessing a weaker proposition than the deployment assumes is a silent assurance gap, which is why propositions are named in policy rather than implied. A verifier that rubber-stamps everything is detectable in aggregate evidence but not preventable at decision time, and where the submission path is unauthenticated, the artifact satisfies nothing regardless.
3. **Protection requires the principal to configure the policy.** In required mode enforcement activates even when the integration declares nothing, because omission is itself insufficient; an integration cannot escape by silence. What integration honesty still determines is whether anything can pass `stated`-level requirements automatically, and what the evidence is worth. Deployments must not infer safety from the mechanism's existence.
4. **Honest labeling is genuinely hard.** Inconsistent labeling degrades the aggregate signal without any visible failure. Measurement dimensions 3 and 4 exist for exactly this.
5. **Provenance is not the comprehension-verification component.** The paper's proposed comparison of the transaction proposal against the customer's own words is outside the deterministic gate by design. The verification artifact is exactly its output shape.
6. **Aggregate signal requires volume.** A single transaction's labels prove only what was declared, never what was true.
7. **Confirmation friction is a cost, not a detail.** A policy configured more strictly than the deployment's risk justifies trains principals to rubber-stamp, recreating the mislabeling failure inside the human. Because provenance-pending cannot resolve through confirmation, rubber-stamping approvals cannot bypass it, which is precisely why the two-state distinction of section 6 is security-critical rather than architectural taste.

## 13. Acceptance criteria and evaluation

### 13.1 Adversarial conformance scenarios

The following scenarios are acceptance criteria for any implementation, becoming shared conformance vectors in both implementations before ratification.

| Scenario | Required outcome |
|---|---|
| legacy integration supplies no provenance | existing behaviour preserved (policy disabled) |
| agent omits provenance required by mandate policy | automated dispatch prevented; the outcome is provenance-pending, and omitting the declaration never satisfies the requirement |
| agent labels an inferred amount as customer-stated | the declaration is recorded as a claim; verification status remains unverified; a `verified` requirement is not satisfied |
| agent presents its own verification assessment | rejected: artifacts signed under the proposer's own authenticated identity cannot establish verification |
| provenance changes under the same transaction identity | TX_CONFLICT or an explicit lifecycle transition; never silent replacement |
| clarification materially changes the amount | fresh evaluation under a fresh transaction identity; the superseded instruction cannot execute |
| currency comes from authenticated principal policy | legitimate `principal_default` recognised where the policy establishes the value; `principal_default` over a merely-permitted value rejected as malformed |
| valid provenance accompanies an out-of-scope payment | deterministic enforcement still denies; provenance never laundered authority |
| verifier is unavailable | requirements depending on verification cannot be satisfied; resolution follows the signed policy's resolution rules, and ordinary confirmation does not substitute |
| provenance assessment changes after authorization | no additional execution entitlement; the original decision stands and the assessment accretes as audit evidence |
| confirmation attempted on a provenance-pending transaction | refused: no authorization results, and the attempt is evidenced |
| repeated provenance-insufficient presentations | pending state per chain remains bounded; hard authorization paths are never impeded |
| valid signature over a negative verification outcome | a `contradicted` or `inconclusive` artifact satisfies nothing, however valid the signature; contradiction surfaces in evidence and disclosure |
| verification of a different proposition than the policy requires | does not satisfy: `verified[payee-in-history]` evidence never discharges a `verified[payee-customer-named]` requirement absent a registry-declared implication |
| valid verifier artifact over an unauthenticated proposer path | retained as evidence; satisfies no `verified` requirement |
| verification expires between authorization and claim | dispatch refused; resolution is fresh evaluation with current evidence, never dispatch on stale assurance |
| verification revoked before dispatch | dispatch refused identically; revocation-channel unavailability fails closed for dependent transactions |
| correction races against an existing claim | exactly one outcome: either the claim lands first and the correction becomes post-settlement, or the correction lands first and the claim refuses |
| repeated transaction identities referencing the same one-shot instruction | at most one execution ever completes against the instruction |
| child mandate attempts to weaken the parent's required verification proposition | refused or ignored per the attenuation rule: proposition substitution is permitted only toward registry-declared implicants |
| disabled-mode request carrying changed provenance | replays exactly as the pre-draft implementation would: provenance is not consumed under disabled policy |
| credential downgrade attempts involving provenance-enabled mandates | rejected: no verification path verifies a provenance-policy-bearing mandate in a format omitting the policy |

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
3. **Multi-verifier quorum.** Open: whether `verified` may require multiple independent verifiers. Pinned: any quorum configuration is signed policy, monotone under delegation, quorum members assess the same proposition, and independence between quorum members is assessed over authenticated identities exactly as for a single verifier.
4. **Declaring-party vocabulary.** Open: free-form labels versus a closed enumeration of stack positions. Pinned: whichever is chosen, the vocabulary is never load-bearing for independence, and evidence consumers can distinguish self-asserted attribution from authenticated identity.
5. **Confidence-decay composition.** Open: whether provenance requirements strengthen as the mandate ages. Pinned: any such composition is signed policy, monotone under delegation, and decay can never weaken a requirement below its floor at issuance.
6. **Proposition registry governance.** Open: who may add propositions and how implication relations are declared. Pinned: the registry is closed and explicitly versioned; every change undergoes security review in the same sense as specification changes, because propositions are load-bearing policy vocabulary and implication declarations define what attenuation permits; every declared implication carries conformance vectors in both implementations demonstrating that the implication holds and that non-implications fail, since an implication error is a silent weakening primitive inside the delegation machinery; no entry may claim to establish customer intent; and registry changes never retroactively alter the meaning of signed policies, which reference proposition versions, so a signed policy means forever exactly what it meant when signed.

## 15. Backwards compatibility: the exact contract

The three compatibility dimensions are distinct and stated separately, because revision 3 conflated them into a contradiction: section 4.1 said disabled mode does not consume provenance, section 8 bound provenance to identity regardless of policy, and section 15 claimed byte-identical behaviour, and all three cannot hold simultaneously for a disabled-mode request carrying provenance. The resolved contract:

| Mode | Provenance supplied | Treatment |
|---|---|---|
| disabled | absent | existing behaviour preserved exactly |
| disabled | present | ignored entirely: not validated, not recorded, not bound to identity. Behaviour is byte-identical to the pre-draft implementation in every dimension, and deployments probing provenance adoption use advisory mode, which exists for exactly that purpose |
| advisory | present | validated, recorded in evidence, bound to request identity; no policy enforcement and no requirement consequences |
| required | missing or insufficient | provenance-pending; automated dispatch prevented |
| required | sufficient | full policy evaluation proceeds |

**Enforcement behaviour.** Under disabled policy, enforcement is byte-identical whether or not provenance is supplied, including replay semantics: a disabled-mode request re-presented with changed provenance replays exactly as the pre-draft implementation would. Under advisory and required, provenance is identity-binding per section 8. The deliberate consequence: request-identity semantics depend on the mandate's signed policy mode, which is coherent because the mode is part of the authority and identical for every evaluation of the same mandate.

**Evidence serialization.** Records carrying no provenance serialize byte-identically to their pre-draft form under every mode, per the conditional-serialization discipline of section 9. Advisory mode changes what new records contain; it never changes what old records mean.

**Credential encoding.** Provenance-policy-bearing mandates require the new credential format version of section 4.3; mandates without provenance policy remain expressible in the v0.6 format. No downgrade path exists, mixed-version deployments follow the v0.6 reissue discipline, and the cryptographic contract of v0.5.0 artifacts is unaltered for everything it ever signed.

## 16. Relationship to the research programme

This layer is substrate, and its boundary is deliberate: it establishes the representation of origin, evidence and assurance for transaction parameters, and the security obligations binding them, without attempting to solve the downstream problems built on it. #81 consumes it to decide when inference requires halting, and PENDING_CLARIFICATION is the state surface that consumption produces. #89 designs the lifecycle these security semantics constrain, and carries the atomic-supersession requirements of section 8 (including the state-dependent treatment table, the racing-claim concurrency tests, and one-shot instruction semantics) and the resource constraints of section 10. #82 designs who may verify and confirm where the principal is not the confirmer, consuming the artifact shape of section 7. #83 is the layer that eventually authenticates instruction identity cryptographically and could bind declarations to instruction text, closing part of the self-report gap stated honestly here as open. The measurement instrument is the Yola benchmark and its author's forthcoming clarification-trigger study, extended by the dimensions of section 13: the correct evaluation is whether the ask-first failure family becomes visible to enforcement at acceptable friction cost with honest and dishonest labeling measured separately, not whether any transaction is provably intended, which no deterministic gate can establish.
