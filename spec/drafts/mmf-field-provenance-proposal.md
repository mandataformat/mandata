# Proposal: field provenance for transaction parameters

**Status:** draft for discussion, not normative. Nothing herein is implemented. This document is the design surface for issue #69; implementation waits for the design to settle, and the confirmation security invariants of the intent-confirm draft section 2.11 constrain every mechanism proposed here. Revision 2 incorporates the first design review: the three-mode provenance policy replaces the original undeclared-never-triggers position, origin and verification are orthogonal dimensions throughout, the declaring party is a required dimension of every declaration, and principal-authorised defaults are distinguished from integration-supplied ones.
**Motivation:** Yola (2026), *Valid but Not Intended* (doi:10.5281/zenodo.25795714). The paper's most important single sentence: once the agent has settled on a payee, an amount and a kind of payment, **a detail that it supplied looks exactly like a detail that the customer stated.** Ambiguity is visible in the message and invisible in the transaction. 14 of 16 wrong payments in the benchmark came from scenarios where the correct action was to ask first. That finding motivates this research; it is not evidence of this mechanism's effectiveness, and no evaluation of the mechanism may present it as such. Effectiveness claims wait for the independent measurement programme in section 12.

## 1. The gap, stated precisely

The enforcement surface treats every transaction parameter as equally authoritative. `enforce()` receives payee, amount, currency, action kind and destination as bare values. Nothing in the request, the decision or the evidence chain can represent the difference between a value the customer explicitly stated and a value the agent inferred, guessed or defaulted, and nothing distinguishes a claim about that difference from independently established evidence of it. Three consequences follow:

1. **No trigger surface.** The existing confirmation triggers fire on amount size and payee novelty. Both are blind to the substitution family the benchmark measures: a NGN 5 transfer to a payee the customer settles every month triggers neither, however uncertain the amount was. The property that should provoke the question is not the value of the parameter but where the parameter came from and what evidence supports that account.
2. **No audit distinction.** After a wrong payment, the evidence chain cannot distinguish an agent that flagged its uncertainty upstream from an agent that never does. The two failure shapes are behaviorally different agents and forensically identical transactions.
3. **No substrate for the clarification layer.** Issues #81 (when must execution halt and ask) and #89 (the clarification lifecycle state machine) both presuppose a representation of which parameters are in doubt. That representation does not exist. This document designs it; the decision logic that consumes it is deliberately out of scope here.

**Terminology.** The word "provenance" already carries a distinct meaning in this codebase: the credential provenance of an authorization record (MMF v0.6) is the canonical format the decision was verified under, a security property of the gate's own records. This proposal concerns the origin of transaction parameters as declared by the integrating layer. To keep the two apart unambiguously, this document uses **field provenance** throughout, and any implementation must do the same. The two never interact: one describes how authority was verified, the other describes how a parameter value was chosen.

## 2. Threat model and trust architecture, before any mechanism

The house discipline of the intent-confirm draft applies: the threat model comes first, and no mechanism below may violate the confirmation invariants of section 2.11.

**Provenance claims are self-reported and the gate cannot verify them.** The gate sees values, not the conversation that produced them. A confidently wrong agent, the threat model's center, can mislabel inference as statement, and nothing the gate computes can catch it doing so. This is not a limitation to be engineered around; it is the boundary of what a deterministic gate can mean.

**The orthogonality principle.** Because of that boundary, this design treats the origin of a value and the verification of that origin as separate, independent dimensions, always. A declaration of origin is a claim by whichever party made it. Verification is evidence produced by a different party. The central rule: **an agent cannot elevate its own interpretation to independently verified status through self-attestation, and no party can verify its own declaration.** Verification status begins at unverified for every field of every request and changes only through evidence this design specifies: a signed verification artifact from an independent verifier, or the principal's own confirmation act. Origin claims are never rewritten by verification; the original declaration stands in the record exactly as made, and verification accretes beside it. The audit questions "what was claimed, by whom" and "what was independently established, by whom" have separate answers, and collapsing them is the failure shape this architecture exists to prevent.

**Declarant authentication, honestly layered.** The declaring party is a required dimension of every declaration, but the gate is a library: it cannot authenticate which software component called `enforce()`. Declaring-party identity is therefore self-asserted metadata, recorded because it is forensically valuable (which layer of the stack made the claim is exactly what post-hoc analysis needs) and documented as unauthenticated. The trust asymmetry is deliberate and load-bearing: declarations are weak evidence strongly recorded, while verification is strong evidence cryptographically bound. Verification artifacts are signed by the verifying party and verified against keys pinned in verifier configuration, never keys carried by the artifact itself, following the revalidation instruction model. What is cryptographically established is the verifier's identity and the exact object verified; what is never established is the declarer's.

**What survives the self-report assumption:**

1. **Structural legibility.** The control plane gains a faithful representation of what was declared, by whom, and what was independently verified. Uncertainty becomes visible where it is honestly reported, and the absence of any provenance signal is itself visible.
2. **A trigger surface for honest integrations.** An integrating layer that labels provenance faithfully, and the integration is often well positioned to do so because it sees the customer's literal message before the agent interprets it, obtains enforcement consequences for exactly the benchmark's failure family.
3. **Post-hoc distinction.** Because declarations are bound into the evidence chain, an agent that habitually marks inference as inference is forensically distinguishable from one that never does, and one that marked a parameter as customer-stated cannot later claim it had flagged doubt. Provenance does not make the wrong agent honest; it makes the honest agent's honesty provable and the wrong agent's silence measurable.
4. **A verification tier that is not self-reported.** Where independent verification exists, its evidence is cryptographic rather than asserted. Deployments can require it for the fields where mislabeling hurts most, which is the only tier of this design that does not rest on the declarer's honesty.

**What does not survive, stated plainly:** any deployment in which the agent and its integration are adversarial rather than merely wrong, and no independent verifier is configured, gains nothing at decision time. The deterrent value there is entirely post-hoc. This mechanism must not be described, in evaluation or in documentation, as verifying that the customer stated anything. It records what was declared and by whom, binds verification that genuinely independent parties produce, and makes both immutable.

## 3. The provenance record

Each material field carries a record with six dimensions:

| Dimension | Content | Trust |
|---|---|---|
| value | the parameter value itself (₦5,000) | enforcement input, as today |
| declared origin | one of the origin values below | claim, self-reported |
| declaring party | the component or party making the claim (proposing agent, integration harness) | claim, self-asserted |
| verification status | unverified or verified | never settable by declaration |
| evidence reference | commitment to the verification artifact, when verified | cryptographically bound |
| verifying party | the independent verifier or the principal, when verified | cryptographically authenticated |

### 3.1 Origin values

A four-value enumeration per field:

| Value | Meaning |
|---|---|
| `customer_stated` | the value appeared in the customer's own instruction, or was confirmed by the customer in clarification, as declared by the declaring party |
| `agent_inferred` | the value was produced by the agent's interpretation: inferred, guessed, extracted from ambiguous text, or chosen among alternatives the customer did not disambiguate |
| `integration_default` | the value was filled in by the integrating layer or the platform, neither stated by the customer nor authorised by the principal |
| `principal_default` | the value is fixed by authenticated principal policy: the mandate itself, or a principal-signed artifact, establishes it |

The four-way split resolves two questions from the first draft. System defaults are not uniformly trustworthy or uniformly suspicious: a currency fixed by the principal's mandate is a different object from a currency the integration happened to fill in, and the enumeration must separate them because enforcement treats them differently (section 5). And agent inference remains distinct from both because it is a model judgment, failing and being fixed differently from any default.

### 3.2 The field set

Provenance attaches to the parameters a customer speaks about: the semantically loaded slots of a payment instruction.

| Parameter | Provenance meaningful? | Rationale |
|---|---|---|
| payee | yes | the benchmark's central substitution surface |
| amount | yes | the numerical misinterpretation family (the Hausa "120,000" becoming 1,120 is a provenance-visible ambiguity) |
| currency | yes | typically defaulted; the principal-default versus integration-default distinction matters most here |
| action kind | yes | "send" versus "buy airtime for" is a stated-or-inferred distinction the gate currently cannot see |
| destination account (with namespace) | yes, as one unit | the endpoint the customer intended; namespace and account are meaningless apart |
| merchant category, merchant geo | no | rail-reported facts about the merchant, not customer-spoken parameters. Their truth is the rail integration's responsibility; provenance does not apply |

The field set is closed rather than open: every parameter that can carry provenance is enumerated here, because an extensible-by-default set invites integrations to declare provenance over parameters the policy logic does not understand, producing decoration rather than signal.

### 3.3 API representation

`enforce()` gains one optional structured argument, `field_provenance`, a mapping from field name to a declaration structure carrying origin and declaring party, restricted to the closed field set. Unknown keys, unknown values, unknown declaring-party shape, or provenance attached to a parameter absent from the request are malformed input, rejected before evaluation. Verification evidence is never part of this argument: verification status is not declarable, full stop. Verification enters only through the channels of section 7.

The TypeScript port and shared vectors follow ratification, per house discipline; no cross-implementation conformance is claimed before shared vectors exist.

## 4. The provenance policy: three modes

The first draft of this proposal held that undeclared provenance should never trigger, arguing that fail-closed semantics correct for rail-reported facts are wrong for self-reported declarations. The first review rejected this, correctly: the argument conflated the integration-adoption problem with the principal's security policy. Once a principal explicitly requires provenance-based protection, its absence cannot silently disable that protection, and an agent must not escape a provenance requirement simply by omitting its declaration. The adoption problem is real but belongs to the operator's rollout choice, not to the enforcement semantics. The resolution is a three-mode mandate-level policy:

| Mode | Behaviour |
|---|---|
| `disabled` (default) | provenance is not consumed at all. Existing enforcement behaviour is preserved exactly, and requests carry no provenance semantics |
| `advisory` | provenance declarations and their absence are recorded in evidence, without any enforcement consequence. Nothing parks, nothing denies differently, nothing blocks |
| `required` | per-field requirements are enforced. Automated dispatch is prevented until the applicable policy requirements are satisfied; unmet requirements park the decision as CONFIRM under the existing machinery |

The mode is a `Bounds` field, defaulting to disabled, attenuating tighten-only through delegation exactly like the confirmation bounds: a sub-mandate may strengthen the mode (disabled to advisory to required, in that order only) or add requirements the parent does not have, never weaken or remove the parent's. A principal who requires verification of the payee cannot have that protection delegated away.

**Per-field requirement levels.** Within the policy, each field of the closed set carries one of:

| Level | Automated dispatch requires |
|---|---|
| `none` (default) | nothing |
| `declared` | any declaration for the field, of any origin |
| `stated` | declared origin `customer_stated` or `principal_default`, or verification evidence |
| `verified` | verification evidence, regardless of declared origin |

In `required` mode, a request whose fields do not meet their configured levels, including fields carrying no declaration at all, parks as CONFIRM. In `advisory` mode the same shortfall is recorded and has no consequence. The `verified` level is the tier that does not rest on the declarer's honesty: an agent labeling every inference as customer-stated satisfies `stated` on its own say-so but can never satisfy `verified`, because verification evidence is outside its control. The principal's confirmation act satisfies any level for the transaction confirmed, because confirmation is the customer reading the values and approving them, the strongest verification the system can have. This is developed in section 7.

**Why park and not deny.** Unmet provenance requirements do not deny because the deficiency is curable and the cure should be easy: the integration re-presents the request carrying faithful declarations under a fresh transaction identity, or the principal confirms the parked decision after reading the disclosure. Denial would punish honest integrations adopting the feature and train operators to weaken the policy. Parking costs latency, not adoption. Note the asymmetry with hard scope failures remains correct: a destination outside the declared set is a fact about authority and denies; a missing provenance declaration is a fact about evidence and parks.

## 5. Principal-authorised defaults and the currency question

The first draft asked whether system defaults should trigger and whether currency deserved a blanket exemption. The review resolved both, and this design adopts the resolutions without a currency special case:

- **No blanket currency exemption exists.** Currency is a field like any other.
- **A default fixed by authenticated principal policy is legitimate by construction.** When the mandate itself establishes the currency (the overwhelmingly common case: the mandate is denominated in one currency), a currency value matching it carries origin `principal_default` and satisfies the `stated` requirement level without verification evidence. This is not self-report trust: the mandate is the principal's signed instrument, so the principal's own act is the authentication. Uniquely among the origin values, `principal_default` is partially checkable by the gate: where the mandate establishes a value for the field (currency above all), a `principal_default` declaration inconsistent with what the mandate establishes is malformed input, rejected. This is a small island of verifiable provenance in a self-reported sea, and the design notes it precisely because it is the exception.
- **Where multiple currencies are possible or conversion changes the transaction materially, the principal configures the requirement level the risk deserves** (`stated` or `verified`), and the clarification machinery of #81/#89 services it. The design does not presume to decide per-deployment risk; it makes the policy expressible.

`integration_default`, by contrast, satisfies the `declared` level only. A value the platform filled in is evidence of nothing but platform behavior, and treating it as equivalent to a principal's signed choice would re-open the substitution channel for exactly the parameters the customer least often states.

## 6. Confirmation interaction and the readback requirement

Provenance parking uses the existing CONFIRM machinery unchanged: the reservation holds against every chain member, the decision is not claimable, `confirm()` transitions it on principal acknowledgment, `reject()` consumes the transaction identity, TTL auto-void applies. The section 2.11 invariants are satisfied structurally, as argued in the first draft: the parked transaction is fully determined, confirmation never amplifies authority, hard denials always win, and provenance triggers never convert anything into authorization. Evaluation order is every hard check first, provenance policy last.

**The readback must distinguish claims from verified facts.** The review's requirement, adopted as normative for any confirmation surface: provenance disclosures must not present agent-declared provenance as independently established provenance. A confirmation readback rendering the review's illustrative shape:

```
Illustrative payment confirmation          ₦5,000

Recipient                Ibrahim Isa       (independently verified)
Amount                   ₦5,000            (agent inferred, unverified)
Currency                 NGN               (mandate default)

The amount was inferred by the agent rather than explicitly stated
in your instruction. Please verify it before authorising.
```

Three properties are required of the disclosure. First, every provenance label carries its epistemic status inline: "customer-stated" appears as a claim ("declared customer-stated by the integration" or equivalent wording), never bare, while "independently verified" appears only where verification evidence exists. Second, the declaring party is named or named by category, because "the agent inferred" and "the integration reported" calibrate the reader differently. Third, unverified inference that affects the outcome produces a plain-language caution, as in the illustration. This disclosure discipline is the interface between this design and the AgentHCE research programme on authority disclosure, comprehension and appropriate reliance: the readback is exactly where provenance becomes human-comprehensible, and measuring whether people actually understand these disclosures is measurement dimension 5 of section 12, not an assumption.

## 7. Verification evidence: accreting, signed, never self-attested

Verification is the mechanism by which a field's verification status moves from unverified to verified. Two channels exist, and only two:

1. **Independent verification artifacts.** A verifier distinct from the declaring party produces a signed artifact binding: the mandate identity, the transaction identity, the field, the exact value, the declared origin being assessed, the verification outcome, the verifier's identity, and a freshness window. The canonical form follows the revalidation instruction model (length-prefixed, versioned, content-addressed), signed with the verifier's key and verified against keys pinned in verifier configuration. What the verifier attests is a matter of its own evidence gathering, outside this layer: a verifier might compare the value against the customer's literal message tokens in a channel it controls, check a payee against the customer's payment history, or apply the comprehension-verification comparison the paper proposes. Composition with external confirmation authority is #82's design surface; this document specifies only the artifact's binding and consumption.
2. **The principal's confirmation act.** Confirming a parked transaction after reading the disclosure is the customer verifying the values directly. Confirmation satisfies the provenance requirements for the transaction confirmed, for every field, because no stronger evidence exists than the principal's own authenticated approval.

**Rules binding both channels:**

- **Verification never rewrites origin.** The declaration stands in the record exactly as first made. Verification accretes as separate evidence records referencing the instruction; the chain then shows the original claim, the declaring party, the verification evidence and the verifying party as distinct, ordered facts. A verifier disagreeing with a declaration does not correct the record; it produces evidence beside it, and the disagreement itself is the auditable signal.
- **Verification creates no execution entitlement by itself.** A verification artifact arriving after a decision does not retroactively alter that decision, does not un-park it, and does not create a new execution opportunity. Verification presented at evaluation time is part of the request context and influences the first decision; verification arriving later is evidence for audit and for the principal's confirmation deliberation, nothing more. The only acts that transition a parked decision remain `confirm()` and `reject()`. An independent verifier producing a new assessment therefore cannot silently replace original provenance or manufacture execution, which is the review's requirement carried into mechanism.
- **The verifier must be a different party from the declarer.** Artifacts signed by a key pinned for the declaring party's own identity are rejected: self-attestation is structurally impossible, not merely discouraged. Where the declaring party is the integration harness, the verifier must likewise be distinct from it.
- **Artifacts bind the exact value.** Verification of "the amount" is verification of ₦5,000, not of amounts in general. A verified field whose value later differs is unverified, which falls out of the binding rather than requiring a rule.

**Presentation at evaluation.** Verification artifacts may be presented with the request as evaluation context. They are part of request identity exactly as scope context is: a decision made on the basis of verification evidence must not replay for a request lacking it, nor the reverse, because the evidence is part of what the decision was about.

## 8. Provenance inside request identity, and the supersession guarantee

The first draft argued provenance belongs inside request identity, and the review agreed. The argument, restated for the record: outside identity, the trigger's effect depends on first-presentation labeling, which the agent controls. The agent presents with amount labeled `customer_stated`, obtains authorization, and the honest re-presentation labeled `agent_inferred` replays the authorization regardless, or the reverse ordering strands the trigger. Either way the mechanism is decorative. Provenance declarations are therefore part of request identity: a retry under the same transaction identity carrying different provenance for any field, including adding or dropping a declaration, denies as `TX_CONFLICT` rather than replaying. Identity is strict in both directions and independent of whether the mandate configures a provenance policy, because provenance is part of the description a decision is about. Identity versioning extends to version 3 with the established migration discipline: rows written before identity covered provenance carry NULL declarations, ambiguous between "none declared" and "never recorded", so on policy-configured chains a version-below-3 authorization cannot dispatch and the resolution is re-presentation under a fresh transaction identity.

**The supersession guarantee, stated as a requirement on #89.** A material clarification produces a fresh transaction identity and fresh evaluation, and the superseded instruction must not remain independently executable. The lifecycle mechanics belong to #89's state machine, but the requirement constrains this layer now: when a correction is recorded referencing a prior instruction, the prior instruction's authorization, if any exists, must be voided or consumed atomically with the correction's recording, so there is never a moment when both the superseded and the corrected instruction can execute. The customer correcting an amount must be shown what they are correcting from and to, or the misreading family survives inside the clarification machinery itself. This requirement is carried explicitly into #89 and repeated there when that design proceeds.

## 9. Evidence: declarations and verification are bound, not annotated

Provenance declarations and verification references enter canonical, hashed record fields rather than advisory detail text, for the same reason destination commitments did: anything carrying a security commitment must live where removal invalidates the record hash. The properties being purchased are non-repudiation of the declaration (an agent that declared `customer_stated` for a wrong amount cannot later produce a narrative in which it had flagged doubt) and integrity of the verification association (the chain binds which evidence verified which field of which transaction).

Encoding constraints, following the established discipline:

- **Conditional serialization.** Records carrying no provenance serialize byte-identically to their pre-draft form, so every existing conformance vector and production chain is unaffected. The boundary is exactly that and no wider.
- **Length-prefixed, closed enumerations.** The encoding is a canonical list of per-field structures in fixed field order, length-prefixed, with origin, verification status, declaring party and verifying party as tagged values. No free text enters the canonical form.
- **No keying of declarations.** Provenance values are enumerations with no secrecy concern. The evidence reference to a verification artifact is the artifact's content-addressed digest, committing byte-for-byte as with revalidation artifacts.
- **Combination invariants.** Provenance appears only on DECISION, REPLAY and CLAIM records. Verification assessment records, when a verifier's artifact is registered post-decision for audit, are their own event type referencing the transaction, so the chain preserves the order of claim and evidence rather than rewriting either.

## 10. Measured limits: read before relying on this mechanism

1. **Declared provenance verifies nothing.** It records claims. An adversarial or confidently wrong integration can label every inference as customer-stated, and absent a configured `verified` requirement no decision will ever differ. The mechanism's declared-provenance tier is structural and forensic, and any evaluation claiming more than that for it is overclaiming.
2. **The verified tier is only as strong as the verifier.** Independent verification moves trust, it does not create it. A verifier that rubber-stamps everything is detectable in aggregate evidence but not preventable at decision time. Verifier selection and monitoring are deployment responsibilities, exactly as principal key pinning is.
3. **Protection is opt-in twice.** The mandate must configure the policy and the integration must declare provenance, or nothing changes. Deployments must not infer safety from the mechanism's existence.
4. **Honest labeling is genuinely hard.** The integrating layer must decide, for example, whether "send Ibrahim 5k" in a context where the customer always means naira makes the currency stated or defaulted. Inconsistent labeling degrades the aggregate signal without any visible failure. This is a real cost and should be measured, not asserted away; measurement dimensions 3 and 4 of section 12 exist for exactly this.
5. **Provenance is not the comprehension-verification component.** The paper proposes a separate component comparing the transaction proposal against the customer's own words. That comparison is outside the deterministic gate by design and unchanged by anything here. This mechanism supplies the substrate such a component would communicate through, and the verification artifact is exactly its output shape.
6. **Aggregate signal requires volume.** The post-hoc distinction between agents that flag uncertainty and agents that never do is statistical. A single transaction's provenance labels prove only what was declared, never what was true.
7. **Confirmation friction is a cost, not a detail.** Every parked transaction is a human interruption. A policy configured more strictly than the deployment's risk justifies trains principals to rubber-stamp confirmations, recreating the mislabeling failure one layer up, inside the human. The friction budget is a first-class evaluation dimension, not an operational footnote.

## 11. Acceptance criteria: adversarial conformance scenarios

The following scenarios, from the design review, are acceptance criteria for any implementation. Each becomes conformance vectors in both implementations before ratification.

| Scenario | Required outcome |
|---|---|
| Legacy integration supplies no provenance | existing behaviour preserved (policy disabled) |
| Agent omits provenance required by mandate policy | automated dispatch prevented: the decision parks, and omitting the declaration never satisfies the requirement |
| Agent labels an inferred amount as customer-stated | the declaration is recorded as a claim; verification status remains unverified absent independent evidence; a `verified` requirement is not satisfied |
| Agent presents its own verification assessment | rejected: artifacts signed by the declaring party's own key cannot establish verification |
| Provenance changes under the same transaction identity | TX_CONFLICT or an explicit lifecycle transition; never silent replacement |
| Clarification materially changes the amount | fresh evaluation under a fresh transaction identity; the superseded instruction cannot execute |
| Currency comes from authenticated principal policy | legitimate `principal_default` recognised, satisfying `stated` without further evidence; a `principal_default` inconsistent with what the mandate establishes is rejected as malformed |
| Valid provenance accompanies an out-of-scope payment | deterministic enforcement still denies; provenance never laundered authority |
| Verifier is unavailable | resolution follows principal-defined policy: requirements depending on verification park, and the principal's confirmation path remains available |
| Provenance assessment changes after authorization | no additional execution entitlement; the original decision stands and the assessment accretes as audit evidence |

## 12. Independent evaluation dimensions

The measurement programme, for the independent evaluator's design rather than this document's prescription, should measure at least:

1. **Detection of genuinely ambiguous instructions**: the ask-first family becoming visible to enforcement.
2. **Unnecessary intervention on correct instructions**: false parking cost on transactions that were never in doubt.
3. **Sensitivity to dishonest provenance declarations**: what the mechanism does and does not catch when labels lie, measured rather than asserted.
4. **Effects of missing provenance**: adoption-path behavior, including partial declaration.
5. **Human comprehension of provenance disclosures**: whether the readback's claim-versus-verified distinction is actually understood, the AgentHCE measurement surface.
6. **Confirmation friction and abandonment**: interruption cost, rubber-stamping behavior, drop-off.
7. **Residual unintended payments after intervention**: the outcome that matters, measured end to end.

The benchmark's 14-of-16 finding motivates this research. It must not be presented as evidence of protection effectiveness before this evaluation is conducted, in any document, evaluation or release note.

## 13. Open design questions

1. **Verifier artifact canonical form.** Whether verification artifacts version their own format family or extend the revalidation instruction envelope. Both are defensible; the decision affects how much of the signed-instruction machinery is shared.
2. **Post-decision verification event type.** The exact shape of the audit-only verification record (section 9), including whether it is a new event or a reference-carrying extension of an existing one.
3. **Multi-verifier policy.** Whether `verified` means any one pinned verifier or a configurable quorum. Single-verifier is specified here; quorum is complexity this draft deliberately does not yet carry.
4. **Declaring-party vocabulary.** Whether declaring parties are free-form labels, a closed enumeration of stack positions (agent, harness, platform), or authenticated identities where deployments can provide them. The enumeration aids cross-deployment evidence comparison; free text aids adoption.
5. **Interaction with confidence decay.** Whether provenance requirements participate in the decay halflife machinery (requirements strengthening as the mandate ages) or remain static. Composition is attractive but unmeasured; the conservative default is static.

## 14. Backwards compatibility

The policy defaults to disabled, in which case provenance is not consumed and behavior is byte-identical on every dimension including evidence serialization. Advisory mode adds evidence annotation only. Required mode is the principal's explicit choice, configured per mandate and attenuating safely through delegation. Adoption is therefore at the principal's pace rather than the integration's, which is precisely the property the first draft's single-position design could not express.

## 15. Relationship to the research programme

This layer is substrate. #81 (clarification triggers) consumes it to decide when inference requires halting; #89 (clarification lifecycle) relies on its request-identity shape for supersession discipline and carries the atomic-supersession requirement of section 8; #82 (external confirmation authority) designs who may verify and confirm in deployments where the principal is not the confirmer, consuming the verification artifact shape of section 7; #83 (whole-instruction binding) is the layer that could eventually bind provenance declarations to the instruction text itself, closing part of the self-report gap this document states honestly as open. The measurement instrument is the Yola benchmark and its author's forthcoming clarification-trigger study, extended by the evaluation dimensions of section 12: the correct evaluation of this mechanism is whether the ask-first failure family becomes visible to enforcement at acceptable friction cost with honest and dishonest labeling measured separately, not whether any transaction is provably intended, which no deterministic gate can establish.
