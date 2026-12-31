# Proposal: field provenance for transaction parameters

**Status:** draft for discussion, not normative. Nothing herein is implemented. This document is the design surface for issue #69; implementation waits for the design to settle, and the confirmation security invariants of the intent-confirm draft section 2.11 constrain every mechanism proposed here.
**Motivation:** Yola (2026), *Valid but Not Intended* (doi:10.5281/zenodo.25795714). The paper's most important single sentence: once the agent has settled on a payee, an amount and a kind of payment, **a detail that it supplied looks exactly like a detail that the customer stated.** Ambiguity is visible in the message and invisible in the transaction. 14 of 16 wrong payments in the benchmark came from scenarios where the correct action was to ask first: "Send Ibrahim Isa 5" became a complete, well-formed transfer of NGN 5, and nothing in the payment shows the amount was ever in doubt.

## 1. The gap, stated precisely

The enforcement surface treats every transaction parameter as equally authoritative. `enforce()` receives payee, amount, currency, action kind and destination as bare values. Nothing in the request, the decision or the evidence chain can represent the difference between a value the customer explicitly stated and a value the agent inferred, guessed or defaulted. Three consequences follow:

1. **No trigger surface.** The existing confirmation triggers fire on amount size (`confirm_above`) and payee novelty (`confirm_new_payee`). Both are blind to the substitution family the benchmark measures: a NGN 5 transfer to a payee the customer settles every month triggers neither, however uncertain the amount was. The property that should provoke the question is not the value of the parameter but where the parameter came from.
2. **No audit distinction.** After a wrong payment, the evidence chain cannot distinguish an agent that flagged its uncertainty upstream from an agent that never does. The two failure shapes are behaviorally different agents and forensically identical transactions.
3. **No substrate for the clarification layer.** Issues #81 (when must execution halt and ask) and #89 (the clarification lifecycle state machine) both presuppose a representation of which parameters are in doubt. That representation does not exist. This document designs it; the decision logic that consumes it is deliberately out of scope here.

**Terminology.** The word "provenance" already carries a distinct meaning in this codebase: the credential provenance of an authorization record (MMF v0.6) is the canonical format the decision was verified under, and it is a security property of the gate's own records. This proposal concerns the origin of transaction parameters as declared by the integrating layer. To keep the two apart unambiguously, this document uses **field provenance** throughout, and any implementation must do the same. The two never interact: one describes how authority was verified, the other describes how a parameter value was chosen.

## 2. Threat model and trust assumptions, before any mechanism

The house discipline of the intent-confirm draft applies: the threat model comes first, and no mechanism below may violate the confirmation invariants of section 2.11.

**Provenance is self-reported and the gate cannot verify it.** The gate sees values, not the conversation that produced them. A confidently wrong agent, the threat model's center, can mislabel inference as statement, and nothing the gate computes can catch it doing so. This is not a limitation to be engineered around; it is the boundary of what a deterministic gate can mean, and the design below is organized around what survives it.

**What survives the assumption:**

1. **Structural legibility.** The control plane (principal interface, confirmation readback, audit tooling) gains a faithful representation of what the integrating layer declared. Uncertainty becomes visible where it is honestly reported, and the absence of any provenance signal is itself visible.
2. **A trigger surface for honest integrations.** An integrating layer that labels provenance faithfully, and the integration is often well positioned to do so because it sees the customer's literal message before the agent interprets it, obtains confirmation triggers that fire on exactly the benchmark's failure family.
3. **Post-hoc distinction.** Because declarations are bound into the evidence chain, an agent that habitually marks inference as inference is forensically distinguishable from one that never does, and one that marked a parameter as customer-stated cannot later claim it had flagged doubt. Provenance does not make the wrong agent honest; it makes the honest agent's honesty provable and the wrong agent's silence measurable.
4. **A load-bearing input to clarification.** The halt-and-ask logic of #81 cannot be designed at all without knowing which parameters are asserted to be customer-stated. Even self-reported provenance is the necessary substrate: the alternative to trusting a declaration is not verification, it is having nothing.

**What does not survive, stated plainly:** any deployment in which the agent or its integration is adversarial rather than merely wrong gains nothing at decision time. The deterrent value is entirely post-hoc. This mechanism must not be described, in evaluation or in documentation, as verifying that the customer stated anything. It records what was declared, by whom, and makes the declaration binding.

**Declaration position matters and is a design question.** Provenance is most truthful when declared by the integration harness rather than the agent model, because the harness can compare transaction parameters against the customer's literal tokens, while the model is the very component whose interpretation is in doubt. But harnesses vary: some sit close enough to the channel to see the raw message, some see only the agent's tool call. The proposal below therefore records provenance as declared, without asserting who declared it. Whether the declaring party must itself be represented (a second-order provenance) is open question 4 in section 7.

## 3. The proposed representation

### 3.1 Provenance values

A three-value enumeration per field:

| Value | Meaning |
|---|---|
| `customer_stated` | the value appeared in the customer's own instruction, or was confirmed by the customer in clarification, as declared by the integrating layer |
| `agent_inferred` | the value was produced by the agent's interpretation: inferred, guessed, extracted from ambiguous text, or chosen among alternatives the customer did not disambiguate |
| `system_default` | the value was filled in by the integrating layer or the platform, neither stated by the customer nor chosen by the agent (currency defaulting is the canonical case) |

Why three values rather than two: the distinction between agent inference and system defaulting is behaviorally meaningful. A default is a deterministic, auditable platform behavior; an inference is a model judgment. They fail differently, they are fixed differently, and conflating them destroys exactly the aggregate signal the evidence is meant to preserve. Whether they must also trigger differently is open question 2.

A value the customer corrected during clarification is `customer_stated` in its corrected form; the supersession machinery that makes the correction safe is #89's state machine, not this layer. This document's only requirement is that the corrected instruction's provenance labels reflect the post-clarification truth, and that the correction is never representable as a silent edit (see section 5).

### 3.2 The field set

Provenance attaches to the parameters a customer speaks about: the semantically loaded slots of a payment instruction.

| Parameter | Provenance meaningful? | Rationale |
|---|---|---|
| payee | yes | the benchmark's central substitution surface |
| amount | yes | the numerical misinterpretation family (the Hausa "120,000" becoming 1,120 is a provenance-visible ambiguity) |
| currency | yes | typically defaulted rather than stated; `system_default` is its natural value |
| action kind | yes | "send" versus "buy airtime for" is a stated-or-inferred distinction the gate currently cannot see |
| destination account (with namespace) | yes, as one unit | the endpoint the customer intended; namespace and account are meaningless apart |
| merchant category, merchant geo | no | rail-reported facts about the merchant, not customer-spoken parameters. Their truth is the rail integration's responsibility; provenance does not apply |

The field set is closed rather than open: every parameter that can carry provenance is enumerated here, because an extensible-by-default set invites integrations to declare provenance over parameters the trigger logic does not understand, producing decoration rather than signal. Whether the set is exactly right is open question 1.

### 3.3 API representation

`enforce()` gains one optional structured argument rather than five new scalar parameters: `field_provenance`, a mapping from field name to provenance value, restricted to the closed field set. Rationale: the set must be closed and validated as a unit, per-field scalar parameters cannot express the destination pair atomically, and the mapping is the shape the evidence encoding and request identity both consume. Unknown keys, unknown values, or provenance attached to a parameter absent from the request are malformed input, rejected before evaluation.

The typeScript port and shared vectors follow ratification, per house discipline; no cross-implementation conformance is claimed before shared vectors exist.

## 4. Absence semantics: undeclared is not stated

The load-bearing semantic decision of this proposal. When a mandate configures provenance-triggered confirmation and a request arrives with no provenance declaration for a covered field, there are two candidate readings:

1. **Undeclared is unknown, and unknown does not trigger.** The trigger fires only on positive declarations of inference or defaulting.
2. **Undeclared is not customer-stated, and everything that is not customer-stated triggers.**

Reading 2 is the fail-closed answer in the tradition of `SCOPE_UNVERIFIED`, and it is wrong here, for a precise reason: scope context is rail-reported fact whose absence means the fact was never established, while provenance is a declaration whose absence means the integrating layer does not implement this draft at all. Treating undeclared as triggering would make the feature impossible to adopt incrementally: every existing integration, none of which declare provenance, would park every transaction. A confirmation trigger that fires unconditionally is not a control; it is a denial of service against the deployment's own users, and the predictable operational response is to label everything `customer_stated` to make it stop, manufacturing exactly the mislabeled-evidence outcome the mechanism exists to expose.

Reading 1 is therefore correct: **the triggers consume positive declarations only.** Undeclared provenance is simply absent signal, visible in evidence as absence. The adoption path is honest: an integration that declares nothing gains nothing and loses nothing, an integration that declares faithfully gains the trigger surface, and the declaration itself is the opt-in. This is a deliberate asymmetry with scope context, and the difference must be documented rather than smoothed over, because it is the difference between fact-establishment (fail closed) and self-report (fail visible).

## 5. Confirmation triggers and the section 2.11 invariants

New optional `Bounds` fields, all defaulting off:

- `confirm_inferred_amount: bool = False`
- `confirm_inferred_payee: bool = False`
- `confirm_inferred_action_kind: bool = False`
- `confirm_inferred_destination: bool = False`

When set, a positively declared provenance of `agent_inferred` (and, per open question 2, possibly `system_default`) for the corresponding field parks the decision as CONFIRM under exactly the semantics of the existing triggers: the reservation holds against every chain member, the decision is not claimable, `confirm()` transitions it on principal acknowledgment, `reject()` consumes the transaction identity, TTL auto-void applies.

**Why provenance-triggered confirmation is coherent where `confirm_unscoped` was not.** The unscoped-confirmation bypass was removed because it granted dispatch authority over a transaction whose scope had never been established: confirmation cannot substitute for missing facts. A provenance-parked transaction is categorically different: every parameter is fully determined. The payment is complete and well-formed; what is in doubt is whether the customer meant it, and that is precisely the question confirmation exists to ask. The four invariants of section 2.11 are satisfied structurally:

1. **No self-approval.** Unchanged: confirmation authority originates outside the agent.
2. **Whole-instruction binding.** The readback the principal confirms must display the provenance labels alongside the values. Approving "NGN 5 to Ibrahim Isa" is a different act from approving "NGN 5 (inferred by the agent, not stated by you) to Ibrahim Isa", and collapsing the two is the amplification channel the invariant exists to close. This is a requirement on the confirmation artifact, not merely the gate: the provenance of every field is part of what is confirmed.
3. **No authority amplification.** Provenance triggers only ever convert AUTHORIZED into CONFIRM. They never convert anything into authorization, never lift a cap, never relax a scope check, and where a denial and a trigger both apply the denial wins. Evaluation order: every hard check first, provenance triggers last.
4. **Invalidation on change.** Covered by request identity, section 6.

**Delegation attenuation.** Provenance triggers attenuate tighten-only, exactly like `confirm_above` and `confirm_new_payee`: a sub-mandate may add a trigger the parent does not have (more confirmation is narrower authority), never remove one the parent has. For boolean triggers the ordering is trivial; the rule exists so that a principal who requires confirmation of inferred amounts cannot have that protection delegated away.

## 6. Provenance inside request identity: the load-bearing argument

This is the section the design stands or falls on, and it is presented as a resolved position with the reasoning explicit, because the alternative dismantles the mechanism.

**The attack.** Suppose provenance rides outside request identity, as advisory metadata like `context_hash`. The agent presents a request under `tx_id` T with amount provenance `customer_stated`. No trigger fires; the decision authorizes. Now suppose instead the same request is first presented honestly, amount provenance `agent_inferred`: the trigger fires and the decision parks. The agent re-presents under the same `tx_id` T, now labeling the amount `customer_stated`. If provenance is outside identity, the replay rule returns the original parked decision verbatim and the new declaration is never evaluated, or worse, the original evaluation is replayed regardless of what the retry declares. Either way the trigger is decorative: its effect depends on the order and labeling of first presentation, and the agent controls both. The laundering shape is exactly the one section 2.10 closed for scope context, and the resolution must be the same for exactly the reason.

**The resolution.** Provenance declarations are part of request identity. A retry under the same `tx_id` carrying different provenance for any field, including adding or dropping a declaration, denies as `TX_CONFLICT` rather than replaying. Identity is strict in both directions, independent of whether the mandate configures provenance triggers, for the same reason scope context is identity regardless of whether a particular mandate reads it: provenance is part of the description a decision is about.

**The clarification shape this produces is correct, not a cost.** The flow the benchmark says should happen looks like this under this design. The agent infers the amount, declares inference, the decision parks (or, in a #81 future, halts). The agent asks the customer. The customer states the amount. The instruction is now materially different: its provenance changed, which under this design means it is a new request requiring a fresh `tx_id` and fresh evaluation. That is precisely the shape #89's state machine requires: a clarified instruction must neither replay the original's decision nor inherit a denial that no longer applies, and supersession must never be expressible as a silent edit. Request identity is what makes the edit non-silent. The cost, a fresh transaction key per material change, is the price of the property and is already how scope context behaves in production.

**Identity versioning.** Provenance-aware writes require `identity_version` 3. The migration discipline copies section 2.10's exactly: rows written before identity covered provenance carry NULL declarations, ambiguous between "no provenance declared" and "provenance never recorded", so on trigger-configured chains a version-below-3 authorization cannot dispatch and the resolution is re-presentation under a fresh transaction key. Scope-free and trigger-free chains are unaffected because provenance could not have influenced their decisions either way.

## 7. Evidence: declarations are bound, not annotated

Provenance must enter canonical, hashed record fields rather than advisory detail text, for the same reason destination commitments did: anything carrying a security commitment must live where removal invalidates the record hash. The property being purchased is non-repudiation of the declaration itself. An agent that declared `customer_stated` for a wrong amount cannot later produce a narrative in which it had flagged doubt; the chain binds what it said.

Encoding constraints, following the established discipline:

- **Conditional serialization.** Records carrying no provenance serialize byte-identically to their pre-draft form, so every existing conformance vector and production chain is unaffected. The boundary is exactly that and no wider.
- **Length-prefixed, closed enumeration.** The provenance encoding is a canonical list of (field, value) pairs in fixed field order, length-prefixed, with the three-value enumeration as tagged constants. No free text enters the encoding.
- **No keying.** Unlike account numbers, provenance values are a three-value enumeration with no secrecy or enumeration concern. The declarations are plaintext in the record; what the hash purchases is integrity, not confidentiality.
- **Combination invariants.** Provenance may appear only on DECISION, REPLAY and CLAIM records, mirroring the restriction discipline of `destination_commitment`, because provenance is a property of the decision and its dispatch, not of lifecycle bookkeeping.

One design question this document does not resolve: whether provenance is encoded as a single digest commitment over the canonical declaration set (compact, one field) or as the declaration set itself in canonical form (self-describing, several fields). The digest form is smaller but requires the assessor to obtain the declarations elsewhere, re-introducing exactly the out-of-band dependency the evidence chain exists to avoid. The self-describing form is preferred here; open question 5 records the disagreement surface.

## 8. Measured limits: read before relying on this mechanism

1. **Provenance does not verify anything.** It records declarations. An adversarial or confidently wrong integration can label every inference as customer-stated and no decision will ever differ. The mechanism's value is structural and forensic, and any evaluation claiming more than that is overclaiming.
2. **The trigger surface is opt-in twice.** The mandate must configure the triggers and the integration must declare provenance. Either being absent means no protection. Deployments must not infer safety from the mechanism's existence.
3. **Honest labeling is genuinely hard.** The integrating layer must decide, for example, whether "send Ibrahim 5k" in a context where the customer always means naira makes the currency stated or defaulted. The enumeration gives no guidance on borderline cases, and inconsistent labeling degrades the aggregate signal without any visible failure. This is a real cost and should be measured, not asserted away; the benchmark author's forthcoming clarification-trigger study is the measurement instrument.
4. **Provenance is not the comprehension-verification component.** The paper proposes a separate component comparing the transaction proposal against the customer's own words. That comparison is outside the deterministic gate by design and unchanged by anything here. This mechanism supplies the gate-side substrate such a component would need to communicate with enforcement, no more.
5. **Aggregate signal requires volume.** The post-hoc distinction between agents that flag uncertainty and agents that never do is statistical. A single transaction's provenance labels prove only what was declared, never what was true.

## 9. Open design questions

1. **Field set closure.** Is the six-parameter set right? In particular: should provenance apply to the payee at the granularity of the display name, the resolved endpoint, or both, given that the destination pair is already provenance-bearing?
2. **Trigger semantics for `system_default`.** Should defaults trigger confirmation identically to inference, never trigger, or carry a separate trigger flag? The conservative answer (treat identically) costs confirmation fatigue on currency-defaulted transactions, which are the majority in single-currency deployments; the relaxed answer re-opens a substitution channel for exactly the parameter the customer least often states.
3. **Currency as a special case.** Currency is almost never customer-stated. Is a per-field default exemption (the trigger reads `agent_inferred` only, for currency) principled or is it the thin end of the mislabeling wedge?
4. **Second-order provenance.** Must the declaration record who declared (integration harness versus agent self-report)? The trust calibration of the evidence differs materially, but the representation cost is real and the honest-harness problem is unchanged either way.
5. **Evidence encoding form.** Digest commitment versus self-describing declaration set (section 7).
6. **Interaction with signed confirmation artifacts.** When the confirmation instruction generalizes to the signed-artifact model of revalidation, must the signed confirmation restate the provenance it approves? The whole-instruction invariant suggests yes; the artifact size and the readback surface argue about how.

## 10. Conformance vector plan (when ratified and implemented)

- Trigger fires per field: `agent_inferred` positive declaration parks; `customer_stated` does not; undeclared does not; trigger unconfigured does not.
- Denial precedence: a hard-check denial with a positive inference declaration denies, never parks.
- Replay-laundering negatives: same `tx_id`, provenance changed in each direction (inferred to stated, stated to inferred, declared to absent, absent to declared) denies TX_CONFLICT; identical provenance replays.
- Confirmation binding: the confirmed readback covers provenance; confirmation of a provenance-parked decision cannot override cap, expiry, revocation or a hard denial (invariant vectors, reusing the V-CONFIRM-SEC harness).
- Delegation attenuation: child adding a trigger accepts; child dropping a parent's trigger refuses or ignores per the attenuation rule.
- Evidence binding: declared provenance is hashed; mutation of any declaration invalidates the record hash; provenance-free records serialize byte-identically to the pre-draft form.
- Migration: version-below-3 rows refuse dispatch on trigger-configured chains, dispatch normally on unconfigured chains.
- Cross-implementation: all vectors consumed byte-identically by Python and TypeScript before any conformance claim.

## 11. Backwards compatibility

All new bounds default off, no provenance is ever required, and undeclared provenance never triggers: a deployment that ignores this draft entirely observes byte-identical behavior on every dimension, including evidence serialization. The mechanism is inert until both a mandate configures a trigger and an integration declares provenance, which is the honest adoption shape for a self-reported signal.

## 12. Relationship to the research programme

This layer is substrate. #81 (clarification triggers) consumes it to decide when inference requires halting; #89 (clarification lifecycle) relies on its request-identity shape for supersession discipline; #82 (external confirmation authority) answers who may confirm provenance-parked transactions in deployments where the principal is not the confirmer; #83 (whole-instruction binding) is the layer that could eventually bind provenance declarations to the instruction text itself, closing part of the self-report gap this document states honestly as open. The measurement instrument is the Yola benchmark and its author's forthcoming clarification-trigger study: the correct evaluation of this mechanism is whether the 14-of-16 ask-first family becomes visible to enforcement, not whether any single transaction is provably intended, which no deterministic gate can establish.
