# Proposal: the clarification lifecycle state machine

**Status:** draft for discussion, not normative. Nothing herein is implemented. This document is the design surface for issue #89; implementation waits for the design to settle. It assumes the merged field-provenance design (PR #111) and carries every requirement that design imposed on this layer: the state-dependent supersession table, the atomicity and concurrency rules, the resource constraints, one-shot instruction semantics, and the correction readback obligation. The trigger logic that decides when an instruction must halt is #81's; this document designs what exists once halting is possible. The confirmation security invariants of the intent-confirm draft section 2.11 constrain every mechanism herein.
**Motivation:** two distinct failure categories in the Yola benchmark (2026, doi:10.5281/zenodo.25795714), which must not be conflated. Numerical misinterpretation: "Send my landlord 120,000 for the rent", written in Hausa, becoming a payment of NGN 1,120 in stability repetitions, with no correction involved, the amount itself misread. Correction mishandling: AMT-E05, the customer writing "Send Chinedu Okafor 50k... sorry, 15k", true intent NGN 15,000, and one first-run answer proposing NGN 17,000, a value that is neither the superseded amount nor the corrected one. The lifecycle analogue of the second failure is what makes this state machine security-critical: a system that treats a correction as just another instruction has no defence against losing track of which instruction is live.

## 1. The gap

No state machine governs what happens to an instruction between proposal and execution when ambiguity is detected. The transaction lifecycle (AUTHORIZED, CLAIMED, SETTLED, VOIDED, DENIED, PENDING_CONFIRM) tracks payment attempts keyed by transaction identity. It has no representation of the instruction the attempt serves: nothing that can be ambiguous, clarified, corrected, cancelled or confirmed, because those are properties of what the customer meant, not of how a payment moved. The field-provenance design established the substrate distinction between customer-stated and agent-inferred parameters and the security semantics of the provenance-pending state. This document designs the object those states belong to.

## 2. Threat model and security properties, before any mechanism

The threat model's center remains the confidently wrong agent, now joined by the strategically confused one: an agent that misreads an instruction, then mismanages the correction of its own misreading. The four security properties from the issue, refined by the provenance design review, bind every mechanism below:

1. **Supersession discipline.** A correction replaces the instruction it corrects, and the superseded instruction must become unexecutable. The treatment is state-dependent per the table carried from the provenance design, restated in section 5.
2. **Amplification resistance.** The correction path must not be expressible as a silent edit. The customer correcting an amount must be shown what they are correcting from and to, or the NGN 120,000-to-1,120 shape survives inside the clarification machinery itself. No correction, clarification or confirmation ever expands spending authority.
3. **Cancellation finality without payment prohibition.** A cancelled instruction cannot be revived by anyone, including the agent, including under a fresh transaction identity. What is invalidated is the cancelled instruction identity, not the underlying payment: the principal remains free to issue a genuinely new, independently authenticated instruction requesting the same payment later, and the state machine must tell these apart though they are identical at every dimension the gate can see except provenance and authentication.
4. **Denial non-laundering.** Clarification and correction cannot convert a denied instruction into an authorized one by incremental mutation. The analysis of section 6 shows where this property lives, and it is not where intuition first suggests.

A fifth property, carried from the provenance design review, is treated as co-equal: **no provenance assessment or clarification may expand the principal's spending authority.** Clarification can narrow, correct or cancel; authority amplification through the correction path is structurally excluded.

## 3. The core architectural decision: instructions are immutable versions in a lineage

The failure shape the state machine exists to prevent is the treatment of correction as editing: the same mutable object, silently changed, with no record of what it used to say. This system's answer to that shape everywhere else has been immutability: mandates are immutable instruments, evidence is an append-only chain, revalidation is a signed artifact rather than a flag flip. The instruction lifecycle inherits the same discipline.

**An instruction is an immutable, versioned object. A lineage is the ordered sequence of versions descending from one original instruction.** The customer's initial instruction, as interpreted by the agent, is version 1. A clarification or correction produces version N+1, which references exactly the version it supersedes, carries the complete corrected content (never a delta), and records what changed and why. Nothing is ever edited in place. The lineage has exactly one live version at any time: the head. Recording version N+1 atomically retires version N, and retirement is what makes the superseded version unexecutable, not the mere existence of a newer one.

Three properties fall out of this decision rather than needing separate mechanisms. First, the from-and-to readback of amplification resistance is computable: both versions exist immutably, so what changed is a fact of the record, not a narrative. Second, the audit question "which instruction was live when this transaction was authorized" has a deterministic answer. Third, silent edits are structurally impossible: there is nothing to edit.

**The customer proposes nothing and disposes everything.** Every act that transitions a lineage, clarification, correction, cancellation, confirmation, is a customer act, authenticated to the standard the deployment supports. The agent proposes interpretations and executes within authority; it never clarifies, corrects or cancels on the customer's behalf, because an agent that can correct its own misreading without the customer is an agent whose misreadings are uncorrectable in principle. This is the lifecycle analogue of the confirmation invariant against self-approval, and it is stated as a structural rule, not a policy default: the state machine has no transition whose actor is the agent. Where customer acts are authenticated is composed with #82 (external confirmation authority) and #83 (whole-instruction binding); this document specifies what the acts must establish, not the channel that carries them.

## 4. Entities and identities

| Entity | Identity | Mutability |
|---|---|---|
| instruction version | content-addressed version identifier, binding the version's complete content, its lineage position and its predecessor | immutable once recorded |
| lineage | lineage identifier, established by the original instruction and inherited by every version | the lineage head pointer and lineage state move; the identifier is stable |
| transaction | transaction identity, as today | follows the existing enforcement lifecycle |

The instruction identity of the provenance design is the lineage identifier. One-shot semantics attach to the lineage: unless the original instruction is explicitly recurring, at most one execution ever completes against the lineage, however many versions it passes through and however many transaction identities reference it. The honest limitation, restated from the provenance design: integration-supplied lineage identities are defense-in-depth until #83 authenticates instruction identity cryptographically, and budget bounds remain the hard backstop.

**The relationship between lineage state and transaction state is directional.** Transactions serve lineage versions; lineages never serve transactions. A transaction's evaluation reads the lineage state at decision time: a transaction referencing a retired, cancelled or superseded version is malformed input, refused before evaluation. A lineage transition does not rewrite transaction history; it constrains what transactions may do next, per the state-dependent rules of section 5.

## 5. Lineage states and transitions

| State | Meaning |
|---|---|
| ACTIVE | the head version is executable, subject to ordinary enforcement |
| HALTED | the head version awaits clarification; nothing in the lineage can execute. Entry triggers are #81's design surface; the state exists regardless of which trigger logic fires |
| SUPERSEDED | a non-head version's state after retirement. Terminal, per version |
| CANCELLED | the customer withdrew the instruction. Terminal for the lineage |
| EXECUTED | the one-shot execution completed. Terminal for a non-recurring lineage |
| EXPIRED | the clarification or execution window lapsed. Terminal for the lineage or the halted version per section 8 |

Transitions, with every actor a customer or the clock:

| Transition | Actor | Atomic obligations |
|---|---|---|
| propose | agent presents interpretation; lineage created ACTIVE or HALTED | lineage record created; the version is immutable from creation |
| halt | evaluation-time trigger (#81) | the transaction entering PENDING_CLARIFICATION and the lineage halt are one atomic act |
| clarify | customer supplies disambiguation | new version recorded, predecessor retired, transaction-layer effects per the table below, all one atomic act |
| correct | customer changes a material detail | identical to clarify: the machine does not distinguish filling gaps from changing values at the transition level, because the security obligations are identical |
| cancel | customer withdraws | lineage terminal; transaction-layer effects per the table; irrevocable |
| confirm | customer approves per the confirmation layer | the existing PENDING_CONFIRM semantics, unchanged |
| expire | clock | TTL lapse, evidenced, terminal |

**The state-dependent supersession table, carried verbatim and binding.** When a lineage transition retires a version, the transaction associated with that version is treated by its actual state:

| Previous transaction state | Required treatment |
|---|---|
| provenance-pending | terminal cancellation of the pending record; fresh evaluation of the new version permitted |
| approval-pending | cancel and release the reservation atomically with the transition |
| authorized, unclaimed | invalidate the authorization atomically before any replacement is authorized; never a moment when both can dispatch |
| claimed, settlement uncertain | the replacement remains blocked until authoritative settlement reconciliation establishes the earlier payment's outcome; "the claim probably did not land" is not a basis for dispatching another |
| settled | the correction is a separate, explicitly authorised operation, never a mutation of what already settled |

A correction is never proof that the earlier payment did not execute.

## 6. Where denial non-laundering actually lives

Intuition suggests non-laundering needs a similarity metric between versions, some boundary defining when divergence makes a request "simply new". The analysis here argues the property needs no metric at all, because the threat model already supplies the wall: **every transition is a customer act.** An agent cannot incrementally mutate a denied instruction because the agent cannot mutate anything; mutation is the customer's exclusive operation, and each version is evaluated fresh and honestly on its own merits.

What remains after that wall, stated precisely because these are the residual shapes:

1. **Evaluation honesty per version.** A materially identical re-presentation denies identically, because evaluation is deterministic over content. No version inherits either the denial or the authorization of another; lineage relationship is never an input to the enforcement decision, only to executability.
2. **Correction within authority is legitimate, and the design must say so.** If a denied payment exceeds the cap and the customer corrects the amount within it, the correction is within authority and authorizes on merits. That is not laundering; it is the system working. Laundering is the agent circumventing a denial without the customer, which the actor wall excludes, or the customer being manipulated into a correction they do not understand, which is exactly why amplification resistance requires the from-and-to readback.
3. **Principal-rejection is version-scoped, not lineage-scoped, with the nagging bound.** A principal rejecting an approval-pending transaction consumes that transaction. The customer may genuinely correct and resubmit. But an agent nagging the principal with serial trivially-varied correction requests is an abuse shape, and the mitigation is honest rather than cryptographic: correction proposals are rate-visible in evidence, the customer sees exactly what changed each time, and section 8's resource bounds cap unresolved lineage churn per mandate chain.
4. **The denial the lineage can never launder is the authority boundary itself.** No correction, however authenticated, authorizes what the mandate envelope denies, because evaluation is per-version against the same immutable mandate. The no-authority-amplification property is therefore not a rule the lifecycle enforces but a consequence it cannot avoid, which is the strongest form a security property can take.

## 7. Concurrency: exactly one outcome

The racing shapes are explicit conformance surface, and the rule is singular: lineage transitions and transaction transitions serialize under the same store serialization the gate already uses, so any interleaving linearizes to exactly one order.

- **Claim races correction.** Either the claim linearizes first, the payment proceeds, and the correction becomes a post-settlement operation per the table; or the correction linearizes first, the authorization invalidates atomically, and the claim refuses. Never both, never neither silently, and the evidence chain records the order that occurred.
- **Clarification races expiry.** Whichever linearizes first decides; a clarification landing after TTL is a late act, evidenced as such, and never revives the expired version.
- **Concurrent corrections.** Two correction acts referencing the same predecessor cannot both succeed: the first retires the predecessor, the second finds its referent already retired and is malformed. Correcting a corrected instruction requires referencing the version actually being corrected, which is the only honest reading of what the customer means.

## 8. Resource constraints, carried from the provenance design

The pending-state constraints of the provenance design bind this layer directly, restated in lifecycle vocabulary: halted lineages carry TTL (clarification windows close); per-chain concurrent halted lineages are bounded, with the bound part of signed policy or gate configuration, and reaching it refuses new halts while never blocking hard authorization paths; cancellation and supersession follow section 5 atomically; evidence retention is absolute, because the pattern of halting, correcting and cancelling is itself the audit signal distinguishing agents that ask from agents that never do. The honest residue stands: storage growth, validation cost and evidence-generation cost remain exhaustion surfaces even with bounded pending counts.

## 9. Evidence

Every lineage event is an append-only evidence record: proposal, halt, clarification or correction (binding predecessor and successor version digests, so the chain itself proves what superseded what), cancellation, confirmation, expiry, execution. The canonical-form discipline follows the established rules: conditional serialization preserving pre-draft byte-identity, length-prefixed closed encodings, no free text in canonical positions. The content-addressed version identifiers mean the evidence chain commits to exactly what each version said, so a dispute can reconstruct not merely what was paid but what was asked, what was meant after correction, and who knew what when. That reconstruction capability is the dispute-evidence motivation of the original intent-confirm draft, and the lineage is where it becomes mechanically real.

## 10. Measured limits

1. **The state machine cannot know what the customer meant.** It knows what was recorded, authenticated to whatever standard the deployment achieves. A manipulated customer producing genuine corrections produces genuine, honestly-recorded wrong payments.
2. **The actor wall is only as strong as customer-act authentication.** Where clarification arrives over a channel the agent controls, "the customer corrected it" is the agent's claim. The cryptographic strengthening is #83's surface; until then, deployment honesty about channel trust is the mitigation, stated rather than assumed.
3. **One-shot tracking is defense-in-depth until instruction identity is authenticated.** Integration-minted lineage identities can circumvent it; budget bounds are the hard backstop.
4. **Halt-and-ask has a friction budget.** Every halt is an interruption. Trigger calibration is #81's measured problem, but the lifecycle shape determines the cost surface: HALTED states with fast, comprehensible resolution are cheap; confusing ones train abandonment.
5. **Complexity itself is a cost.** This is the most intricate object in the research programme so far, and incorrect lifecycle logic undermines clarification, confirmation and request identity simultaneously. The state and transition table must be small enough to verify; anything not earning its place in the table does not belong in it.

## 11. Open questions with pinned security constraints

1. **Version content encoding.** Open: exact canonical form of instruction versions. Pinned: complete-content binding, predecessor reference, content addressing, no free text in security-relevant positions.
2. **Clarification versus correction distinction.** Open: whether the lineage records them as one transition kind with metadata or two. Pinned: whichever is chosen, the security obligations are identical, and the record always shows what changed.
3. **Recurring instructions.** Open: how explicit recurrence is expressed. Pinned: recurrence is a property of the original instruction's authenticated content, never of a later version, so no correction can convert one-shot into recurring.
4. **Halted-version expiry semantics.** Open: whether TTL expiry retires the version or the lineage. Pinned: expiry never executes anything, and expiry of a clarification window cannot silently produce an executable state.
5. **Cross-mandate lineages.** Open: whether an instruction lineage can reference multiple mandates. Pinned: if permitted at all, every mandate's evaluation is independent, and no lineage construct may merge their authority.

## 12. Acceptance criteria

The scenarios below become conformance vectors in both implementations before ratification, alongside the racing and supersession cases already pinned in the provenance design:

| Scenario | Required outcome |
|---|---|
| correction of an unclaimed authorized instruction | atomic invalidation; never a moment when both versions can dispatch |
| correction of a settled instruction | separate explicitly authorised operation; no mutation of settled fact |
| cancellation, then re-presentation under fresh transaction identity | refused: cancellation is final for the lineage |
| cancellation, then genuinely new instruction for the identical payment | permitted: payment prohibition would be a correctness bug, not a security feature |
| agent-originated correction | no such transition exists: malformed, refused, evidenced if attempted |
| correction without from-and-to disclosure | the confirmation surface requirement is violated; the act is incomplete |
| claim racing correction | exactly one outcome per section 7, evidenced in the order that occurred |
| two concurrent corrections of one version | first linearizes; second is malformed |
| repeated trivially-varied corrections | each evidenced with visible deltas; resource bounds cap churn; evaluation honest per version |
| one-shot lineage executing twice through fresh transaction identities | at most one execution ever completes |

## 13. Relationship to the research programme

#81 decides when lineages halt; this document assumes nothing about trigger logic beyond the existence of the HALTED state. #82 determines who may perform customer acts where the principal is not the actor, and how those acts are authenticated. #83 eventually authenticates instruction identity and content cryptographically, upgrading the defense-in-depth mechanisms here into strong ones. #70's disclosure surface renders the from-and-to readback. The provenance design's PENDING_CLARIFICATION is the transaction-level mirror of the HALTED lineage state. The measurement programme (#85, #86, #91) evaluates whether any of this works on humans, which is the only evaluation that matters: a lifecycle the customer cannot operate correctly is an elaborate way to be wrong with better records.
