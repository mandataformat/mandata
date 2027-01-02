# P7 lifecycle state machinery: interface contract and threat model

**Status:** draft for design review, not normative. Nothing herein is implemented. This document is the interface contract and threat model for the seventh shared primitive of the experimental implementation plan, prepared against the six completed primitives per the programme direction. Implementation begins only when this document is approved, following the review discipline P6 established: findings resolved in the document first, implementation authorized separately, code-level review mandatory before merge. The source designs this contract consolidates are the clarification lifecycle proposal (revision 3, issue #89), the confirmation authority proposal (issue #82), the outcome attestation proposal (issue #62), the settlement accountability threat model (#120) and the consolidated implementation plan's invariant matrix. Where this contract and a source design disagree, the disagreement is a review finding to be resolved here, never an implementation fork.

## 1. What exists

**Production lifecycle (frozen v0.6.0, protected).** The transaction lifecycle tracks payment attempts keyed by transaction identity: AUTHORIZED, CLAIMED, SETTLED, VOIDED, DENIED, PENDING_CONFIRM. Transitions serialize under the store's atomic transaction discipline (`BEGIN IMMEDIATE` in the SQLite reference), dispatch binds one claim and one rail submission per transaction identity, and idempotent replay returns recorded decisions exactly. This machinery is security-critical production behavior and does not change. What it deliberately lacks, per the clarification design's gap analysis: any representation of the instruction an attempt serves. Instructions can be ambiguous, clarified, corrected, cancelled or confirmed, and none of those are properties of how a payment moved.

**The six completed primitives.**

- **P1 canonical serialization** (merged, PR #135): deterministic byte representation, length-prefixing, closed encodings, cross-language byte-identity proven through golden vectors.
- **P2 domain-separated signatures** (merged, PR #137): purpose-separated signing and verification with signed profile identifiers, downgrade refusal, no insecure fallback.
- **P3 confidential commitments** (merged, PR #136): randomized blinded commitments with purpose-scoped factors, candidate-testing capability composition, recomputation at claim boundaries.
- **P4 trust registry** (merged, PR #138): the six-field registration record, single-role binding, class distinction, rotation/replacement/reinstatement ceremonies, proof-of-control plus authorization.
- **P5 revocation and suspension** (merged, PR #138): queryable state distinctions with declared freshness bounds and fail-closed unavailability.
- **P6 evidence anchoring** (merged, PR #141): trust-sequence chains, independently retained checkpoints, medium-authenticated anchor artifacts, time-provenance-tiered freshness assurance, availability-safe composition, independent audit reconstruction.

Every one of these is a consumed interface below. P7 implements none of their functions again, because the implementation plan's founding rule applies unchanged: an invariant with two owners diverges.

## 2. The conservation gap P7 closes

The production lifecycle guarantees that one transaction identity cannot dispatch twice. It cannot guarantee that one instruction cannot execute twice, because transaction identity is not instruction identity: legitimate retries, independent re-proposals and adversarial probing all produce multiple transaction identities referencing one customer intent. The clarification design established the shape of the hole precisely: a system treating a correction as just another instruction has no defence against losing track of which instruction is live, and a crash between claim and settlement confirmation manufactures a second execution opportunity out of uncertainty if the machinery treats unresolved as failed.

The consolidated review resolved the central design contradiction, entitlement consumption, into four independent state dimensions, and that resolution is normative here:

| dimension | meaning | conservation rule |
| --- | --- | --- |
| approval artifact | records independent approval of a complete instruction version | consumed atomically at the moment it grants authorization; never reusable thereafter under any outcome |
| execution entitlement | whether the instruction still permits an execution | reserved exclusively against one authorized attempt at a time; consumed by confirmed settlement |
| dispatch state | whether an attempt has been claimed, submitted or remains unresolved | dispatch authority cannot be duplicated; one live claimant per attempt |
| settlement state | authenticated observations of the actual financial outcome | append-only; observations accumulate, nothing is un-observed |

Conflating any two of these is a double-spend or a stuck-payment construction. Consuming approval at settlement rather than at authorization leaves approval reusable across racing authorization attempts. Treating dispatch claim as entitlement consumption strands entitlements forever when claims crash before resolution. Treating settlement observation as reversible lets a fabricated reversal argue entitlement restoration. The dimensions are independent because their failure shapes are independent, and the state machine models them separately because no correct implementation can avoid doing so.

## 3. Threat model

### 3.1 Actors

**A1. The confidently wrong agent.** The design centre inherited from the clarification proposal: an agent that misreads an instruction and then mismanages the correction of its own misreading. Operationally legitimate, authority-granting-incapable: it may propose interpretations, request clarification, transport authenticated customer acts and dispatch authorized transactions, and it must never independently originate an authority-granting transition or modify an authenticated customer instruction.

**A2. The strategically confused or adversarial agent.** Probes for second execution opportunities through fresh transaction identities, races claims against corrections, nags principals with serial trivially-varied corrections, presents replayed decisions as continuing permissions, and exploits crash windows to manufacture ambiguity about what executed. Runs correct protocol code while doing all of this.

**A3. The manipulated customer.** Produces genuine, authenticated corrections of payments they do not understand. Out of the state machine's reach by epistemic necessity, bounded honestly in section 8: evidence records artifacts and acts, never minds.

**A4. The store operator.** Inherited from P6's analysis with unchanged force: controls the backing store, able to fabricate, omit, truncate and selectively disclose. The lifecycle state is exactly the kind of state whose manipulation profits the operator, because retiring a cancellation or resurrecting a consumed entitlement is worth money. Closure is composition, not reimplementation: lineage events are canonical artifacts admitted to the P4/P5 trust sequence and anchored under P6, so the integrity guarantees this contract states are always statements about anchored, checkpointed history, and operator-side manipulation of unanchored lifecycle state degrades assurance under the P6 cadence policy rather than succeeding silently.

**A5. External rail adversaries and rail uncertainty.** Whether money moved is a fact of the payment rail, not of the store. Database atomicity is not payment-rail atomicity, and this contract never confuses them. The rail's truth arrives through authenticated settlement evidence per the attestation design's asymmetry: a signed agent claim is never settlement evidence, however well-formed its signature.

### 3.2 Attack classes and required closures

| # | attack | closure this contract requires |
| --- | --- | --- |
| T1 | double execution through fresh transaction identities | one-shot lineage semantics enforced at every authority-granting boundary against authoritative persisted state; at most one execution ever completes per non-recurring lineage, across versions, identities, crashes and restarts |
| T2 | correction treated as silent edit | instructions are immutable versions in a content-addressed lineage; nothing is ever edited in place because there is nothing to edit; retirement, not the existence of a successor, is what unexecutes the superseded version |
| T3 | claim racing correction | serialization under one authoritative store discipline so any interleaving linearizes to exactly one local order, with the order evidenced; the claimed-settlement-uncertain row governs the losing correction, never a fresh dispatch basis |
| T4 | crash-window execution laundering | unresolved is never failed: crash between claim and settlement confirmation produces blocked-until-reconciliation, and recovery reconstructs from durable state rather than assuming; inconsistency fails closed toward reconciliation |
| T5 | approval reuse across racing authorizations | approval consumption is atomic with the authorization it grants, in one store transition, so a consumed approval cannot authorize again under any outcome including rollback of what it authorized |
| T6 | approval transplant across versions | approval binds the exact instruction version; supersession of the version invalidates outstanding approvals exactly as it invalidates the instruction, and retirement re-verification at confirm() and claim() refuses them independently |
| T7 | cancellation revival | cancellation is terminal for the lineage under every transaction identity and any actor; a genuinely new instruction for an identical payment is a new lineage, and the machine must tell these apart though they differ in nothing the gate can see except provenance and authentication |
| T8 | denial laundering through incremental mutation | the three legs of section 5.4: authenticated instruction identity, independently authorized transitions, deterministic re-evaluation of every version on its own merits; no similarity metric is ever a security boundary |
| T9 | authority amplification through correction | no correction, clarification or confirmation expands the mandate envelope; evaluation is per-version against the same immutable envelope, so the property is a consequence the lifecycle cannot avoid rather than a rule it must remember |
| T10 | multi-worker divergent serialization | lifecycle decisions evaluate against authoritative persisted state, never process-local caches; compare-and-claim store semantics pin linearization as a deployment property, not a process accident |
| T11 | resource exhaustion converting to authorization | bounded halted lineages and TTL; exhaustion fails toward non-execution always, because the opposite hands the adversary a clarification-bypass primitive wearing denial-of-service vocabulary |
| T12 | entitlement restoration through fabricated reversal | settlement state is append-only authenticated observation; nothing is un-observed, and reversal evidence is new input to reconciliation, never an eraser |
| T13 | replayed authorization as continuing permission | a recorded authorization is a historical fact, not a continuing permission; executability is evaluated at the boundary against current lineage state, per the three checks of section 5.3 |
| T14 | disabled-mode drift | the frozen v0.6.0 regression gate is mandatory on every branch; production transaction lifecycle behavior is byte-identical with the experimental layer disabled |
| T15 | lifecycle history rewriting by the store operator | lineage events admitted to the P4/P5 trust sequence and anchored under P6; manipulation of unanchored state degrades assurance per the P6 cadence composition, fail-closed where authority depends on it |

### 3.3 The honest limitations, preserved

1. **The state machine cannot know what the customer meant.** It knows what was recorded, authenticated to whatever standard the deployment achieves. A manipulated customer producing genuine corrections produces genuine, honestly recorded wrong payments, and no transition table prevents it.
2. **The actor wall is only as strong as customer-act authentication.** Until whole-instruction cryptographic binding (#83) and external confirmation authority (#82) land, a correction arriving over a channel the agent controls is the agent's claim about the customer. This contract specifies what the acts must establish; the authentication strength is the deployment's, stated rather than assumed.
3. **Integration-minted lineage identities are defense-in-depth** until instruction identity is cryptographically authenticated; budget bounds remain the hard backstop, exactly as the provenance design stated.
4. **Local serialization is not rail atomicity.** The store can guarantee a correction and a claim do not both acquire authority locally; it cannot guarantee money moves exactly once on an external rail. That guarantee belongs to rail-side idempotency and authoritative settlement reconciliation, which are outside this primitive's ownership.
5. **Storage growth, validation cost and evidence cost remain exhaustion surfaces** even with bounded pending counts; the bounds convert unbounded failure into bounded degradation, not into absence of cost.

## 4. Interface contract

### 4.1 Entities, identities and the lineage model

**An instruction is an immutable, versioned object. A lineage is the ordered sequence of versions descending from one original instruction.** Version 1 is the customer's initial instruction as interpreted. A clarification or correction produces version N+1 referencing exactly the version it supersedes, carrying complete corrected content never a delta, and recording what changed. The lineage has exactly one live version, the head; recording version N+1 atomically retires version N in the same store transition, and retirement is what makes the superseded version unexecutable.

| entity | identity | mutability |
| --- | --- | --- |
| instruction version | content-addressed identifier binding complete content, lineage position and predecessor, computed under P1 canonical discipline | immutable once recorded |
| lineage | lineage identifier established by the original instruction, inherited by every version | head pointer and lineage state move; the identifier is stable |
| transaction | transaction identity, production semantics unchanged | follows the frozen enforcement lifecycle |

One-shot semantics attach to the lineage: unless the original instruction's authenticated content is explicitly recurring, at most one execution ever completes against the lineage however many versions it passes through and however many transaction identities reference it. Recurrence is a property of the original instruction's authenticated content, never of any later version, so no correction converts one-shot into recurring.

**No lineage has a singular associated transaction, and every rule is quantified over the full set.** Multiple transaction identities may reference one version. Every lineage transition's transaction-layer effect applies to every outstanding execution opportunity referencing the affected version or lineage: every authorization, pending confirmation, pending clarification and claim under any transaction identity. A transition invalidating only one of several outstanding authorizations is a second-dispatch channel wearing lifecycle vocabulary, and no reading of any rule produces that outcome. This quantification is a conformance property, not a commentary.

**The relationship between lineage state and transaction state is directional.** Transactions serve versions; lineages never serve transactions. A transaction referencing a retired, cancelled or superseded version is malformed input refused before evaluation. A lineage transition never rewrites transaction history; it constrains what transactions may do next, per the state-dependent table.

### 4.2 The four-dimension state model

The state machine is one component with one transition table, implementing the four dimensions of section 2 as separately conserved state:

**Approval artifacts.** An approval artifact is a version-bound, content-bound record of independent approval, verified under P2 with its authority registration resolved through P4. Consumption is atomic with the authorization it grants: one store transition both consumes the artifact and records the authorization it powered, so a crash cannot leave the artifact unconsumed while its effect persists, nor consumed without effect. Consumption is final under every outcome, including subsequent rollback, voiding or failure of what it authorized. An approval artifact is never reusable, never transferable across versions and never valid against a retired version regardless of the state of the lineage that replaced it.

**Execution entitlement.** The three-part invariant is normative: no one-shot lineage ever carries multiple simultaneously exercisable entitlements; no unresolved execution is ever bypassed; no successfully completed instruction ever executes again. The binding treatment table, carried verbatim from the lifecycle design:

| previous payment state | replacement treatment |
| --- | --- |
| authorized but unclaimed | invalidate the previous authorization atomically; evaluate the replacement on its own merits |
| claimed, outcome unknown | block the replacement until authoritative reconciliation; uncertainty is never a dispatch basis |
| authoritatively established as not executed | fresh evaluation permitted, subject to lineage state and policy |
| successfully settled | the lineage is permanently consumed; any further payment is a separate explicitly authorised operation |
| cancelled or expired lineage | no replacement execution under that lineage, however presented |

**Dispatch state.** Production dispatch binding is unchanged: one claim, one rail submission, keyed by transaction identity. The lifecycle adds exactly one rule: dispatch authority acquisition re-verifies lineage executability at the claim boundary, so dispatch state and lineage state can never diverge in the direction of execution.

**Settlement state.** Append-only authenticated observations. Settlement evidence arrives through the attestation layer's discipline: agent-signed outcome statements are claims input to reconciliation, never authoritative evidence; rail-attested evidence is authenticated observation, never un-observed once recorded. The lifecycle consumes settlement state as an input to entitlement resolution and never writes it: observation authentication is the attestation layer's ownership, and the separation of settlement authentication from reconciliation consistency is absolute in both directions, including the inversion test's rule that reality is never filtered by the instruction.

### 4.3 Lineage states, transitions and boundary re-verification

States: ACTIVE, HALTED, SUPERSEDED (terminal per version), CANCELLED (terminal per lineage), EXECUTED (terminal per non-recurring lineage), EXPIRED (terminal per the expiry semantics of section 4.5).

| transition | actor class | atomic obligations |
| --- | --- | --- |
| propose | agent, operational | lineage record created; the version immutable from creation |
| halt | evaluation-time trigger, operational | the transaction entering pending-clarification and the lineage halt are one atomic act |
| clarify / correct | customer or authenticated authority, authority-granting | new version recorded, predecessor retired, transaction-layer effects per the supersession table, all one atomic act; the machine does not distinguish filling gaps from changing values because the security obligations are identical |
| cancel | customer or authenticated authority, authority-granting | lineage terminal; transaction-layer effects per the table; irrevocable |
| confirm | per the confirmation layer, authority-granting | production PENDING_CONFIRM semantics, unchanged |
| expire | clock | TTL lapse, evidenced, terminal |

**The state-dependent supersession table is carried verbatim and binding.** When a lineage transition retires a version, every transaction referencing that version under every transaction identity is treated by its actual state: provenance-pending becomes terminal cancellation of the pending record with fresh evaluation of the new version permitted; approval-pending cancels and releases the reservation atomically; authorized-unclaimed invalidates the authorization atomically before any replacement is authorized, never a moment when both can dispatch; claimed-settlement-uncertain blocks the replacement until authoritative reconciliation establishes the outcome; settled makes the correction a separate explicitly authorised operation, never a mutation of what settled. A correction is never proof that the earlier payment did not execute.

**Retirement is re-verified at every authority-granting boundary.** At confirm() and at claim(), independently of each other and of how the decision is presented, the gate verifies all three of: the referenced instruction version remains the current eligible head of its lineage; the lineage is in no execution-blocking state; and no incompatible execution entitlement has been consumed for the lineage. A replayed decision returns the historical record exactly as the enforcement lifecycle requires, and confers no dispatch authority when any check fails: executability is evaluated at the boundary against current lineage state, never inherited from the recorded decision. This is the present-tense discipline P5 applies to revocation, extended to the object the transaction serves, and it is the same revalidation-point obligation the implementation plan assigns this primitive.

### 4.4 Concurrency: compare-and-claim against authoritative state

Lifecycle decisions evaluate against authoritative persisted state, never against process-local copies. The transition operations are compare-and-claim in shape: each transition reads the current committed state inside the store's serialization discipline, verifies its preconditions against that state and commits atomically, so two workers linearize to exactly one order for any racing pair. Linearization is a property of the deployment's store serialization, not of any process, and the implementation must demonstrate decisions taken against persisted shared state before any deployment may claim multi-worker conformance, because the pre-existing parity-work limitation is directly load-bearing: processes sharing one store do not immediately observe each other's in-memory state, and a lifecycle check evaluated over a process-local copy can serialize correctly per process and diverge across them.

The mandatory racing shapes, each a conformance vector: claim races correction, exactly one outcome evidenced in the order that occurred; clarification races expiry, whichever linearizes first decides and a late act never revives; concurrent corrections of one version, the first linearizes and the second is malformed because its referent is already retired; concurrent cancellation and confirmation; restart after entitlement consumption; stale in-memory state attempting to authorize against a retired instruction.

### 4.5 Resource constraints and expiry

Halted lineages carry TTL; clarification windows close. Per-chain concurrent halted lineages are bounded, with the bound part of trusted policy or gate configuration, and reaching the bound refuses new halts. **Exhaustion fails toward non-execution, never toward authorization**: when clarification is mandatory but capacity is exhausted, the request remains non-dispatchable, full stop, while unrelated independently eligible transactions continue normally. Expiry never executes anything, and expiry of a clarification window cannot silently produce an executable state. Evidence retention is absolute, because the pattern of halting, correcting and cancelling is itself the audit signal distinguishing agents that ask from agents that never do.

### 4.6 Evidence integration

Every lineage event is a canonical artifact under P1 discipline: proposal, halt, clarification or correction binding predecessor and successor version digests, cancellation, confirmation, expiry, execution. The content-addressed identifiers mean the evidence commits to exactly what each version said. Events enter the P4/P5 trust sequence as committed events and are anchored under P6, inheriting its five-field authenticated context, its time-provenance tiers and its cadence composition without modification. What evidence can and cannot establish is stated exactly as the lifecycle design states it: what was recorded as the customer's instruction, what interpretation the agent proposed, what corrected content the authenticated customer or authority approved, which version was evaluated and executed. Evidence cannot establish the customer's actual mental intent or comprehension, and no interface, output or documentation of this primitive may imply otherwise.

## 5. Security properties and their ownership

### 5.1 The eight lifecycle invariants, mandatory conformance

Carried verbatim from the lifecycle design as the primitive's acceptance floor:

1. A superseded instruction cannot regain execution authority, under any transaction identity, after any crash or restart, through any sequence of further corrections.
2. A cancelled instruction cannot be revived by anyone, including the agent, including the customer through the same lineage; only a genuinely new lineage carries new authority.
3. Approval of an earlier version cannot authorize a corrected version: confirmation binds the exact version it approved, and a correction recorded after approval invalidates the approval exactly as it invalidates the instruction.
4. Repeated transaction identities cannot multiply execution entitlement: one-shot semantics hold across versions, transaction identities and restarts.
5. An unresolved payment cannot be treated as a failed payment: crash or uncertainty between claim and settlement confirmation produces a blocked-until-reconciliation state, never a fresh execution opportunity.
6. Correction cannot expand mandate authority: every version is evaluated against the same immutable envelope, and no lifecycle construct relieves it.
7. Instruction state, transaction state, reservations and corresponding evidence remain consistent across crashes and restarts: recovery reconstructs, never assumes, and inconsistency fails closed toward reconciliation.
8. Concurrent claims, corrections and cancellations serialize across all workers sharing the authoritative store: linearization is a property of the deployment's store serialization, not of any single process.

### 5.2 Denial non-laundering, three legs

Authenticated instruction identity, independently authorized transitions, deterministic re-evaluation of every version on its own merits. The actor wall is the second leg, not the whole structure. The normative scenario table is carried verbatim: agent modification of a denied instruction is refused as a transition that does not exist; independent customer correction evaluates fresh on merits; confirmation exceeding the mandate limit denies because confirmation never expands the envelope; a new transaction identity for a consumed instruction refuses as duplicate execution; an invented instruction identity rejects unless independently authenticated; a genuinely separate customer instruction is permitted, because payment prohibition is not a security feature. No outcome ever depends on measuring how similar two instructions are: semantic similarity is probabilistic, authorization is deterministic, and similarity can never be a security boundary.

### 5.3 Ownership boundaries, explicit

| component | owns | explicitly does not own |
| --- | --- | --- |
| P7 lifecycle state machinery | the four-dimension transition table; lineage state and versioned immutability; supersession atomicity; boundary re-verification of executability; conservation under concurrency; recovery reconstruction of lifecycle state | trigger logic deciding when to halt (#81); authentication of customer acts (#82); whole-instruction cryptographic binding (#83); rail reconciliation (#62/#63); attestation artifact formats (#62) |
| P1 | canonical bytes of every lineage artifact and version identifier | any lifecycle semantics |
| P2 | signature verification of authenticated acts, with separator registration | any decision about what a signature authorizes |
| P3 | confidential instruction content commitments and their custody discipline | any lifecycle semantics |
| P4 | actor identity, role binding, registration validity of authorities | any lifecycle decision |
| P5 | revocation and suspension state consulted during revalidation | lifecycle state itself |
| P6 | integrity assurance, anchoring and audit of the committed sequence | any lifecycle semantics; P6 authenticates history, never interprets it |
| production enforcement lifecycle | transaction states, dispatch binding, mandate envelope evaluation | instruction lineage; the production layer consumes lineage state as an input at defined boundaries |

The reading rule is the implementation plan's: dependents consume outcomes and fail closed; enforcement happens exactly once at the owning point. A dependent reimplementing a check is a divergence defect, not defense in depth.

## 6. Conformance requirements

**Cross-language parity, absolute.** Scripted deterministic transition sequences produce byte-identical state histories in both implementations: state machine outputs are the specification, and two implementations reaching different security outcomes on the same input are two different systems regardless of what either document says. Canonical lineage artifacts are golden-vectorized byte-identically across languages under the P1 discipline. No divergence manifest entry may legitimize any difference in transition outcomes, conservation effects, refusal behavior or boundary behavior.

**Property-tested conservation.** The transition invariant table is property-tested, including adversarial interleavings: randomly ordered valid and invalid transition attempts against arbitrary lineage shapes conserve all four dimensions in every dimension-specific sense, in both languages.

**Fault injection at every transition boundary.** Crashes between approval consumption and reservation, between reservation and dispatch, between dispatch and settlement observation: each window demonstrates the blocked-until-reconciliation or atomic-recovery behavior the table requires, never a manufactured execution opportunity. Restart recovery covers worker death holding reservations, store restarts and lease expiry during settlement uncertainty, with recovery reconstructing from durable state and inconsistency failing closed toward reconciliation.

**Multi-worker concurrency campaigns.** Parallel claims against the same one-shot lineage across processes, not merely threads, per the implementation plan's stage 5 test surface, demonstrated against shared persisted state.

**The acceptance scenario table, carried verbatim.** Correction of an unclaimed authorized instruction invalidates atomically with never a moment both versions can dispatch; correction of a settled instruction is a separate explicitly authorised operation with no mutation of settled fact; cancellation then re-presentation under fresh transaction identity refuses; cancellation then genuinely new instruction for the identical payment permits; agent-originated correction does not exist as a transition; correction without from-and-to disclosure is incomplete; claim racing correction produces exactly one outcome evidenced in order; two concurrent corrections of one version linearize the first and malform the second; repeated trivially-varied corrections are evidenced with visible deltas under resource bounds; one-shot lineage executing twice through fresh transaction identities completes at most one execution ever.

**The frozen v0.6.0 regression gate, mandatory on every branch.** Production transaction lifecycle behavior is byte-identical with the experimental layer disabled, permanently.

## 7. What this contract deliberately does not contain

No trigger logic: when a lineage halts is #81's design surface, and this contract assumes nothing beyond the existence of the HALTED state. No customer-act authentication mechanism: what the acts must establish is specified, the channel and cryptography are #82 and #83. No attestation or reconciliation formats: settlement state is consumed as an owned-elsewhere input. No provider-specific store implementation: the compare-and-claim discipline is stated as obligations any backing store must meet. No timelines: the dependency structure governs. No implementation: this document exists so that when implementation begins, it begins coherently, reviewed and authorized separately per the programme's standing discipline.
