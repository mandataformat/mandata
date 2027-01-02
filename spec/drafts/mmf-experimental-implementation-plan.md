# Consolidated experimental implementation plan

**Status:** draft plan, not normative. Implementation progress against the primitive inventory: P1 canonical serialization complete (merge `4cb3cf3`, PR #135); P2 domain-separated signatures complete (merge `cfe937a`, PR #137); P3 confidential commitments complete (merge `997820a`, PR #136); P4 trust registry and P5 revocation complete (merge `8d8ab2c`, PR #138, approved candidate `8036cb15aaedb5d1a41c4b668ce7c8e3c589c6ff`, 13/13 CI including verify-complete, frozen v0.6.0 baseline byte-exact on main at the merge). P6 evidence anchoring complete (merge `9762943`, PR #141, approved candidate `34b13dcf3cffd7185e6a265710bec9332e865b22`, contract PR #140 merged at `a533d23`, 13/13 CI on the exact approved candidate, frozen v0.6.0 baseline byte-exact on main at the merge). P7 lifecycle machinery complete (merge `bbfe5a8`, PR #146, approved candidate `d0317f39457a49a5d665f283c9c86da594161c83`, contract PR #144 merged at `ce41025`, three implementation review rounds resolving seven findings total, 13/13 CI on the exact approved candidate, frozen v0.6.0 baseline byte-exact on main at the merge). P8 freshness and replay protection design authorized; implementation pending. Stage 1 position: seven of eight primitives complete. This document plans the integrated experimental intent-assurance architecture as one composition rather than six mechanisms. Per the programme decision it identifies shared primitives before assigning work to individual mechanisms, because the interactions between these mechanisms are themselves a security surface and because duplicating canonicalization, registration, verification, lifecycle or evidence machinery across mechanisms would create exactly the divergence opportunities the architecture exists to close. Implementation begins only when the confidentiality and key-custody architecture settles; this plan exists so that when implementation begins, it begins coherently.

## 1. The dependency structure

```
stage 0  PROTECTED BASELINE
         v0.6.0 released; regression gate; baseline-change protection.
         Everything below must disable into byte-identical v0.6.0 behavior.

stage 1  SHARED TRUST AND CRYPTOGRAPHIC FOUNDATION
         agent identity, registration and key custody, role separation,
         confidentiality constructions, canonical artifact machinery.
         depends on: nothing experimental. blocks: everything.

stage 2  INSTRUCTION ASSURANCE
         field provenance, authenticated instruction identity,
         lifecycle lineage and supersession.
         depends on: stage 1 identity and canonical machinery.

stage 3  INDEPENDENT CONFIRMATION
         external approval authority, whole-instruction binding,
         atomic entitlement consumption.
         depends on: stage 2 instruction objects to approve.

stage 4  EXECUTION ACCOUNTABILITY
         authenticated rail evidence, agent outcome claims,
         independent reconciliation.
         depends on: stage 3 approved instructions to account for.

stage 5  INTEGRATED VALIDATION
         cross-language conformance, adversarial testing,
         concurrency testing, independent evaluation.
         depends on: everything; validates the composition, not the parts.
```

The staging is a dependency order, not a delivery order: nothing ships to any release channel until stage 5 validates the composition, per the standing rule that experimental mechanisms are unreleased until independently evaluated.

## 2. Shared primitives: the implementation unit inventory

Every mechanism design was written against interfaces. This section names the primitives those interfaces converge on. Each primitive is implemented once, owned once, tested once per language, and consumed by every mechanism that needs it. The conformance battery tests primitives directly, because mechanism-level tests cannot distinguish a mechanism defect from a primitive defect otherwise.

**P1. Canonical serialization.** Already production-proven in v0.6.0 for credentials and evidence. Every experimental artifact (instructions, provenance declarations, approval artifacts, presentation proofs, attestations, registration records) needs canonical byte representation with the same discipline: deterministic encoding, length-prefixing where concatenated, no floating point, no implementation-defined ordering. Extension of the existing machinery, never parallel construction. Cross-language byte-identity is the acceptance test.

**P2. Domain-separated signatures.** One signing and verification component parameterized by purpose separator, enforcing the PQ profile's discipline: signed profile identifiers, downgrade refusal, no insecure fallback. Consumed by credential issuance (existing), presentation proofs, approval artifacts, corrections, attestations, registration events. The separator registry is a single enumerated type shared across both languages, because separator collision is cross-artifact confusion.

**P3. Commitments, construction finalized.** The commitment primitive implements the confidentiality architecture's selected construction: randomized blinded commitments with purpose-scoped blinding factors, binding artifact purpose, format version, identity context, canonical content and a 256-bit secret factor in the nested length-prefixed canonical form. The interface obligations the architecture fixes: independent factors per independently disclosed commitment slot with deliberate reuse only where public equality verification requires it; factor custody per the architecture's lifecycle requirements; the capability-composition table treated as normative, in particular that commitment-plus-factor already enables candidate testing; claim-boundary recomputation from the actual dispatch context rather than copied commitments; and the algorithm-profile decision recorded per artifact class, SHA-256 under the trusted-committer assumption with SHA-384 or SHA-512 evaluation wherever commitments originate outside the deployment's trust boundary. Historical keyed destination commitments remain untouched per the migration covenant. Consumed by destination commitments (new confidential record types), instruction content, disclosure payloads and provenance identities, each with its factor scope per the architecture's table.

**P4. Registry: identity, keys, roles, versions.** One registration store model implementing the identity design's six-field record (stable identity, external reference, trust domain, key set, version, role), with the single-role binding rule, the class distinction, proof-of-control plus authorization ceremonies, and the rotation/replacement/reinstatement event taxonomy. Consumed by agent identity, confirmation authorities, attesting authorities, origination authorities. Four roles in one registry abstraction, because the cross-role refusal rules (INV-6, custody separation) are enforceable exactly once, in the registry, or nowhere. The qualification the consolidated review required: unified registration is a consistency mechanism for separation rules, not a consolidation of trust. It must not imply unified key custody (the registry records custody claims; it never holds keys), must not imply that registrations across roles share access-control posture (reading or administering one role's records grants no posture over another's), and must not become a single point whose compromise rewrites every separation it enforces, which means registry integrity is itself an evidence-committed, auditable surface.

**P5. Revocation and suspension state.** One queryable state component distinguishing key revocation, identity suspension, authority revocation and recovery, with declared freshness bounds and fail-closed unavailability semantics. Consumed by presentation verification, dispatch revalidation, approval verification, attestation verification. The designs' unanimous rule, that unavailability fails closed, is implementable once here or re-implemented wrong in four places.

**P6. Evidence chain extension.** The append-only chain exists in production. The experimental layer extends it with new record types carrying the new committed contexts (identity mode, provenance, disclosure commitments, attestation references) under the backward-compatibility covenant: disabled-experimental operation is byte-identical to v0.6.0. One extension mechanism with typed record versions, not six ad-hoc field additions.

**P7. Lifecycle state machinery.** Instruction lifecycle states, entitlement consumption, supersession lineage, revalidation points. The entitlement-conservation invariants span instruction binding, confirmation and settlement, so the state machine is one component with one transition table, property-tested for conservation, rather than three mechanisms each implementing fragments of the same lifecycle.

**P8. Freshness and replay.** Challenge generation, freshness windows, idempotent replay detection. One component, because replay resistance is a composition property: a presentation proof, an approval and an attestation that each implement their own freshness semantics invite cross-artifact confusion attacks.

## 3. Cross-document contradictions and resolutions required before implementation

The assessment the programme ordered. Each item is a resolution task in the plan, owned before any mechanism implementation begins.

**C1. Entitlement conservation, resolved to four independent state dimensions.** The confirmation design consumes at approval, the settlement design treats settlement as consuming, and the instruction-lifecycle design versions instructions. The consolidated review resolved the contradiction's shape: these are not competing accounts of one state but four independent state dimensions, each with its own conservation rules, and the implementation must model them separately because conflating any two is a double-spend or a stuck-payment construction.

| dimension | meaning | conservation rule |
| --- | --- | --- |
| approval artifact | records independent approval of a complete instruction | consumed atomically at the moment it grants authorization; never reusable thereafter under any outcome |
| execution entitlement | whether the instruction still permits an execution | reserved exclusively against one authorized attempt at a time; consumed by confirmed settlement |
| dispatch state | whether an attempt has been claimed, submitted or remains unresolved | dispatch authority cannot be duplicated; one live claimant per attempt |
| settlement state | authenticated observations of the actual financial outcome | append-only; observations accumulate, nothing is un-observed |

Two load-bearing distinctions the review stated exactly. Consuming an approval artifact is not the same as completing a payment: approval consumption is the irreversible spending of the customer's independent endorsement, and it happens before the world is asked to move money. And money moving is not the event that first establishes exclusivity over execution entitlement: exclusivity is established at reservation, before dispatch, because establishing it afterwards is how two attempts both believe they were the one. The transition invariants the consolidated state machine must enforce:

| transition | required invariant |
| --- | --- |
| confirmation | approval consumed atomically; execution entitlement exclusively reserved |
| claim | dispatch authority cannot be duplicated |
| settlement uncertain | entitlement remains unavailable for another attempt |
| authoritatively confirmed non-execution | safe release may occur under applicable authority and lifecycle policy |
| settlement confirmed | execution entitlement consumed |
| reversal or refund | financial outcome updated; original consumed entitlement remains consumed |
| correction | previous instruction retired atomically, subject to settlement safety |

The final rule, stated because everything else descends from it: a previously consumed approval artifact must never become reusable merely because a payment attempt failed. Failed attempts release or retain entitlements per the table; they never unspend approval, because approval was the customer's act and the world does not give it back. Resolution owned by the lifecycle primitive (P7) design task, with this table as its acceptance specification.

Five implementation requirements the consolidated review imposed on the state machine, each as exact as the table:

**Atomicity.** Approval consumption, entitlement reservation and authorization succeed together or leave no partial authority. There is no interleaving, crash point or error path in which approval is consumed but entitlement unreserved, or entitlement reserved against an authorization that does not exist. The three acts are one transition, implemented against the store with the store's transactional guarantees, and the transition either commits in full or leaves the prior authority-bearing state byte-identical. The byte-identity clause applies to authority-bearing state, not to evidence: an unsuccessful transition may still legitimately append a rejection record or security evidence record, because failures are themselves facts the audit trail must not lose. The precise invariant is therefore five-part: no partial authorization; no partial entitlement reservation; no incorrectly consumed approval; no success evidence for an uncommitted transition; and failure evidence preserved where applicable. The fourth and fifth parts are a pair: the evidence layer may record that a transition failed, never that it succeeded when it did not.

**Concurrency.** Competing workers cannot obtain execution authority over the same one-shot instruction. The reservation is a compare-and-claim operation against the authoritative store, not a read-then-write, because read-then-write is how two workers both win. This requirement is why the lifecycle primitive specifies store semantics rather than merely state semantics: in-memory correctness in a single process proves nothing about the multi-worker deployments the architecture is for.

**Recovery.** Crashes, restarts and expired worker leases cannot make settlement-uncertain entitlements available again. A worker that crashes holding a reservation does not free the entitlement: the reservation persists until settlement state resolves the attempt or the lease-expiry path resolves the reservation itself, and lease expiry transitions to uncertain, never to available, because a crashed worker may have dispatched. The dangerous direction is always the same and the design refuses it uniformly: nothing in recovery logic ever moves an entitlement backwards toward availability except the authoritatively-confirmed-non-execution path of the transition table.

The recovery requirement is incomplete without the stale-worker problem, which the consolidated review stated exactly: worker A claims an authorized attempt, pauses or loses connectivity, its lease expires and the attempt becomes uncertain, and then worker A resumes and attempts dispatch. The store's state transitions alone cannot prevent this, because the store cannot reach into the worker's outbound call to the rail. The implementation contract therefore requires three mechanisms together. First, fencing or equivalent dispatch-boundary protection: the dispatch path validates the attempt's current fencing token or lease generation against the authoritative store at the dispatch boundary itself, as close to the rail call as the integration allows, so a stale generation cannot pass a current check. Second, persistent attempt identifiers: every dispatch carries the same stable attempt identity end to end, so duplicates are detectable and reconcilable rather than indistinguishable. Third, rail idempotency where the rail offers it: idempotency keys derived from the persistent attempt identifier, so a duplicated dispatch against an idempotent rail collapses into one execution rather than two. Where the rail offers no idempotency, the residual risk is stated rather than hidden: fencing reduces the window, it does not close it, and settlement reconciliation exists precisely for what the window admits. Two corollaries are invariant. A lease expiry never justifies another dispatch while the original attempt's outcome remains unresolved, because expiry creates uncertainty, not safety. And partial execution never releases the original entitlement as though nothing happened: partial settlement is settlement evidence with its own discrepancy handling per the settlement design, and the entitlement consumes or retains per the transition table, never resets.

**Boundary revalidation.** Dependent components consume authenticated outcomes, but they revalidate freshness where required at authority-granting and dispatch boundaries, per the identity design's T-I3 and the confirmation design's freshness model. Consuming a recorded outcome as historical fact is always legitimate; consuming it as continuing eligibility requires revalidation at the boundary. The primitive therefore exposes two distinct query shapes, historical and current, and the conformance suite pins which boundary requires which.

**External execution honesty.** The architecture does not claim exactly-once financial execution across external payment rails merely because it guarantees exclusive internal entitlement. The internal guarantee itself must be stated precisely: at most one unresolved, dispatch-authorized attempt per one-shot entitlement at any time, never at most one attempt ever, because authoritatively confirmed non-execution can legitimately permit a subsequent, newly approved attempt. And what Mandata guarantees ends at the rail boundary: exclusive internal entitlement does not mean the rail executes at most once, because the rail is not Mandata's component and rails retry, duplicate and reverse on their own semantics. This is exactly why settlement accountability is a separate design: the internal guarantee prevents Mandata-caused duplication, and the settlement layer exists to detect and reconcile everything the rail does anyway. The implementation plan states this boundary in every acceptance criterion it affects, because overstating it is how integrators build exactly-once assumptions on at-most-once-authorization machinery.

**C2. Revalidation semantics across layers.** v0.6 revalidates credentials; identity revalidates presentation eligibility at dispatch; confirmation revalidates approval freshness. Whether these share one freshness epoch or independent clocks affects what an attacker can race. Resolution owned by P8.

**C3. Registry multiplicity.** Four designs each presume a registration concept (authorities, agents, adapters) with similar-but-not-identical fields. P4 unifies them, but the unification requires mapping each design's registration language onto the six-field record, and any field a design needs beyond the six is a design change to be fed back, not an implementation fork.

**C4. Evidence record versioning.** The compatibility covenant requires disabled-mode byte-identity, but the mechanisms add committed context. The versioned-record scheme (P6) must be designed so that mixed-version chains verify correctly forever, including the pre-experimental records the v0.5.0 fixtures pin.

**C5. Trust-domain scoping of evidence.** Identity evidence is domain-scoped; settlement evidence crosses organizational boundaries; provenance references third parties. What the chain commits about entities outside the deployment's trust domain is unresolved across designs. Resolution interacts with the confidentiality design's cross-principal dimensions.

## 3a. The cross-document invariant matrix

Every security invariant the merged designs establish, mapped to exactly one owning component with its enforcement point, its dependents and the shared conformance tests that pin it. The matrix is the plan's integrity instrument: an invariant without an owner does not survive implementation, and an invariant with two owners diverges. Where a mechanism-level component owns an invariant, the primitives it builds on are named in parentheses.

| invariant | owning component | enforcement point | dependent components | shared conformance tests |
| --- | --- | --- | --- | --- |
| identity restricts, never expands (INV-1 decision matrix) | eligibility evaluation (P4, P5) | evaluation path, prior to mandate checks | every mechanism consuming attribution | decision-matrix vectors, row by row |
| principal separation (INV-2) | P4 registry class distinction | registration refusal; verification refusal | confirmation authority, instruction lifecycle | cross-class presentation negatives |
| key continuity without restoration (INV-3) | P4 rotation events with P5 state | rotation and reinstatement ceremonies | all evidence consumers | rotation, replacement, reinstatement vectors |
| replay resistance across context, purpose, window (INV-4) | P8 freshness and replay | artifact verification | presentation, approval, attestation | substitution and transplantation batteries |
| delegation non-inheritance and posture floors (INV-5) | eligibility evaluation with P4 | presentation verification | delegation narrowing (production) | cross-key cross-identity negatives; child-as-bearer negatives |
| trust separation: key, role, control distinguished (INV-6) | P4 single-role binding | registration refusal; cross-role verification refusal | confirmation, attestation, origination | second-role and cross-role refusal vectors |
| fail-closed verification, no silent fallback (INV-7) | verification components with P5 | every verification path | all mechanisms | failure-class negatives; unsupported-mandatory negatives |
| confirmation quartet: no self-approval, whole-instruction binding, no authority amplification, invalidation on change | confirmation mechanism (P2, P7) | approval verification; entitlement consumption | instruction binding, settlement accountability | #82 conformance vectors plus composition vectors |
| entitlement conservation in four dimensions | P7 lifecycle state machine | every state transition in the table of section 3 | confirmation, settlement, correction | the transition invariant table as property tests, including adversarial interleavings |
| settlement authentication separated from reconciliation consistency | attestation intake (P2, P4) | evidence intake and recording | reconciliation, audit consumers | inversion test: implementations filtering reality by instruction fail outright |
| commitment discipline: recomputation capability, never decryption, stated per artifact | P3 commitment primitive | construction interface; verification material handling | evidence consumers, auditors, disclosure control | candidate-testing threat vectors per artifact class |
| disabled-mode byte-identity with frozen v0.6.0 | P6 evidence extension with the regression gate | build configuration and CI | the entire experimental layer | the frozen baseline battery, mandatory on every branch |
| authenticated origination uniqueness | instruction lifecycle (P4, P7) | instruction registration and identity assignment | confirmation, correction, settlement | duplicate-identity negatives; cross-authority uniqueness vectors |
| proposition-qualified provenance verification | provenance intake (P2, P1) | provenance declaration verification | instruction binding, disclosure, audit | missing-proposition negatives; wrong-proposition substitution vectors |
| supersession authorization | correction lifecycle (P7, P4) | correction acceptance | confirmation, dispatch, settlement | unauthorized-correction negatives; retired-instruction dispatch refusal |
| material payment binding | whole-instruction commitment (P1, P3) | approval verification; dispatch boundary | confirmation, settlement reconciliation | amount, destination and rail substitution negatives across every artifact |

Two reading rules. First, dependents are consumers that fail closed when the invariant fails, not components permitted to reimplement the check: enforcement happens exactly once, at the enforcement point, and dependents consume the outcome. Second, the matrix is maintained as a living section of this plan: any merged design revision adding an invariant must extend it before implementation of that design begins, which makes invariant-drift a planning failure visible before it becomes an implementation defect.

## 4. Stage acceptance criteria

**Stage 1 acceptance.** Stage 1 is the entire shared trust and cryptographic foundation, so its acceptance must cover every primitive, not only identity. No stage 2 through 4 work builds on partially verified primitives. Explicit conformance required per primitive:

| primitive | stage 1 acceptance obligation |
| --- | --- |
| P1 canonical serialization | golden vectors byte-identical across languages for every experimental artifact type; ordering, encoding and length-prefixing negatives pass |
| P2 domain-separated signatures | cross-purpose substitution refused; signed profile identifiers enforced; downgrade refusal and no insecure fallback pinned |
| P3 commitments | the finalized construction per the approved confidentiality architecture, byte-identical vectors, candidate-testing and transplant negatives |
| P4 registry | registration, rotation, replacement, reinstatement ceremonies in both implementations; single-role and class separation refusals identical; registry integrity evidence-committed and auditable |
| P5 revocation and suspension | all state distinctions queryable; declared freshness bounds enforced; fail-closed unavailability in both languages |
| P6 evidence versioning | mixed-version chains verify; disabled-mode byte-identity under the regression gate; pre-experimental fixtures still verify |
| P7 lifecycle machinery | the transition table implemented with compare-and-claim store semantics; conservation proven under property tests including adversarial interleavings |
| P8 freshness and replay | cross-artifact replay refused; window boundary behavior identical in both languages |

Identity-specific criteria unchanged: registration, rotation, revocation and presentation verification in both languages; the INV-1 decision matrix and all separation vectors pass; cross-role and cross-class binding refused identically.

**Stage 2 acceptance.** Instruction objects canonical byte-identical across languages; provenance fields hash-bound; lifecycle transitions conserve entitlement under property testing including adversarial interleavings; supersession lineage verifiable from evidence alone.

**Stage 3 acceptance.** Approval artifacts verify against whole-instruction commitments; the separation of approval from presentation is enforced at all three of the levels the identity design distinguishes: key separation (agent-presentation keys are cryptographically incapable of satisfying the approval role, mechanically refused in both implementations identically), role separation (the registry refuses key reuse and cross-role binding across the presentation and approval roles), and control separation (the controlling entities behind the two roles are distinct, with the registration ceremony, custody claims and approval-interface governance the identity and confirmation designs specify, because mechanical enforcement covers the first two levels and genuine independence of actors depends on all three); clamping disclosure divergences detected; approval freshness enforced at dispatch.

**Stage 4 acceptance.** Attestation authentication and reconciliation consistency separated as designed; the inversion test passes (implementations filtering reality by the instruction fail conformance); duplicate-delivery idempotency proven; the six replay and conflict vectors pass in both languages.

**Stage 5 acceptance.** The full cross-language battery byte-identical modulo documented divergences; adversarial concurrency campaigns show no conservation violation; independent evaluation per the measurement programme; the disabled-mode regression gate green throughout, which is the standing proof that the experimental layer is an addition and not a replacement. The test plan for the lifecycle and state machinery specifically includes, per the consolidated review: multi-worker concurrency campaigns (parallel claims against the same one-shot instruction across processes, not merely threads); fault injection at every transition boundary (crashes between consumption and reservation, between reservation and dispatch, between dispatch and settlement observation); restart recovery (worker death holding reservations, store restarts, lease expiry during settlement uncertainty); partial settlement scenarios per the settlement design's discrepancy classes; conflicting authenticated evidence from multiple registered authorities; and Python-TypeScript state-transition equivalence, the same scripted transition sequences producing byte-identical state histories in both implementations, because a state machine that diverges across languages is two state machines sharing a specification's vocabulary. The confidentiality architecture additionally imposes its Stage 1 security floor as shared conformance: independent blinding producing distinct commitments; factor disclosure scoped to its reuse group and no wider; wrong-preimage and wrong-factor rejection; transplant rejection; copied claim commitments failing the dispatch conformance test; confidential-store write failure never producing unsupported execution authority; cross-tenant disclosure refusal; material loss degrading capability down the defined ladder; storage-key rotation preserving verifiability where opening material is retained; and the write-composition fault-injection interleavings, commitment recorded with persistence failing before the authority transition, store failure after it, crashes between any two of the four acts, each checked against the ordering contract rather than process survival.

## 5. Cross-language conformance requirements

One battery format for all stages, extending the frozen-baseline pattern: scripted deterministic operation sequences in both languages, output-compared byte-exactly, divergences require documented intentional status in a manifest. The manifest exception applies only to implementation-specific representation differences. Security decisions are never divergent: the following properties are absolute cross-language parity requirements, and no manifest entry may legitimize a difference in any of them.

| security property | required parity |
| --- | --- |
| credential and artifact verification | identical acceptance and rejection on every input |
| scope and authority checks | identical decisions |
| approval consumption | identical entitlement effects |
| lifecycle transitions | identical security-relevant state |
| canonical signed bytes | byte-identical |
| revocation and expiry | identical boundary behavior |

A divergence manifest that absorbs a security inconsistency is a defect in the conformance system, not documentation of a difference: the rule is that security outcomes are the specification, and two implementations reaching different security outcomes on the same input are two different systems regardless of what either document says. Every primitive has golden vectors generated once and verified in both directions. The documented v0.6.0 divergence pattern (integral floats, implementation paths) is the template: divergences are named, enumerated and justified in the manifest, never discovered in CI. Conformance runs in CI on every experimental branch, and the frozen v0.6.0 regression gate remains mandatory on the same branches, because composition safety means both the new behavior being correct and the old behavior being untouched.

## 6. What this plan deliberately does not contain

No timelines, because the dependency structure rather than the calendar governs. No mechanism-level implementation detail, because the merged designs already carry it and this plan's job is composition. No confidentiality construction detail beyond referencing the approved architecture, which this plan depends on rather than restates. No runtime implementation yet, per the standing instruction.
