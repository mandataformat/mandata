# Consolidated experimental implementation plan

**Status:** draft plan, not normative, nothing implemented. This document plans the integrated experimental intent-assurance architecture as one composition rather than six mechanisms. Per the programme decision it identifies shared primitives before assigning work to individual mechanisms, because the interactions between these mechanisms are themselves a security surface and because duplicating canonicalization, registration, verification, lifecycle or evidence machinery across mechanisms would create exactly the divergence opportunities the architecture exists to close. Implementation begins only when the confidentiality and key-custody architecture settles; this plan exists so that when implementation begins, it begins coherently.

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

**P3. Commitments, held abstract.** The commitment primitive for low-entropy content. Per the consolidated review this primitive stays abstract until the confidentiality architecture selects and justifies the construction: keyed commitments are the production precedent for destinations, not a premature standard for every artifact, because artifacts differ in entropy, audience and exposure and the wrong uniformity would either overexpose low-entropy content or overcomplicate high-entropy handling. What the primitive fixes now is the interface shape: parameterized by purpose, rotation-aware verification, explicit statement of what possession of verification material enables (recomputation and candidate testing, never decryption). What it deliberately does not fix is the construction. Consumed eventually by destination commitments (existing production use), instruction content, disclosure payloads, provenance identities, each per its own analysis.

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

**Atomicity.** Approval consumption, entitlement reservation and authorization succeed together or leave no partial authority. There is no interleaving, crash point or error path in which approval is consumed but entitlement unreserved, or entitlement reserved against an authorization that does not exist. The three acts are one transition, implemented against the store with the store's transactional guarantees, and the transition either commits in full or leaves the prior state byte-identical.

**Concurrency.** Competing workers cannot obtain execution authority over the same one-shot instruction. The reservation is a compare-and-claim operation against the authoritative store, not a read-then-write, because read-then-write is how two workers both win. This requirement is why the lifecycle primitive specifies store semantics rather than merely state semantics: in-memory correctness in a single process proves nothing about the multi-worker deployments the architecture is for.

**Recovery.** Crashes, restarts and expired worker leases cannot make settlement-uncertain entitlements available again. A worker that crashes holding a reservation does not free the entitlement: the reservation persists until settlement state resolves the attempt or the lease-expiry path resolves the reservation itself, and lease expiry transitions to uncertain, never to available, because a crashed worker may have dispatched. The dangerous direction is always the same and the design refuses it uniformly: nothing in recovery logic ever moves an entitlement backwards toward availability except the authoritatively-confirmed-non-execution path of the transition table.

**Boundary revalidation.** Dependent components consume authenticated outcomes, but they revalidate freshness where required at authority-granting and dispatch boundaries, per the identity design's T-I3 and the confirmation design's freshness model. Consuming a recorded outcome as historical fact is always legitimate; consuming it as continuing eligibility requires revalidation at the boundary. The primitive therefore exposes two distinct query shapes, historical and current, and the conformance suite pins which boundary requires which.

**External execution honesty.** The architecture does not claim exactly-once financial execution across external payment rails merely because it guarantees exclusive internal entitlement. What Mandata guarantees ends at the rail boundary: exclusive internal entitlement means at most one attempt is dispatched with authority, never that the rail executes at most once, because the rail is not Mandata's component and rails retry, duplicate and reverse on their own semantics. This is exactly why settlement accountability is a separate design: the internal guarantee prevents Mandata-caused duplication, and the settlement layer exists to detect and reconcile everything the rail does anyway. The implementation plan states this boundary in every acceptance criterion it affects, because overstating it is how integrators build exactly-once assumptions on at-most-once-authorization machinery.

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

Two reading rules. First, dependents are consumers that fail closed when the invariant fails, not components permitted to reimplement the check: enforcement happens exactly once, at the enforcement point, and dependents consume the outcome. Second, the matrix is maintained as a living section of this plan: any merged design revision adding an invariant must extend it before implementation of that design begins, which makes invariant-drift a planning failure visible before it becomes an implementation defect.

## 4. Stage acceptance criteria

**Stage 1 acceptance.** Identity registration, rotation, revocation and presentation verification implemented in both languages; the INV-1 decision matrix and all separation vectors pass as conformance; the registry refuses cross-role and cross-class binding in both implementations identically; disabled-mode byte-identity holds under the regression gate.

**Stage 2 acceptance.** Instruction objects canonical byte-identical across languages; provenance fields hash-bound; lifecycle transitions conserve entitlement under property testing including adversarial interleavings; supersession lineage verifiable from evidence alone.

**Stage 3 acceptance.** Approval artifacts verify against whole-instruction commitments; self-approval mechanically unrepresentable in both implementations; clamping disclosure divergences detected; approval freshness enforced at dispatch.

**Stage 4 acceptance.** Attestation authentication and reconciliation consistency separated as designed; the inversion test passes (implementations filtering reality by the instruction fail conformance); duplicate-delivery idempotency proven; the six replay and conflict vectors pass in both languages.

**Stage 5 acceptance.** The full cross-language battery byte-identical modulo documented divergences; adversarial concurrency campaigns show no conservation violation; independent evaluation per the measurement programme; the disabled-mode regression gate green throughout, which is the standing proof that the experimental layer is an addition and not a replacement. The test plan for the lifecycle and state machinery specifically includes, per the consolidated review: multi-worker concurrency campaigns (parallel claims against the same one-shot instruction across processes, not merely threads); fault injection at every transition boundary (crashes between consumption and reservation, between reservation and dispatch, between dispatch and settlement observation); restart recovery (worker death holding reservations, store restarts, lease expiry during settlement uncertainty); partial settlement scenarios per the settlement design's discrepancy classes; conflicting authenticated evidence from multiple registered authorities; and Python-TypeScript state-transition equivalence, the same scripted transition sequences producing byte-identical state histories in both implementations, because a state machine that diverges across languages is two state machines sharing a specification's vocabulary.

## 5. Cross-language conformance requirements

One battery format for all stages, extending the frozen-baseline pattern: scripted deterministic operation sequences in both languages, output-compared byte-exactly, divergences require documented intentional status in a manifest. Every primitive has golden vectors generated once and verified in both directions. The documented v0.6.0 divergence pattern (integral floats, implementation paths) is the template: divergences are named, enumerated and justified in the manifest, never discovered in CI. Conformance runs in CI on every experimental branch, and the frozen v0.6.0 regression gate remains mandatory on the same branches, because composition safety means both the new behavior being correct and the old behavior being untouched.

## 6. What this plan deliberately does not contain

No timelines, because the dependency structure rather than the calendar governs. No mechanism-level implementation detail, because the merged designs already carry it and this plan's job is composition. No confidentiality construction, because that design has not settled and stage 1 cannot complete without it. No runtime implementation yet, per the standing instruction.
