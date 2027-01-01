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

**P3. Keyed commitments.** The confidentiality construction for low-entropy content, per the custody design when it settles. One component, parameterized by purpose, implementing whatever the consolidated architecture selects, with rotation-aware verification. Consumed by destination commitments (existing production use), instruction content, disclosure payloads, provenance identities.

**P4. Registry: identity, keys, roles, versions.** One registration store model implementing the identity design's six-field record (stable identity, external reference, trust domain, key set, version, role), with the single-role binding rule, the class distinction, proof-of-control plus authorization ceremonies, and the rotation/replacement/reinstatement event taxonomy. Consumed by agent identity, confirmation authorities, attesting authorities, origination authorities. Four roles in one registry abstraction, because the cross-role refusal rules (INV-6, custody separation) are enforceable exactly once, in the registry, or nowhere.

**P5. Revocation and suspension state.** One queryable state component distinguishing key revocation, identity suspension, authority revocation and recovery, with declared freshness bounds and fail-closed unavailability semantics. Consumed by presentation verification, dispatch revalidation, approval verification, attestation verification. The designs' unanimous rule, that unavailability fails closed, is implementable once here or re-implemented wrong in four places.

**P6. Evidence chain extension.** The append-only chain exists in production. The experimental layer extends it with new record types carrying the new committed contexts (identity mode, provenance, disclosure commitments, attestation references) under the backward-compatibility covenant: disabled-experimental operation is byte-identical to v0.6.0. One extension mechanism with typed record versions, not six ad-hoc field additions.

**P7. Lifecycle state machinery.** Instruction lifecycle states, entitlement consumption, supersession lineage, revalidation points. The entitlement-conservation invariants span instruction binding, confirmation and settlement, so the state machine is one component with one transition table, property-tested for conservation, rather than three mechanisms each implementing fragments of the same lifecycle.

**P8. Freshness and replay.** Challenge generation, freshness windows, idempotent replay detection. One component, because replay resistance is a composition property: a presentation proof, an approval and an attestation that each implement their own freshness semantics invite cross-artifact confusion attacks.

## 3. Cross-document contradictions and resolutions required before implementation

The assessment the programme ordered. Each item is a resolution task in the plan, owned before any mechanism implementation begins.

**C1. Entitlement consumption points.** The confirmation design consumes entitlement at approval; the settlement design treats settlement as consuming; the instruction-lifecycle design versions instructions. Which transitions consume, which reserve and which merely observe must be one consistent table, or the same payment can be double-authorized at the seams. Resolution owned by the lifecycle primitive (P7) design task.

**C2. Revalidation semantics across layers.** v0.6 revalidates credentials; identity revalidates presentation eligibility at dispatch; confirmation revalidates approval freshness. Whether these share one freshness epoch or independent clocks affects what an attacker can race. Resolution owned by P8.

**C3. Registry multiplicity.** Four designs each presume a registration concept (authorities, agents, adapters) with similar-but-not-identical fields. P4 unifies them, but the unification requires mapping each design's registration language onto the six-field record, and any field a design needs beyond the six is a design change to be fed back, not an implementation fork.

**C4. Evidence record versioning.** The compatibility covenant requires disabled-mode byte-identity, but the mechanisms add committed context. The versioned-record scheme (P6) must be designed so that mixed-version chains verify correctly forever, including the pre-experimental records the v0.5.0 fixtures pin.

**C5. Trust-domain scoping of evidence.** Identity evidence is domain-scoped; settlement evidence crosses organizational boundaries; provenance references third parties. What the chain commits about entities outside the deployment's trust domain is unresolved across designs. Resolution interacts with the confidentiality design's cross-principal dimensions.

## 4. Stage acceptance criteria

**Stage 1 acceptance.** Identity registration, rotation, revocation and presentation verification implemented in both languages; the INV-1 decision matrix and all separation vectors pass as conformance; the registry refuses cross-role and cross-class binding in both implementations identically; disabled-mode byte-identity holds under the regression gate.

**Stage 2 acceptance.** Instruction objects canonical byte-identical across languages; provenance fields hash-bound; lifecycle transitions conserve entitlement under property testing including adversarial interleavings; supersession lineage verifiable from evidence alone.

**Stage 3 acceptance.** Approval artifacts verify against whole-instruction commitments; self-approval mechanically unrepresentable in both implementations; clamping disclosure divergences detected; approval freshness enforced at dispatch.

**Stage 4 acceptance.** Attestation authentication and reconciliation consistency separated as designed; the inversion test passes (implementations filtering reality by the instruction fail conformance); duplicate-delivery idempotency proven; the six replay and conflict vectors pass in both languages.

**Stage 5 acceptance.** The full cross-language battery byte-identical modulo documented divergences; adversarial concurrency campaigns (parallel claims, racing revocations, supersession storms) show no conservation violation; independent evaluation per the measurement programme; the disabled-mode regression gate green throughout, which is the standing proof that the experimental layer is an addition and not a replacement.

## 5. Cross-language conformance requirements

One battery format for all stages, extending the frozen-baseline pattern: scripted deterministic operation sequences in both languages, output-compared byte-exactly, divergences require documented intentional status in a manifest. Every primitive has golden vectors generated once and verified in both directions. The documented v0.6.0 divergence pattern (integral floats, implementation paths) is the template: divergences are named, enumerated and justified in the manifest, never discovered in CI. Conformance runs in CI on every experimental branch, and the frozen v0.6.0 regression gate remains mandatory on the same branches, because composition safety means both the new behavior being correct and the old behavior being untouched.

## 6. What this plan deliberately does not contain

No timelines, because the dependency structure rather than the calendar governs. No mechanism-level implementation detail, because the merged designs already carry it and this plan's job is composition. No confidentiality construction, because that design has not settled and stage 1 cannot complete without it. No runtime implementation yet, per the standing instruction.
