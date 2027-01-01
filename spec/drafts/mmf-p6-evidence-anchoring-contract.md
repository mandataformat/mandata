# P6 evidence anchoring: interface contract and threat model (second draft)

**Status:** draft for document-level review, nothing implemented. This revision settles the five architecture decisions per the programme review verdicts and adds the mandatory design requirements: per-medium trust assumptions, anchoring-unavailability recovery, regression protection, confidentiality of exposed commitments, fault-injection requirements and the distinction between authenticated history and complete financial-outcome evidence. Implementation begins only when this document is approved.

## 1. What exists

**Production (frozen v0.6.0, protected).** `EvidenceLog` is an append-only hash chain over gate-decision records: each record commits to its predecessor's hash, records are optionally Ed25519-signed by the gate, persistence joins the same transaction as the decision it evidences, and `verify_chain` recomputes every link, optionally requiring an externally anchored head and per-record signature validity. `anchoring.py` posts the chain head to an external timestamping service and `verify_anchor` confirms the chain still contains the anchored point, detecting rewrite or truncation up to the anchor while records after the most recent anchor remain protected only by the chain itself. Historical production records are immutable facts: no revision of this layer may ever reinterpret or re-canonicalize them.

**Trust layer (P4/P5, merged in PR #138).** The authoritative store commits registration events and effectiveness acts at monotonic positions in one sequence per trust domain. Every committed event retains its canonical bytes (P1), the detached authorization proofs that admitted it and the trusted application time. Folding reconstructs what the store accepted but explicitly does not authenticate that history: the trustfold contract names this mechanism, P6, as the owner of integrity assurance for retained history. Observations bind state, head position and observation time together, which is the hook consumer-side cross-checking hangs from.

## 2. The integrity gap P6 closes

The retained proofs authenticate each event's authorization. They do not authenticate the sequence. Positions are numbers the store assigns, so a store operator controlling the backing store can, after the fact:

- omit an event entirely, including a revocation, and present the remaining sequence as complete, because nothing outside the store ever committed to what the sequence contained;
- truncate the tail, re-presenting an earlier state as current;
- substitute a wholesale fabricated sequence, which verifies perfectly against the proofs the operator chose to retain for it;
- strip proofs, degrading later audit to trusting the operator's word;
- fork views, presenting different heads to different consumers or auditors.

No cryptographic property of the artifacts themselves prevents any of this, because the artifacts never claim to be members of a particular sequence. The close is external commitment: binding the head of the sequence, as it evolves, to a medium the operator does not control, in a form any verifier can recompute and compare independently.

## 3. Threat model

### 3.1 Actors

**A1. The store operator.** The infrastructure hosting the authoritative store and evidence chain. Honest-but-curious at minimum, fully malicious at the design point: able to fabricate, omit, truncate and selectively disclose anything the backing store contains, and to run correct protocol code while doing so, because protocol-correct execution of a fabricated sequence is still a fabricated sequence. The operator is not assumed to hold any ceremony keys: compromise of registrar, revoker or genesis keys is a P4/P5 incident, not a P6 threat, though P6 determines how much of its evidence survives such an incident.

**A2. Deployment insiders.** Principals with legitimate access to subsets of the system (audit export readers, service operators, ceremony drivers) who misuse that access, in particular to withhold or selectively present evidence.

**A3. Artifact presenters.** Scoped out to P2/P4/P5: artifact-level forgery, confusion and replay are closed before P6 sees the bytes. P6 assumes every committed event is artifact-valid; its question is whether the committed sequence is the true one.

**A4. The anchoring medium operator.** Distinct from the store operator and analyzed per medium in section 6. The design point is that compromising the store operator alone must not suffice to rewrite anchored history, and compromising the medium alone must not suffice to fabricate deployment events, because the medium never sees event content, only commitments.

**A5. Network adversaries.** In scope only at the anchoring transport: the path between the deployment and the external medium. Endpoint authentication and transport integrity of anchor submission are part of the anchoring integration, not this contract, and are stated as a dependency.

### 3.2 Attack classes and required closures

| # | attack | closure this contract requires |
| --- | --- | --- |
| T1 | tail truncation of the trust sequence | externally anchored heads: any truncation at or before an anchor is detectable by recomputation and comparison |
| T2 | interior omission with position recomputation | the chain construction commits position and content together per event, so a recomputed chain diverges from every anchor covering the omitted region |
| T3 | wholesale substitution of history | substitution produces a different head at every anchor point; the first anchor comparison fails |
| T4 | proof stripping | retention is part of the committed content: the chain commits the proof bytes, so stripping them changes the chain |
| T5 | forked views for different consumers | cross-checking: consumers hold observations binding head positions and times; any two anchored heads that diverge are cryptographic proof of operator misbehavior, and independent consistency checking at the medium is what detects the medium's own equivocation, stated exactly in section 5 |
| T6 | anchor withholding | cadence policy is trusted deployment configuration; where policy binds authority to anchoring assurance, unavailability blocks the authority-granting transition, fail-closed |
| T7 | anchor time manipulation | anchor timestamps are the external medium's, never the operator's; deployment clock discipline is unchanged |
| T8 | stale or regressive anchor replay | anchors are monotonic in position per trust domain; a presented anchor covering a lower position than one already verified is never accepted as current state, and regression is treated in section 8.3 |
| T9 | mixed-version chain confusion | every record carries a type and version; verification dispatches on exactly that pair or fails closed; no version is ever verified under another version's rules |
| T10 | disabled-mode drift | the frozen v0.6.0 regression gate is mandatory on every branch; disabled-experimental operation is byte-identical production behavior |
| T11 | enumeration or information leakage through exposed commitments | section 8.4 confidentiality requirements: publicly exposed commitments carry hashes and positions only, never low-entropy content unkeyed |
| T12 | interrupted anchoring operations | section 8.5 fault-injection requirements: the anchoring state machine is crash-recoverable at every boundary, and acceptance requires the fault matrix to pass |

### 3.3 The honest limitation, preserved

Anchoring protects what has been anchored. An event committed and omitted before the next anchor leaves no chain trace, because it never entered the anchored region. More strongly: **anchoring cannot establish the existence of events that were never committed to any independently observed history.** If the operator simply never commits an event, or commits and omits it before anyone observes it and before any anchor covers it, no evidence of its absence exists, because absence of evidence is all omission ever produces. Two mechanisms bound this exposure without pretending to close it. First, cadence: the deployment fixes maximum unanchored exposure in count and time, shrinking the window in which omission is invisible. Second, prompt observation: a consumer that observed head position N at time T holds evidence the operator committed to N events, so later-presented content diverging at positions up to N is proof of substitution, and a regressing head is proof of truncation. What remains true and is stated: the deployment controls its exposure through cadence and prompt observation, and no anchoring scheme eliminates the window. Any documentation, interface or output that describes anchoring as proving completeness of history without this qualification is a defect.

## 4. Interface contract

### 4.1 Trust-sequence chain construction (D1, settled)

The trust sequence carries its own integrity chain, self-chained and independently verifiable. Each chain link commits, in one length-prefixed domain-separated canonical form under P1 discipline: the chain's purpose and version separator; the event position; the event's canonical bytes exactly as committed; every retained proof byte string under its role; the trusted application time; and the predecessor link hash. The genesis link commits the empty predecessor. Verification is total: any missing field, wrong position, altered byte or missing proof fails the chain, and there is no partial-verification mode.

Independent verifiability is a hard requirement, per the D1 verdict: the chain is computable from the exported trust sequence alone, by a verifier holding no production evidence chain state, no deployment keys and no anchor artifacts. Anchors enhance what the chain proves; the chain's construction, canonical form and verification do not depend on any of them. Cross-language byte-identity of chain construction is an acceptance-test property, not a documentation claim.

Integration with the production evidence chain is additive, versioned and backward-compatible: trust-sequence anchor records are appended to the production chain as a new typed record version carrying the anchor artifact reference, giving one audit surface. Integration never modifies v0.6.0 record types, fields, hash computation or verification semantics. Historical records are never reinterpreted or re-canonicalized under any circumstances, including format migrations, because a migration that re-canonicalizes history destroys the property the chain exists to protect. Disabled-experimental operation is byte-identical v0.6.0 behavior, under the frozen regression gate, on every branch, permanently.

### 4.2 Anchor operations

The interface surface, stated as obligations:

1. **Chain computation** over the authoritative sequence to a declared position, deterministic in both languages, golden vectors byte-identical across implementations.
2. **Anchor creation**: binding a chain head to the external medium through a provider-neutral interface, producing a typed anchor artifact carrying the trust domain, the covered position, the chain head, the medium identity, the medium's timestamped proof and any witness or consistency-verification material the medium offers. The artifact format is fixed; the medium integration behind it is a deployment choice per section 6.
3. **Anchor verification**: given a presented sequence and an anchor artifact, recompute the chain to the anchored position and require equality, require the presented sequence still contain the anchored point, validate the medium's proof per the medium's verification rules and evaluate the regression rules of section 8.3. Post-anchor growth is permitted exactly as production permits it; rewrite or truncation at or before the anchor fails.
4. **Currency assessment**: whether anchoring is current enough for a decision, evaluated against trusted time and the deployment's cadence policy. The cadence policy is trusted immutable configuration with the same ownership discipline as the freshness and role-profile policies: constructed once, validated at construction, bound where enforcement happens, never a decision-time input, never caller-substitutable.
5. **Cross-check support**: observations and anchors are comparable artifacts. The interface exposes whether two commitments to the sequence are consistent, divergent (proof of misbehavior) or regressive against a recorded observation (proof of truncation), as machine-readable outcomes a dispute process can consume.

### 4.3 Cadence policy (D2, settled)

Anchoring is required when either of two thresholds is reached: a maximum count of unanchored committed events or a maximum unanchored elapsed time. Both limits are deployment configuration. This contract prescribes no universal numerical thresholds at format level, because the correct exposure budget is a deployment risk decision, and a format-level number would be a fiction of precision.

Cadence compliance is not itself proof of history integrity. Verification outcomes distinguish four independent properties, never flattened into one verdict:

- **Anchor availability**: whether any anchor covering a given position exists at all.
- **Anchor freshness**: whether the most recent anchor is within the cadence policy's limits relative to trusted time and committed event count.
- **Anchor authenticity**: whether the medium's proof validates per the medium's verification rules, including whatever witness or consistency material the artifact carries.
- **History consistency**: whether the presented sequence recomputes to the anchored head and contains the anchored point.

Where deployment policy requires anchoring assurance as a condition of authority, failure to establish the required assurance blocks the authority-granting transition. This composes with the P5 linearization contract rather than replacing it: the evaluation happens inside the authoritative transaction that grants the authority, because check-then-commit across a transaction boundary is a race, exactly as effectiveness re-evaluation already is. Policy requirements are signed deployment configuration where the deployment signs policy at all; the mechanism does not depend on policy signing, but accepts and enforces signed policy where the deployment provides it.

### 4.4 Signing discipline (D4, settled)

No new mandatory signing key is introduced. The chain is verifiable by recomputation without any deployment signature, and external timestamping provides the existence proof. Where a signature over anchor material is operationally necessary, existing appropriately scoped signing capabilities are reused under the domain separation and custody requirements P2 through P5 establish: a signature that exists must be domain-separated for its exact purpose, must use a key whose registered role and custody scope cover that purpose, and must never be a pretext for a new general-purpose key. Ceremony keys are never used for anchoring material, because anchoring is infrastructure operation, not an act of authority over any identity.

### 4.5 Verification depth (D5, settled)

Three distinct verification levels, separately named, separately invoked, never conflated:

| level | purpose | what it establishes | what it does not establish |
| --- | --- | --- | --- |
| operational verification | whether applicable authority requirements are satisfied for a decision being made now | current effectiveness per P5 inside the authoritative transaction, plus whatever anchoring assurance policy binds to that authority | nothing about history beyond what the decision requires; not an audit substitute |
| sequence verification | continuity of a presented sequence against trusted anchors | the presented sequence recomputes to anchored heads, contains anchored points, respects regression rules | that events were legitimately authorized; that no unanchored omission occurred |
| independent audit | reconstruction of authorization proofs, historical state and anchoring evidence | the two-layer procedure: chain-and-anchor verification for sequence integrity, detached-proof re-verification for authorization validity, observation cross-checking for fork detection | completeness against events never committed to any independently observed history, which section 3.3 states is impossible in principle |

Two prohibitions are contractual. First, P6 must not replace P5's transactional effectiveness checks: anchoring assurance and effectiveness are orthogonal properties, and no anchor, however fresh, establishes that any identity is currently effective. Second, successful P6 verification must never be represented, in any interface, output or documentation, as proof that every historical authorization was legitimate. Proof re-verification establishes that retained proofs validate; legitimacy in the broader sense (that registrars behaved correctly, that keys were uncompromised at the time) is an evidentiary judgment the audit procedure supports but the mechanism does not assert.

## 5. Anchoring assurance model (D3, settled)

The interface is provider-neutral; the assurance model is not provider-flattened. Assurance comes in two independent kinds, and every verification outcome reports which kind or kinds were actually established:

**Externally retained commitments.** The medium retains a timestamped commitment and issues a proof. The assurance is existence-at-time and rewrite-detection-up-to-anchor, and it rests entirely on the medium's independence and honesty. A timestamping service token is assurance of this kind alone.

**Independent consistency checking.** Some party independent of the store operator verifies that the medium itself is append-only and non-equivocating: consistency proofs between successively observed states, witness cosignatures over observed log states, or equivalent mechanisms. This is the only assurance kind that addresses equivocation by the medium. An append-only log designed without independent observation must not be described, in any interface or documentation, as eliminating equivocation, because the log operator can present different views to different parties and nothing internal to the log detects it.

The trust-sequence anchor artifact therefore represents witness and consistency-verification capabilities explicitly: the artifact carries whatever consistency proofs or witness attestations the medium offers, the verification outcome states which assurance kinds were established, and a medium offering no consistency capabilities produces artifacts whose verification can never report the second kind. Transparency-log-style media are preferred per the D3 verdict, precisely because they make independent consistency checking possible; the preference is for the capability, not the product category.

## 6. Trust assumptions per anchoring medium

Each medium family carries explicit assumptions, stated so deployments choose with open eyes:

**M1. Timestamping service (RFC 3161-style).** Trusted for: accurate timestamps, signing-key custody, and not colluding with the store operator in backdating. Not append-only: each token is independent, so the medium provides externally retained commitment assurance only. Equivocation resistance: none. Detection of medium misbehavior: none inherent. Appropriate where the threat model accepts the medium as a trusted third party.

**M2. Append-only transparency log without independent observation.** Trusted for: operating append-only as claimed. Inclusion and consistency proofs are verifiable but self-referential: the log attests to its own consistency, which is worthless against a log that equivocates, because each victim sees a consistent view. Provides externally retained commitment assurance plus verifiable structure; does not provide the independent consistency kind. Must never be described as eliminating equivocation.

**M3. Append-only transparency log with independent witnesses or consistency verification.** Trusted for: the combination that not all independent parties collude simultaneously. Witnesses cosign observed log states or auditors verify consistency across independent observation points; equivocation by the log requires either collusion or produces detectable, evidence-bearing inconsistency. The strongest assurance this contract recognizes. The deployment's witness selection and diversity is itself a trust decision, stated in deployment configuration.

**M4. Failure and compromise statements, all media.** Compromise of the medium alone cannot fabricate deployment events, because the medium never sees event content. Compromise of the store operator alone cannot rewrite anchored history. Compromise of both together defeats every assurance this contract provides, and this is stated rather than hidden. Medium key compromise is a medium incident with medium-specific recovery, out of scope here except that verification outcomes must distinguish proof-validation failure from absence of proof.

## 7. Recovery behavior when anchoring is unavailable

Unavailability is a normal operational condition, not an edge case, and the contract fixes the behavior:

1. **Commitment never depends on the medium.** Registration events and effectiveness acts commit to the authoritative sequence regardless of medium availability. The medium must never become a single point of availability failure for the trust registry, because that would invert the architecture's purpose.
2. **Authority-granting transitions fail closed where policy requires.** A transition whose policy binds it to anchoring assurance cannot evaluate that assurance while the medium is unavailable, and unevaluable assurance is absent assurance: the transition refuses. Operations not so bound proceed. This is the P5 fail-closed rule applied to a new assurance dependency, not a new invention.
3. **Unavailability classes are distinguished in outcomes.** Medium unreachable, medium returning invalid receipts, receipt validation failure and local persistence failure of anchor material are distinct outcomes, because conflating them destroys diagnosability. All four are unavailability for decision purposes; they differ for operations.
4. **Recovery is retrospective and honest.** When the medium returns, anchoring resumes at the current head, which covers the entire unanchored backlog in one anchor, because the chain commits everything up to its head. The recovery anchor does not backdate existence proof: events in the gap were not independently observable during the gap, and the artifact carries the time the medium actually recorded. No interface may present a recovery anchor as retroactively closing the gap window.
5. **Backlog is bounded by cadence policy enforcement.** The count and time limits of the cadence policy measure unanchored exposure continuously, so a growing medium outage degrades authority-granting operations that require assurance before it silently accumulates, which is the intended failure ordering: degraded capability visible and loud, never silent exposure.

## 8. Cross-cutting requirements

### 8.1 Reserved

(Reserved for reviewer-assigned additions; numbering stability matters because acceptance criteria reference these sections.)

### 8.2 Reserved

### 8.3 Protection against regressive anchor state

Anchors are monotonic in covered position per trust domain. Verification maintains the maximum verified anchor position and applies these rules:

1. A presented anchor covering a lower position than the maximum already verified is never accepted as evidence of current state. It is either stale (T8) or an attempted rollback, and the outcome names the regression rather than flattening it into generic failure.
2. A presented sequence whose head position is lower than a previously recorded observation for the same domain is proof of truncation, and cross-check comparison reports it as such.
3. Two valid anchors at the same position with different heads, or two valid anchors whose positions and heads are mutually inconsistent (the later-position anchor not extending the earlier one's chain), are cryptographic proof of equivocation, preserved as dispute evidence with both artifacts intact.
4. Anchor acceptance is never destructive: accepting a new anchor never discards prior anchors or observations, because the evidence value of anchoring lies in the accumulation, and a store that forgets old anchors is a store that forgives old inconsistencies.

### 8.4 Confidentiality of publicly exposed commitments

Anchors are exposed to the medium and potentially beyond it. The exposure budget is fixed and stated: the trust domain identifier, the covered position, the chain head and the medium's timestamp. The consequences and requirements:

1. **Event content is never exposed.** The medium receives the chain head, a hash. Event bytes, proofs, identity bindings and key material never leave the deployment as part of anchoring.
2. **Unkeyed commitments to low-entropy values are forbidden**, per the production destination-commitment precedent: any commitment exposed publicly whose preimage space is enumerable must be keyed, with key custody per the architecture's requirements. The chain head itself is not enumerable because chain links commit high-entropy event content, but any future committed context that is low-entropy inherits the keyed requirement at design review, not as an afterthought.
3. **Traffic-analysis exposure is stated.** Position growth over time reveals the domain's event volume and timing to anyone observing the medium. Deployments for which this is sensitive choose media and publication scope accordingly. The contract offers no mitigation it cannot honestly deliver; pseudonymous domain identifiers at the medium are a deployment option, noting that consistency verification requires positions be meaningful, so volume hiding has hard limits.
4. **Anchor artifacts do not expand the budget.** Witness and consistency material must not carry information beyond the budget without explicit design review. A witness that needs the budget expanded is a design change, not an implementation detail.

### 8.5 Fault-injection requirements for interrupted anchoring

Anchoring is a distributed operation with crash windows, and the state machine must be recoverable at every boundary. The anchoring operation has four ordered acts: chain computation to the target position; submission to the medium; receipt of the medium's proof; local persistence of the anchor artifact. The acceptance battery must inject faults at every boundary and verify:

1. **Crash between computation and submission**: no anchor artifact exists, none is claimed, re-execution is clean.
2. **Crash during submission, medium uncertain**: re-submission of the same head must be idempotent at the medium interface or safely reconcilable; the deployment never records an anchor it cannot validate, and never treats submission as success without a validated receipt.
3. **Crash between receipt and persistence**: the medium holds the commitment but the deployment has no artifact; recovery re-submits or reconciles, and duplicate anchoring of the same head is benign rather than an error state.
4. **Crash after persistence**: the anchor is exactly as durable as the deployment's storage layer makes it; verification after restart reproduces the same outcomes.
5. **Corrupted or partial persisted artifacts** fail validation outright at load time rather than degrading verification silently.
6. **Restart recovery**: a process restarted mid-backlog resumes cadence measurement from persisted state, never resetting exposure counters in a way that launders a long outage into fresh-looking compliance.

Interrupted anchoring never produces partial artifacts that verify, never produces false availability, and never blocks or rolls back events already committed to the authoritative sequence, per section 7's first rule.

### 8.6 Authenticated history versus complete financial-outcome evidence

This contract's guarantees are about the trust sequence: registration events and effectiveness acts. Authenticated history of that sequence is not complete evidence of financial outcomes, and the distinction must survive into every consumer-facing surface:

1. The trust sequence establishes what authority existed and when, as committed. It does not establish what instructions were issued, approved, dispatched or settled. Those are the production evidence chain's records and the future lifecycle machinery's (P7), with their own anchoring relationships.
2. A verified trust sequence plus verified production evidence together still do not constitute complete financial-outcome evidence: settlement reality lives at rails, reconciliation compares evidence against reality per the settlement design, and the inversion test (implementations filtering reality by instruction fail conformance) exists precisely because evidence is a claim about outcomes, not the outcomes.
3. No interface, export or audit output may present P6 verification results as financial-outcome assurance. Audit outputs that combine trust-sequence verification with production evidence verification must label what each layer establishes, per section 4.5's prohibitions.

## 9. Acceptance criteria sketch, for the reviewer's amendment

Chain computation vectors byte-identical across languages. Truncation, omission, substitution, stripping, fork and regression batteries each detected with the exact failure class this contract names, in both languages identically. The four-property verification outcome (availability, freshness, authenticity, consistency) demonstrably independent per property, with vectors that fail each property alone. Mixed-version chain vectors verifying, including the pre-experimental fixtures. Disabled-mode byte-identity under the frozen regression gate on every branch. Cadence-policy ownership tests mirroring the freshness and role-profile suites, including fail-closed authority blocking under induced unavailability. The fault-injection matrix of section 8.5 passing in both languages. Cross-check comparisons producing consistent, divergent and regressive verdicts as machine-readable outcomes. Confidentiality review of the exact bytes submitted to media in every anchoring path. The honest-limitation text of section 3.3 carried verbatim into operator-facing documentation, because a security property overstated in documentation is a vulnerability with a delay.

## 10. What this contract does not contain

No numerical cadence thresholds, per the D2 verdict. No medium product selections. No implementation types, signatures or module layouts, which follow approval. No changes to P1 through P5 semantics. No timeline.
