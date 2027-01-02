# P6 evidence anchoring: interface contract and threat model

**Status:** approved design contract, implementation authorized. This revision applies the final clarifications of the design review: the five-valued comparison outcome including insufficient evidence, sequence identity continuity requirements, configuration versioning for audit and the preservation of ceremony exceptions in audit reconstruction. This revision resolves the six findings of the document-level review: content-bound observations, independently trusted checkpoints, witness verification policy, the availability-assurance composition, confidentiality analysis under the P3 architecture and historical authorization reconstruction in audit. Reserved sections are removed and renumbered per the review decision. Implementation begins only when this document is approved.

## 1. What exists

**Production (frozen v0.6.0, protected).** `EvidenceLog` is an append-only hash chain over gate-decision records: each record commits to its predecessor's hash, records are optionally Ed25519-signed by the gate, persistence joins the same transaction as the decision it evidences, and `verify_chain` recomputes every link, optionally requiring an externally anchored head and per-record signature validity. `anchoring.py` posts the chain head to an external timestamping service and `verify_anchor` confirms the chain still contains the anchored point. Historical production records are immutable facts: no revision of this layer may ever reinterpret or re-canonicalize them.

**Trust layer (P4/P5, merged in PR #138).** The authoritative store commits registration events and effectiveness acts at monotonic positions in one sequence per trust domain. Every committed event retains its canonical bytes (P1), the detached authorization proofs that admitted it and the trusted application time. Folding reconstructs what the store accepted but explicitly does not authenticate that history: the trustfold contract names this mechanism, P6, as the owner of integrity assurance for retained history.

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

**A1. The store operator.** The infrastructure hosting the authoritative store and evidence chain. Honest-but-curious at minimum, fully malicious at the design point: able to fabricate, omit, truncate and selectively disclose anything the backing store contains, and to run correct protocol code while doing so. Crucially, everything retained within the backing store is inside the adversary's control, which is why regression protection may never depend exclusively on operator-retained records (section 8.1). The operator is not assumed to hold any ceremony keys: compromise of registrar, revoker or genesis keys is a P4/P5 incident, not a P6 threat, though P6 determines how much of its evidence survives such an incident.

**A2. Deployment insiders.** Principals with legitimate access to subsets of the system who misuse that access, in particular to withhold or selectively present evidence.

**A3. Artifact presenters.** Scoped out to P2/P4/P5: artifact-level forgery, confusion and replay are closed before P6 sees the bytes. P6 assumes every committed event is artifact-valid; its question is whether the committed sequence is the true one.

**A4. The anchoring medium operator.** Distinct from the store operator and analyzed per medium in section 6. The design point is that compromising the store operator alone must not suffice to rewrite anchored history. The converse statement is qualified per the review: an anchor authenticates a commitment under the medium's trust assumptions, and the validity of the underlying events is never established by the anchor at all, only by independent authorization-history verification (section 4.6). A medium coerced into anchoring adversarial commitments authenticates whatever the store operator submits; what it cannot do is fabricate deployment event content it never sees.

**A5. Network adversaries.** In scope only at the anchoring transport. Endpoint authentication and transport integrity of anchor submission are part of the anchoring integration, not this contract, and are stated as a dependency.

### 3.2 Attack classes and required closures

| # | attack | closure this contract requires |
| --- | --- | --- |
| T1 | tail truncation of the trust sequence | externally anchored heads plus regression rules evaluated against independently retained checkpoints (section 8.1) |
| T2 | interior omission with position recomputation | the chain construction commits position and content together per event, so a recomputed chain diverges from every anchor covering the omitted region |
| T3 | wholesale substitution of history | substitution produces a different head at every anchor point; content-bound observations (section 4.3) give the same detection for any consumer that observed before the substitution |
| T4 | proof stripping | retention is part of the committed content: the chain commits the proof bytes, so stripping them changes the chain |
| T5 | forked views for different consumers | content-bound observations compared under the extension rule (section 4.3): divergent commitments at overlapping positions are cryptographic proof of misbehavior, and independent consistency checking per the witness policy is what addresses equivocation by the medium itself |
| T6 | anchor withholding | cadence policy is trusted deployment configuration; where policy binds authority to anchoring assurance, insufficient assurance blocks the authority-granting transition, fail-closed, while registry mutation continues (section 7) |
| T7 | anchor time manipulation | anchor timestamps are the external medium's, never the operator's; deployment clock discipline is unchanged |
| T8 | stale or regressive anchor replay | monotonicity evaluated against independently trusted checkpoints, never against operator-retained state alone (section 8.1) |
| T9 | mixed-version chain confusion | every record carries a type and version; verification dispatches on exactly that pair or fails closed; observations and anchors carry the chain format version they commit to, so cross-version comparison is never attempted silently |
| T10 | disabled-mode drift | the frozen v0.6.0 regression gate is mandatory on every branch; disabled-experimental operation is byte-identical production behavior |
| T11 | enumeration, correlation or leakage through exposed commitments | section 8.2: confidentiality assessed under the P3 architecture across four distinct exposure properties, with no universal high-entropy assumption |
| T12 | interrupted anchoring operations | section 8.3 fault-injection requirements: the anchoring state machine is crash-recoverable at every boundary |
| T13 | checkpoint-store tampering within operator-controlled storage | regression protection references only independently retained or independently authenticated checkpoints (section 8.1); tampered operator-side checkpoints are simply absent evidence, and absent evidence fails closed where assurance is required |

### 3.3 The honest limitation, preserved

Anchoring protects what has been anchored. An event committed and omitted before the next anchor leaves no chain trace, because it never entered the anchored region. More strongly: **anchoring cannot establish the existence of events that were never committed to any independently observed history.** If the operator simply never commits an event, or commits and omits it before anyone observes it and before any anchor covers it, no evidence of its absence exists, because absence of evidence is all omission ever produces. Two mechanisms bound this exposure without pretending to close it. First, cadence: the deployment fixes maximum unanchored exposure tolerated by authority-bearing operations, shrinking the window in which omission is invisible to those operations. Second, prompt content-bound observation: a consumer holding an observation of position N and head commitment H has evidence the operator committed to a specific history, not merely a count, so any later-presented content diverging under the extension rule is proof of substitution. What remains true and is stated: no anchoring scheme eliminates the window, and any documentation, interface or output describing anchoring as proving completeness of history without this qualification is a defect.

## 4. Interface contract

### 4.1 Trust-sequence chain construction (D1, settled)

The trust sequence carries its own integrity chain, self-chained and independently verifiable. Each chain link commits, in one length-prefixed domain-separated canonical form under P1 discipline: the chain's purpose and version separator; the trust domain and the stable sequence identity; the event position; the event's canonical bytes exactly as committed; every retained proof byte string under its role; the trusted application time; and the predecessor link hash. The genesis link commits the empty predecessor. Verification is total: any missing field, wrong position, altered byte or missing proof fails the chain, and there is no partial-verification mode.

The stable sequence identity is distinct from the trust domain and bound into every link: a domain whose sequence is re-bootstrapped (new genesis, whether legitimate disaster recovery or adversarial reset) produces a different sequence identity, so commitments across instantiations can never be confused, compared or silently treated as continuations of one another. Sequence identity separation is an acceptance-test property.

The chain is sequential by deliberate decision, per the final design review: no Merkle construction is introduced at this stage, because it would expand the implementation and conformance surface without demonstrated operational necessity. Extension verification is linear in the distance between checkpoints, which frequent checkpointing keeps cheap. Extension-verification performance must be measured during implementation, particularly across large anchoring backlogs; only if measurements establish a genuine scalability problem may an independently versioned tree-based profile be considered later, as a new format version rather than a retrofit.

Independent verifiability is a hard requirement: the chain is computable from the exported trust sequence alone, by a verifier holding no production evidence chain state, no deployment keys and no anchor artifacts. Anchors enhance what the chain proves; the chain's construction, canonical form and verification do not depend on any of them. Cross-language byte-identity of chain construction is an acceptance-test property, not a documentation claim.

Integration with the production evidence chain is additive, versioned and backward-compatible: trust-sequence anchor records are appended to the production chain as a new typed record version carrying the anchor artifact reference, giving one audit surface. Integration never modifies v0.6.0 record types, fields, hash computation or verification semantics. Historical records are never reinterpreted or re-canonicalized under any circumstances, including format migrations, because a migration that re-canonicalizes history destroys the property the chain exists to protect. Disabled-experimental operation is byte-identical v0.6.0 behavior, under the frozen regression gate, on every branch, permanently.

### 4.2 Anchor artifacts and operations

**The commitment submitted to the medium binds the complete sequence context.** The authenticated content is one canonical form committing: the trust domain; the stable sequence identity; the chain format version; the covered position; the chain head at that position. Nothing in that list may be established from unauthenticated artifact metadata: the medium's proof authenticates the whole context or the artifact is invalid. A verifier extracting any of these fields from outside the authenticated bytes, or accepting an artifact whose authenticated context does not cover all five, is a conformance failure. This is what prevents context substitution attacks, where a valid commitment to one position or chain is presented as though it covered another.

The interface surface, stated as obligations:

1. **Chain computation** over the authoritative sequence to a declared position, deterministic in both languages, golden vectors byte-identical across implementations.
2. **Anchor creation**: submitting the context-binding commitment to the external medium through a provider-neutral interface, producing a typed anchor artifact carrying the authenticated context, the medium identity, the medium's timestamped proof and any witness or consistency-verification material the medium offers. The artifact format is fixed; the medium integration behind it is a deployment choice per section 6, and provider-specific implementation remains outside this core contract per the review decision.
3. **Anchor verification**: given a presented sequence and an anchor artifact, validate the medium's proof over the authenticated context, recompute the chain to the anchored position and require equality with the committed head, require the presented sequence still contain the anchored point, and evaluate the regression rules of section 8.1 against independently retained checkpoints. Post-anchor growth is permitted exactly as production permits it; rewrite or truncation at or before the anchor fails.
4. **Assurance evaluation**: whether validated, retained anchoring assurance is sufficient for a decision, evaluated inside authoritative transactions against retained validated anchors, the current commit state and trusted time. Assurance evaluation performs no synchronous external network calls (section 7). The cadence policy governing sufficiency is trusted immutable configuration with the same ownership discipline as the freshness and role-profile policies: constructed once, validated at construction, bound where enforcement happens, never a decision-time input, never caller-substitutable.
5. **Cross-check support**: observations and anchors are comparable artifacts under the extension rule of section 4.3, producing machine-readable consistent, divergent or regressive verdicts a dispute process can consume, with both artifacts preserved intact whenever divergence or regression is detected.

### 4.3 Content-bound observations (P0 resolution)

A position and a time establish neither the contents of the observed history nor any cryptographic commitment to them. Security-relevant observations therefore bind, in one canonical form: the trust domain; the stable sequence identity; the chain format version; the observed position; the observed chain-head commitment at that position; the trusted observation time; and the provenance or authentication of the observation (which entity observed, under what authentication, so an observation's weight in a dispute is evaluable rather than anonymous). An observation missing any of these is not a security-relevant observation and must not be consumed as one.

**The extension rule.** Different positions are not inherently inconsistent: growth is the expected behavior of an append-only sequence. Given an earlier commitment (position N1, head H1) and a later commitment (position N2, head H2) with N2 greater than N1, consistency is established only by verifying that the history committing to H2 extends the history committing to H1, meaning the events at positions up to N1 in the longer history recompute exactly to H1. Extension verification requires access to the sequence content for the covered range, which the verifier performing the comparison must obtain and recompute; a comparison that skips extension verification and compares only heads or positions is not a consistency check. Divergence is established when extension fails: the two commitments cannot describe one append-only history. Regression is established when a presented head position falls below a previously recorded observation or checkpoint for the same sequence identity. Equality at the same position with the same head is trivially consistent; equality at the same position with different heads is immediate proof of equivocation, no extension verification needed.

**Comparison outcomes are five-valued, and failure to obtain evidence is not divergence.** Cross-check comparison produces exactly: verified consistency (extension verified or trivial equality); demonstrated divergence (extension failed or same-position head mismatch); regression (presented head below a recorded position for the same sequence identity); incomparability (format version or sequence identity mismatch); and insufficient evidence (the sequence content needed for extension verification could not be obtained, so neither consistency nor divergence is established). Failure to obtain the necessary sequence content is never proof of divergence, because absence of content is a network, availability or withholding fact, not a cryptographic fact; it is reported as insufficient evidence and fails closed wherever consistency is required.

Format versions participate in the rule: two commitments carrying different chain format versions are incomparable by design, and the comparison outcome says so rather than silently failing or silently succeeding.

### 4.4 Cadence policy (D2, settled)

Anchoring is required when either of two thresholds is reached: a maximum count of unanchored committed events or a maximum unanchored elapsed time. Both limits are deployment configuration. This contract prescribes no universal numerical thresholds at format level, because the correct exposure budget is a deployment risk decision.

**What cadence bounds, stated correctly.** Cadence bounds the exposure tolerated by authority-bearing operations: it determines when retained assurance becomes insufficient for decisions that policy binds to anchoring assurance. It does not universally bound the number of unanchored registry events during an outage, because registry mutation never blocks on the medium (section 7) and events continue committing regardless. Documentation or interfaces describing cadence as capping unanchored events are wrong in a way that matters, and the correction is contractual.

Verification outcomes distinguish four independent properties, never flattened into one verdict:

- **Anchor availability**: whether any validated anchor covering a given position is retained at all.
- **Anchor freshness**: whether the most recent validated anchor is within the cadence policy's limits relative to trusted time and the current commit state.
- **Anchor authenticity**: whether the medium's proof validates, including whatever witness or consistency material the artifact carries and the witness policy requires.
- **History consistency**: whether the presented sequence recomputes to the anchored head, contains the anchored point and satisfies the extension rule against prior checkpoints.

### 4.5 Signing discipline (D4, settled)

No new mandatory signing key is introduced. The chain is verifiable by recomputation without any deployment signature, and external timestamping provides the existence proof. Where a signature over anchor material is operationally necessary, existing appropriately scoped signing capabilities are reused under the domain separation and custody requirements P2 through P5 establish: a signature that exists must be domain-separated for its exact purpose, must use a key whose registered role and custody scope cover that purpose, and must never be a pretext for a new general-purpose key. Ceremony keys are never used for anchoring material, because anchoring is infrastructure operation, not an act of authority over any identity.

### 4.6 Verification depth (D5, settled, audit expanded per P1 finding 6)

Three distinct verification levels, separately named, separately invoked, never conflated:

| level | purpose | what it establishes | what it does not establish |
| --- | --- | --- | --- |
| operational verification | whether applicable authority requirements are satisfied for a decision being made now | current effectiveness per P5 inside the authoritative transaction, plus whatever anchoring assurance policy binds to that authority, evaluated from retained validated anchors | nothing about history beyond what the decision requires; not an audit substitute |
| sequence verification | continuity of a presented sequence against independently trusted anchors and checkpoints | the presented sequence recomputes to anchored heads, contains anchored points, satisfies the extension rule, respects regression rules | that events were legitimately authorized; that no unanchored omission occurred |
| independent audit | reconstruction of historical authorization, stated fully below | the five distinct determinations below, each reported separately | completeness against events never committed to any independently observed history, which section 3.3 states is impossible in principle |

**Independent audit reconstructs historical authorization in five distinct determinations**, because detached-proof signature verification alone does not establish that a historical registration or revocation was properly authorized:

1. **Mathematical signature validity**: the retained proofs verify as signatures over the correct canonical bytes.
2. **Historical registration and role validity**: the signing keys were registered, at the correct key versions, in the roles the ceremonies required, at the time of application, reconstructing registration state as of each event rather than consulting current state.
3. **Effectiveness at the original application time**: the authorizing keys and identities were effective (not suspended, expired, revoked, retired or not-yet-valid) at the trusted application time recorded with each event, under the same temporal semantics the live system enforces.
4. **Applicable historical policy and ceremony requirements**: the policy in force at the time (role profile floors, ceremony shapes, domain and genesis constraints) admitted the event, reconstructing historical policy rather than applying current policy retroactively, because a ceremony valid under then-current policy must not be condemned by later tightening nor laundered by later loosening.
Audit reconstruction preserves the original P4/P5 verification rules exactly as the live system defines them, including their explicit exceptions: genesis bootstrap is authorized by the genesis ceremony's own rules rather than by any prior registration, proof-of-control requirements follow the ceremony shapes as designed, and self-revocation is exempt from revoker-policy requirements exactly as in the live system. Reconstruction must never retrospectively require registration, role standing or effectiveness from a signer whose ceremony explicitly did not require it, because tightening the rules after the fact would condemn history that was correct when committed, which is the same retroactive-policy failure the fourth determination exists to prevent, run in reverse.

5. **Sequence integrity against independently trusted anchors**: the sequence embedding these events satisfies sequence verification against independently retained checkpoints, so the reconstructed history is the committed history.

Audit outcomes are three-valued per event and overall: verified, refuted or incomplete. **Incomplete is a first-class outcome**: where relevant historical configuration, policy state or proof material is unavailable, the audit reports the limitation explicitly, naming what could not be determined and why, rather than inferring validity from absence. An audit implementation that cannot produce the incomplete outcome, or that silently treats missing material as satisfactory, is non-conformant.

Two prohibitions are contractual. First, P6 must not replace P5's transactional effectiveness checks: anchoring assurance and effectiveness are orthogonal properties, and no anchor, however fresh, establishes that any identity is currently effective. Second, successful P6 verification must never be represented, in any interface, output or documentation, as proof that every historical authorization was legitimate. Legitimacy in the broader sense (that registrars behaved correctly, that keys were uncompromised at the time) is an evidentiary judgment the audit procedure supports but the mechanism does not assert.

## 5. Anchoring assurance model (D3, settled, witness policy per P1 finding 3)

The interface is provider-neutral; the assurance model is not provider-flattened. Assurance comes in two independent kinds, and every verification outcome reports which kind or kinds were actually established:

**Externally retained commitments.** The medium retains a timestamped commitment and issues a proof. The assurance is existence-at-time and anchored-prefix integrity, resting entirely on the medium's independence and honesty.

**Independent consistency checking.** Some party independent of the store operator verifies that the medium itself is append-only and non-equivocating: consistency proofs between successively observed states, witness cosignatures over observed log states, or equivalent mechanisms. This is the only assurance kind that addresses equivocation by the medium. An append-only log designed without independent observation must not be described, in any interface or documentation, as eliminating equivocation, because the log operator can present different views to different parties and nothing internal to the log detects it.

**The presence of witness material establishes nothing by itself.** Independent consistency assurance requires a deployment-configured witness policy determining: which witnesses are trusted (identified by key or whatever binding the medium ecosystem uses); what verification requirements apply (quorum sizes, required cosignature sets, consistency-proof shapes); and what independence assumptions underpin the assurance (why these witnesses are not colluding with each other, the medium or the store operator, stated as explicit assumptions rather than implied). The witness policy is trusted configuration under section 8.5's integrity requirements. Verification outcomes map exactly:

| available evidence | permitted assurance |
| --- | --- |
| valid timestamped commitment | existence and anchored-prefix integrity |
| valid consistency evidence from the medium alone | verified structure under medium trust assumptions |
| valid evidence satisfying the independent witness policy | independent consistency assurance |
| missing or insufficient witness evidence | required additional assurance unavailable: reported as such, never rounded up |

An artifact carrying witness material from untrusted, unknown or insufficient witnesses produces the fourth row, not the third. Verification never treats the mere presence of witness-shaped bytes as independent assurance.

## 6. Trust assumptions per anchoring medium

**M1. Timestamping service (RFC 3161-style).** Trusted for: accurate timestamps, signing-key custody, and not colluding with the store operator in backdating. Not append-only: each token is independent, so the medium provides externally retained commitment assurance only. Equivocation resistance: none. Detection of medium misbehavior: none inherent. Appropriate where the threat model accepts the medium as a trusted third party.

**M2. Append-only transparency log without independent observation.** Trusted for: operating append-only as claimed. Inclusion and consistency proofs are verifiable but self-referential: the log attests to its own consistency, which is worthless against a log that equivocates, because each victim sees a consistent view. Provides externally retained commitment assurance plus verified structure; cannot provide independent consistency assurance because no witness policy can be satisfied by the medium's own attestations alone. Must never be described as eliminating equivocation.

**M3. Append-only transparency log with independent witnesses or consistency verification.** Trusted for: the combination that not all independent parties collude simultaneously, where the independence assumptions are the witness policy's explicit content. Equivocation by the log requires either collusion or produces detectable, evidence-bearing inconsistency. The strongest assurance this contract recognizes. The deployment's witness selection and diversity is itself a trust decision, stated in deployment configuration.

**M4. Failure and compromise statements, all media.** Compromise of the store operator alone cannot rewrite history already anchored and independently checkpointed. The converse is stated exactly per the review: an anchor authenticates a commitment under the medium's trust assumptions; it does not authenticate the underlying events, whose validity is established only by the audit reconstruction of section 4.6. A compromised or coerced medium can be made to anchor arbitrary commitments the store operator submits, refuse service or equivocate within its means; what it cannot do is fabricate deployment event content it never sees, which is why content exposure stays within the section 8.2 budget. Compromise of store operator and medium together defeats every assurance this contract provides, stated rather than hidden. Verification outcomes must distinguish proof-validation failure from absence of proof.

## 7. Availability and the assurance composition (P1 finding 4, resolved)

Registry commitment never depends on external anchoring availability. Independent control of revocation and suspension remains available under all medium conditions, because a revocation delayed by an anchoring outage is a security regression the architecture exists to prevent. The contractual behavior:

| condition | registry mutation | authority requiring anchoring assurance |
| --- | --- | --- |
| valid, sufficiently fresh retained anchor | permitted | evaluate normally |
| medium unavailable, but retained assurance remains sufficient | permitted | evaluate normally |
| required assurance stale or unavailable | permitted | refuse |
| recovery anchor accepted | permitted | resume subject to all current checks |

The mechanics follow the table, not the network:

1. **No synchronous external network calls inside authoritative transactions.** Anchor submission, receipt validation and witness verification happen asynchronously, outside authoritative transactions, and their validated results are retained. The transaction evaluates validated, retained assurance against its actual commit state and trusted time: which positions are anchored by validated artifacts, whether freshness satisfies cadence against the commit state being decided on, nothing else. This is the same ownership discipline as every other trusted input: the decision consumes validated state, never live external interaction.
2. **Retained assurance has a sufficiency lifetime.** A validated anchor remains sufficient while cadence freshness holds. Medium unavailability does not invalidate retained assurance: the third row is entered only when freshness actually expires or required coverage is absent, so a brief outage during which retained assurance remains fresh is invisible to authority evaluation, by design.
3. **Commitment never depends on the medium.** Registration events and effectiveness acts commit regardless of medium state. Unavailability classes are distinguished in operational outcomes (medium unreachable, invalid receipts, receipt validation failure, local persistence failure) because conflating them destroys diagnosability; all four are equivalent only for assurance sufficiency, which is a function of retained validated anchors and time, not of failure class.
4. **Recovery is retrospective and honest.** When the medium returns, anchoring resumes at the current head, covering the entire unanchored backlog in one anchor. The recovery anchor does not backdate existence proof: events in the gap were not independently observable during the gap, and the artifact carries the time the medium actually recorded. Authority evaluation resumes subject to all current checks; nothing about recovery launders the gap, and no interface may present it as doing so.
5. **Degradation is loud.** Cadence measurement runs continuously against the commit state, so a growing outage degrades authority-bearing operations that require assurance before exposure silently accumulates: the failure ordering is degraded capability visible first, never silent exposure.

## 8. Cross-cutting requirements

### 8.1 Independently trusted checkpoints and regression protection (P0 resolution)

Retention alone is insufficient: under the stated threat model the backing store is adversary-controlled, so regression protection that consults only records inside that boundary protects nothing. The contract therefore requires:

1. **Independent retention.** Trusted checkpoints (validated anchors and security-relevant observations) consumed by verification must be retained outside the backing store under evaluation, in verifier-side storage, or be retrievable through an independently authenticated mechanism, where the medium's own retention is the canonical example: a commitment retrievable from the medium with valid proof is independent of the store operator by construction. Operator-side checkpoint copies may exist for availability but are never the reference of trust: they are hints whose content must be validated against independent sources before use.
2. **Monotonicity evaluation.** Verification maintains, in independently trusted retention, the maximum verified position per sequence identity. A presented anchor or sequence head below that maximum is never accepted as evidence of current state: it is stale or an attempted rollback, and the outcome names the regression rather than flattening it into generic failure.
3. **Extension-verified advancement.** The maximum advances only when the extension rule of section 4.3 is satisfied against the prior checkpoint, so an operator cannot launder a substituted history simply by presenting higher positions.
4. **Equivocation evidence.** Two valid commitments inconsistent under the extension rule (including equal positions with different heads) are cryptographic proof of equivocation, preserved as dispute evidence with both artifacts intact.
5. **Non-destructive acceptance.** Accepting a new anchor never discards prior anchors or observations in independently trusted retention, because the evidence value of anchoring lies in the accumulation, and a store that forgets old checkpoints is a store that forgives old inconsistencies.
6. **Sequence identity continuity.** Trusted configuration identifies the expected sequence identity for each trust domain the verifier tracks. A re-bootstrapped sequence (new genesis, new sequence identity) must not silently reset the independent checkpoint history of its predecessor, must not satisfy any sequence-continuity requirement the predecessor's checkpoints would enforce, and must never be evaluated as a continuation of the prior sequence under the extension rule. A legitimate recovery establishes a new independently authorized sequence: its acceptance is a deployment authorization decision, recorded as such, after which checkpoints accrue to the new identity with the old identity's history preserved intact. An unexpected sequence identity presenting itself as the continuation of a tracked sequence is reported as incomparable at best and treated as evidence of substitution attempts in audit.
7. **Degraded operation without checkpoints.** A verifier with no independently retained checkpoint for a sequence simply lacks the comparison point: outcomes say so, and where policy requires assurance, absence fails closed. The absence of reference material is never treated as consistency.

### 8.2 Confidentiality of publicly exposed commitments (P1 finding 5, resolved)

The exposure budget is fixed: the trust domain identifier, the stable sequence identity, the covered position, the chain head and the medium's timestamp. Confidentiality is assessed under the existing P3 confidentiality architecture, applied consistently, across four distinct properties rather than one blanket claim:

1. **Content confidentiality.** Event bytes, proofs, identity bindings and key material never leave the deployment as part of anchoring; the medium receives a commitment. The chain head is a deterministic function of the full sequence content, so inverting it is not the concern; the concern is correlation, next.
2. **Direct equality correlation.** No universal high-entropy assumption is made. The chain construction is deterministic by design requirement, because independent verifiability demands recomputation. It follows that any observer who already possesses, or can reconstruct, candidate sequence content up to a position can verify equality against an exposed head: the commitment inherently supports confirmation by anyone holding candidate content. An observer who previously saw valid event artifacts, or who can predict sequence content from public metadata (a bootstrapped domain's genesis configuration, a well-known first ceremony), can correlate positions and growth with what they know. This is an inherent consequence of deterministic verifiable construction, stated rather than mitigated away: deployments for which confirmation by content-holders is unacceptable must constrain publication scope, because the property cannot be removed without destroying independent verifiability. Any future committed context that is both low-entropy and not already possessed by the audience inherits the keyed-commitment requirement of the production destination-commitment precedent at design review.
3. **Domain identification.** The domain identifier and sequence identity are visible to the medium and to anyone the medium discloses to. Pseudonymous identifiers at the medium are a deployment option, noting that the binding between pseudonym and deployment is itself correlation surface, and consistency verification requires positions remain meaningful, so this lever has hard limits.
4. **Timing and volume leakage.** Position growth over time reveals event volume and timing. No mitigation is offered that the contract cannot honestly deliver; sensitive deployments choose media and publication scope accordingly.

Anchor artifacts do not expand the budget: witness and consistency material must not carry information beyond these four properties' stated exposure without explicit design review. The acceptance battery includes review of the actual externally exposed bytes in every anchoring path, because the budget is a property of bytes on the wire, not of intentions.

### 8.3 Fault-injection requirements for interrupted anchoring

The anchoring operation has four ordered acts: chain computation to the target position; submission to the medium; receipt of the medium's proof; validation and persistence of the anchor artifact, including update of independently trusted checkpoints. The acceptance battery must inject faults at every boundary and verify:

1. **Crash between computation and submission**: no anchor artifact exists, none is claimed, re-execution is clean.
2. **Crash during submission, medium uncertain**: re-submission of the same commitment is idempotent at the medium interface or safely reconcilable; the deployment never records an anchor it cannot validate, and never treats submission as success without a validated receipt.
3. **Crash between receipt and persistence**: the medium holds the commitment but the deployment has no validated artifact; recovery re-submits or reconciles, and duplicate anchoring of the same commitment is benign rather than an error state.
4. **Crash after persistence**: validation results and checkpoint updates are exactly as durable as their retention layers make them; verification after restart reproduces the same outcomes.
5. **Corrupted or partial persisted artifacts** fail validation outright at load time rather than degrading verification silently.
6. **Restart recovery**: a process restarted mid-backlog resumes cadence measurement from persisted state, never resetting exposure counters in a way that launders a long outage into fresh-looking compliance.
7. **Crash between artifact validation and checkpoint update**: the checkpoint layer never advances past a validated artifact it cannot subsequently justify, and never loses a validated artifact it did advance to; the two are reconciled at recovery rather than assumed consistent.

Interrupted anchoring never produces partial artifacts that verify, never produces false availability, and never blocks or rolls back events already committed to the authoritative sequence.

### 8.4 Authenticated history versus complete financial-outcome evidence

This contract's guarantees are about the trust sequence: registration events and effectiveness acts. Authenticated history of that sequence is not complete evidence of financial outcomes, and the distinction must survive into every consumer-facing surface:

1. The trust sequence establishes what authority existed and when, as committed. It does not establish what instructions were issued, approved, dispatched or settled. Those are the production evidence chain's records and the future lifecycle machinery's (P7), with their own anchoring relationships.
2. A verified trust sequence plus verified production evidence together still do not constitute complete financial-outcome evidence: settlement reality lives at rails, reconciliation compares evidence against reality per the settlement design, and the inversion test exists precisely because evidence is a claim about outcomes, not the outcomes.
3. No interface, export or audit output may present P6 verification results as financial-outcome assurance. Audit outputs combining trust-sequence verification with production evidence verification must label what each layer establishes, per section 4.6's prohibitions.

### 8.5 Trusted configuration integrity (mandatory, per review decision)

The cadence policy, the witness policy and the independently trusted checkpoint retention are trusted configuration and trusted state: verification outcomes are only as meaningful as their integrity. The contract requires:

1. **Integrity protection is mandatory.** Trusted configuration must be integrity-protected by a deployment-chosen mechanism, with the trust assumptions of that mechanism stated explicitly: who can modify configuration, how modifications are authorized, how unauthorized modification is detected and what the detection implies for assurance already evaluated. Format-level policy signing is not required per the review decision, but the absence of any integrity mechanism is non-conformant, because a cadence or witness policy the store operator can rewrite is no policy at all.
2. **Ownership discipline.** Within the implementation, trusted configuration follows the established ownership pattern: constructed once, validated at construction, deeply immutable in both languages, bound where enforcement happens, never caller-substitutable at decision time.
3. **Modification visibility.** Changes to trusted configuration are themselves security-relevant events for the deployment; whatever mechanism the deployment chooses, the contract requires that a configuration change after which previously established assurance would evaluate differently is visible to the audit procedure, because silent policy drift laundered through retroactive evaluation is exactly the failure section 4.6's historical-policy reconstruction exists to prevent.
4. **Configuration versioning for audit.** Trusted configuration carries a stable version or commitment, and the configuration version or commitment applicable to each authorization decision is recoverable or independently verifiable at audit time: historical authorization reconstruction (section 4.6, fourth determination) evaluates against the policy the version or commitment identifies, not against whatever configuration is current. The mechanism linking versions to configuration content is deployment-defined per the final design review; no policy-signing infrastructure is introduced. Where the historical configuration cannot be recovered or independently verified, the audit outcome for the affected determination is incomplete, never inferred.
5. **Explicit assumption statements.** Every deployment document or interface describing assurance must carry the configuration-integrity assumptions underpinning it. Verification outcomes never represent assurance as stronger than the configuration integrity beneath it.

## 9. Acceptance criteria, extended per the review

Chain computation vectors byte-identical across languages. Truncation, omission, substitution, stripping, fork and regression batteries each detected with the exact failure class this contract names, in both languages identically. Specifically added per the final acceptance conditions:

- **Content-bound observations and sequence identity separation**: observations missing any required binding refused; re-bootstrapped sequences never confused across instantiations; extension verification correct across growth, and incomparability across format versions reported.
- **Independently retained checkpoint continuity**: regression detection survives complete loss or tampering of operator-side checkpoint copies; extension-verified advancement refuses laundering through higher positions; absent checkpoints reported as absent reference, never as consistency.
- **Consistency versus insufficient evidence**: the four-row assurance table demonstrated row by row, including witness-shaped bytes from untrusted witnesses producing the insufficient row.
- **Witness-policy validation**: quorum satisfaction and failure, unknown witnesses, independence-assumption visibility in outcomes.
- **Cached valid assurance during medium outages**: authority evaluation proceeds on retained fresh assurance with the medium unreachable, refuses exactly when freshness expires, resumes subject to all current checks after recovery, with no synchronous network interaction inside any authoritative transaction.
- **Confidentiality of actual externally exposed bytes**: wire-level review of every anchoring path against the four exposure properties, including confirmation-correlation analysis with adversary-held candidate content.
- **Historical authorization verification and incomplete-audit outcomes**: the five audit determinations exercised independently, including events valid under historical policy but non-compliant under current policy reported correctly in both directions, and missing historical material producing explicit incomplete outcomes.
- **Byte-identical disabled-mode regression behavior**: the frozen v0.6.0 gate on every branch, with mixed-version chains including pre-experimental fixtures verifying forever.

The four-property verification outcome demonstrably independent per property, with vectors failing each property alone. Cadence-policy ownership tests mirroring the freshness and role-profile suites. The fault-injection matrix of section 8.3 passing in both languages. Cross-check comparisons producing consistent, divergent, regressive and incomparable verdicts as machine-readable outcomes. The honest-limitation text of section 3.3 carried verbatim into operator-facing documentation, because a security property overstated in documentation is a vulnerability with a delay.

## 10. What this contract does not contain

No numerical cadence thresholds, per the D2 verdict. No medium product selections; provider-specific implementation remains outside this core contract per the review decision. No implementation types, signatures or module layouts, which follow approval. No changes to P1 through P5 semantics. No timeline.
