# P6 evidence anchoring: interface contract and threat model (first draft)

**Status:** draft for review, nothing implemented. This document is the interface contract and threat model the programme requires before P6 implementation begins. It covers two related obligations the plan assigns to one primitive: the evidence-chain extension for the experimental layer (typed record versions under the backward-compatibility covenant) and the integrity anchoring of the P4/P5 authoritative trust sequence, which the merged identity design requires to be an evidence-committed, auditable surface rather than a single point whose compromise rewrites every separation it enforces. Nothing here authorizes implementation; implementation begins when this contract is approved.

## 1. What exists

**Production (frozen v0.6.0, protected).** `EvidenceLog` is an append-only hash chain over gate-decision records: each record commits to its predecessor's hash, records are optionally Ed25519-signed by the gate, persistence joins the same transaction as the decision it evidences, and `verify_chain` recomputes every link, optionally requiring an externally anchored head and per-record signature validity. `anchoring.py` posts the chain head to an external timestamping service and `verify_anchor` confirms the chain still contains the anchored point, detecting rewrite or truncation up to the anchor while records after the most recent anchor remain protected only by the chain itself.

**Trust layer (P4/P5, merged in PR #138).** The authoritative store commits registration events and effectiveness acts at monotonic positions in one sequence per trust domain. Every committed event retains its canonical bytes (P1), the detached authorization proofs that admitted it and the trusted application time. Folding reconstructs what the store accepted but explicitly does not authenticate that history: the trustfold contract names this mechanism, P6, as the owner of integrity assurance for retained history. Observations bind state, head position and observation time together, which is the hook consumer-side cross-checking hangs from.

## 2. The integrity gap P6 must close

The retained proofs authenticate each event's authorization. They do not authenticate the sequence. Positions are numbers the store assigns, so a store operator controlling the backing store can, after the fact:

- **omit** an event entirely, including a revocation, and present the remaining sequence as complete, because nothing outside the store ever committed to what the sequence contained;
- **truncate** the tail, re-presenting an earlier state as current;
- **substitute** a wholesale fabricated sequence, which will verify perfectly against the proofs the operator chose to retain for it;
- **strip proofs**, degrading later audit to trusting the operator's word;
- **fork views**, presenting different heads to different consumers or auditors.

No cryptographic property of the artifacts themselves prevents any of this, because the artifacts never claim to be members of a particular sequence. The only robust close is external commitment: binding the head of the sequence, as it evolves, to a medium the operator does not control, in a form any verifier can recompute and compare independently. That is the anchoring obligation. The chain-extension obligation is the production-facing half: the production evidence chain must carry the new committed contexts (identity mode, provenance, disclosure commitments, attestation references, and now trust-sequence anchors) as typed record versions, never as ad-hoc field additions, with mixed-version chains verifying forever and disabled-experimental operation byte-identical to v0.6.0.

## 3. Threat model

### 3.1 Actors

**A1. The store operator.** The infrastructure hosting the authoritative store and evidence chain. Honest-but-curious at minimum, fully malicious at the design point: able to fabricate, omit, reorder-present, truncate and selectively disclose anything the backing store contains, and to run correct protocol code while doing so, because protocol-correct execution of a fabricated sequence is still a fabricated sequence. The operator is not assumed to hold any ceremony keys: compromise of registrar, revoker or genesis keys is a P4/P5 incident, not a P6 threat, though P6 determines how much of its evidence survives such an incident.

**A2. Deployment insiders.** Principals with legitimate access to subsets of the system (audit export readers, service operators, ceremony drivers) who misuse that access, in particular to withhold or selectively present evidence.

**A3. Artifact presenters.** Already scoped out by P2/P4/P5: artifact-level forgery, confusion and replay are closed before P6 sees the bytes. P6 assumes every committed event is artifact-valid; its question is whether the committed sequence is the true one.

**A4. Network adversaries.** In scope only at the anchoring transport: the path between the deployment and the external timestamping medium. Endpoint authentication and transport integrity of the anchor submission are part of the anchoring integration, not this contract, and are stated as a dependency.

### 3.2 Attack classes and required closures

| # | attack | closure this contract requires |
| --- | --- | --- |
| T1 | tail truncation of the trust sequence | externally anchored heads: any truncation at or before an anchor is detectable by re-computation and comparison |
| T2 | interior omission with position recomputation | the chain construction commits position and content together per event, so a recomputed chain diverges from every anchor that covers the omitted region |
| T3 | wholesale substitution of history | substitution produces a different head at every anchor point; the first anchor comparison fails |
| T4 | proof stripping | retention is part of the committed content: the chain commits the proof bytes, so stripping them changes the chain |
| T5 | forked views for different consumers | cross-checking: consumers hold observations binding head positions and times, auditors compare anchors against presented chains, and any two anchored heads that diverge are cryptographic proof of operator misbehavior, not merely absence of proof |
| T6 | anchor withholding | cadence policy is trusted deployment configuration with fail-closed verification where the consumer requires it; unavailability of anchoring is unavailability, and unavailability fails closed |
| T7 | anchor time manipulation | anchor timestamps are the external medium's, never the operator's; the deployment's clock discipline (strict integer time, rollback detection) is unchanged |
| T8 | stale anchor replay | freshness of anchoring is evaluated against trusted time and the cadence policy, exactly as P5 freshness is evaluated: a stale anchored state is not evidence of current state |
| T9 | mixed-version chain confusion | every record carries a type and version; verification dispatches on exactly that pair or fails closed; no version is ever verified under another version's rules |
| T10 | disabled-mode drift | the frozen v0.6.0 regression gate is mandatory on every branch; disabled-experimental operation is byte-identical production behavior |

### 3.3 The residual window, stated rather than hidden

Anchoring protects what has been anchored. An event committed and omitted before the next anchor leaves no chain trace, because it never entered the anchored region. Two mechanisms bound this window without pretending to close it. First, cadence: the deployment fixes a maximum unanchored exposure, in time or in event count, and verification that matters can require anchoring currency as a freshness property. Second, observation cross-checking: a consumer that observed head position N at time T holds evidence the operator committed to N events; a later-presented chain whose content at positions up to N differs is proof of substitution, and one whose head regresses below N is proof of truncation, because positions are monotonic. The contract therefore requires anchors to be comparable artifacts: two divergent anchors or a regression against a recorded observation are evidence of operator misbehavior in a form a dispute process can consume. What remains true and is stated: an event that is committed and never observed by anyone before omission is invisible to everyone, and no anchoring scheme can change that; the deployment controls its exposure through cadence and through consumers observing promptly.

### 3.4 Out of scope

Ceremony key compromise (P4/P5 incident response, though P6 evidence is what makes it auditable), canonicalization correctness (P1, merged), signature correctness (P2, merged), commitment construction (P3, merged), the storage technology backing the store (the contract constrains behavior, not infrastructure), and the internal security of the external timestamping medium, which is a trust dependency stated exactly: the medium is trusted for timestamping and for not-colluding in sequence substitution, and the deployment's choice of medium is the trust decision.

## 4. Interface contract

### 4.1 Trust-sequence chain construction

The integrity chain over the authoritative sequence is deterministic, canonical and cross-language byte-identical, constructed under P1 discipline exactly as every experimental artifact is. Each chain link commits, in one length-prefixed domain-separated canonical form: the chain's own purpose and version separator; the event's position; the event's canonical bytes exactly as committed; every retained proof byte string under its role; the trusted application time; and the predecessor link hash. Because positions, event bytes, proofs and times are all committed, the chain head is a compact commitment to everything P4/P5 retains. Recomputing the chain requires exactly the retained evidence, so retention completeness and chain continuity are the same property. The genesis link commits the empty predecessor exactly as the production chain's genesis does. Verification is total: any missing field, wrong position, altered byte or missing proof fails the chain, and there is no partial-verification mode.

### 4.2 Anchor operations

The interface surface, stated as obligations rather than signatures because implementation begins after approval:

1. **Chain computation** over the authoritative sequence to a declared position, deterministic in both languages, with golden vectors byte-identical across implementations as the acceptance test.
2. **Anchor creation**: binding a chain head to the external medium, producing an anchor artifact that carries the head, the position it covers, the medium's timestamped proof and the medium identity. The production `anchoring.py` integration is the existing precedent for the medium interface; the trust-layer anchor is a typed artifact, not an ad-hoc post.
3. **Anchor verification**: given a presented sequence and an anchor artifact, recompute the chain to the anchored position and require equality, and require the presented sequence still contains the anchored point. Post-anchor growth is permitted exactly as production permits it; rewrite or truncation at or before the anchor fails.
4. **Currency assessment**: whether anchoring is current enough for a decision, evaluated against trusted time and the deployment's cadence policy, which is trusted immutable configuration with the same ownership discipline as the freshness and role-profile policies: constructed once, validated at construction, bound where enforcement happens, never a decision-time input.
5. **Cross-check support**: observations and anchors are comparable artifacts; the interface exposes the comparison a dispute process or auditor needs, namely whether two commitments to the sequence are consistent, divergent (proof of misbehavior) or regressive against a recorded observation (proof of truncation).

### 4.3 Production chain extension

The production evidence chain extends with typed record versions carrying the experimental committed contexts, including trust-sequence anchor records. The covenant is exact: the v0.6.0 record types, fields, hash computation and verification semantics do not change; new record types carry explicit type and version; verification of a mixed chain dispatches per record on its declared pair; the pre-experimental fixtures pinned by the frozen baseline verify forever; disabled-experimental operation produces byte-identical v0.6.0 behavior. Whether trust-sequence anchors are recorded into the production evidence chain, held as standalone anchored artifacts, or both is decision D1 below, and the decision must satisfy one hard requirement either way: an auditor must be able to establish, from exported evidence plus external anchor proofs alone, the exact trust sequence the deployment committed to, without trusting the operator's presentation of it.

### 4.4 What anchoring does not prove

Anchoring proves existence, completeness and immutability of the anchored region against later tampering. It does not prove the events were correctly authorized, which is what the retained detached proofs are for and what independent re-verification of those proofs establishes; the audit procedure is therefore two-layered: chain-and-anchor verification for sequence integrity, proof re-verification for authorization validity, and neither substitutes for the other. It does not prove freshness of state, which remains P5/P8's question. It does not prove the operator will anchor in future, which is why cadence policy and fail-closed unavailability exist.

## 5. Decisions requested before implementation

**D1. One chain or two.** Option A: the trust sequence carries its own integrity chain, and anchor records referencing its heads are appended to the production evidence chain as a typed record version, giving one audit surface and one external anchoring path. Option B: the trust sequence anchors only to external media, standing alone. Option A is the preliminary recommendation because the registry must be an evidence-committed auditable surface and splitting audit surfaces invites exactly the divergence the composition exists to close, but the interaction with disabled-mode byte-identity (anchor records exist only in experimental mode) needs the reviewer's scrutiny.

**D2. Cadence semantics.** Per-event chaining is not in question; anchoring cadence is. Candidates: time-bounded (at least every T), count-bounded (at least every N events), decision-gated (consumers requiring currency force anchoring before relying on state). The contract recommends count-and-time bounded with decision-gated available, as the least surprising composition, but the operational cost model is a deployment question this contract does not presume to answer.

**D3. Anchoring medium.** The production precedent is an RFC 3161-style timestamping service endpoint. Whether the trust layer additionally or instead targets a transparency-log style append-only medium (which inherently resists the medium colluding in forked views) is a real decision: the split-view closure in T5 is strongest when the medium itself is append-only and publicly auditable.

**D4. Who signs chain heads, if anyone.** The chain is verifiable by re-computation without any signature, and external timestamping provides the existence proof. A deployment signing key over heads would add authenticity independent of the medium, at the cost of another custody story. The preliminary position is that re-computation plus external anchoring suffices and no new key is introduced, but the reviewer should confirm the dispute-process usability of unsigned heads.

**D5. Audit-time versus decision-time verification depth.** Which consumers must perform which verification when: full re-verification is an audit procedure, while decision-time consumers plausibly verify only anchor currency plus head consistency. The contract needs the reviewer's confirmation that decision-time lightweight verification is acceptable where the consumer's own transaction already re-evaluates effectiveness inside the authoritative store, per the P5 linearization contract.

## 6. Acceptance criteria sketch, for the reviewer's amendment

Chain computation vectors byte-identical across languages; truncation, omission, substitution, stripping and fork batteries each detected with the exact failure class the contract names; mixed-version chain vectors verifying including pre-experimental fixtures; disabled-mode byte-identity under the frozen regression gate on every branch; cadence-policy ownership tests mirroring the freshness and role-profile policy suites; cross-check comparisons producing divergent and regressive verdicts as machine-readable outcomes; and the residual-window documentation carried into the operator-facing documentation verbatim, because a security property overstated in documentation is a vulnerability with a delay.
