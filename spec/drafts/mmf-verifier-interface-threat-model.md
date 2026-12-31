# Threat model: the independent intent-verifier interface

**Status:** draft for design review. Not normative. No implementation may
claim conformance with this document until it leaves draft.
**Issue:** #88. Consumed by #82 (authority architecture), #83
(whole-instruction binding), #81 (clarification triggers), #90
(experimental profile conformance).
**Authoritative review input:** the design-review requirement that
verification and authorisation remain separate. An independent verifier
can assess whether an interpretation is correct; that assessment must
never function as approval to spend.

## 1. Purpose

This document is the trust-boundary contract for a component the
programme has not yet built: an independent verifier that assesses
whether an agent's interpretation of a customer instruction is correct.
It exists to answer one question before any architecture is chosen:
what must be true of the verifier's interface so that adding it cannot
weaken the guarantees Mandata already provides?

It does not choose an architecture. Where verification physically lives
(human device, independent service, hybrid) is #82's decision, and this
document constrains rather than pre-empts it.

## 2. The layered model the verifier sits inside

The programme now distinguishes four security layers:

1. **Intent interpretation.** What does the customer actually want? The
   agent's reading of natural language. This layer is probabilistic and
   is where Mahmud's measurements live: it fails, measurably, and no
   interface document can make it not fail.
2. **Independent intent verification.** The layer this document
   specifies. Provenance, clarification, confirmation, instruction
   binding: mechanisms that detect or correct interpretation failure
   before it becomes execution.
3. **Mandata authority enforcement.** Deterministic bounds, account
   restrictions, delegation, lifecycle. This layer is decided: it is
   the shipped, merged, conformance-tested core.
4. **Settlement verification.** Independent reconciliation of what was
   authorised against what actually settled financially.

The design rule governing everything below: **a higher layer must never
be able to weaken a lower one.** Verification (layer 2) cannot expand
what authority enforcement (layer 3) permits. Nothing in this document
may be read as creating a path around `enforce()`.

## 3. Actors and trust assumptions

| Actor | Trust assumption |
|---|---|
| Principal (customer) | The source of intent and the only source of spending authority. Authenticated approval from the principal is the gold input everything else approximates. |
| Proposing agent | **Not trusted.** Produces interpretations and provenance claims that may be wrong, and may be compromised. Its self-reports are evidence of what it claimed, never of what is true. |
| Independent verifier | Partially trusted: trusted to assess honestly within its competence, not trusted with authority. Must be assumed compromisable: the design question is what a compromised verifier can achieve. |
| Mandata enforcement layer | Trusted within its deterministic specification. Already shipped; not open for renegotiation in this document. |
| Dispatch / rail integration | Trusted to execute only what enforcement authorises, and to bind execution parameters to authorised parameters exactly. |

The asymmetry is deliberate and is the document's spine: the agent is
powerful and untrusted, the verifier is constrained and partially
trusted, and authority flows only from the principal or from explicit,
bounded delegation rooted in the principal.

## 4. The central threat: the confused deputy

A verifier whose assent can function as approval becomes a confused
deputy: a component whose assessments are silently convertible into
spending authority it was never meant to hold. The conversion need not
be malicious; it is the natural drift of integration. A dispatch path
that accepts "verified" as sufficient evidence has made the verifier an
authoriser regardless of what anyone intended.

Three structural consequences follow.

**4.1 Output type incapacity.** The verifier's output must be
structurally incapable of being consumed as authorization. Verification
evidence is input to the principal's approval decision, never a
substitute for it. If the dispatch path can verify type-correctness of
its inputs, then "assessment" and "approval" must be distinct types,
not distinct values of one type.

**4.2 No dispatch channel.** The verifier receives no channel to the
dispatch path. It does not sign execution requests, does not hold
credentials usable at dispatch, and does not emit artifacts the
dispatch path is designed to consume. What it emits goes to the
evidence chain and to the principal's approval surface, nowhere else.

**4.3 Worst-case analysis.** A compromised verifier must be unable to
move money. Its worst case is wrong assessments: false confidence or
false alarm. Both are damaging (false confidence is precisely the
failure this layer exists to catch) but neither is execution. If any
architecture produces a verifier compromise whose worst case includes
unauthorized execution, that architecture violates this document and
must be rejected at review.

## 5. Independence requirements

A verifier consuming the agent's own interpretation as input is
checking consistency, not correctness. Independence is therefore a
property of inputs, not of organisational separation.

**5.1 Derived, not received.** The verifier must independently derive
its own reading of the customer instruction from the instruction itself
(or its cryptographic commitment), not accept the agent's reading as
the object of verification. The agent's stated interpretation is
evidence to be compared against, never the premise.

**5.2 Provenance skepticism.** Per #69, agent-reported field provenance
(customer-stated versus agent-inferred) is input to the verifier's
suspicion, not its belief. An agent that misread the amount can equally
misclassify the amount as customer-stated. Provenance marked as
independently verified must carry evidence of verification by a party
independent of the interpreting agent, or be treated as unverified.

**5.3 Minimum necessary information.** The verifier must not learn
enough to become a confused deputy in the opposite direction. It needs
the instruction, the interpretation under assessment, the mandate
context relevant to the assessment, and nothing else. It does not need
dispatch credentials, identity-binding key material beyond what
verification requires, or the ability to emit artifacts interpretable
as approval.

## 6. Threat enumeration and requirements

Each threat below is a design requirement. Architectures proposed in
#82 are reviewed against this table.

### T1. Compromised verifier

**Threat:** the verifier is attacker-controlled or confused into
assessing incorrectly.

**Requirement R1.** Worst case is wrong assessments, never execution.
No path from verifier output to dispatch exists that bypasses
principal-rooted authority.

**Requirement R2.** Verifier evidence is attributable: the assessment
identifies the verifying party, so a compromised verifier's output is
distinguishable in after-the-fact audit from an honest one's (per the
no-self-approval invariant's attribution requirement).

### T2. Bypassed verifier

**Threat:** the agent routes around verification entirely, or the
integration treats absent verification as assent.

**Requirement R3.** Verification state must be explicit, and the
interface distinguishes five states: positive verification, negative
verification, inconclusive verification (the verifier reached no
stable assessment), unavailable verification (the verifier could not
be reached or did not respond), and expired or invalid evidence. Where
verification is mandatory under the principal's policy, none of the
last four states may silently become approval, and none may be
treated as interchangeable with the others in evidence: an unavailable
verifier is a different operational fact than a negative assessment,
and collapsing them destroys both auditability and incident response.

**Requirement R4.** Verification evidence is bound to the specific
instruction and interpretation it assessed. Evidence cannot be
transplanted onto a modified interpretation: verification of one
reading authorizes nothing about another.

### T3. Stale or replayed verification

**Threat:** a correct assessment of a superseded instruction is
presented as covering the current one.

**Requirement R5.** Verification evidence is bound to the instruction
identity governed by the lifecycle state machine (#89). Supersession,
correction or cancellation invalidates prior verification exactly as it
invalidates prior confirmation. The binding mechanism is #83's
canonical instruction commitment; this document requires only that the
binding exists and is verified.

### T4. Interpretation transplantation

**Threat:** the agent shows the verifier one interpretation and
executes another.

**Requirement R6.** What executes must be the assessed interpretation
or nothing. The enforcement layer already binds execution to mandate
parameters; the verification layer must bind assessment to the same
canonical representation execution will use, so the comparison is
exact rather than approximate. This is the interface point where #83's
whole-instruction binding and verification meet.

### T5. Authority amplification through composition

**Threat:** no single component has authority to approve, but the
composition of verifier-plus-agent produces effective approval without
the principal.

**Requirement R7.** Approval root analysis is mandatory at integration
review: for any protected operation, it must be possible to name the
principal-rooted authority path, and that path must not transit through
the verifier's assessment as a sufficient condition. Verifier output
may inform the principal's decision surface; it may not automate it
away in configurations claiming verification-backed protection.

### T6. Verifier overreach in the opposite direction

**Threat:** a verifier that can deny effectively controls the
principal's access to their own money: denial-of-service against
legitimate intent.

**Requirement R8.** Negative verification is evidence, not veto, and
the distinction must be drawn precisely. The verifier must not
independently acquire authority over the principal's money: a negative
assessment cannot itself freeze, redirect or reverse anything. But a
principal-configured policy may absolutely require successful
verification before execution, and in that configuration a negative
outcome is not advisory at all. The verifier supplies evidence; the
principal's policy determines its consequences. Concretely: a verifier
identifies conflicting payment information, the policy requires
clarification, execution remains suspended, the principal resolves the
conflict through an independently authenticated mechanism, and the
existing spending mandate continues to apply unchanged. What the
verifier can never do is be the entity that resolves the conflict in
the principal's place, and what policy can never do is convert the
verifier's assent into the approval itself (R7).

## 7. Interface contract summary

For implementation review, the contract in one place:

**Inputs the verifier receives:** the customer instruction or its
commitment; the agent's stated interpretation as evidence-to-compare;
field provenance as unverified claims; the mandate context relevant to
the assessment.

**Inputs the verifier must not require:** anything only the agent can
supply as truth. Every agent-supplied input is evidence, not premise.

**Outputs the verifier produces:** an attributable assessment, bound to
the canonical instruction identity, structurally distinct from any
approval type, consumable by the evidence chain and the principal's
approval surface. The evidence binding must cover the complete action,
not a summary of it: instruction identity and version, principal and
mandate identity, action type, amount and currency, payee and
destination account, source account where relevant, the verification
policy and verifier identity, and the evidence's own freshness and
expiration. An assessment bound to less than the complete action can
be transplanted onto whatever part was left unbound (T4). This binding
surface is where #88 meets #82, #83 and the lifecycle work in #89.

**Outputs the verifier must not be able to produce:** anything the
dispatch path accepts; anything type-compatible with approval;
anything outliving the instruction identity it assessed.

## 8. Relationship to the experimental profile

Verification machinery lands behind the experimental profile (#90),
never in the default enforcement path, until independently evaluated.
This document does not relax that. The profile's conformance suite must
demonstrate R1 through R8 on development scenarios before the frozen
candidate exists.

## 9. Honest scope

This document constrains interfaces; it does not establish that any
verification architecture actually detects wrong interpretations in
practice. That is an empirical question, and it is what Mahmud's
independent evaluation and the AgentHCE programme (#86, #91) exist to
measure. A perfectly isolated verifier that never catches anything is
compliant with this document and useless. The design goal is a
component that can be both safe (this document) and effective
(measured elsewhere), and the honest position is that the second
property is unproven.

## 10. Open questions deferred to #82

- Where verification physically lives, and what availability cost each
  answer carries.
- What the assessment output contains beyond verdict and attribution
  (confidence, field-level disagreement, clarification
  recommendations).
- How verification interacts with the confirmation authority when both
  exist: assessment informs, approval decides, but the choreography is
  architecture-dependent.
