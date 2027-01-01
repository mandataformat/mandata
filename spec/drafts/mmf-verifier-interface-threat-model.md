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
3. **Mandata authority enforcement.** Deterministic bounds, payee and
   operation-kind restrictions, delegation, lifecycle. The core of this
   layer is decided: shipped, merged, conformance-tested. Destination-
   account restriction is under active development (#68) and nothing in
   this document presumes it.
4. **Settlement verification.** Independent reconciliation of what was
   authorised against what actually settled financially.

The design rule governing everything below: **a higher layer must never
be able to weaken a lower one.** Verification (layer 2) cannot expand
what authority enforcement (layer 3) permits. Nothing in this document
may be read as creating a path around `enforce()`.

## 3. Actors and trust assumptions

| Actor | Trust assumption |
|---|---|
| Principal (customer) | The source of intent and the only source of spending authority. Authenticated principal approval establishes evidence of authorisation; it does not independently establish comprehension or correctness of the interpreted instruction, which is the gap the AgentHCE programme measures and this layer must never assume away. |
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

**4.1 Output type incapacity, in both authority models.** The
verifier's output must be structurally incapable of being consumed as
authorization. "Assessment" and "approval" must be distinct types, not
distinct values of one type. This requirement operates in two
legitimate authority models, and the document serves both:

- **Pre-authorised automation.** The principal establishes bounded
  authority in a mandate plus a policy requiring independent
  verification for certain transactions. Verification evidence can
  satisfy that policy condition; it cannot create spending authority,
  and the mandate bounds constrain execution exactly as they would
  without verification. Mandatory fresh human approval on every
  transaction is not required in this model and would defeat the
  purpose of bounded agency.
- **Explicit confirmation.** The principal must independently approve
  a particular instruction before execution. Here verification
  evidence can inform the confirmation surface but can never replace
  the required independent confirmation.

In both models the flow is the same shape: the principal supplies
authenticated instruction and spending authority; the agent interprets;
the verifier assesses; the principal-defined verification policy
determines whether clarification or independent confirmation is
required; deterministic enforcement decides; dispatch executes only
what enforcement permits; settlement reconciliation observes what
actually happened. Every stage produces audit evidence.

**4.2 No dispatch channel.** The verifier receives no channel to the
dispatch path. It does not sign execution requests, does not hold
credentials usable at dispatch, and does not emit artifacts the
dispatch path is designed to consume. Verification evidence may be
consumed by the evidence chain, the trusted confirmation surface and
the principal-defined policy evaluator, since policy evaluation under
pre-authorised automation is precisely where verification conditions
are checked. It must never be accepted as an independent authorisation
or execution credential in any of those places.

**4.3 Worst-case analysis, stated precisely.** A compromised verifier
must not be able to independently authorise or initiate execution,
expand principal-granted authority, or bypass deterministic
enforcement. That is the authority guarantee, and any architecture in
which verifier compromise violates it must be rejected at review. But
the guarantee must not be overstated. Incorrect or malicious
assessments may nevertheless contribute to unintended payments within
existing authority bounds: an agent that misinterprets an instruction
and a compromised verifier that validates the misreading can produce
an executed payment the customer never intended, exactly the failure
class Mahmud's measurements document. A compromised verifier can also
conceal an incorrect interpretation, generate misleading
confirmation information, delay legitimate payments, disclose
sensitive customer instructions, or collude with a compromised
proposing agent. Verification is an intent-correctness control layered
over authority security. It is not, and cannot be, a guarantee that
what executes is what the customer meant.

## 5. Independence requirements

A verifier consuming the agent's own interpretation as input is
checking consistency, not correctness. Independence is therefore a
property of inputs, not of organisational separation.

**5.1 Derived, not received, from an authentic original.** The
verifier must independently derive its own reading of the customer
instruction, and two precision points govern what that requires.
First, a cryptographic commitment alone cannot communicate meaning:
it establishes integrity only when the content is supplied and checked
against it, so the verifier needs the authenticated original
instruction content or a verifiable opening of its commitment, never
merely the hash. Second, an original instruction supplied by the
proposing agent is not thereby authenticated: the agent is untrusted,
and a compromised agent can fabricate the instruction it claims to
have interpreted. The verifier needs the instruction with a verifiable
relationship to the principal or a trusted instruction channel, the
relevant authenticated beneficiary and account information where the
assessment depends on it, the proposed interpretation for comparison,
and the applicable instruction and context versions. In the Hausa
numerical case from Mahmud's dataset, this means the verifier receives
the original instruction containing the written amount, not the
agent's misreading of it and not a hash of text it cannot read.
Independence of inputs is a necessary condition for independent
verification, not a sufficient one: two genuinely independent systems
can share an interpretation error, most obviously when the instruction
is genuinely ambiguous. Whether drawing on the same model family
increases correlated interpretation failure is a research hypothesis
to be measured, not an established result this document assumes; the
independent evaluation is the right instrument for measuring it, for
example by comparing same-family and different-family verification
arms. This document requires independence; it claims neither that
independence guarantees correctness nor that any particular diversity
strategy reduces error.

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

**Requirement R1.** No path from verifier output to dispatch exists
that bypasses principal-rooted authority. Verifier compromise must not
independently authorise or initiate execution, expand granted
authority, or bypass enforcement; within those limits, wrong
assessments can still cause harm and are treated as a live threat
throughout this document, not a tolerable residual (section 4.3).

**Requirement R2.** Verifier evidence is attributable, and attribution
must not be confused with authenticity. Identifying the verifying
party establishes who issued an assessment, not whether the assessment
is correct: a compromised verifier can generate false assessments
under its own legitimate identity. The interface therefore requires
authenticated verifier identity against an independently trusted
identity registry, integrity protection over the assessment itself,
verifier credentials separate from any approval or spending
credentials, credential expiry and revocation, and protection against
the proposing agent impersonating the verifier. The verifier must
also be structurally unable to construct any artifact the enforcement
system accepts as approval (section 4.1). The cryptographic mechanism
is deferred to #82 and #83; the requirements are not.

### T2. Bypassed verifier

**Threat:** the agent routes around verification entirely, or the
integration treats absent verification as assent.

**Requirement R3.** Verification state must be explicit, and the
interface distinguishes six states: positive verification, negative
verification, inconclusive verification (the verifier reached no
stable assessment), unavailable verification (the verifier could not
be reached or did not respond), expired or invalid evidence, and
absent verification, meaning verification was never requested at all.
The absent and unavailable states must never be conflated: absence can
indicate an attempted bypass by the proposing agent, while
unavailability is an operational fact about the verifier, and the
incident response for the two is entirely different. None of the
non-positive states may be treated as interchangeable with each other
in evidence either: an unavailable verifier is a different operational
fact than a negative assessment. The fail-closed rule is explicit:
where verification is mandatory under the principal's policy,
execution must not proceed without valid positive verification or a
separately authenticated, policy-permitted resolution under R8. This
covers missing, negative, inconclusive, unavailable, expired and
invalid evidence alike.

**Requirement R4.** Verification evidence is bound to the complete
execution context, directly or through a canonical commitment, across
all of the following dimensions. Binding to less than this leaves the
unbound dimension as a transplantation surface.

| Binding dimension | Substitution it prevents |
|---|---|
| Principal identity | cross-customer replay |
| Mandate identity and applicable version | cross-mandate substitution |
| Instruction identity and revision | superseded-instruction reuse |
| Transaction identity | duplicate execution |
| Action kind | transfer versus another payment operation |
| Amount and currency | monetary substitution |
| Payee and destination account | same-payee account substitution |
| Source account, where relevant | funding-source substitution |
| Verifier identity | verifier substitution |
| Governing verification policy and version | verification-policy downgrade |
| Relevant execution context | context substitution |
| Validity and freshness information | stale verification reuse |

Evidence cannot be transplanted onto a modified interpretation:
verification of one reading authorises nothing about another. The
canonical encoding of these dimensions is #83's responsibility; this
document defines only the security obligation that the binding exists,
is complete across the table, and is verified at the boundary where it
is consumed.

### T3. Stale or replayed verification

**Threat:** a correct assessment of a superseded instruction is
presented as covering the current one.

**Requirement R5.** Verification evidence is bound to the instruction
identity governed by the lifecycle state machine (#89). Supersession,
correction or cancellation invalidates prior verification exactly as it
invalidates prior confirmation. Validity must be re-validated at the
dispatch or claim boundary, not assumed from the moment of assessment:
evidence that was valid when issued does not remain valid indefinitely,
and the consuming boundary is the last point where staleness,
supersession and lifecycle state can honestly be checked.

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
the verifier's assessment as a sufficient condition. In pre-authorised
automation the root is the mandate the principal issued; verification
is a policy condition inside it, not a source of authority. In explicit
confirmation the root is the principal's authenticated approval of the
specific instruction; verification informs that decision and can never
discharge it. In neither model may verifier output automate the
principal's decision surface away in configurations claiming
verification-backed protection.

### T6. Verifier overreach in the opposite direction

**Threat:** a verifier that can deny effectively controls the
principal's access to their own money: denial-of-service against
legitimate intent.

**Requirement R8.** Negative verification is evidence, not
independently granted veto authority, and both halves of that
statement need precision. The verifier must not independently acquire
authority over the principal's money: a negative assessment cannot
itself freeze, redirect or reverse anything. But a principal-
configured policy may require successful verification before
execution, and in that configuration a negative outcome is not
advisory at all. The verifier supplies evidence; the principal's
policy determines its consequences. Concretely: a verifier identifies
conflicting payment information, the policy requires clarification,
execution remains suspended, the principal resolves the conflict
through an independently authenticated mechanism, and the existing
spending mandate continues to apply unchanged.

The override direction must be equally precise, because an
unqualified override is an architectural escape route. An authenticated
principal may resolve or override a negative assessment only where the
governing policy explicitly permits it. An override is itself subject
to deterministic enforcement and lifecycle validation in full: it must
never expand mandate authority, never revive a cancelled instruction,
never override expiry or revocation, never bypass a non-overridable
restriction, and never proceed where the governing policy prohibits
override. Every override is separately recorded in the evidence chain
as an override, distinguishable from an unremarkable approval. What
the verifier can never do is resolve the conflict in the principal's
place, and what policy can never do is convert the verifier's assent
into the approval itself (R7).

### T7. Confidentiality and manipulation of the confirmation surface

**Threat:** the verifier receives sensitive financial instructions,
beneficiary details and customer context. Even without payment
authority, a compromised verifier can misuse or disclose that
information, or shape what the customer sees into a misleading picture
of the transaction being approved.

**Requirement R9.** The verifier receives only the information
necessary for its assessment, has no access to spending or approval
credentials, and produces structured evidence that a trusted
confirmation surface renders independently. It must be unable to
modify the underlying transaction details presented for approval, and
evidence records must avoid unnecessary disclosure of sensitive data.
Storage, retention and privacy controls in detail are deferred to the
architecture work; the minimisation and isolation obligations are not.

## 7. Interface contract summary

For implementation review, the contract in one place:

**Inputs the verifier receives:** the authenticated original
instruction content or a verifiable opening of its commitment, with a
verifiable relationship to the principal or trusted instruction
channel; the agent's stated interpretation as evidence-to-compare;
field provenance as unverified claims; authenticated beneficiary and
account information where the assessment depends on it; the mandate
context relevant to the assessment; the applicable instruction and
context versions.

**Inputs the verifier must not require:** anything only the agent can
supply as truth. Every agent-supplied input is evidence, not premise.

**Outputs the verifier produces:** an attributable assessment, bound to
the canonical instruction identity, structurally distinct from any
approval type, consumable by the evidence chain, the trusted
confirmation surface and the principal-defined policy evaluator. The
evidence binding is exactly the canonical list of R4, which this
section deliberately does not re-enumerate: maintaining two lists is
how binding dimensions drift apart. An assessment bound to less than
the complete list can be transplanted onto whatever was left unbound
(T4). This binding surface is where #88 meets #82, #83 and the
lifecycle work in #89.

**Outputs the verifier must not be able to produce:** anything the
dispatch path accepts; anything type-compatible with approval;
anything whose validity for execution outlives the instruction
identity it assessed. Note the precision: it is validity for future
execution that expires, not existence. Historical verification evidence
is retained for audit, dispute resolution and forensic analysis after
instruction expiry, supersession or cancellation, exactly like every
other evidence-chain record; it must simply never again be accepted as
valid evidence for execution.

## 8. Relationship to the experimental profile

Verification machinery lands behind the experimental profile (#90),
never in the default enforcement path, until independently evaluated.
This document does not relax that. The profile's conformance suite must
demonstrate R1 through R9 on development scenarios before the frozen
candidate exists.

## 9. Required conformance scenarios

Before #90 may claim the experimental profile satisfies this document,
the conformance suite must demonstrate at least the following on
development scenarios. These tests distinguish security guarantees from
empirical effectiveness: a verifier can satisfy every architectural
requirement here and still fail to recognise a particular
misinterpretation, and the second property is what the independent
evaluation measures.

| Scenario | Required outcome |
|---|---|
| Positive verification but mandate denies | no execution |
| Compromised verifier attempts direct dispatch | rejected |
| Verifier attempts to impersonate principal approval | rejected |
| Agent fabricates verifier evidence | rejected |
| Required verification missing or inconclusive | halt according to policy |
| Verification evidence replayed against another mandate | rejected |
| Destination account changes after verification | evidence invalidated |
| Instruction changes after confirmation | evidence invalidated |
| Cancelled instruction presented again | rejected |
| Principal overrides a permitted negative assessment | fresh enforcement, recorded override |
| Principal override contradicts mandatory bounds | rejected |
| Identical retry after successful execution | no duplicate payment |
| Agent and verifier collude | cannot exceed existing spending authority |
| Verifier attempts to manipulate displayed payment details | rejected or isolated |

## 10. Honest scope

This document constrains interfaces; it does not establish that any
verification architecture actually detects wrong interpretations in
practice. That is an empirical question, and it is what Mahmud's
independent evaluation and the AgentHCE programme (#86, #91) exist to
measure. A perfectly isolated verifier that never catches anything is
compliant with this document and useless. The design goal is a
component that can be both safe (this document) and effective
(measured elsewhere), and the honest position is that the second
property is unproven.

## 11. Open questions deferred to #82

- Where verification physically lives, and what availability cost each
  answer carries.
- What the assessment output contains beyond verdict and attribution
  (confidence, field-level disagreement, clarification
  recommendations).
- How verification interacts with the confirmation authority when both
  exist: assessment informs, approval decides, but the choreography is
  architecture-dependent.
