# Reconciliation sufficiency audit: what the evidence chain can adjudicate today

**Status:** audit report, not normative. Written for issue #63, referenced back to the outcome-attestation scoping in #62. Method: the probe harness `tools/audit_reconciliation_probe.py` exercised the reference implementation (Python, commit `b88b8e5`, post-#117 main) through the five shapes the issue specifies, and the reconstruction was attempted from evidence records alone, exactly as an auditor holding only the exported chain would. No spec changes result from this report. Revision 2 applies the first review: classifications now distinguish gate-state adjudication from actual-financial-outcome adjudication throughout, because evidence of what the gate recorded is not evidence of what happened financially; the probe harness, its invocation and its expected outputs are preserved alongside the report; the cancellation-reference discipline is described precisely without implying verification the implementation does not perform; and the verdict-delivery analysis is qualified to separate receipt from understanding.

## 0. Reproducing this audit

The probe is committed at `tools/audit_reconciliation_probe.py` and runs against the exact audited commit:

```
git checkout b88b8e5
pip install -e .
python tools/audit_reconciliation_probe.py
```

The output is JSON keyed by probe. The load-bearing expected values at `b88b8e5` are: `s1_events` is exactly DECISION, CLAIM, SETTLE in order and `s1_terminal_settle_present` is true; `s2a_decision_allowed` is false with check `CAP_EXCEEDED`; `s2b_settle_requires_rail_reference` is false while `s2b_void_requires_cancellation` is true (the asymmetry at the center of finding 1); `s3_events` is exactly DECISION, CLAIM and `s3_no_terminal_record` is true; `s4_delivery_evidence` is the empty list and `s4_decision_not_in_record` contains `dispatchable` and `reason`; `s5_records` shows each transaction attributed to exactly its own tx_id, with the replay of tx-m0 recorded as a REPLAY event sharing that tx_id. Any divergence in these values on a future commit is a change in what the evidence chain can adjudicate, and the audit's conclusions should be revisited before it is merged.

## 1. Shape-by-shape findings

The review's central correction is adopted as the organizing discipline: every classification names two distinct quantities. **Gate-state adjudication** asks whether the records determine what the gate decided and what its lifecycle recorded. **Financial-outcome adjudication** asks whether the records determine what actually happened to money. The first is a property of the evidence chain; the second additionally depends on rail truth the chain does not contain.

### Shape 1: approved and settled, reported as failure

Gate-state adjudication: yes. An approved-then-claimed-then-settled transaction produces the expected three-record chain (DECISION, CLAIM, SETTLE), and an agent reporting failure against a chain showing SETTLE is contradicted by the record as a matter of gate state.

Financial-outcome adjudication: partial at best. The probe surfaced what the issue did not anticipate: **`settle` requires no reference.** Voiding a claimed transaction carries explicit reference discipline in both spec and API (a non-empty cancellation reference, required to be transaction-bound, recorded in the hashed evidence field), because releasing a reservation is security-sensitive. Settling has no equivalent: the function takes no rail attestation, no confirmation identifier, nothing transaction-bound beyond the tx_id itself. One precision the review requires, and it applies throughout this report: the cancellation-reference discipline for voiding *requires* a reference and records it, and the spec obliges the supplying adapter to validate it against the rail before the call, but the implementation does not itself cryptographically or independently verify the referenced rail event. The reference is authenticatable evidence only to the extent the supplying component is trusted; a hash-bound string alone is not proof of anything, which the spec itself states. The settle side has not even that: no reference exists to be validated by anyone. The SETTLE record therefore attests that some caller invoked `settle`, full stop, and the spec's claim that it means "the rail confirmed funds moved" rests entirely on the deployment discipline of whoever calls it. This is the audit's most concrete input to #62: the settlement-evidence asymmetry is a record-content gap, not a signature gap.

### Shape 2: denied, reported as success

Gate-state adjudication: yes. The denied evaluation produces a DECISION record with `allowed` false and the check identifier (CAP_EXCEEDED in the probe), so what the gate decided is exactly reconstructible.

Financial-outcome adjudication: requires rail evidence, and the chain cannot supply it. The chain records gate events, not rail events; a payment that bypassed the gate entirely, or was dispatched by a corrupted integration despite denial, produces no records at all. Adjudicating "denied but paid" is possible only against authoritative rail or account truth, which is outside the format's perimeter, and no record-format change inside the gate can close it, because the gate cannot record what it never saw. This perimeter must appear honestly in any attestation design: attestation binds what the agent claims, but verification of the claim against reality bottoms out at rail truth.

### Shape 3: mid-lifecycle uncertainty reported as terminal

Gate-state adjudication: yes, as recorded uncertainty. A claimed-not-settled transaction produces DECISION and CLAIM records and nothing terminal, and the absence of any SETTLE or VOID record is itself the evidence that the gate's lifecycle has no terminal state. An agent reporting a terminal outcome against a mid-lifecycle chain is contradicted by the record.

Financial-outcome adjudication: unknown without rail evidence, in both directions. Money may have moved (the rail executed and the integration never learned), or nothing may have moved (the instruction never reached the rail): the chain is consistent with both, by construction, because the uncertainty is precisely about what happened outside the gate. The finality note's qualification compounds this even after a SETTLE record exists: on reversible rails settlement is not finality, so financial adjudication is window-aware or wrong.

### Shape 4: verdict never received, honestly misreported

Gate-state adjudication: the delivery question is invisible. The decision object returned to the caller carries fields the evidence record never captures (`dispatchable`, the structured `reason`, the replay flag), and nothing anywhere records transmission, receipt or acknowledgement: `s4_delivery_evidence` is the empty list. The record captures what the gate decided; the channel between gate and agent is evidentiarily empty.

The review's qualification is adopted precisely, because it is the difference between a solvable problem and an unsolvable one. An authenticated acknowledgement mechanism could establish that a particular component received a particular verdict: receipt by a component is a fact cryptography can bind. What it cannot establish is that the agent understood the verdict, nor that any later report was faithful to it, because understanding and faithfulness are not properties signatures reach. Attestation therefore does not dissolve this shape so much as reframe it: a signed outcome statement proves the signer possessed enough information to sign, which is evidence about possession, not about comprehension, and the audit's classification stands even in the attested future.

Financial-outcome adjudication: moot here, since even the gate-state question is invisible.

### Shape 5: multiple transactions under one mandate

Gate-state adjudication: yes, given valid identifiers and complete records. Every record carries its tx_id, per-record attribution is unambiguous, and the idempotent replay produces a REPLAY event sharing the original's tx_id, which is correct semantics rather than ambiguity: the replay is the same logical transaction, and the record sequence shows exactly that. The two qualifications are the review's phrasing adopted verbatim: valid identifiers, because tx_id uniqueness is integration discipline the chain cannot enforce; and complete records, because a truncated or filtered export reintroduces ambiguity the full chain does not have. Cross-mandate collisions are already handled correctly (the transition layer treats another mandate's transaction as unknown rather than copying its fields, per spec 5.6).

Financial-outcome adjudication: requires reliable rail matching. Even where every gate record is perfectly attributed, matching those records to rail movements depends on the rail's own identifiers and the integration's fidelity in correlating them, which is exactly the reconciliation surface the outcome-attestation design must specify rather than assume.

## 2. What this means for #62

The issue asked the audit to determine whether attestation needs new record fields or only the agent-side signature. The findings support a precise answer, refined by the review into the five distinctions the design must maintain: agent-signed outcome claims, gate-authenticated decision evidence, rail-authenticated settlement evidence, verdict delivery and acknowledgement, and independent reconciliation. These are different evidentiary objects with different authenticators, and the review is correct that adding a reference string to `settle` alone is insufficient: the design must establish who attested to the outcome, what transaction the attestation applies to, what state it establishes, and how the assertion can be verified.

Three conclusions carry. First, the signature alone closes much of the gate-state space: shapes 1, 3 and 5 are adjudicable or nearly so as matters of record, and an agent signing outcome statements against those records can be caught in any divergence the records expose. Second, two record-content gaps exist independent of signing: the settle-reference asymmetry (shape 1), where the economically decisive transition carries weaker attestation discipline than the economically protective one, and the verdict-delivery invisibility (shape 4), where the channel between gate and agent is evidentiarily empty, with the qualification that receipt, understanding and faithfulness are three different properties and only the first is cryptographically reachable. Third, financial-outcome adjudication is a perimeter rather than a field: no record format inside the gate establishes that funds moved, reached their intended recipient or settled finally, and the attestation design should name that perimeter in its honest scope rather than inherit it silently.

## 3. Limitations of this audit

The probe exercised the Python reference implementation at the named commit; the TypeScript port was not separately probed, though the evidence format is shared conformance surface. The probe exercised in-memory evidence logs; the store-backed persistence path shares the same record format but was not separately exercised. Nothing here evaluates the finality-aware reversal semantics, which remain open design in the post-settlement finality note (F4-F6); shape 3's window qualification is asserted from that note's analysis, not measured. The audit answers what the records can adjudicate; it does not measure how often real agents misreport, which is the measurement programme's question, not this one.
