# Security Policy

Mandata is a *library*, not a payment processor — it handles mandates,
credentials, and evidence records, never funds or card data.

## Supported versions

Security fixes are applied to the latest published release only. They ship
as a new patch or minor release on the current line. No fixes are backported
to earlier releases.

| Version | Security fixes |
|---------|---------------|
| Latest published release (currently 0.5.0) | ✅ |
| Any older release, including earlier 0.4.x | ❌ — upgrade to latest |

If you cannot upgrade and believe you are affected, say so in your report.

## Reporting a vulnerability

**Do not open a public issue for security reports.**

Email **shedrack.aji@doztra.ai** with:

- description of the vulnerability
- steps to reproduce / proof of concept
- affected version(s)

We aim to acknowledge reports within 48 hours, and to provide an initial
assessment and a proposed remediation timeline within 7 days. The timeline
for delivering a fix depends on the severity and complexity of the report
and is set out in that assessment.

## Threat model notes

Relevant attack surfaces for this project: credential forgery, mandate replay,
time-window manipulation, evidence-chain tampering, and delegation-depth abuse.
If your report touches these, say so explicitly — it speeds triage.

## What the format does and does not cover: agent reporting honesty

Enforcement bounds what an agent can do, not what an agent says happened. A
correctly enforced mandate is fully compatible with an agent misreporting
outcomes to its principal: the gate can authorize, track and record exactly as
specified while the agent's account of those events diverges from them, and
nothing in the current format makes that divergence visible by itself.

The evidence chain is the detection substrate. Decision records and recorded
settlement states provide evidence of what the gate decided and what its
lifecycle recorded. They do not independently establish that funds moved, that
a payment reached its intended recipient, or that settlement is final.
Reconciliation itself is not yet specified, and the chain records gate events
rather than rail events: a payment that never touched the gate leaves nothing
in these records at all, so detection beyond that perimeter depends on the
deployment's access to authoritative rail or account truth, not on the format.

Agent-outcome attestation, binding the agent's reported outcome to the
authoritative evidence, is future work tracked in the scoping issues (#62,
with the reconciliation-sufficiency audit in #63). Until it lands, operators
should treat agent-reported outcomes as unverified claims and reconcile them
against the evidence chain and rail records independently.
