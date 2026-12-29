# Security Policy

Mandata is a *library*, not a payment processor — it handles mandates,
credentials, and evidence records, never funds or card data.

## Supported versions

Security fixes are applied to the latest published release only. They ship
as a new patch or minor release on the current line. No fixes are backported
to earlier releases.

| Version | Security fixes |
|---------|---------------|
| Latest published release (currently 0.4.28) | ✅ |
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
