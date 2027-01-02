# Experimental evidence anchoring (P6): operator documentation

Status: experimental draft, not part of any released package. This document is the operator-facing statement of what the experimental trust-sequence anchoring layer establishes and, just as importantly, what it does not.

## The honest limitation, stated verbatim from the contract

Anchoring protects what has been anchored. An event committed and omitted before the next anchor leaves no chain trace, because it never entered the anchored region. More strongly: **anchoring cannot establish the existence of events that were never committed to any independently observed history.** If the operator simply never commits an event, or commits and omits it before anyone observes it and before any anchor covers it, no evidence of its absence exists, because absence of evidence is all omission ever produces. Two mechanisms bound this exposure without pretending to close it. First, cadence: the deployment fixes maximum unanchored exposure tolerated by authority-bearing operations, shrinking the window in which omission is invisible to those operations. Second, prompt content-bound observation: a consumer holding an observation of position N and head commitment H has evidence the operator committed to a specific history, not merely a count, so any later-presented content diverging under the extension rule is proof of substitution. What remains true and is stated: no anchoring scheme eliminates the window, and any documentation, interface or output describing anchoring as proving completeness of history without this qualification is a defect.

## What verification levels mean

Operational verification, sequence verification and independent audit are distinct. Successful anchoring verification does not prove every historical authorization was legitimate; it proves the committed sequence is consistent with independently anchored checkpoints. Legitimacy of individual authorizations is the audit procedure's question, and audit outcomes are three-valued: verified, refuted, incomplete. An incomplete outcome names what could not be determined; it is never silently treated as success.

## What anchoring verification never means

Verification results from this layer must never be presented as financial-outcome assurance. The trust sequence establishes what authority existed and when, as committed. It does not establish what instructions were issued, approved, dispatched or settled, and it says nothing about settlement reality at rails. Any output combining trust-sequence verification with production evidence verification must label what each layer establishes.

## Availability behavior

Registry mutation, including revocation and suspension control, never depends on the anchoring medium. Authority evaluation that policy binds to anchoring assurance consumes only validated retained assurance and fails closed when that assurance is stale or missing. No authoritative transaction performs synchronous network interaction with any anchoring medium.

## Confidentiality posture

Anchor artifacts expose commitments, not content: the externally submitted bytes carry the chain-head hash, sequence identity, trust domain, chain format version and covered position. Event bytes, proofs and identity material are never part of the submitted context. Deployment operators should note that domain identity and timing/volume of anchoring operations are themselves observable metadata, and equality correlation across sequences sharing content is structurally prevented because sequence identity and domain bind into every link.
