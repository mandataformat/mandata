# Confidentiality and key custody: consolidated threat-model groundwork

**Status:** groundwork, not a design. This document inventories what the consolidated confidentiality and key-custody architecture must cover and what it must resolve. Per the programme decision it does not choose constructions: the cryptographic architecture is finalized only after the agent-identity design settles, because registration, rotation and key-classing decisions there are load-bearing here. Nothing herein is implemented or proposed for implementation.

## 1. Why consolidated

Four merged designs and one in review each introduced sensitive artifacts, and three of them introduced partial confidentiality positions independently. Field provenance (#69) flags verifying-party and submitting identities as potentially requiring keyed commitments "in the destination-commitment style" but defers the decision to implementation time. Whole-instruction binding (#83) mandates an explicit confidentiality model before its origination layer ships, names unkeyed commitments over low-entropy content a conformance failure, and explicitly declines to choose between keyed and blinded constructions because the choice interacts with key custody. Outcome attestation (#124) imposes key-custody separation at registration without designing what custody is. The confirmation authority (#82) designs three custody architectures for approval keys and treats surface integrity as a custody requirement. Meanwhile the released implementation already operates one confidentiality mechanism in production: keyed HMAC-SHA256 destination commitments, domain-separated and length-prefixed, existing precisely because predictable account identifiers are dictionary-attackable.

Left separately, each mechanism would pick its own construction, its own key lifecycle, its own rotation semantics and its own disclosure posture, and the intersections would be unauditable. The programme decision is a shared cryptographic and access-control architecture. This groundwork assembles what that architecture must answer.

## 2. Inventory of sensitive artifacts

Per-artifact, because #83 established that these objects differ in entropy, audience and exposure, and a per-layer assessment is insufficient.

| artifact | introduced by | entropy class | intended audience | exposure surface | existing position |
| --- | --- | --- | --- | --- | --- |
| original customer instructions | #83 | low (natural language, often formulaic) | customer, approving human, clarification participants | evidence chain, exports, auditors | keyed or blinded commitment mandatory; construction unchosen |
| structured interpretations | #83 | medium | same | same | same |
| disclosure payloads | #83 | low by design (plain-language amounts, payees, accounts) | the approving human | every evidence holder once committed | named "one of the most concentrated privacy objects in the system"; assessment mandatory |
| destination account identifiers | released v0.5/v0.6 | low (predictable account numbers) | settlement parties, auditors | evidence chain | keyed HMAC commitment in production; the seed construction |
| source account identifiers | #83 | low | same | same | covered by the same assessment, not yet committed anywhere |
| provenance declarations | #69 | medium | customer, auditors | chain, disclosures | canonical hashed fields; confidentiality flagged, decision deferred |
| verifying-party and submitting identities | #69 | n/a (identity data) | auditors | multi-principal deployments | "can be sensitive"; keyed commitments flagged as possible requirement |
| approval artifacts | #82 | n/a (binds other objects) | gate, auditors | chain | inherits payload sensitivity through the disclosure digest binding |
| assessment evidence references | #82, #69 | varies | verifier, auditors | chain | unexamined so far |
| settlement evidence | #124 | medium (rail identifiers, amounts, destinations) | reconciling parties, auditors | chain, rail-side systems | authentication designed; confidentiality unexamined |
| agent identity references and bindings | #52, in review | n/a (identity data) | verifiers, auditors | registration records, chain | reveals organizational structure: which agents exist, their trust domains, rotation history |
| the chain itself | all | n/a | auditors | exports | traffic-analysis residue: keyed fields do not hide timing, volume, frequency or counterparty graphs |

## 3. Key inventory and custody positions already designed

The consolidated architecture inherits every one of these positions; it does not re-open them.

| key class | role | custody position | source |
| --- | --- | --- | --- |
| principal root keys | credential issuance, revalidation, correction | trusted out of band; the released trust model's stated boundary | v0.6.0 |
| agent signing keys | presentation proofs | workload or HSM custody appropriate to deployment; never in prompts, logs or the chain; custody claim stated at registration so its falsity is attributable | #52 in review |
| approval keys | independent customer approval | three custody architectures (human device, independent service, hybrid escalation); custody class recorded; confirmation surface integrity treated as a custody requirement | #82 |
| assessment keys | verification assessments | never shared with approval keys; one key one purpose | #82 section 8 |
| attestation keys | settlement evidence | custody separation verified at registration; keys derivable from the same custodial root as a transacting agent's material refused | #124 |
| origination authority keys | instruction binding | registry binds authority identity rather than keys; rotation is a continuity event | #83, #89 |
| destination-commitment keys | keyed commitments in production evidence | deployment-held; the only confidentiality key in operation today | v0.6.0 |
| commitment keys and blinding factors for the new layers | the confidentiality constructions themselves | undesigned; the central custody object this architecture must define | this groundwork |

One observation the inventory surfaces immediately: the production destination-commitment key is deployment-held, and anyone verifying commitments must hold it, which means every independent verifier of the evidence chain is also a privacy oracle for every destination in it. Whether that is acceptable at current exposure is a deployment question; whether the consolidated architecture may replicate the pattern across instructions, disclosures and identity bindings without analysis is not.

## 4. Preliminary threat taxonomy

**T-C1. Offline dictionary attack on low-entropy commitments.** Established in #83: unkeyed commitments over predictable content are oracle access to customer intent. Any construction is measured first against this attack.

**T-C2. Key aggregation creating privacy oracles.** Verification requires keys; widespread verification key distribution replicates the protected content to every verifier. The tension is structural: distribution enables independent verification, concentration creates a confidentiality single point. The seeded resolution direction from #83 is a separation between verification authority and confidentiality authority, with preimages disclosed to auditors under controlled conditions rather than universally.

**T-C3. Evidence-chain leakage paths.** The chain reaches auditors, exports, downstream reconciliation and analytics consumers. Each artifact's assessment must name its readership honestly: intended recipient is not actual readership, the correction #83's second review applied to disclosure payloads.

**T-C4. Rotation breaking verifiability or laundering history.** Seeded in #83 section 8: commitments under retired keys must remain verifiable under controlled disclosure for the evidence's retention lifetime, rotation must preserve authenticated entitlement identity, and re-keying must never become a channel for rewriting or multiplying entitlements. The consolidated architecture generalizes this to every key class it introduces.

**T-C5. Custody collapse across roles.** Each design prohibits shared keys across its own boundary. The consolidated question is the root: nothing prevents today's distinct keys from deriving from one custodial root unless the architecture refuses it, and #124 already flags exactly this for attestation. A uniform custodial-independence requirement, stated once, enforced at every registration.

**T-C6. Traffic-analysis residue.** Keyed content does not hide timing, frequency, volume or counterparty graphs, and payment metadata is sensitive independently of content. The architecture must state whether it addresses this at all; the groundwork's position is that honest scoping beats silent omission.

**T-C7. Disclosure-control failure.** Auditors and downstream consumers should see what their function requires and no more. If verification authority and confidentiality authority separate, disclosure becomes an access-control act with its own audit trail, not a consequence of key possession.

**T-C8. Quantum-era confidentiality.** The PQ profile addresses signatures. Confidentiality has a different exposure: artifacts exported today retain sensitivity for years, and symmetric constructions face Grover-class rather than Shor-class degradation, so 256-bit keyed constructions age acceptably, but any asymmetric transport of preimages or keys does not. The assessment belongs in the architecture because the evidence chain is archival by design.

## 5. Tensions the consolidated architecture must resolve

1. **Verifiability against confidentiality.** Keyed commitments cannot be independently verified without the key; blinded commitments require the blinding factor. Universal verifiability and confidentiality are in direct competition, and the resolution shape (separated authorities, controlled disclosure) changes what "independently verifiable evidence" means for the whole accountability story. This is the central tension and it is architectural, not parametric.
2. **Auditability against minimality.** The evidence philosophy has been maximalist: commit everything, expose inconsistencies. Confidentiality pulls toward minimal disclosure. The architecture must say what is committed, what is encrypted or keyed, and what is never collected, without weakening the tamper-evidence the chain exists for.
3. **Rotation continuity against forward protection.** Long-term verifiability wants old keys retained; compromise hygiene wants them destroyed. The tension is real and the answer is probably key-class-dependent.
4. **Cross-language parity.** Any construction must implement identically in Python and TypeScript from standard or auditable libraries, pinned by the conformance battery; exotic primitives fail this requirement by default.
5. **Composition with the identity layer.** Registration, rotation and key-classing decisions in the #52 design determine where confidentiality keys live and how they rotate. This dependency is why the architecture is not finalized now.
6. **Composition with the PQ profile.** Signature agility is solved there; confidentiality agility is not its scope and belongs here.

## 6. What the identity review must settle before this design finalizes

1. Whether registration records carry key-class metadata sufficient to bind confidentiality keys to identities, or whether the confidentiality layer registers its own custody objects.
2. Whether trust-domain scoping constrains disclosure: cross-domain evidence sharing is both an accountability feature and a confidentiality exposure.
3. Whether verification outcomes committed to evidence name verifiers in ways that themselves require confidentiality treatment.

## 7. Non-goals of this groundwork

This document does not choose constructions, does not design key rotation mechanics, does not specify disclosure access control and does not modify any merged design's positions. It exists so the consolidated design, when written, is measured against a complete inventory rather than whichever artifact happened to be in view.
