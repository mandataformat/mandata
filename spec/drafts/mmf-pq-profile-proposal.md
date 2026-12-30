# MMF PQ profile: EXPERIMENTAL draft (hybrid post-quantum signatures)

**Status:** EXPERIMENTAL draft proposal. Not normative. Nothing here changes
MMF v0.3.24 (frozen) or the 110-vector decision corpus. The reference
implementation does not implement it yet. Classical-only mandates keep
working exactly as they do today.

**Base text:** `spec/mmf-v0.3.24.md`. Companion research:
"Post-Quantum Mandates: Quantum-Safe Delegation and Credentials for Agentic
Financial Systems" (Aji, 2026), which argues the design. This document turns
that design into a concrete, testable profile.

---

## 0. How to tell what is new

Every feature in Mandata is labelled by maturity, and PQ features are
labelled in the artifacts themselves, not only in the prose.

| Label | Meaning | Where it shows |
|-------|---------|----------------|
| STABLE | Frozen spec, covered by the 110-vector corpus | `spec/mmf-v0.3.24.md`, `spec/vectors/` |
| DRAFT | Proposed for the next spec, may change | `spec/drafts/`, `spec/drafts/vectors/` (clamp, intent) |
| EXPERIMENTAL | Opt-in, may be withdrawn, not for production | this document |

Concretely, for the PQ profile:

1. **Profile identifier in the artifact.** A credential or evidence record
   states which signing profile produced it:
   - `MMF-CLASSIC-1`: Ed25519 only. This is today's behaviour. It is the
     implicit default when the field is absent, so no existing artifact
     changes.
   - `MMF-PQ-HYBRID-1`: Ed25519 plus ML-DSA-87, both required.
2. **Separate namespace in code.** Python: `mandata.pq`, installed with
   `pip install "mandata[pq]"`. TypeScript: subpath `@mandataformat/mandata/pq`.
   Importing the core package never loads PQ code.
3. **Separate vector files.** `spec/drafts/vectors/pq-*.json`. The frozen
   `spec/vectors/` never gains PQ vectors.
4. **Changelog and site.** Entries tagged `[experimental]`, and the site marks
   the profile as experimental until it has an independent run.

## 1. What is signed today (as implemented in v0.4.25)

| Artifact | Algorithm | Signed over | Notes |
|----------|-----------|-------------|-------|
| Credential (principal binds mandate to an agent) | Ed25519 | length-prefixed `(mandate_id, agent, bounds_hash, expires_at)` | Python: PyNaCl (`credentials.py`). TypeScript: `node:crypto` (`ed25519.ts`) |
| `bounds_hash` | SHA-256 | every authority-bearing field: principal, issued_at, parent mandate, max_amount, currency, payees, expiry, velocity, budget, clamp | Covers delegation links, so sub-mandates are bound too |
| Evidence record | SHA-256 hash chain, plus optional Ed25519 | each record's hash is signed by the gate key | Signing is optional (`signing_key` may be unset) |
| Anchoring | third party | chain head sent to a timestamp service | Signature scheme belongs to that service |
| Revocation, delegation | no signature primitive of their own | covered through `bounds_hash` and the credential | Revocation is a registry, not a signed record |

Properties worth keeping: Ed25519 is deterministic, so credentials and signed
evidence are **byte-identical across implementations**. External parties have
verified this (AgentBadge on the credential vector, moxclaw on the evidence
vectors).

## 2. What a quantum adversary changes

A cryptographically relevant quantum computer breaks Ed25519 (Shor). The
consequences for Mandata:

| Exposed | Consequence | Horizon |
|---------|-------------|---------|
| Credential signatures | Forged credentials for mandates the principal never issued | Long-lived mandates and delegations only. A 30 day mandate that has expired is not worth forging |
| Evidence signatures | History can be re-signed after the fact, so the "who signed this record" claim stops holding | **The longest exposure.** Dispute and audit windows run for years |
| Gate key | Forged evidence records | Same as above |

Not exposed in a way that needs migration now:

- **SHA-256.** Grover gives a square-root speedup, leaving preimage resistance
  around 128 bits, generally considered adequate. This profile does not change
  the hash. Changing it would alter every `bounds_hash` and break every golden
  vector. To be confirmed in the threat model before ratification.
- **The hash chain structure.** Tamper evidence from linking is a hash
  property, not a signature property.

Consequence for priority: evidence signatures matter at least as much as
credentials, which is why section 3.3 treats them separately.

## 3. Proposed profile

### 3.0 The canonical-number rule, stated normatively

The frozen specification renders numbers in credentials, bounds hashes and
checkpoint payloads "in the canonical number form of §5.6" — but §5.6 never
states the form, and every published vector uses integral values where any
reasonable rule coincides. Since real `issued_at` and `expires_at` values
are fractional epoch seconds, two implementations can agree on every
published vector and still diverge on the first fractional timestamp they
sign. This section states the rule; it is a codification of what the
reference implementations already do, not new semantics, and it applies to
every canonical-number use the frozen specification references.

A canonical number is the **shortest-round-trip decimal rendering, expanded
to positional notation**:

1. Render the IEEE-754 double with the shortest decimal digit sequence that
   round-trips to the identical double (the rendering both Python's `repr`
   and JavaScript's `Number.prototype.toString` produce).
2. Expand any exponent notation into plain positional decimal — `1e-7`
   becomes `0.0000001`, `1e21` becomes `1` followed by 21 zeros. Scientific
   notation never appears in a canonical payload.
3. No trailing zeros in the fraction (the shortest round-trip form never
   carries them), no leading zeros in the integer part, no leading `+`.
4. Negative zero renders as `0`.
5. NaN and ±infinity are not canonicalizable; producing them is an error,
   never a payload.

Two environment-independence requirements complete the rule:

6. **The rendering depends only on the input value.** It MUST NOT consult
   ambient, configurable numeric state — decimal-context precision, rounding
   modes, locale — because a hash that changes with the host application's
   arithmetic settings fails independent verification in exactly the way
   canonicalisation exists to prevent. (The Python reference implementation
   before this correction routed through `Decimal.normalize()`, which rounds
   to the ambient context precision: an accounting application that lowered
   `getcontext().prec` for its own arithmetic silently altered every hash
   Mandata produced. Regression tests now render across precision settings.)
7. **The canonical domain is the set of IEEE-754 double values.** Integer
   inputs render only when exactly representable as a double. Larger
   integers are non-canonicalizable — they have no cross-implementation
   meaning, since a JavaScript implementation cannot hold them distinctly
   at all. This is consistent with the frozen specification's amount bound
   of 2⁵³−1 and is the reason that bound exists.
8. **The canonical form is a property of the value, not of the input's type
   or lexical exactness.** An integer input, once validated as exactly
   representable, renders through the identical shortest-round-trip path as
   a floating-point input — never through exact integer digit expansion.
   Above 2⁵³ the two diverge: the exactly-representable integer
   1000000000000000128 has exact digits ending …128, but the shortest
   decimal that round-trips to the same double ends …100, and the latter is
   canonical because it is what every double-only implementation produces.
   Vector CN23 pins the divergence.

Vector file `spec/drafts/vectors/canonical-number.json` pins the rule
across the divergence surface: exponent expansion in both directions to
the extremes of the double range, negative zero, shortest-round-trip
artifacts such as `0.30000000000000004`, and realistic fractional epoch
timestamps. Inputs are decimal strings; every correctly-rounded parser
recovers the identical double, so the vectors are exact in every language.

### 3.1 Algorithms

| Role | Algorithm | Standard |
|------|-----------|----------|
| Classical component | Ed25519 | unchanged |
| PQ component, credentials | ML-DSA-87 | FIPS 204 |
| PQ component, evidence checkpoints | ML-DSA-87 | FIPS 204 |

**DECIDED:** `MMF-PQ-HYBRID-1` uses exactly one PQ parameter set, ML-DSA-87
(NIST security category 5, the highest). Reasons:

- It is the parameter set NSA's CNSA 2.0 specifies for digital signatures at
  all classification levels. NSA mandates this only for national security
  systems, but states the requirements may serve as guidance elsewhere.
- One parameter set means fewer variants to test and fewer chances for two
  implementations to disagree.
- The cost is size (section 5), which this profile accepts.

ML-DSA-65 and SLH-DSA (FIPS 205) are not part of profile 1. SLH-DSA is
reserved for a later profile that adds algorithm diversity for the longest
evidence horizon, as the companion paper recommends. A single lattice scheme
is the main residual risk of profile 1, and the draft states it openly.

### 3.2 Credential signing under `MMF-PQ-HYBRID-1`

- Both signatures cover the same message, which **includes the profile
  identifier** as the first length-prefixed field:
  `lp_fields("MMF-PQ-HYBRID-1", mandate_id, agent, bounds_hash, expires_at)`.
  The classic payload has no profile field, so a signature from one profile can
  never be replayed under the other.
- ML-DSA is called with a domain-separation context string
  (`"MMF-PQ-1/credential"`).
- Verification is **AND**: both signatures MUST verify. Either failing
  rejects the credential.
- The credential gains additive fields: `profile`, `pq_algorithm`,
  `pq_public_key`, `pq_signature`. Existing fields keep their meaning.
- **Trusted-key binding (normative).** The verifier's trust input is the
  principal's key *pair* — (Ed25519 public key, ML-DSA-87 public key) —
  supplied out-of-band by the verifier's own configuration. Keys embedded in
  the artifact are claims, never trust inputs. Before any signature
  verification, the verifier MUST compare the artifact's `public_key` against
  the trusted Ed25519 key and its `pq_public_key` against the trusted
  ML-DSA-87 key, rejecting a mismatch with the distinct reasons
  `credential signed by unexpected key` and
  `credential signed by unexpected pq key` respectively. A verifier that
  omits this comparison accepts any self-consistent credential — including
  one generated and signed entirely with keys of an attacker's choosing —
  which is the substitution shape the downgrade rules in 3.4 exist to
  prevent. The comparison therefore precedes signature verification in the
  mandated check order, and vectors PQ-K01 and PQ-K02 pin it.

### 3.3 Evidence under the profile

Per-record PQ signatures would add several kilobytes to every record
(section 5). Proposed instead:

- Each record stays hash-chained and Ed25519-signed as today.
- At a **checkpoint** (every N records, and whenever the head is anchored), the
  gate signs the chain head with the PQ component. Records carry
  `sig_profile`.
- Re-signing history with a forged classical key can then not rewrite anything
  that a PQ checkpoint already covers.

**DECIDED (defaults, configurable by the operator):** the gate writes a PQ
checkpoint whenever the chain head is anchored, and in any case at least every
1,000 records or every 24 hours, whichever comes first. Checkpoints are signed
with ML-DSA-87. A verifier MUST accept any cadence, since cadence is an
operator choice and not a conformance requirement.

**DECIDED (checkpoint format, pinned by the reference implementation):** a
checkpoint is a *separate artifact*, not an evidence record — the chain stays
byte-identical to the classic profile and no new event type is introduced.
The signed message is
`lp_fields("MMF-PQ-HYBRID-1", "checkpoint", head_hash, record_count, timestamp)`
with `timestamp` rendered by the same canonical-number rule as credentials,
and ML-DSA-87 is called with the context string `"MMF-PQ-1/checkpoint"`.
Verification of coverage means recomputing the chain over the first
`record_count` records and requiring it to end at `head_hash`: history up to
the checkpoint cannot then be altered, truncated or reordered, regardless of
what happens to later records.

### 3.4 Downgrade prevention

The verifier, not the artifact, decides the required profile:

- Verifier configuration: `min_profile` (default `MMF-CLASSIC-1`, so nothing
  changes unless an operator opts in).
- If `min_profile` is `MMF-PQ-HYBRID-1`, a credential with the PQ component
  stripped is rejected with a distinct reason (`PROFILE_DOWNGRADE`), not a
  generic bad signature.
- A credential cannot lower the requirement by declaring a weaker `profile`.
- Because the profile is inside the signed message, editing it invalidates
  both signatures.

### 3.5 Determinism and the byte-identical claim

FIPS 204 (section 3.4) makes randomised ("hedged") signing the default. It
also permits a deterministic variant, but says that variant should not be used
where side channel or fault attacks are a concern and cannot be mitigated,
because repeating a signature with a fault can expose the signing key. The
same verification algorithm accepts both kinds of signature.

**DECIDED:** production signing MUST use the hedged variant. The deterministic
variant exists only behind an explicit test vector mode, so known answer
vectors can be generated. It is never the default and never used by a running
gate.

What this means for the byte-identical claim:

- Ed25519 components stay deterministic and byte-identical, as today.
- ML-DSA key generation from a fixed 32 byte seed is deterministic, so PQ
  public keys are byte-identical across implementations.
- Signed payloads, `bounds_hash`, evidence hashes and verdicts stay
  byte-identical.
- Hybrid PQ signature bytes are **not** claimed to be byte-identical in
  production. Conformance for them is defined by cross verification: each
  implementation verifies the signatures in the shared vectors and verifies the
  other implementation's output.
- The claim is narrower than for the classical profile, and this document says
  so.

### 3.6 Key handling

- A principal holds two keys under this profile. The verifier's trusted-key
  input becomes a pair (Ed25519 public key, ML-DSA-87 public key), supplied
  out-of-band — the binding requirement in 3.2 is what makes the pair
  meaningful. An artifact carrying keys other than the trusted pair is
  rejected before signature verification, however self-consistent it is.
- The agent never holds signing keys. This is already true of the gate model,
  and the profile does not weaken it.

## 4. What happens when you change signing

| Situation | Result |
|-----------|--------|
| Existing classic mandates and credentials | Verify exactly as before. No migration needed. |
| Operator changes nothing | No behaviour change. `min_profile` defaults to classic, and PQ code is not loaded. |
| Operator enables `MMF-PQ-HYBRID-1` for new credentials | New credentials carry both signatures. Old verifiers reject them (fail closed, because the signed payload differs). Rollout therefore needs verifiers upgraded first. |
| Transition window | An issuer MAY issue both a classic and a hybrid credential for the same mandate, so legacy verifiers keep working while upgraded ones require hybrid. |
| Operator sets `min_profile` to hybrid | Classic-only credentials are rejected. This is the end state for the migration. |
| Attacker strips the PQ signature | Rejected as `PROFILE_DOWNGRADE`. |
| Attacker forges only the classical signature | Rejected, because hybrid requires both. |
| Evidence written before checkpoints existed | Remains Ed25519-signed. Anchored heads and later PQ checkpoints bound what can still be rewritten. |
| Third-party implementations (AgentBadge, moxclaw) | Classic vectors are untouched, so their existing results stay valid. PQ support is optional for them. |

## 5. Cost

Sizes from FIPS 204. Ed25519 shown for comparison.

| Algorithm | Public key | Signature |
|-----------|-----------|-----------|
| Ed25519 | 32 bytes | 64 bytes |
| ML-DSA-65 (comparison only, not in profile 1) | 1,952 bytes | 3,309 bytes |
| ML-DSA-87 (profile 1) | 2,592 bytes | 4,627 bytes |

Hex encoding doubles these in JSON. With ML-DSA-87 the PQ public key and
signature total 7,219 bytes, about 14.4 kilobytes as hex, so a hybrid
credential grows from a few hundred bytes to roughly 15 kilobytes. That is the
reason evidence uses checkpoints and not per-record PQ signatures. Signing and verification
time is to be measured with `benchmarks/` once an implementation exists. No
performance claim is made here.

## 6. Vector plan

Published since this draft opened: `canonical-number.json` (CN01–CN22) —
the fractional-canonicalisation conformance Lev's review found missing,
cross-verified byte-identically by both reference implementations — and
`pq-checkpoint-coverage.json` (PQ-E01–E06), closing the gap Lev identified
in the cross-verification vectors: they carried a checkpoint but no chain,
so §3.3's recomputation was never exercised. The PQ-E chain is real —
correct linkage, per-record pinned hashes, a checkpoint whose fractional
timestamp exercises the canonical-number rule inside a live signed payload —
and the mutations are structured so both harnesses tamper identical bytes.
Each negative case targets a specific implementation defect: E06 exists
because an implementation that checks linkage but forgets the terminal
head-hash comparison passes E02–E05.

Draft IDs only. Concrete values need a working implementation, because
known-answer vectors must come from a real signer. All vectors use fixed seeds.

| Group | Intent |
|-------|--------|
| PQ-K | Key derivation from seed: public key and signature known answers. Trusted-key binding: an artifact carrying a substituted Ed25519 or ML-DSA-87 key is rejected before signature verification, however self-consistent it is |
| PQ-C | Hybrid credential verifies; each component tampered separately fails |
| PQ-D | Downgrade: PQ stripped, profile edited, weaker profile declared |
| PQ-X | Cross-profile replay: classic signature presented as hybrid, and the reverse |
| PQ-E | Evidence checkpoint verifies; forged classical record cannot rewrite a checkpointed range |
| PQ-R | Rotation: reissue under a new key pair, old credential rejected after expiry |
| PQ-L | Classic regression: all existing vectors unchanged with PQ code installed |

## 7. Non-goals

- Quantum-resistant transport. This is about signed authority, not TLS.
- Making the whole payment ecosystem quantum-safe. A rail that still uses
  classical signatures stays classical.
- A claim that any algorithm choice is "the" correct one. The profile is
  experimental until independently run.

## 8. Decisions and remaining open choices

Decided (sections 3.1, 3.3, 3.5):

1. ML-DSA-87 only, in profile 1
2. Hedged signing in production, deterministic only in test vector mode
3. Checkpoints on anchor, and at least every 1,000 records or 24 hours

Still open:

1. **Hash strength.** CNSA 2.0 requires SHA-384 or SHA-512, and this profile
   keeps SHA-256 so every existing `bounds_hash` and golden vector stays
   byte-identical. A deployment bound by CNSA 2.0 would need a later profile
   that changes the hash. This profile does not claim CNSA 2.0 compliance.
2. **Library selection per language.** Must be an optional dependency so the
   TypeScript port keeps zero required dependencies. Selection needs a review
   of maturity, audit status and constant time behaviour. Not decided here.
3. **Signed revocation.** Revocation records have no signature today. Whether
   they gain one under this profile is undecided.
4. **A second profile** adding SLH-DSA for algorithm diversity on evidence.
