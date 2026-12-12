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
   - `MMF-PQ-HYBRID-1`: Ed25519 plus ML-DSA, both required.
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

### 3.1 Algorithms

| Role | Algorithm | Standard |
|------|-----------|----------|
| Classical component | Ed25519 | unchanged |
| PQ component, credentials | ML-DSA-65 (default), ML-DSA-87 (allowed) | FIPS 204 |
| PQ component, evidence checkpoints | SLH-DSA (hash-based), as the companion paper recommends for the longest horizon | FIPS 205 |

**OPEN:** whether ML-DSA-87 should be the single default. ML-DSA-65 is
category 3, ML-DSA-87 is category 5. Larger costs more bytes (section 5).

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

### 3.3 Evidence under the profile

Per-record PQ signatures would add several kilobytes to every record
(section 5). Proposed instead:

- Each record stays hash-chained and Ed25519-signed as today.
- At a **checkpoint** (every N records, and whenever the head is anchored), the
  gate signs the chain head with the PQ component. Records carry
  `sig_profile`.
- Re-signing history with a forged classical key can then not rewrite anything
  that a PQ checkpoint already covers.

**OPEN:** checkpoint cadence, and whether SLH-DSA or ML-DSA signs checkpoints.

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

ML-DSA signing is randomised ("hedged") by default. FIPS 204 also defines a
deterministic variant. **OPEN, and decided before any code:**

- **Option A (proposed):** use the deterministic variant, and key generation
  from a fixed 32 byte seed in vectors. This keeps the byte-identical claim
  for the PQ component.
- **Option B:** hedged signing in production, and conformance defined as
  cross-verification (each implementation verifies the other's signatures)
  instead of byte equality.

### 3.6 Key handling

- A principal holds two keys under this profile. The verifier's trusted-key
  input becomes a pair (Ed25519 public key, ML-DSA public key).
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
| ML-DSA-65 | 1,952 bytes | 3,309 bytes |
| ML-DSA-87 | 2,592 bytes | 4,627 bytes |

Hex encoding doubles these in JSON. A hybrid credential therefore grows from
a few hundred bytes to roughly 10 to 15 kilobytes. That is the reason evidence
uses checkpoints and not per-record PQ signatures. Signing and verification
time is to be measured with `benchmarks/` once an implementation exists. No
performance claim is made here.

## 6. Vector plan

Draft IDs only. Concrete values need a working implementation, because
known-answer vectors must come from a real signer. All vectors use fixed seeds.

| Group | Intent |
|-------|--------|
| PQ-K | Key derivation from seed: public key and signature known answers |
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

## 8. Open choices (collected)

1. ML-DSA-65 or ML-DSA-87 as default (section 3.1)
2. Checkpoint cadence and checkpoint algorithm (section 3.3)
3. Deterministic signing versus hedged plus cross-verification (section 3.5)
4. Library selection per language. Must be an optional dependency so the
   TypeScript port keeps zero required dependencies. Selection needs a review
   of maturity, audit status and constant-time behaviour. Not decided here.
5. Whether revocation records should become signed under this profile, since
   they currently are not
