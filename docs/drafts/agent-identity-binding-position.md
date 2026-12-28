# Position draft for #52 — agent-identity binding

**Status: scoping position, not a proposal.** Posted to seed discussion on
issue #52. Nothing here is normative; if the positions survive review they
become a draft under `spec/drafts/` with the usual vector discipline.

---

## The gap, stated precisely

MMF today binds three things into one signed artifact: the principal's key,
the mandate's bounds, and an agent *name* — a bare string like
`agent:shopping-bot`. What it deliberately does not bind is the fourth
thing: proof that the workload presenting a transaction is the agent that
name refers to. The spec says this honestly and assigns it to the identity
layer.

The cost of that gap is concrete. A mandate file plus its credential is a
bearer instrument: whoever copies it can present it from any workload they
control, and the gate cannot tell the difference, because nothing in the
artifact distinguishes the legitimate agent's infrastructure from the
attacker's. The evidence chain records the theft faithfully — it just
records it as a series of perfectly valid transactions. Note what this means
for the liability models now being sketched around agentic payments: a
3DS-style shift can only incentivise mandate verification at checkout if the
verifier's evidence can afterwards distinguish "the genuine agent transacted"
from "someone presented the genuine agent's mandate". Today it cannot. That
is the hole this discussion is for.

It is equally important to say what identity binding does *not* fix. An
attacker who fully compromises the agent — keys, memory, the lot — presents
valid proofs from the genuine workload and is indistinguishable by
construction. MMF's threat model already assumes that case and answers it
with bounds: the damage is capped even when the agent is fully hostile.
Identity binding attacks a different surface: credential *theft and replay
by third parties* — stolen mandate files driven from infrastructure the
attacker does control. Keeping those two stories separate is the first
design requirement, because proposals that conflate them end up claiming
bounds-style protection they cannot deliver.

## Position 1 — the reference goes inside the credential; the proof never does

Two distinct objects are being conflated in most conversations about this
problem, and separating them answers question 3 of the issue by itself:

- The **identity reference** is a property of the mandate: *which* agent
  identity the principal authorizes. It is stable across presentations. It
  belongs inside the credential — signed, and covered by `bounds_hash` — for
  the same reason every other authority-bearing field is: an unsigned
  identity hint is a repudiable annotation, and a verifier cannot tell an
  attacker "strip the binding and present as bearer" from an honest
  bearer-mode mandate. If the reference is present at all, it must be
  pinned by the principal's signature or it is decoration.
- The **identity proof** is a property of the presentation: evidence,
  produced fresh, that the presenter controls the named identity. It is
  per-transaction or per-session, it must bind the transaction context (a
  proof that doesn't is replayable verbatim, which reopens the hole it
  closes), and for exactly that reason it can never live inside the
  credential. This is the same shape as X.509: the binding is in the
  certificate, the proof happens in the handshake, and nobody tries to put
  the handshake in the certificate.

Consequence worth stating plainly: a mandate *without* an identity reference
is a deliberate bearer mode, not a broken one. There are deployments —
single-process gates, tightly coupled issuer and verifier — where the
presentation channel is already authenticated and bearer mandates are the
right tool. The format should say so rather than treating them as degraded.

## Position 2 — one typed reference field, not one identity system

The answer to "which existing layer" is *both*, because they serve disjoint
deployment shapes and neither is substitutable for the other:

- **SPIFFE/SPIRE** is the right answer inside one administrative boundary —
  a bank running its own agent fleet. Workload attestation, short-lived
  SVIDs, rotation handled by the platform, and the proof rides the mTLS
  channel the transaction arrives on. It is useless across organisational
  boundaries for exactly the reason it is good inside them: the verifier
  does not share the trust domain.
- **`did:key`** is the right answer for portable, infrastructure-free
  identity — the agent identity is its public key, nothing to operate,
  verifiable by anyone. Its cost is structural: the DID *is* the key, so
  rotation is a new identity, full stop.
- **`did:web`** sits between: rotatable keys under a DNS-anchored document,
  at the price of depending on the web PKI and the operator's hosting
  hygiene.

Picking one would be a category error the format would regret the way
picking one payment rail would be. The proposed shape is therefore a single
additive, typed field — call it `agent_identity` for now — carrying a
namespaced reference such as `spiffe://trust-domain/ns/payments/agent/shopping-bot`
or `did:key:z6Mk…` or `did:web:agents.example.com:shopping-bot`, plus
verifier-side policy for which types and proof mechanisms it accepts. The
verifier policy question mirrors the one the PQ profile already settled for
signing: the artifact declares what it carries, the *verifier* decides what
it requires. A verifier in a SPIFFE deployment rejects bearer and `did:key`
presentations; a verifier of portable agents does the reverse.

One pinning subtlety: reference the *stable identity*, not the key material,
where the identity system separates them. A SPIFFE ID survives key rotation;
a `did:key` does not, by construction. Pinning raw keys into `bounds_hash`
would make routine rotation indistinguishable from re-issuance, which is
operational pressure to weaken the binding. Where the operator chooses raw
keys anyway, rotation means reissue — consistent, explicit, and their
choice.

## Position 3 — the evidence addition is an observation, not a verdict

Question 4 is the one with the least obvious answer, because the naive
version — "record whether identity verified" — smuggles a boolean into the
chain that means different things under different verifier policies. The
minimal addition that survives scrutiny is an **additive observation field**
on decision records: the identity type presented, the identity value
presented, and the proof-verification outcome *as the verifier applied it*.
Three properties matter:

- **It records failures as well as successes.** A spoofed presentation that
  the gate rejects is exactly the record a dispute process needs — and MMF
  already records denials atomically with the same hash-chain discipline,
  so the mechanism exists; the field is the delta.
- **It is additive with clamp-style discipline**: absent means no identity
  verification was applied (bearer mode or a pre-binding implementation),
  and omitted-when-absent keeps every existing record byte-identical. This
  is the extension pattern the clamp work proved out, including the hard
  part — the evidence vectors get a mutation table, not just golden
  examples.
- **It does not become a trusted oracle.** The observation is the verifier's
  own account of what it checked. A lying verifier writes lying records, but
  it could write lying records today; the chain's job is that what it writes
  cannot be quietly rewritten afterwards. Identity verification strengthens
  what the records *mean*; it does not change what the chain *is*.

With those three in place, the after-the-fact distinction the issue asks for
falls out: a legitimate transaction carries an identity observation that
verifies under the mandate's pinned reference; a third-party replay either
carries none (visible as bearer-mode use of an identity-bound mandate — an
inconsistency an auditor can flag mechanically) or carries a proof failure
recorded at the gate.

## What this deliberately does not propose

- No key discovery, rotation machinery, or principal-identity mechanism —
  the existing out-of-scope lines hold.
- No new signature scheme interaction. The identity proof signs the
  presentation context with the agent's key; that is orthogonal to the
  principal's credential signature and to the PQ profile, and it must
  compose with both rather than interfere — a hybrid-signed mandate with a
  SPIFFE-bound presenter is a coherent artifact.
- No verdict vocabulary beyond what the evidence addition needs. Whether an
  unproven presentation is rejected at all is verifier policy, exactly like
  `min_profile` on the PQ side; the format standardises the reference and
  the observation, not the deployment's posture.

## The questions I would want attacked

1. Is bearer-as-explicit-mode actually defensible, or does any identity
   reference at all create pressure to mandate binding everywhere — and is
   that pressure bad?
2. The observation field records the verifier's account. Is there any
   variant worth having in which the *agent* countersigns the observation,
   or does that add machinery without evidentiary value?
3. `did:web` operationally depends on the web PKI. Is that dependency
   acceptable to write into a conformance surface, or should conforming
   verifiers be required only to understand `did:key` and SPIFFE, with
   `did:web` as documented-but-optional?
4. Does the typed-reference shape survive contact with an actual SPIFFE
   deployment? The mTLS proof never touches the gate as a artifact today —
   someone running SPIRE in anger will see holes in this position that are
   invisible from the format side.

---

*Prepared for issue #52 discussion. The positions are stated strongly so they
can be falsified efficiently; pushback on any of the four is the point of
posting.*
