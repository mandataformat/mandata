# MMF v0.6: Canonical Credential Format (Security Revision)

Status: draft, security revision of MMF v0.5 section 7. This document
corrects a class of defects confirmed in every published release
(v0.1.0 through v0.4.30); see the audit on issue #106. It is normative
for the v0.6 implementation and for independent implementations.

## 1. Why this revision exists

MMF v0.5 specified credential canonicalization that was ambiguous in
three independent ways, and its text asserted properties that were
false. Collections were joined with a visible delimiter inside the
canonical form, so distinct collections collided byte-identically.
Authority-bearing fields introduced after v0.4.24 were never added to
the signed input, so they were silently mutable after issuance while
verification recomputed the hash over the presented mandate. The
encoding had no version boundary, so a corrected implementation had no
clean way to reject the vulnerable form. v0.6 replaces the
canonicalization layer whole rather than patching it field by field.

## 2. The version boundary

Every v0.6 credential carries an explicit `credential_format` field
with the exact string value `MMF-CREDENTIAL-v1`. The signed payload
begins with the same constant, so the format version is itself inside
the signature: no downgrade of the version field is possible without
invalidating the credential.

Verification is single-version. `verify_credential` inspects the
format first. A credential that does not carry `MMF-CREDENTIAL-v1` is
rejected with cause `CREDENTIAL_FORMAT`, whatever its other
properties. In particular:

- A v0.5 credential is rejected. There is no legacy verification path
  in the implementation at all, so there is nothing to fall back to
  and nothing an attacker can steer evaluation toward.
- A v0.6 credential whose signature fails is rejected. It is never
  reinterpreted under any other format, because no other format is
  implemented.
- The migration path for live v0.5 credentials is reissuance by the
  principal under v0.6 (section 6), never relaxed verification.

## 3. Canonical encoding rules

The canonical form is a sequence of entries in a spec-defined fixed
order. Every entry carries its field name explicitly. There are no
positional fields, no visible delimiters inside values, no conditional
omissions, and no implicit defaults.

### 3.1 Entry encoding

Each entry encodes as UTF-8 bytes in this exact layout:

```
name length-prefixed, then type tag, then value length-prefixed
```

Concretely, using the length-prefix primitive `lp(x)` meaning the
decimal byte length of x in base 10, a colon, then the raw bytes of x:

```
lp(field_name) lp(type_tag) lp(value_bytes)
```

`field_name` is the exact snake_case field identifier from the
canonical field list (section 4). `type_tag` is one of the single-byte
tags in section 3.2. Lengths count BYTES of UTF-8 encoded content,
never characters.

### 3.2 Type representations

Every value carries a type tag, and the representation of absence,
emptiness, zero and falsehood are all distinct:

| tag | meaning | value encoding |
| --- | --- | --- |
| `s` | string | raw UTF-8 bytes, byte-exact, no normalization |
| `i` | integer | base 10 ASCII, no leading zeros, negative sign permitted where the field admits negatives |
| `b` | boolean | the single byte `1` or `0` |
| `n` | null | empty (zero length); the field is present with tag `n` whenever the field is unset |
| `l` | collection | count-prefixed concatenation: decimal entry count in base 10, colon, then each entry encoded as `lp(type_tag) lp(value_bytes)` |
| `t` | structured tuple | count-prefixed concatenation of the tuple's fields, each recursively encoded with its own name |

Floats do not appear anywhere in the canonical form. Timestamps encode
as integer Unix milliseconds under tag `i`. Monetary amounts are
integer minor units, as they already are throughout Mandata. No v0.6
canonical field is float-typed, and any future float-typed authority
field is a spec violation by construction.

### 3.3 Strings are byte-exact

Strings encode as their exact UTF-8 bytes with no Unicode
normalization. Byte-exactness is what makes the encoding reproducible
across Python and TypeScript: both languages produce identical bytes
for identical input, while normalization behavior differs across
platforms and versions. Whether a field SHOULD reject non-NFC input
at construction is a validation concern outside the canonical layer.

### 3.4 Explicit absence

A field that is unset encodes with tag `n` and empty value. A field
that is an empty collection encodes with tag `l` and count zero. These
are different bytes from each other and from every other state.
Nothing is ever omitted. The canonical form of two credentials differs
if and only if some classified field differs, with no exceptions for
defaults.

### 3.4a Collection ordering

A collection whose semantics are set-like (every authority collection
in the current model: payees, categories, geographies, action kinds,
destinations) canonicalizes in sorted order, byte-wise over the UTF-8
encoding of each entry, so insertion order never affects the canonical
bytes. The classification registry records for each collection field
whether its ordering is significant; order-significant collections, if
any are ever introduced, encode in presented order. Duplicates are
preserved rather than deduplicated: the canonical layer encodes what
is, and deduplication is a validation concern.

### 3.5 Fixed ordering

Entries encode in the order of the canonical field list (section 4),
which is fixed by this specification and never sorted alphabetically
or derived at runtime. The list is append-only across future versions:
new fields join at the end under a new format version constant.

## 4. The canonical field list and the coverage guard

Every field of `Mandate` and `Bounds` is classified in exactly one of:

| class | meaning | in canonical form |
| --- | --- | --- |
| identity | binds the credential to this mandate instance | yes |
| authority | widens or redirects what may be done | yes |
| policy | shapes evaluation without widening authority | yes |
| lifecycle | mutable state transitions (status, revocation) | no |
| runtime | operational state never part of authority (ledger handles, clocks) | no |

The classification lives in one registry in the implementation source.
Three mechanical rules make the registry load-bearing rather than
documentation:

1. A CI test enumerates the dataclass fields of `Mandate` and `Bounds`
   reflectively and fails if any field lacks a registry entry. Adding
   a field without classifying it fails CI.
2. The canonical constructor consumes exactly the registry's
   identity, authority and policy fields, in registry order. A test
   asserts the consumed set equals the classified set, so a field
   classified as signed but never encoded, or encoded but never
   classified, fails CI.
3. A generated mutation test iterates the signed fields and asserts
   that mutating each one changes the canonical bytes. New signed
   fields acquire mutation coverage automatically at classification
   time.

The same registry discipline applies to `EvidenceRecord`: every
evidence field is classified as signed (it enters the canonical
payload), advisory (deliberately unsigned prose, such as the
implementation-specific detail string) or self (the record's own
signature, which cannot cover itself), with the same three mechanical
rules, closing the class of defect found in the v0.5 evidence chain
review (cross-field positional ambiguity between conditionally
appended digests).

## 5. What the credential signs

The bounds hash is SHA-256 over the canonical encoding of the complete
classified field set of section 4. The credential payload is the
canonical encoding of: the format constant, mandate identity, agent,
bounds hash, expiry. The Ed25519 signature signs those bytes and
nothing else. Because absence, emptiness, zero and falsehood all
encode distinctly, and every field carries its name, there is no
transformation of a signed mandate, including reordering, deletion,
insertion, type confusion or delimiter injection, that preserves the
canonical bytes.

## 6. Reissuance

The only migration path is authorized reissuance: the principal signs
the mandate under the v0.6 format, producing a fresh credential.
Reissuance requires the principal's signing key by construction, so
no party but the principal can migrate a credential. Verification
never accepts a reissued credential bound to different field values,
because the canonical bytes would differ.

## 7. Historical preservation

The v0.5 credential specification is archived, not deleted, and the
v0.5 conformance vectors (including C01) are archived with an explicit
record of the specification version they were built against and the
defects since discovered in it. Conformance claims against archived
vectors must be read accordingly. The active vector suite is
regenerated for v0.6 with the version constant visible in every
vector.

## 8. Timestamp normalization

Validity boundaries are integer Unix milliseconds. Where a conversion
from a fractional representation is necessary, normalization is always
in the authority-contracting direction:

| Timestamp | Conservative normalization |
| --- | --- |
| Issuance and not-before | Ceiling |
| Expiry | Floor |
| Newly generated timestamps | Integer-native milliseconds |
| Verification instants | Floor, against an exclusive expiry boundary |

The validity rule is `ms_ceil(issued_at) <= ms_floor(at) < expires_at_ms`.
A floored verification clock can never accept before signed issuance or
beyond signed expiry. Expiry derived from issuance is computed once from
the unnormalized issuance instant in exact arithmetic, so the signed
window never exceeds the intended duration at either boundary. Conversion
uses exact rational arithmetic in every implementation (arbitrary-precision
rationals in Python; mantissa-exponent decomposition into exact big-integer
arithmetic in TypeScript). No floating-point operation participates in
canonical conversion, and no ambient process state (such as a decimal
context) can influence the outcome.

Implementations should note that fractional seconds in IEEE-754 doubles
cannot exactly represent integer milliseconds at epoch magnitudes: exact
conversion of a fractional-second input yields a conservative
sub-millisecond dead zone for same-instant issue-and-verify. This is
correct authority-contracting behavior, and it is the reason new
timestamps should be generated integer-native.

## 9. Wire-format integer rule

Integer fields in interoperable artifacts must be integer-valued and
inside the exact-integer range of IEEE-754 doubles (`0 <= v <= 2**53 - 1`
for timestamps). JSON parsers in dynamically typed languages represent
integers as doubles: a value beyond the range parses exactly in Python
but rounds silently in JavaScript, so accepting it diverges verification
outcomes across implementations. Fractional values, out-of-range values
and representations that lose precision during parsing are malformed in
every conforming implementation. An implementation may enforce stricter
typing in its internal programming interface (Python rejects integral
floats where the contract demands an integer type); the wire outcomes
are identical.

## 10. Authorization provenance and migration

Every authorization persists the credential format it was verified under
(the empty string for an intentionally uncredentialed decision) and the
canonical digest of the full authority chain at decision time. Dispatch
re-validates both:

| Stored state | Dispatch behavior |
| --- | --- |
| Unknown provenance (pre-upgrade row) | Refuse: MIGRATION_REQUIRED |
| Unsupported recorded format | Refuse: MIGRATION_REQUIRED |
| Chain digest mismatch | Refuse: AUTHORITY_CONTINUITY |
| Matching provenance | Dispatch normally |

A corrected credential presented at dispatch time cannot legitimize an
authorization recorded under the vulnerable format. Authority mutated
and honestly re-signed after the decision still refuses, because the
authorization was granted under different authority; the path forward is
a fresh evaluation, never approval of the legacy record. The rules apply
to every authority-granting path: claim, confirmation and replay alike.
Rejection of a parked transaction stays unconditionally available because
abandoning an authorization is always safe. Legacy claimed transactions
preserve their reservations and settle normally: settlement reconciliation
is not new dispatch authority. Replayed decisions report the historical
fact with an explicit dispatchable=false marker, so callers never implement
the migration rules themselves.

### 10.1 Chain resolution binds declared parent identity

Because v0.6 signs `parent_mandate_id` into the credential, enforcement
must verify the object hierarchy actually embodies the declared identity.
Chain resolution rejects with INVALID_CHAIN, at every level of the chain:

- a node whose resolved parent object's mandate id differs from its
  declared `parent_mandate_id` (parent substitution);
- a node with a parent object attached but no declared parent identity
  (smuggled ancestry);
- a node declaring a parent identity no parent object resolves to
  (unresolvable reference, the pre-v0.6 rule);
- a cyclic chain.

Without the first two rules an agent controlling object assembly could
attach a substituted ancestor and have enforcement evaluate the wrong
revocation status, cumulative budget and restrictions while the credential
still verifies, because the credential binds the declared identity rather
than the object pointer.

### 10.2 The continuity digest commits to the effective expiry boundary

The chain digest is SHA-256 over the count-prefixed concatenation of each
chain node's canonical encoding followed by a tagged entry carrying the
node's effective expiry in integer milliseconds
(`effective_expiry_ms`, tag `i`), in chain order. The expiry entry is
required because canonical issuance rounds upward (`ms_ceil`) while the
effective expiry derives from the exact issuance timestamp and rounds
downward: two issuance timestamps inside the same millisecond share
canonical mandate bytes yet can end authority one millisecond apart.
Binding the derived boundary makes the digest commit to the full effective
validity window, so no mutation invisible to the canonical form can move
where authority ends. The expiry probe vectors use exactly representable
binary fractions (`spec/vectors/expiry.json`), since decimal literals such
as 87400.999 are not representable as doubles and would measure conversion
noise rather than boundary semantics.

## 11. Checkpoint canonicalization assessment

The post-quantum checkpoint payload (`lp_fields` over profile, the
"checkpoint" domain literal, head hash, record count and canonical
timestamp) was assessed against the credential-layer defect classes:

1. Structural injectivity. The encoding length-prefixes every field with
   its UTF-8 byte length, so the format is self-delimiting and injective
   over string tuples: distinct checkpoint structures cannot produce
   identical signed payloads, and field values containing the separator
   byte are unambiguous. Verified empirically, including pipe-in-field
   and field-boundary shifting probes.
2. Delimiter ambiguity. None: the pipe byte is never parsed. This is not
   the defect class that affected the v0.5 mandate canonicalization.
3. Field binding. The payload binds profile, domain, head hash, record
   count and timestamp: the security-relevant content. The public key is
   bound by direct comparison against the trusted key before use.
   `pq_algorithm` is outside the signed payload. This is inert today:
   exactly one algorithm exists and verification does not dispatch on the
   field. It becomes a substitution surface if a second algorithm is ever
   introduced, and any such introduction must either bind the algorithm
   into the payload or fix it in the verifying profile.
4. Migration trust anchor. The checkpoint anchors the evidence hash
   chain, whose canonical form is unchanged by this revision and already
   length-prefixed. Checkpoints can serve as the migration trust anchor
   for evidence continuity.

Residual observations, documented rather than blocking: checkpoint
timestamps are fractional-second doubles rendered through canonical_number
rather than integer milliseconds (internally consistent and cross-language
deterministic, but divergent in style from section 8); evidence record
timestamp conversion uses round-half-up float arithmetic, which is
deterministic across implementations because IEEE-754 multiplication is
exactly specified, and concerns advisory ordering metadata rather than
authority boundaries. A future evidence-format revision should align both
with integer-native milliseconds through a versioned evidence format.

## 12. Explicitly out of scope

Key rotation, multi-signature credentials, and credential revocation
infrastructure are unchanged from v0.5 and are not reopened here.
This revision changes exactly one thing: how the bytes that get
signed are produced, and how verification treats anything else.

