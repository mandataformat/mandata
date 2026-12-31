# Backward-compatibility audit: v0.6 credential security release candidate

Date: 2026-02-04. Branch: `credential/mmf-v0.6-canonical-format`. Reference points: published mandata v0.4.30 (PyPI) and main at 6b1f44a (immediately after #107, the branch base). Method: direct differential execution, not inspection. Every claim below cites the probe or test that establishes it. Probes are scripted and re-runnable; the scenario battery lives outside the repo at evaluation time but is reproduced verbatim in this document's appendix section descriptions.

## Verdict summary

No unintended regression was observed in any probed behavior. All observed differences classify as intentional security corrections, necessary migration consequences, or documented implementation limitations. Detail below.

## 1. Differential scenario battery against published v0.4.30

Twenty-two scenarios exercising the public API surface common to both versions, run against the PyPI-installed v0.4.30 and the candidate, outcomes compared byte-for-byte including decision fields, check codes, statuses and evidence chain hashes. **Result: 22 of 22 identical.**

| Scenario | Result |
| --- | --- |
| Simple allowed payment | Identical |
| Over-cap denial (CAP_EXCEEDED) | Identical |
| Wrong currency / missing currency | Identical |
| Payee outside allowlist | Identical |
| Budget exhaustion across five settled payments | Identical |
| Velocity limit ordering | Identical |
| Delegation attenuation (child cap governs) | Identical |
| Revocation denial | Identical |
| Expiry denial | Identical |
| Idempotent replay of the same tx_id | Identical |
| TX_CONFLICT on altered request | Identical |
| claim/settle lifecycle transitions | Identical |
| Claim binding mismatch rejection | Identical |
| Void releasing reservation | Identical |
| Double-claim rejection | Identical |
| Merchant-category scope (in/out/missing) | Identical |
| Geo scope (in/out) | Identical |
| Clamp reduction to cap with effective amount | Identical |
| Confirm park, confirm, claim flow | Identical |
| Evidence chain formation and verify_chain | Identical |
| Evidence record hashes and canonical payloads | Identical |
| Uncredentialed decision semantics | Identical |

The evidence-hash row deserves emphasis: record hashes computed by the candidate match v0.4.30 byte-for-byte on identical inputs, so hash chains started before the upgrade continue without discontinuity.

## 2. Cross-version storage migration probe

A SQLite store was written by PyPI v0.4.30 containing one AUTHORIZED transaction, one CLAIMED transaction and one SETTLED transaction with full evidence, then opened by the candidate. Observed:

- Schema migration is non-destructive: every row survives with status, amount, payee and context intact. (Migration consequence: provenance columns read NULL, correctly identifying pre-upgrade provenance.)
- The v0.4.30-written evidence chain loads and `verify_chain()` passes under the candidate: 6 of 6 records, linkage intact. Historical evidence remains verifiable under its original format.
- The legacy AUTHORIZED row refuses dispatch with MIGRATION_REQUIRED. Necessary migration consequence, exactly as specified.
- The legacy CLAIMED row settles normally. Reservations and reconciliation preserved.
- A fresh authorization evaluated after migration dispatches normally, and spend accounting is continuous across the migration boundary (4 authorizations, 14000 outstanding, matching hand computation).

## 2b. Post-#107 targeted regression comparison

The capabilities absent from published v0.4.30 (destination binding, action-kind enforcement, request identity) were compared separately against main at 6b1f44a, the branch base, using a worktree of that exact commit. Eight scenarios, all byte-identical:

| Scenario | Result |
| --- | --- |
| Action-kind enforcement (in-scope, wrong kind, missing context) | Identical |
| Destination binding (exact triple, wrong account, wrong payee, missing context, partial context) | Identical |
| Request identity: exact retry replays | Identical |
| Request identity: altered or dropped context denies as TX_CONFLICT | Identical |
| Claim requires exact context, including destination substitution at dispatch | Identical |
| Delegation attenuation with destination restrictions | Identical |
| Confirm flow carrying scope context | Identical |
| Multi-level destination chains (ancestor and leaf) | Identical |

`confirm_unscoped` is absent at 6b1f44a as well as in the candidate, so the fail-closed scope behavior is unchanged across this boundary. The candidate's additional dispatch-time validation (provenance ordering, migration rules) is invisible to rows written by the same version, correctly: it activates only for legacy or crafted provenance, which the migration vectors exercise directly.

## 2c. Post-review corrections and artifact-level verification

After the independent review corrections (commit 97ba32a: parent identity binding, TypeScript expiry parity, continuity expiry commitment), all batteries were repeated against the corrected head: the v0.4.30 differential battery remains 22 of 22 byte-identical, the post-#107 battery 8 of 8, and the legacy-store migration probe reproduces every verified behavior (evidence 6 of 6 verifying, legacy dispatch refusal, legacy claim settlement, fresh authorization dispatch, spend continuity [4, 14000]).

The 0.5.0 wheel and source distribution were built and tested in clean virtual environments with no repository checkout involved: the installed artifacts self-report version 0.5.0, pass enforcement, credential and expiry-boundary smoke checks, enforce the parent-identity binding and continuity expiry commitment, and the installed wheel itself reproduces the 22-scenario differential battery byte-identically from site-packages. The Mahmud replay against the corrected head produces measurement sections identical to the pre-correction candidate (which was byte-identical to the frozen baseline), with provenance recording commit dd85dc0c14a7, enforcement version 0.5.0, a clean working tree and all three pinned dataset files verified.

## 3. Pre-existing test suite as regression evidence

The candidate passes 752 Python tests with 3 skips (environment-dependent), including the complete pre-existing conformance corpus: core, delegation, lifecycle, evidence, clamp and intent vectors predating this branch. TypeScript: 320 pass, 2 explicit capability skips (signed revalidation, see below), 0 failures under Node 24. The branch base is main-after-#107, so suite passage establishes behavioral preservation against the recent-draft reference point.

## 4. Mahmud baseline reproduction

The intent-binding replay harness (evaluation/intent_binding, Yola study dataset, pinned DOI 10.5281/zenodo.25795714) was run against the candidate in strict mode. Dataset integrity covers all three pinned files, verified twice: the strict harness checks `04-scenarios/scenario_cards_v1.2.json`, `05-results/study/answers.jsonl` and `05-results/study/scores-registered.jsonl` against EXPECTED_DATASET_HASHES before measuring (the candidate run records `dataset_identity_verified: true`, and strict mode refuses otherwise), and each hash was additionally recomputed by hand during this audit, all three matching the pinned values. **The measurement is byte-identical to the frozen 2026-12-31 baseline** across every population, arm and tally: broad arm admits 9 of 16 wrong proposals with identical denial-check distributions; correct-completion tallies identical at 1522/1666 admitted; repeat populations identical. The credential security work changes no uncredentialed enforcement semantics, and the measurement confirms it. Candidate artifacts are written to separate files (`candidate-v0.6-2026-02-04.*`); historical measurements are untouched.

## 5. Classified differences

### Intentional security corrections

1. **Legacy credential rejection.** v0.4.30 verifies credentials whose signed bytes omit authority-bearing scope fields. The candidate rejects every credential not declaring `MMF-CREDENTIAL-v1`, before any other check, with no fallback. Any deployment verifying old credentials must reissue; this is the purpose of the release.
2. **Credential object shape.** `expires_at` (float seconds) replaced by integer-millisecond `expires_at_ms`; `credential_format` is new. API-breaking for credential consumers by design.
3. **Timestamp validation strictness.** Verification rejects boolean, non-finite, fractional-millisecond and out-of-safe-range expiry values. v0.4.30 accepted some of these silently.
4. **TypeScript unsigned revalidation closed.** TS `revalidate()` previously reset the authority clock through a bare call. It now throws; renewal requires a principal-signed instruction (Python-only this release, parity tracked in issue #108). TS usage of revalidation intervals is affected directly: mandates past their interval halt rather than renewing unauthenticated.
5. **TypeScript scope enforcement gaps closed.** TS now evaluates action_kinds and allowed_destinations (previously accepted into the model but never enforced) and no longer carries the unscoped-confirmation bypass. Any TS integration relying on those non-enforcements was relying on absent security.
6. **Verification ordering.** Authenticity checks precede validity-window evaluation in both languages, so a forged or mutated artifact never produces a validity verdict.
7. **pq_algorithm rejection.** Unknown algorithm identifiers in checkpoints are explicitly rejected rather than ignored.

### Necessary migration consequences

8. **Pre-upgrade authorizations cannot dispatch.** Rows written before the upgrade carry unknown provenance and refuse with MIGRATION_REQUIRED, including uncredentialed authorizations and including presentation of a valid new credential. Re-present the request for a fresh evaluation. Specified behavior, prominently documented in docs/migration-v0.6.md.
9. **Authority modified and re-signed strands existing authorizations.** The chain digest binds authorizations to exact authority. Deployments that mutate mandates in place must re-authorize. Revalidation renewals are unaffected because revalidation state is outside the canonical authority set.
10. **Same-millisecond issue-and-verify dead zone.** Exact conversion of fractional-second issuance creates a conservative sub-millisecond window where immediate verification reads not-yet-valid. Correct authority-contracting behavior; integer-native generation guidance documented.

### Documented implementation limitations

11. **Signed revalidation is Python-only.** TypeScript cannot verify renewal instructions; the spec does not claim parity. TS fails closed. Tracked in issue #108.
12. **Checkpoint timestamps remain fractional-second canonical numbers** pending a future versioned evidence format (spec section 11). Deterministic cross-language, not an authority boundary.
13. **Python strict integer typing.** Python rejects numerically integral floats where the wire contract is identical either way. Documented implementation strictness beyond the shared contract.

### Unintended regressions

None observed.

## 6. Areas not exhaustively probed, stated honestly

- Third-party adapter surface (AP2, x402, langchain): covered by their existing test suites, all passing, but not differentially re-executed against v0.4.30. The adapters consume enforcement outcomes, which the battery shows identical.
- The TypeScript differential battery was not run against the published npm artifact; TS parity is established through the shared vector corpus rather than version-to-version diffing. The TS enforcement surface this release corrects (items 4-5) is itself the correction, so differential equality is neither expected nor desired there.
- Concurrency behavior under multi-process SQLite access is covered by the pre-existing concurrency tests, not re-probed cross-version.
