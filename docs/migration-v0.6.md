# Migrating to MMF v0.6: credential format and authorization provenance

This guide covers the upgrade from any v0.4.x release to the v0.6 credential security release. Read it fully before upgrading a production deployment. The upgrade is not drop-in for deployments that use credentials or hold live authorizations.

## Why this release exists

All published credential formats before this release sign an authority representation that does not include every authority-bearing field of the mandate. Scope fields added after the original credential design (merchant categories, geo scope, action kinds, allowed destinations, confirm and decay parameters) were absent from the signed bytes, so a credential could remain valid over authority materially different from what the principal signed. Verification also accepted any historical format silently. This release replaces the credential format with a versioned canonical form, rejects everything else without fallback, and binds every stored authorization to the authority it was actually granted under.

## What changes for your deployment, in one table

| You use | Effect of upgrading |
| --- | --- |
| Uncredentialed enforcement only | Decision behavior unchanged. Ledger rows written before the upgrade cannot dispatch afterward; see step 3 below. |
| Credentials you issue and verify | Credentials must be reissued under `MMF-CREDENTIAL-v1`. Old credentials are rejected unconditionally. The `expires_at` field is replaced by integer-millisecond `expires_at_ms`. |
| Authorizations pending dispatch at upgrade time | They cannot dispatch, whatever credential is presented. Re-present the request for a fresh authorization. |
| Claimed (not yet settled) transactions | Reservations and settlement reconciliation are preserved. Settle or void them normally. |
| Historical evidence | Fully verifiable under its original format. Nothing about the evidence chain changes. |
| SQLite state files | Migrated non-destructively on first open. Back up first anyway. |
| TypeScript: `revalidate()` | The unsigned renewal path is closed. Renewal requires a principal-signed instruction, which this release implements in Python only. TypeScript mandates past their revalidation interval halt until parity lands. |
| `confirm_unscoped` (Python, removed in an earlier release; TypeScript) | Removed everywhere. Missing scope context denies unconditionally. |

## Recommended migration procedure

1. **Pause new payment authorizations.** Continuing to authorize during the upgrade creates rows under mixed provenance and complicates reconciliation.
2. **Back up the ledger and the authoritative mandate definitions.** The mandate definitions are the recovery input: credentials are reissued from them, never recovered from the old credentials themselves.
3. **Inventory in-flight transactions.** Identify every transaction in `PENDING_CONFIRM`, `AUTHORIZED` or `CLAIMED` state in your store.
4. **Reconcile claimed transactions first.** A claimed transaction holds a reservation against budget and velocity. Settle it with the rail if the payment genuinely happened; void it if not. Never retry a claimed payment without reconciling first: the claim exists precisely to prevent double settlement.
5. **Reissue credentials from trusted mandate definitions.** Verify each mandate definition out of band (it is your authority source; if you cannot trust it, no credential format helps you), then issue fresh `MMF-CREDENTIAL-v1` credentials. Distribution of credentials to agents follows your existing channel.
6. **Obtain fresh authorization for undispatched transactions.** Rows in `AUTHORIZED` or `PENDING_CONFIRM` state at upgrade time refuse dispatch with `MIGRATION_REQUIRED`. This is deliberate: the authorization was granted under authority the new system cannot verify. Re-presenting the request produces a fresh evaluation under the corrected contract, and the idempotency of `tx_id` means replays of the old row report historical fact only (`dispatchable` is false).
7. **Resume normal processing.** Confirm that new authorizations dispatch, then resume.

Under no circumstances should migration reset outstanding spending obligations or create duplicate payment opportunities. If reconciliation is ambiguous, void the transaction and re-present it; a voided payment still consumed its velocity slot, which is the conservative direction.

## What you must not rely on

- **Do not present a new credential against an old authorization.** By design this cannot work: dispatch validates the provenance recorded at decision time, not the credential available now. A corrected credential cannot retroactively legitimize a decision made under the vulnerable format.
- **Do not mutate authority in place and re-sign.** The authorization digest covers the full authority chain. Modified-then-resigned authority no longer matches existing authorizations. Issue new mandates and obtain fresh authorizations instead.
- **Do not treat unauthenticated scope restrictions as signed authority.** Scope restrictions enforced by the gate are hard boundaries, but they are only as trustworthy as the mandate definitions you load. Enforce them from trusted definitions or suspend the affected authorization pathway.

## API changes

- `Credential.expires_at` (float seconds) is replaced by `expires_at_ms` (integer milliseconds). Issuance derives it exactly; verification requires it to be integer-valued and inside the exact-integer range of IEEE-754 doubles.
- `Credential.credential_format` is new and always `MMF-CREDENTIAL-v1` in this release.
- `verify_credential` rejects missing, legacy, future or mixed format identifiers before any other check, with no fallback and no legacy mode.
- Verification timestamps floor to integer milliseconds against an exclusive expiry boundary: `issued_at_ms <= now_ms < expires_at_ms`. Credentials verified within the same millisecond as a fractional-second issuance read not-yet-valid; issue with integer-native timestamps or verify strictly after the issuance millisecond.
- TypeScript `revalidate()` throws: unsigned renewal is never permitted. Signed revalidation instructions are a Python-only draft capability in this release (parity is tracked as issue #108).

## TypeScript and Python interoperability

Credentials issued in either language verify in the other, in both directions, for both the classic Ed25519 profile and the hybrid post-quantum profile. Canonical mandate encodings are byte-identical across implementations. The lifecycle migration rules (`MIGRATION_REQUIRED`, `AUTHORITY_CONTINUITY`, historical-only replay) behave identically; `spec/vectors/migration.json` pins the shared conformance corpus.

## Getting help

If reconciliation produces a state you cannot explain, stop dispatching and open an issue with the ledger rows (never the destination account values) and the evidence chain. The migration rules are deliberately conservative: when in doubt they refuse, and refusal is always safe to retry through a fresh evaluation.
