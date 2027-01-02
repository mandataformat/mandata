/** Core mandate model: principal -> agent -> credential -> transaction -> evidence. */

import { createHash, randomUUID } from "node:crypto";

import { expiryMsFrom, msFloor } from "./canon";
import { canonicalNumber, lpFields } from "./canonical";
import { ValueError } from "./errors";
import { isMinorAmount } from "./money";
import { InMemoryStore, type StateStore } from "./state";

/**
 * Normative check identifiers (MMF §5), in precedence order. TX_CONFLICT is
 * the pre-evaluation idempotency rule (MMF §5.3) and INVALID_CHAIN the
 * preliminary structural check (MMF §5.1); neither is one of the ten checks.
 */
export const CHECKS = [
  "TX_CONFLICT",
  "INVALID_CHAIN",
  "CREDENTIAL",
  "REVOKED_REGISTRY",
  "REVOKED",
  "EXPIRED",
  "REVALIDATION_REQUIRED",
  "NON_POSITIVE",
  "CAP_EXCEEDED",
  "CURRENCY",
  "PAYEE",
  "CATEGORY",
  "GEO",
  "SCOPE_UNVERIFIED",
  "VELOCITY",
  "BUDGET",
  "WITHIN",
  "CONFIRM",
] as const;

/**
 * Evidence events (MMF §5.4): a gate decision, an idempotent replay of one,
 * and the settlement-lifecycle transitions of an authorization.
 */
export const EVENTS = [
  "DECISION",
  "REPLAY",
  "CLAIM",
  "REJECTED",
  "SETTLE",
  "VOID",
  "CONFIRM",
  "REVALIDATED",
  "REFUND",
  "DISPUTE",
  // P6 draft: trust-sequence anchor records. Additive: never appears in
  // disabled-experimental operation; no v0.6.0 semantics change.
  "TRUST-ANCHOR",
] as const;

export function isFiniteNumber(x: unknown): x is number {
  return typeof x === "number" && Number.isFinite(x);
}

const now = () => Date.now() / 1000;

/**
 * The permitted envelope an agent must transact within.
 *
 * Amounts (`maxAmount`, `totalBudget`) are integers in the minor unit of
 * `currency` — pence for GBP, cents for USD (see `money.ts`). Malformed
 * bounds are rejected at construction (fail-safe defaults): a mandate that
 * cannot be evaluated is never created.
 */
export class Bounds {
  readonly maxAmount: number;
  readonly currency: string;
  readonly allowedPayees: readonly string[];
  readonly expiresInDays: number;
  readonly velocityLimit: number;
  readonly totalBudget: number | null;
  readonly budgetWindowDays: number;
  // MMF v0.5 draft: when true, an over-cap request is authorized at the
  // effective cap (check CAP_EXCEEDED, allowed=true) instead of denied.
  // Only the leaf's value is read by the gate; ancestors' are ignored.
  readonly clamp: boolean;
  // MMF intent-scope draft: the merchant envelope — rail merchant
  // categories (MCC strings) and ISO 3166 geo entries (a country "US"
  // covers its subdivisions "US-OR"). A declared scope makes the context
  // mandatory: absent context fails closed (SCOPE_UNVERIFIED).
  readonly merchantCategories: readonly string[];
  readonly geoScope: readonly string[];
  // MMF confirm draft: soft thresholds that park a passed transaction
  // PENDING_CONFIRM instead of authorizing it. `confirmAbove` triggers on
  // the effective amount; `confirmNewPayee` on a payee the mandate has
  // never authorized to; `confirmTtlSeconds` bounds the parked window.
  readonly confirmAbove: number | null;
  readonly confirmNewPayee: boolean;
  readonly confirmTtlSeconds: number;
  // MMF confidence decay (draft): `confirmAbove` halves once per halflife
  // period since the last principal signal — a stale mandate parks more
  // often instead of silently authorizing yesterday's preferences.
  // Requires confirmAbove; revalidate() resets the clock.
  readonly decayHalflifeDays: number | null;
  // MMF revalidation draft: stale mandates stop authorizing (and stop
  // dispatching claims) past this interval until revalidate() renews.
  readonly revalidateAfterDays: number | null;
  // MMF action-scope (v0.6): the action vocabulary the mandate covers
  // ("purchase", "refund", ...); empty means unrestricted, exactly like the
  // payee allowlist.
  readonly actionKinds: readonly string[];
  // MMF destination binding (#107): permitted (payee, namespace, account)
  // triples. Empty means unrestricted; a populated list binds dispatch to
  // one of the enumerated endpoints.
  readonly allowedDestinations: readonly [string, string, string][];

  constructor(init: {
    maxAmount: number;
    currency?: string;
    allowedPayees?: string[];
    expiresInDays?: number;
    velocityLimit?: number;
    totalBudget?: number | null;
    budgetWindowDays?: number;
    clamp?: boolean;
    merchantCategories?: string[];
    geoScope?: string[];
    confirmAbove?: number | null;
    confirmNewPayee?: boolean;
    confirmTtlSeconds?: number;
    decayHalflifeDays?: number | null;
    revalidateAfterDays?: number | null;
    actionKinds?: string[];
    allowedDestinations?: [string, string, string][];
  }) {
    this.maxAmount = init.maxAmount;
    this.currency = init.currency ?? "GBP";
    this.allowedPayees = init.allowedPayees ?? [];
    this.expiresInDays = init.expiresInDays ?? 30;
    this.velocityLimit = init.velocityLimit ?? 0;
    this.totalBudget = init.totalBudget ?? null;
    this.budgetWindowDays = init.budgetWindowDays ?? 30;
    this.clamp = init.clamp ?? false;
    this.merchantCategories = init.merchantCategories ?? [];
    this.geoScope = init.geoScope ?? [];
    this.confirmAbove = init.confirmAbove ?? null;
    this.confirmNewPayee = init.confirmNewPayee ?? false;
    this.confirmTtlSeconds = init.confirmTtlSeconds ?? 86400;
    this.decayHalflifeDays = init.decayHalflifeDays ?? null;
    this.revalidateAfterDays = init.revalidateAfterDays ?? null;
    this.actionKinds = init.actionKinds ?? [];
    this.allowedDestinations = init.allowedDestinations ?? [];

    const errors: string[] = [];
    if (!isMinorAmount(this.maxAmount))
      errors.push("max_amount must be an integer > 0 in minor units");
    if (typeof this.currency !== "string" || !this.currency)
      errors.push("currency must be a non-empty string");
    if (!Array.isArray(this.allowedPayees) || !this.allowedPayees.every((p) => typeof p === "string" && p))
      errors.push("allowed_payees must be a list of non-empty strings");
    if (!Number.isInteger(this.expiresInDays) || this.expiresInDays < 1)
      errors.push("expires_in_days must be an integer >= 1");
    if (!Number.isInteger(this.velocityLimit) || this.velocityLimit < 0)
      errors.push("velocity_limit must be an integer >= 0");
    if (this.totalBudget !== null && !isMinorAmount(this.totalBudget))
      errors.push("total_budget must be null or an integer > 0 in minor units");
    if (!Number.isInteger(this.budgetWindowDays) || this.budgetWindowDays < 1)
      errors.push("budget_window_days must be an integer >= 1");
    if (typeof this.clamp !== "boolean") errors.push("clamp must be a boolean");
    for (const [name, list] of [
      ["merchant_categories", this.merchantCategories],
      ["geo_scope", this.geoScope],
      ["action_kinds", this.actionKinds],
    ] as const) {
      if (!Array.isArray(list) || !list.every((v) => typeof v === "string" && v))
        errors.push(`${name} must be a list of non-empty strings`);
    }
    if (
      !Array.isArray(this.allowedDestinations) ||
      !this.allowedDestinations.every(
        (t) =>
          Array.isArray(t) && t.length === 3 && t.every((v) => typeof v === "string" && v),
      )
    )
      errors.push("allowed_destinations must be a list of non-empty [payee, namespace, account] triples");
    if (this.confirmAbove !== null && !isMinorAmount(this.confirmAbove))
      errors.push("confirm_above must be null or an integer > 0 in minor units");
    if (typeof this.confirmNewPayee !== "boolean")
      errors.push("confirm_new_payee must be a boolean");
    if (!Number.isInteger(this.confirmTtlSeconds) || this.confirmTtlSeconds < 1)
      errors.push("confirm_ttl_seconds must be an integer >= 1");
    if (
      this.decayHalflifeDays !== null &&
      (!Number.isInteger(this.decayHalflifeDays) ||
        this.decayHalflifeDays < 1 ||
        this.confirmAbove === null)
    )
      errors.push(
        "decay_halflife_days must be null or an integer >= 1 with confirm_above set",
      );
    if (
      this.revalidateAfterDays !== null &&
      (!Number.isInteger(this.revalidateAfterDays) ||
        this.revalidateAfterDays < 1 ||
        this.revalidateAfterDays > this.expiresInDays)
    )
      errors.push(
        "revalidate_after_days must be null or an integer in [1, expires_in_days]",
      );
    if (errors.length) throw new ValueError("invalid bounds: " + errors.join("; "));
  }
}

/** A principal's grant of bounded spending authority to an agent. */
export class Mandate {
  mandateId: string;
  issuedAt: number;
  revoked = false;
  /** Timestamp of the latest principal revalidation signal (revalidate());
   * falls back to issuedAt when never renewed. */
  revalidatedAt: number | null = null;
  parentMandateId: string | null = null;
  /** Spend rows + tx ledger for this mandate (shared across a delegation chain via the gate's `store` option). */
  state: StateStore;
  /** Resolved parent (set by `delegate()`); the gate evaluates the whole chain. */
  parent: Mandate | null = null;

  constructor(
    public principal: string,
    public agent: string,
    public bounds: Bounds,
    opts: { mandateId?: string; issuedAt?: number; state?: StateStore } = {},
  ) {
    this.mandateId = opts.mandateId ?? randomUUID().replace(/-/g, "");
    this.issuedAt = opts.issuedAt ?? now();
    this.state = opts.state ?? new InMemoryStore();
  }

  get expiresAt(): number {
    return this.issuedAt + this.bounds.expiresInDays * 86400;
  }

  /** The expiry boundary in canonical integer milliseconds: floored from
   * exact issuance-plus-window arithmetic, the identical value the credential
   * layer signs. One boundary definition across signing, verification and
   * enforcement (MMF v0.6 timestamp rule). */
  expiresAtMs(): number {
    return expiryMsFrom(this.issuedAt, this.bounds.expiresInDays);
  }

  isExpired(at?: number): boolean {
    // Exclusive expiry boundary with a floored verification clock, identical
    // to Python: expired when floor(now_ms) >= expiry_ms. Flooring the clock
    // can never accept beyond the floored expiry, and the exclusive boundary
    // matches the credential validity window exactly.
    return msFloor(at ?? now()) >= this.expiresAtMs();
  }

  /** This mandate followed by its resolved ancestors (leaf -> root). */
  chain(): Mandate[] {
    const out: Mandate[] = [];
    const seen = new Set<Mandate>();
    let node: Mandate | null = this;
    while (node !== null && !seen.has(node)) {
      seen.add(node);
      out.push(node);
      node = node.parent;
    }
    return out;
  }

  /**
   * Return `[resolvable prefix, structural error or null]`.
   *
   * The error is set when an ancestor link cannot be resolved
   * (`parentMandateId` set but no parent bound) or the chain is cyclic —
   * both deny with `INVALID_CHAIN` (MMF §5.1).
   */
  resolveChain(): [Mandate[], string | null] {
    const out: Mandate[] = [];
    const seen = new Set<Mandate>();
    let node: Mandate | null = this;
    while (node !== null) {
      if (seen.has(node)) return [out, "cyclic delegation chain"];
      seen.add(node);
      out.push(node);
      if (node.parent !== null) {
        // The resolved object must BE the declared parent. v0.6 signs
        // parentMandateId into the credential, so enforcement has to verify
        // the object hierarchy actually embodies that identity: a substituted
        // ancestor would let evaluation run under the wrong revocation
        // status, budget state and restrictions.
        if (!node.parentMandateId) {
          return [out, "attached parent without declared parent identity"];
        }
        if (node.parent.mandateId !== node.parentMandateId) {
          return [
            out,
            `resolved parent identity ${node.parent.mandateId} does not match declared parent ${node.parentMandateId}`,
          ];
        }
      } else if (node.parentMandateId) {
        return [out, `parent mandate ${node.parentMandateId} unresolvable`];
      }
      node = node.parent;
    }
    return [out, null];
  }

  revoke(): void {
    this.revoked = true;
  }

  record(at: number, amount: number, txId?: string): void {
    this.state.record(this.mandateId, at, amount, txId ?? randomUUID().replace(/-/g, ""));
  }

  spendInWindow(at: number): [number, number] {
    const since = at - this.bounds.budgetWindowDays * 86400;
    return this.state.spend(this.mandateId, since);
  }
}

/**
 * The outcome of a mandate gate check.
 *
 * `check` is the normative MMF check identifier; `reason` is advisory,
 * human-readable text. `payee`/`amount`/`currency` are exactly what the gate
 * evaluated; adapters MUST settle only an instruction that `binds()` to them
 * (MMF §5.5). `replayed` is true when the decision was returned from the
 * idempotency ledger rather than evaluated; `status` is the transaction's
 * lifecycle state at the time of the call.
 *
 * MMF v0.5 draft (clamp): `amount` is the **effective** amount — the amount
 * authorized and reserved. When `clamped` is true the gate reduced an
 * over-cap request to `effectiveCap`; `requestedAmount`, `effectiveAmount`
 * and `effectiveCap` are then all set, and `check` names the bound that
 * adjusted the amount (`CAP_EXCEEDED`) — it is not a denial.
 */
export class Decision {
  allowed!: boolean;
  reason!: string;
  evidence!: EvidenceRecord;
  check = "WITHIN";
  txId = "";
  payee = "";
  amount: number | null = null;
  currency: string | null = null;
  replayed = false;
  status = "";
  clamped = false;
  requestedAmount: number | null = null;
  effectiveAmount: number | null = null;
  effectiveCap: number | null = null;
  /** Currently executable authority versus historical fact: a replayed
   * decision reports what was originally authorized, but a pre-v0.6 or
   * chain-mismatched authorization is historical-only and this flag is
   * false. Callers never need to remember the migration rules themselves;
   * claim() enforces the same boundary independently (MMF v0.6). */
  dispatchable = false;

  constructor(init: Partial<Decision> & Pick<Decision, "allowed" | "reason" | "evidence">) {
    Object.assign(this, init);
  }

  /**
   * True iff a settlement instruction matches what the gate approved and the
   * authorization is still open (not yet settled or voided), so a retried
   * request can never be settled twice.
   */
  binds(payee: string, amount: number, currency?: string | null): boolean {
    return (
      this.allowed &&
      this.status === "AUTHORIZED" &&
      payee === this.payee &&
      amount === this.amount &&
      (currency === undefined || currency === null || this.currency === null || currency === this.currency)
    );
  }
}

export interface EvidenceRecordInit {
  mandateId: string;
  agent: string;
  payee: string;
  amount: number | null;
  allowed: boolean;
  check: string;
  timestamp: number;
  prevHash: string;
  detail?: string;
  reference?: string;
  txId?: string;
  event?: string;
  currency?: string;
  status?: string;
  signature?: string;
  // MMF v0.5 draft: set on a clamped DECISION/REPLAY record.
  clamped?: boolean;
  requestedAmount?: number | null;
  effectiveCap?: number | null;
  artifactDigest?: string;
  destinationCommitment?: string;
  anchorDigest?: string;
}

/**
 * An auditable record of a gate decision or lifecycle event.
 *
 * The canonical fields are covered by the hash; `detail` (advisory text) is
 * not, so implementations may word it differently and still produce
 * identical chains. `signature` is the gate's Ed25519 signature over the
 * hash (authenticity, MMF §5.2); it is not part of the hash itself.
 */
export class EvidenceRecord {
  mandateId: string;
  agent: string;
  payee: string;
  amount: number | null;
  allowed: boolean;
  check: string;
  timestamp: number;
  prevHash: string;
  detail: string;
  reference: string;
  txId: string;
  event: string;
  currency: string;
  status: string;
  signature: string;
  // MMF v0.5 draft: set on a clamped DECISION/REPLAY record. `amount` is
  // then the effective amount; the two below recover the request and the
  // cap applied. All three stay unset on every other record.
  clamped: boolean;
  requestedAmount: number | null;
  effectiveCap: number | null;
  /** Digest of the revalidation instrument on REVALIDATED records ("" absent). */
  artifactDigest: string;
  /** Keyed commitment to the destination identity; never raw values ("" absent). */
  destinationCommitment: string;
  anchorDigest: string;

  constructor(init: EvidenceRecordInit) {
    this.mandateId = init.mandateId;
    this.agent = init.agent;
    this.payee = init.payee;
    this.amount = init.amount;
    this.allowed = init.allowed;
    this.check = init.check;
    this.timestamp = init.timestamp;
    this.prevHash = init.prevHash;
    this.detail = init.detail ?? "";
    this.reference = init.reference ?? "";
    this.txId = init.txId ?? "";
    this.event = init.event ?? "DECISION";
    this.currency = init.currency ?? "";
    this.status = init.status ?? "";
    this.signature = init.signature ?? "";
    this.clamped = init.clamped ?? false;
    this.requestedAmount = init.requestedAmount ?? null;
    this.effectiveCap = init.effectiveCap ?? null;
    this.artifactDigest = init.artifactDigest ?? "";
    this.destinationCommitment = init.destinationCommitment ?? "";
    this.anchorDigest = init.anchorDigest ?? "";
    for (const [name, value] of [
      ["artifact_digest", this.artifactDigest],
      ["destination_commitment", this.destinationCommitment],
      ["anchor_digest", this.anchorDigest],
    ] as const) {
      if (value && (value.length !== 64 || !/^[0-9a-f]+$/.test(value))) {
        throw new ValueError(`${name} must be a lowercase hex SHA-256 digest`);
      }
    }
    // Permitted combinations: each digest binds a specific record purpose.
    // A REVALIDATED record is not a payment decision and carries no
    // destination; a decision-shaped record carries no revalidation
    // artifact. The exclusivity is a schema invariant, not a coincidence.
    if (this.artifactDigest && this.event !== "REVALIDATED") {
      throw new ValueError("artifact_digest is only valid on REVALIDATED records");
    }
    if (this.destinationCommitment && !["DECISION", "REPLAY", "CLAIM"].includes(this.event)) {
      throw new ValueError(
        "destination_commitment is only valid on DECISION, REPLAY or CLAIM records",
      );
    }
    if (this.artifactDigest && this.destinationCommitment) {
      throw new ValueError("a record cannot carry both artifact and destination digests");
    }
    // P6: the anchor reference is the whole content of its record type.
    if (this.anchorDigest && this.event !== "TRUST-ANCHOR") {
      throw new ValueError("anchor_digest is only valid on TRUST-ANCHOR records");
    }
    if (this.event === "TRUST-ANCHOR" && !this.anchorDigest) {
      throw new ValueError("a TRUST-ANCHOR record without its anchor reference is meaningless");
    }
    if (this.anchorDigest && (this.artifactDigest || this.destinationCommitment)) {
      throw new ValueError("a record cannot carry both anchor and other digests");
    }
  }



  /** Backward-compatible alias: advisory detail, falling back to the check ID. */
  get reason(): string {
    return this.detail || this.check;
  }

  /**
   * MMF §5.6 canonical serialization (v3) — identical bytes in every
   * implementation.
   *
   * Each field is `<UTF-8 byte length>:<UTF-8 bytes>` joined by single `|`
   * bytes. Field order is normative. TIMESTAMP is the integer
   * Unix-millisecond value nearest the record timestamp (round-half-up).
   * The advisory `detail` string is deliberately NOT hashed: denial-reason
   * prose is implementation-specific, while the payload must be
   * byte-identical across implementations.
   */
  canonicalPayload(): string {
    const fields = [
      this.event,
      this.txId,
      this.mandateId,
      this.agent,
      this.payee,
      isMinorAmount(this.amount) ? String(this.amount) : "invalid",
      this.currency,
      this.allowed ? "true" : "false",
      this.check,
      this.status,
      this.reference || "",
      String(Math.floor(this.timestamp * 1000 + 0.5)),
    ];
    // MMF v0.5 draft: a clamped record inserts exactly three fields —
    // "true", requested_amount, effective_cap — immediately before
    // prev_hash. Records with clamped false serialize exactly as v0.3.24,
    // so every existing record hash stays byte-identical.
    if (this.clamped) {
      fields.push("true", String(this.requestedAmount), String(this.effectiveCap));
    }
    // Optional digest fields carry their field identity into the canonical
    // form: two same-position digests would otherwise serialize identically
    // whichever field supplied them, so a record could lose one commitment
    // while keeping its hash. The domain tag makes the positions
    // structurally distinct. Both append only when present, so records
    // without either digest serialize exactly as before.
    if (this.artifactDigest) {
      fields.push("MMF-ARTIFACT-DIGEST-v1", this.artifactDigest);
    }
    if (this.destinationCommitment) {
      fields.push("MMF-DEST-COMMIT-v1", this.destinationCommitment);
    }
    if (this.anchorDigest) {
      fields.push("MMF-TRUST-ANCHOR-v1", this.anchorDigest);
    }
    fields.push(this.prevHash);
    return lpFields(...fields);
  }

  get hash(): string {
    return createHash("sha256").update(this.canonicalPayload(), "utf8").digest("hex");
  }
}
