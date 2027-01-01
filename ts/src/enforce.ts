/**
 * The mandate gate — deterministic enforcement evaluated BEFORE settlement.
 *
 * Lifecycle (MMF §5.3–5.4): `enforce()` decides a transaction identified by
 * `txId` and, on allow, reserves its amount against every mandate in the
 * delegation chain (status AUTHORIZED). The rail adapter then calls
 * `settle()` once funds move, or `void()` if they never will, which releases
 * the reservation. Retrying `enforce()` with the same `txId` returns the
 * original decision without re-evaluating or reserving again.
 */

import { randomUUID } from "node:crypto";

import { assertScalars } from "./canonical";
import { chainDigest, CREDENTIAL_FORMAT, Credential } from "./credentials";
import { verifyCredential } from "./credentials";
import { LifecycleError } from "./errors";
import { destinationCommitment, EvidenceLog } from "./evidence";
import { Decision, isFiniteNumber, Mandate } from "./models";
import { isMinorAmount, MAX_AMOUNT } from "./money";
import {
  artifactDigestFor,
  instructionFromJson,
  instructionJson,
  RevalidationInstruction,
  revalidationIdFor,
  verifyRevalidationSignature,
} from "./revalidation";
import type { RevocationRegistry } from "./revocation";
import {
  AUTHORIZED,
  CLAIMED,
  DENIED,
  PENDING_CONFIRM,
  SETTLED,
  VOIDED,
  TxRecord,
  type StateStore,
} from "./state";

const DEFAULT_LOG = new EvidenceLog();

const now = () => Date.now() / 1000;

function label(node: Mandate, mandate: Mandate): string {
  return node === mandate ? "mandate" : `ancestor mandate ${node.mandateId}`;
}

export interface EnforceOptions {
  /** Conformance/replay timestamp. Production callers MUST NOT pass a timestamp supplied by the agent. */
  at?: number;
  evidenceLog?: EvidenceLog;
  /** Shared ledger for a delegation chain or a multi-mandate gate. */
  store?: StateStore;
  registry?: RevocationRegistry;
  hooks?: Array<(d: Decision) => void>;
  /** Credential binding: verify the principal's signature first (check CREDENTIAL). */
  credential?: Credential | Record<string, Credential>;
  principalKey?: string;
  clock?: () => number;
  /** Stable payment-attempt id (e.g. the rail's idempotency key) — required for retries to be recognized. */
  txId?: string;
  /** MMF intent-scope draft: rail merchant context (MCC string, ISO 3166
   * transacting location). Required when the mandate declares the matching
   * scope; absent context fails closed. */
  merchantCategory?: string | null;
  merchantGeo?: string | null;
  /** MMF operation-kind draft: the kind of operation the rail is performing
   * ("purchase", "refund", ...). Required when the mandate declares
   * action_kinds; absent context fails closed. */
  actionKind?: string | null;
  /** MMF destination-account draft: the resolved payment endpoint identity.
   * Required together when the mandate declares allowed_destinations;
   * absent or partial context fails closed. Never written to evidence. */
  destinationNamespace?: string | null;
  destinationAccount?: string | null;
  /** MMF context-binding draft: digest of the agent's instruction context,
   * carried verbatim into the evidence record's `reference` field. */
  contextHash?: string | null;
}

/**
 * Evaluate a proposed transaction against its mandate (MMF §5).
 *
 * `amount` is an integer in minor units of the mandate currency (see
 * `toMinor`); anything else denies as `NON_POSITIVE`.
 *
 * `txId` identifies the payment attempt and makes the call idempotent: a
 * repeat with the same `txId` and the same request returns the original
 * decision (`replayed=true`) and reserves nothing; a repeat with a different
 * request denies as `TX_CONFLICT`. Production callers MUST supply a stable
 * `txId`; if omitted a random one is generated and retries cannot be
 * recognized.
 *
 * Every call appends exactly one evidence record (event `DECISION` or
 * `REPLAY`).
 */
export function enforce(
  mandate: Mandate,
  payee: string,
  amount: number,
  opts: EnforceOptions & { currency?: string | null } = {},
): Decision {
  const at = opts.at ?? (opts.clock ?? now)();
  if (!isFiniteNumber(at)) throw new Error(`evaluation time must be a finite number, got ${at}`);
  const log = opts.evidenceLog ?? DEFAULT_LOG;
  const txId = opts.txId ?? randomUUID().replace(/-/g, "");
  const currency = opts.currency ?? null;
  // Malformed request strings are refused before any evaluation or ledger
  // access (MMF §5.6): they could never be canonicalized into evidence.
  assertScalars("tx_id", txId);
  assertScalars("payee", payee);
  assertScalars("currency", currency);
  assertScalars("merchant_category", opts.merchantCategory ?? null);
  assertScalars("merchant_geo", opts.merchantGeo ?? null);
  assertScalars("action_kind", opts.actionKind ?? null);
  assertScalars("destination_namespace", opts.destinationNamespace ?? null);
  assertScalars("destination_account", opts.destinationAccount ?? null);
  assertScalars("mandate_id", mandate.mandateId);
  assertScalars("agent", mandate.agent);

  let [chain, chainError] = mandate.resolveChain();
  const ledger = opts.store ?? mandate.state;
  const storedAmount = isMinorAmount(amount) ? amount : null;

  // Single-threaded JS: the Python gate's lock + store.atomic() section is
  // the synchronous block below — check-and-record cannot interleave.
  let prior = ledger.getTx(txId);
  if (prior === undefined) {
    // Authoritative resolution applies to NEW transactions only; re-resolve
    // and fail closed if the chain identity changed mid-evaluation.
    const [chain2, err2] = mandate.resolveChain();
    if (chain2.map((n) => n.mandateId).join() !== chain.map((n) => n.mandateId).join()) {
      chainError = chainError ?? err2 ?? "delegation chain mutated during evaluation";
      chain = chain2.length ? chain2 : [mandate];
    }
  } else if (prior.status === PENDING_CONFIRM && confirmExpired(mandate, prior, at)) {
    // Lazy TTL: a pending confirmation whose window closed is voided the
    // first time any operation touches it (MMF confirm draft).
    voidPending(mandate, chain, ledger, log, prior, at);
    prior = ledger.getTx(txId);
  }

  let check: string, allowed: boolean, status: string, detail: string, event: string;
  let replayed = false;
  // Record fields: a denial and every non-clamped outcome carry the
  // requested amount; a clamped decision carries the effective amount plus
  // the request and the cap applied (MMF v0.5 draft §6).
  let recAmount = storedAmount, recClamped = false;
  let recRequested: number | null = null, recCap: number | null = null;

  let replayDispatchable = true;
  if (
    prior !== undefined &&
    prior.sameRequest(
      mandate.mandateId, payee, storedAmount, currency,
      opts.merchantCategory ?? null, opts.merchantGeo ?? null, opts.actionKind ?? null,
      opts.destinationNamespace ?? null, opts.destinationAccount ?? null,
    )
  ) {
    check = prior.check;
    allowed = prior.allowed;
    status = prior.status;
    replayed = true;
    detail = `idempotent replay of ${txId} (${prior.status})`;
    event = "REPLAY";
    if (status === VOIDED && prior.check === "CONFIRM") {
      // A principal-rejected or TTL-voided parked decision replays as
      // denied: the stored grant is dead, never echo it as live.
      allowed = false;
    }
    // Historical authorization versus currently executable authority: the
    // replay faithfully reports the original decision, but a
    // migration-blocked or chain-mismatched row must not read as
    // dispatchable merely because the same request was re-presented.
    if (allowed && (status === AUTHORIZED || status === PENDING_CONFIRM)) {
      const block = provenanceBlock(prior, chain);
      if (block !== null) {
        replayDispatchable = false;
        detail += `; historical only: ${block[1]}, fresh authorization required`;
      }
    }
    // A replay returns the stored decision — including the cap that applied
    // at decision time, not a re-resolved one (MMF v0.5 §7).
    if (prior.clamped) {
      recAmount = prior.effectiveAmount;
      recClamped = true;
      recRequested = prior.requestedAmount;
      recCap = prior.effectiveCap;
    }
  } else if (prior !== undefined) {
    check = "TX_CONFLICT";
    allowed = false;
    status = DENIED;
    event = "DECISION";
    detail = `tx_id ${txId} was already used for a different request`;
  } else if (chainError !== null) {
    check = "INVALID_CHAIN";
    allowed = false;
    status = DENIED;
    event = "DECISION";
    detail = chainError;
    ledger.putTx(
      new TxRecord(txId, mandate.mandateId, payee, storedAmount, currency, allowed, check, status),
    );
  } else {
    let effAmount: number, effCap: number | null;
    [allowed, check, detail, effAmount, effCap] = evaluate(
      mandate, chain, payee, amount, currency, at,
      opts.store, opts.registry, opts.credential, opts.principalKey,
      opts.merchantCategory ?? null, opts.merchantGeo ?? null, ledger, log,
      opts.actionKind ?? null, opts.destinationNamespace ?? null, opts.destinationAccount ?? null,
    );
    event = "DECISION";
    // A confirm-scoped transaction passed every hard bound but parks
    // awaiting the principal: allowed, yet not claimable until confirm()
    // transitions it to AUTHORIZED.
    status = check === "CONFIRM" ? PENDING_CONFIRM : allowed ? AUTHORIZED : DENIED;
    if (allowed) {
      for (const node of chain) {
        // The effective amount is reserved on every chain node — a clamped
        // spend never reserves the unbounded request (MMF v0.5 draft §8).
        (opts.store ?? node.state).record(node.mandateId, at, effAmount, txId);
      }
    }
    if (allowed && effCap !== null) {
      recAmount = effAmount;
      recClamped = true;
      recRequested = storedAmount;
      recCap = effCap;
    }
    // Decision provenance (MMF v0.6): the record carries the request's
    // scope context, the credential format the decision was verified under
    // ("" when intentionally uncredentialed) and the canonical digest of
    // the full authority chain. Dispatch re-validates all of it, so a
    // corrected credential cannot legitimize a pre-upgrade authorization
    // and re-signed mutated authority cannot carry one forward.
    ledger.putTx(
      new TxRecord(
        txId, mandate.mandateId, payee, storedAmount, currency, allowed, check, status,
        recClamped, recRequested, recClamped ? recAmount : null, recCap, at,
        0, "",
        opts.merchantCategory ?? null, opts.merchantGeo ?? null, opts.actionKind ?? null,
        opts.destinationNamespace ?? null, opts.destinationAccount ?? null,
        2,
        opts.credential != null ? CREDENTIAL_FORMAT : "",
        chainDigest(chain),
      ),
    );
  }

  // Keyed destination commitments, computed uniformly for every
  // decision-shaped record carrying complete destination context when the
  // log holds a key, so audit never depends on which branch produced the
  // record. Absence of a commitment where context was carried means the
  // deployment configured no key: an audit limitation, never independent
  // destination evidence.
  let recDestCommitment = "";
  const destNs = opts.destinationNamespace ?? null;
  const destAcct = opts.destinationAccount ?? null;
  if (destNs !== null && destAcct !== null && log.commitmentKey !== undefined) {
    recDestCommitment = destinationCommitment(
      log.commitmentKey, mandate.mandateId, txId, payee, destNs, destAcct,
    );
  }
  const record = log.append({
    mandateId: mandate.mandateId,
    agent: mandate.agent,
    payee,
    amount: recAmount,
    allowed,
    check,
    timestamp: at,
    detail,
    txId,
    event,
    reference: opts.contextHash ?? "",
    currency: currency ?? "",
    status,
    clamped: recClamped,
    requestedAmount: recRequested,
    effectiveCap: recCap,
    destinationCommitment: recDestCommitment,
  });

  const decision = new Decision({
    allowed,
    reason: detail,
    evidence: record,
    check,
    txId,
    payee,
    amount: recAmount,
    currency,
    replayed,
    status,
    dispatchable: allowed && replayDispatchable,
    clamped: recClamped,
    requestedAmount: recRequested,
    effectiveAmount: recClamped ? recAmount : null,
    effectiveCap: recCap,
  });
  for (const hook of opts.hooks ?? []) hook(decision);
  return decision;
}

/** Return `[allowed, checkId, advisory detail, effectiveAmount, effectiveCap]`.
 *
 * First failure wins (MMF §5). `effectiveAmount`/`effectiveCap` are set only
 * when the leaf's `clamp` bound authorized an over-cap request at the cap;
 * every later check then evaluates the effective amount, and a denial that
 * follows records the requested amount, unclamped (MMF v0.5 draft §4, §6).
 */
function evaluate(
  mandate: Mandate,
  chain: Mandate[],
  payee: string,
  amount: number,
  currency: string | null,
  at: number,
  store: StateStore | undefined,
  registry: RevocationRegistry | undefined,
  credential: Credential | Record<string, Credential> | undefined,
  key: string | undefined,
  merchantCategory: string | null,
  merchantGeo: string | null,
  ledger: StateStore,
  log: EvidenceLog | undefined,
  actionKind: string | null = null,
  destinationNamespace: string | null = null,
  destinationAccount: string | null = null,
): [boolean, string, string, number, number | null] {
  if (credential !== undefined || key !== undefined) {
    if (credential === undefined || key === undefined) {
      return [false, "CREDENTIAL", "credential and principal_key must both be supplied", amount, null];
    }
    const creds: Record<string, Credential> =
      credential instanceof Credential ? { [mandate.mandateId]: credential } : credential;
    for (const node of chain) {
      const nodeCredential = creds[node.mandateId];
      if (nodeCredential === undefined) {
        return [false, "CREDENTIAL", `no credential supplied for ${label(node, mandate)}`, amount, null];
      }
      const [ok, why] = verifyCredential(nodeCredential, node, key, at);
      if (!ok) return [false, "CREDENTIAL", `${label(node, mandate)}: ${why}`, amount, null];
    }
  }

  if (registry !== undefined) {
    for (const node of chain) {
      let revoked: boolean;
      try {
        revoked = registry.isRevoked(node.mandateId);
      } catch (exc) {
        // fail closed: any registry fault denies
        return [false, "REVOKED_REGISTRY", `revocation registry unavailable (${(exc as Error).name})`, amount, null];
      }
      if (revoked) return [false, "REVOKED_REGISTRY", `${label(node, mandate)} revoked (registry)`, amount, null];
    }
  }

  for (const node of chain) {
    if (node.revoked) return [false, "REVOKED", `${label(node, mandate)} revoked`, amount, null];
  }

  for (const node of chain) {
    if (node.isExpired(at)) return [false, "EXPIRED", `${label(node, mandate)} expired`, amount, null];
  }

  // Renewal state is recovered from the authenticated evidence chain, not
  // process memory: after a restart the in-memory flag is gone, and a
  // mandate renewed before the restart must keep the benefit of that
  // renewal — while forged evidence raises rather than granting it.
  const recovered = log !== undefined && key !== undefined ? recoveredSignals(chain, log, key) : new Map<string, number>();

  for (const node of chain) {
    const interval = node.bounds.revalidateAfterDays;
    if (interval !== null) {
      const signal = Math.max(
        node.revalidatedAt ?? node.issuedAt,
        recovered.get(node.mandateId) ?? 0.0,
      );
      if (at > signal + interval * 86400) {
        return [
          false,
          "REVALIDATION_REQUIRED",
          `${label(node, mandate)} has not been revalidated for ` +
            `${interval}d — principal signal required`,
          amount,
          null,
        ];
      }
    }
  }

  if (!isMinorAmount(amount)) {
    return [false, "NON_POSITIVE", `amount ${amount} is not a positive integer in minor units`, amount, null];
  }

  // MMF v0.5 draft §3: the cap that applies at decision time is the minimum
  // over the resolved chain. Only the leaf's clamp can turn the breach into
  // an authorization — ancestors' clamp values are ignored (leaf governs).
  const cap = Math.min(...chain.map((node) => node.bounds.maxAmount));
  let effAmount = amount;
  let effCap: number | null = null;
  if (amount > cap) {
    if (!mandate.bounds.clamp) {
      return [false, "CAP_EXCEEDED", `amount ${amount} exceeds cap ${cap}`, amount, null];
    }
    effAmount = cap;
    effCap = cap;
  }

  for (const node of chain) {
    if (currency !== node.bounds.currency) {
      return [
        false,
        "CURRENCY",
        currency
          ? `currency '${currency}' outside mandate (${node.bounds.currency})`
          : "transaction currency is required",
        amount,
        null,
      ];
    }
  }

  for (const node of chain) {
    if (node.bounds.allowedPayees.length && !node.bounds.allowedPayees.includes(payee)) {
      return [false, "PAYEE", `payee '${payee}' not in allowed set`, amount, null];
    }
  }

  // Operation-kind scope (MMF operation-kind draft): when a mandate
  // declares the permitted operation kinds, the rail must supply the
  // request's kind. Missing context fails closed as SCOPE_UNVERIFIED,
  // unconditionally: scope restrictions are hard authority boundaries and
  // an unbound confirmation cannot establish the missing context. A
  // supplied kind outside the declared set denies as ACTION_KIND.
  // Evaluated before the merchant envelope: operation kind is the coarsest
  // scope dimension.
  for (const node of chain) {
    if (node.bounds.actionKinds.length) {
      if (actionKind === null) {
        return [
          false, "SCOPE_UNVERIFIED",
          `${label(node, mandate)} declares action_kinds but the request carries no action_kind context`,
          amount, null,
        ];
      } else if (!node.bounds.actionKinds.includes(actionKind)) {
        return [
          false, "ACTION_KIND",
          `operation kind '${actionKind}' outside ${label(node, mandate)} scope`,
          amount, null,
        ];
      }
    }
  }

  // Destination-account scope (MMF destination-account draft): when a
  // mandate declares permitted destinations, the rail must supply the
  // request's resolved endpoint identity. Missing or incomplete context
  // fails closed as SCOPE_UNVERIFIED, unconditionally. A supplied triple
  // outside the declared set denies as DESTINATION. The binding is the
  // structured triple (payee, namespace, account): a different account for
  // the same payee and the same account under a different payee are both
  // substitutions, denied identically.
  for (const node of chain) {
    if (node.bounds.allowedDestinations.length) {
      if (destinationNamespace === null || destinationAccount === null) {
        return [
          false, "SCOPE_UNVERIFIED",
          `${label(node, mandate)} declares allowed_destinations but the request carries no complete destination context`,
          amount, null,
        ];
      }
      const permitted = node.bounds.allowedDestinations.some(
        (t) => t[0] === payee && t[1] === destinationNamespace && t[2] === destinationAccount,
      );
      if (!permitted) {
        // No raw endpoint values in the detail: denial text flows into
        // evidence records, decision reasons and downstream logging, and
        // the keyed-commitment confidentiality model is pointless if the
        // rejection paths disclose what the commitments protect.
        return [
          false, "DESTINATION",
          `destination for payee '${payee}' outside ${label(node, mandate)} permitted set`,
          amount, null,
        ];
      }
    }
  }

  // Intent scope (MMF confirm draft): when a mandate declares the merchant
  // envelope, the rail must supply it. Missing context fails closed as
  // SCOPE_UNVERIFIED unless the leaf opts to park it for confirmation.
  for (const node of chain) {
    if (node.bounds.merchantCategories.length) {
      if (merchantCategory === null) {
        // Missing scope context denies. There is deliberately no
        // unscoped-parking path: confirm() does not collect or bind the
        // missing context, so a parked unscoped transaction would progress
        // to dispatch with the restriction never established (the bypass
        // the Python reference removed; parity required here).
        return [
          false,
          "SCOPE_UNVERIFIED",
          `${label(node, mandate)} declares merchant_categories ` +
            "but the request carries no merchant_category context",
          amount,
          null,
        ];
      } else if (!node.bounds.merchantCategories.includes(merchantCategory)) {
        return [
          false,
          "CATEGORY",
          `merchant category '${merchantCategory}' outside ${label(node, mandate)} scope`,
          amount,
          null,
        ];
      }
    }
  }
  for (const node of chain) {
    if (node.bounds.geoScope.length) {
      if (merchantGeo === null) {
        return [
          false,
          "SCOPE_UNVERIFIED",
          `${label(node, mandate)} declares geo_scope ` +
            "but the request carries no merchant_geo context",
          amount,
          null,
        ];
      } else if (!geoInScope(merchantGeo, node.bounds.geoScope)) {
        return [
          false,
          "GEO",
          `merchant location '${merchantGeo}' outside ${label(node, mandate)} geo_scope`,
          amount,
          null,
        ];
      }
    }
  }

  for (const node of chain) {
    const limit = node.bounds.velocityLimit;
    if (limit && spend(node, store, at, 1)[0] >= limit) {
      return [false, "VELOCITY", `${label(node, mandate)} velocity limit ${limit} reached`, amount, null];
    }
  }

  for (const node of chain) {
    const budget = node.bounds.totalBudget;
    if (budget !== null) {
      const [, spent] = spend(node, store, at, node.bounds.budgetWindowDays);
      // Checked arithmetic (MMF §3.1): an accumulated total beyond 2^53-1 is
      // outside the exact-representation bound — fail safe.
      if (spent + effAmount > MAX_AMOUNT || spent + effAmount > budget) {
        return [false, "BUDGET", `${label(node, mandate)} budget ${budget} would be exceeded`, amount, null];
      }
    }
  }

  // Confirm scope (leaf governs, like clamp): every hard bound passed, so
  // park for the principal when a soft threshold fires. Unscoped context
  // never reaches here: it denied above, since confirmation cannot bind
  // what the request never carried.
  const b = mandate.bounds;
  // Confidence decay (MMF decay draft): the effective confirm threshold
  // halves once per halflife period since the last principal signal —
  // integer shifts keep the rule deterministic. At zero every positive
  // amount parks: authority degrades to "ask about everything".
  let effConfirmAbove = b.confirmAbove;
  let decayPeriods = 0;
  if (b.decayHalflifeDays !== null && b.confirmAbove !== null) {
    const signal = Math.max(
      mandate.revalidatedAt ?? mandate.issuedAt,
      recovered.get(mandate.mandateId) ?? 0.0,
    );
    decayPeriods = Math.max(
      0,
      Math.floor((at - signal) / (b.decayHalflifeDays * 86400)),
    );
    effConfirmAbove = b.confirmAbove >> decayPeriods;
  }
  if (effConfirmAbove !== null && effAmount > effConfirmAbove) {
    const decayNote = decayPeriods
      ? ` (decayed from ${b.confirmAbove} over ${decayPeriods} halflife${decayPeriods !== 1 ? "s" : ""})`
      : "";
    return [
      true,
      "CONFIRM",
      `amount ${effAmount} exceeds confirm_above ${effConfirmAbove}` +
        `${decayNote} — parked for principal confirmation`,
      effAmount,
      effCap,
    ];
  }
  if (b.confirmNewPayee && !seenPayee(mandate, ledger, payee)) {
    return [
      true,
      "CONFIRM",
      `first payment to payee '${payee}' — parked for principal confirmation`,
      effAmount,
      effCap,
    ];
  }

  if (effCap !== null) {
    return [true, "CAP_EXCEEDED", `amount ${amount} exceeds cap ${effCap} — clamped to ${effAmount}`, effAmount, effCap];
  }
  return [true, "WITHIN", "within mandate", effAmount, null];
}

/** ISO 3166 match: a subdivision ("US-OR") matches a country scope entry
 * ("US") and an exact entry ("US-OR"); a country-level context never
 * satisfies a subdivision-level scope entry. */
function geoInScope(merchantGeo: string, scope: readonly string[]): boolean {
  for (const entry of scope) {
    if (merchantGeo === entry) return true;
    if (!entry.includes("-") && merchantGeo.startsWith(entry + "-")) return true;
  }
  return false;
}

/** Whether this mandate has an allowed transaction to `payee` on record.
 * A ledger that cannot answer reports false — a new payee is the
 * conservative answer, never the permissive one. */
function seenPayee(mandate: Mandate, ledger: StateStore, payee: string): boolean {
  try {
    return Boolean(ledger.seenPayee?.(mandate.mandateId, payee));
  } catch {
    return false;
  }
}

/** Whether a PENDING_CONFIRM transaction outlived its decision window. */
function confirmExpired(mandate: Mandate, tx: TxRecord, at: number): boolean {
  return at > tx.decidedAt + mandate.bounds.confirmTtlSeconds;
}

/** Auto-void a pending confirmation whose TTL expired: releases the
 * reservation on every chain node and writes the VOID record that makes
 * the lapse auditable. */
function voidPending(
  mandate: Mandate,
  chain: Mandate[],
  ledger: StateStore,
  log: EvidenceLog,
  tx: TxRecord,
  at: number,
): void {
  const store = ledger === mandate.state ? undefined : ledger;
  for (const node of chain) (store ?? node.state).release(node.mandateId, tx.txId);
  ledger.putTx(
    new TxRecord(
      tx.txId, tx.mandateId, tx.payee, tx.amount, tx.currency, false, tx.check, VOIDED,
      tx.clamped, tx.requestedAmount, tx.effectiveAmount, tx.effectiveCap,
      tx.decidedAt, tx.refundedAmount, tx.disputeState,
    ),
  );
  log.append({
    mandateId: mandate.mandateId,
    agent: mandate.agent,
    payee: tx.payee,
    amount: tx.authorizedAmount,
    allowed: false,
    check: "CONFIRM:EXPIRED",
    timestamp: at,
    detail: `${tx.txId} confirmation window expired — auto-voided`,
    txId: tx.txId,
    event: "VOID",
    currency: tx.currency ?? "",
    status: VOIDED,
  });
}

function spend(node: Mandate, store: StateStore | undefined, at: number, windowDays: number | null): [number, number] {
  // A null window means "all recorded history" (the accumulated total).
  const since = windowDays === null ? 0 : at - windowDays * 86400;
  return (store ?? node.state).spend(node.mandateId, since);
}

export interface LifecycleOptions {
  evidenceLog?: EvidenceLog;
  store?: StateStore;
  at?: number;
  clock?: () => number;
  registry?: RevocationRegistry;
  /** Verifier-pinned principal key (hex): enables revalidation-signal
   * recovery from the authenticated evidence chain at the dispatch
   * boundary, exactly as at decision time. */
  principalKey?: string;
  /** Dispatch-time scope context: must equal the context the decision was
   * recorded under, exactly like the payee binding (request identity). */
  merchantCategory?: string | null;
  merchantGeo?: string | null;
  actionKind?: string | null;
  destinationNamespace?: string | null;
  destinationAccount?: string | null;
}

/**
 * Atomically claim an AUTHORIZED transaction for dispatch (MMF §5.5).
 *
 * Exactly one worker can move a transaction from AUTHORIZED to CLAIMED: the
 * transition verifies that the instruction about to be submitted matches the
 * stored request (payee, amount, currency), then claims it in the same
 * serialized step. After a successful claim, invoke the rail idempotently on
 * `txId`, then call `settle()` or `void()` with its outcome.
 *
 * Revocation is re-verified at claim time (MMF §5.4): an authorization
 * granted before a mandate was revoked MUST NOT be dispatched afterward.
 *
 * Throws LifecycleError for unknown, denied, already claimed, settled or
 * voided transactions, or when the instruction does not match the stored
 * request.
 */
export function claim(
  mandate: Mandate,
  txId: string,
  payee: string,
  amount: number,
  currency: string | null | undefined,
  opts: LifecycleOptions = {},
): TxRecord {
  const at = opts.at ?? (opts.clock ?? now)();
  const log = opts.evidenceLog ?? DEFAULT_LOG;
  const cur = currency ?? null;
  assertScalars("tx_id", txId);
  assertScalars("payee", payee);
  assertScalars("currency", cur);
  assertScalars("mandate_id", mandate.mandateId);
  assertScalars("agent", mandate.agent);
  const [chain, chainError] = mandate.resolveChain();
  if (chainError !== null) throw new LifecycleError(chainError);
  const ledger = opts.store ?? mandate.state;

  let tx = ledger.getTx(txId);
  if (
    tx !== undefined &&
    tx.mandateId === mandate.mandateId &&
    tx.status === PENDING_CONFIRM &&
    confirmExpired(mandate, tx, at)
  ) {
    voidPending(mandate, chain, ledger, log, tx, at);
    tx = ledger.getTx(txId);
  }
  let err: string | null = null;
  let cause: string | null = null;

  if (tx === undefined || tx.mandateId !== mandate.mandateId) {
    err = `unknown transaction ${txId} for mandate ${mandate.mandateId}`;
    cause = "UNKNOWN_TX";
  } else if (tx.status !== AUTHORIZED) {
    err = `cannot claim ${txId}: status is ${tx.status}, not AUTHORIZED`;
    cause = "STATUS";
  } else if ((provenanceBlock(tx, chain)) !== null) {
    // Migration first: unknown or stale provenance refuses regardless of
    // what is presented at dispatch time (MMF v0.6).
    const [blockCause, why] = provenanceBlock(tx, chain)!;
    err = `cannot claim ${txId}: ${why}; fresh authorization required`;
    cause = blockCause;
  } else if (tx.payee !== payee || tx.authorizedAmount !== amount || tx.currency !== cur) {
    // Claim binds the EFFECTIVE amount (MMF v0.5 draft §8): on a clamped
    // authorization the requested amount cannot bind.
    err =
      `instruction ('${payee}', ${amount}, '${cur}') does not bind to ` +
      `authorized transaction ${txId} ('${tx.payee}', ${tx.authorizedAmount}, '${tx.currency}')`;
    cause = "BINDING";
  } else if (
    tx.merchantCategory !== (opts.merchantCategory ?? null) ||
    tx.merchantGeo !== (opts.merchantGeo ?? null) ||
    tx.actionKind !== (opts.actionKind ?? null) ||
    tx.destinationNamespace !== (opts.destinationNamespace ?? null) ||
    tx.destinationAccount !== (opts.destinationAccount ?? null)
  ) {
    // Strict context equality, exactly like the payee binding: an
    // authorization recorded under one scope context cannot dispatch under
    // altered or absent context, because the instruction would no longer
    // be the one that was authorized (request identity, issue #74). No raw
    // values in the detail: destination endpoints never enter evidence.
    err =
      `instruction context does not bind to authorized transaction ${txId} ` +
      "(scope context and destination endpoint mismatch)";
    cause = "BINDING";
  } else if (
    (tx.identityVersion < 1 &&
      chain.some((node) =>
        node.bounds.merchantCategories.length || node.bounds.geoScope.length ||
        node.bounds.actionKinds.length || node.bounds.allowedDestinations.length)) ||
    (tx.identityVersion < 2 &&
      chain.some((node) => node.bounds.allowedDestinations.length))
  ) {
    // Legacy-migration fail-closed (issues #74, #68): a pre-identity row's
    // NULL context cannot be distinguished between "the request carried
    // none" and "context influenced the decision but was never recorded".
    // Scope-free chains are unaffected because context could not have
    // influenced their decisions.
    const dimension = tx.identityVersion < 1 ? "scope context" : "destination context";
    err =
      `transaction ${txId} was authorized before request identity covered ` +
      `${dimension} and the chain declares scope bounds; its context ` +
      "provenance is unknowable. Re-present the request under a new tx_id " +
      "for a fresh identity-aware authorization";
    cause = "LEGACY_IDENTITY";
  } else if (
    chain.some((node) =>
      (node.bounds.merchantCategories.length && tx.merchantCategory === null) ||
      (node.bounds.geoScope.length && tx.merchantGeo === null) ||
      (node.bounds.actionKinds.length && tx.actionKind === null) ||
      (node.bounds.allowedDestinations.length &&
        (tx.destinationNamespace === null || tx.destinationAccount === null)))
  ) {
    // Trust-boundary validation: on a chain declaring a scope dimension, a
    // current-generation row missing that dimension's context cannot
    // legitimately exist, since missing context denies at evaluation.
    err =
      `transaction ${txId} lacks scope context the chain requires ` +
      "— the restriction was never established for this authorization. " +
      "Re-present the request under a new tx_id with complete context";
    cause = "SCOPE_INCOMPLETE";
  } else {
    for (const node of chain) {
      if (node.revoked) {
        err = `${label(node, mandate)} revoked — authorization cannot be dispatched`;
        cause = "REVOKED";
        break;
      }
    }
    if (err === null) {
      for (const node of chain) {
        if (node.isExpired(at)) {
          err = `${label(node, mandate)} expired — cannot dispatch`;
          cause = "EXPIRED";
          break;
        }
      }
    }
    if (err === null) {
      const recovered = opts.principalKey
        ? recoveredSignals(chain, log, opts.principalKey)
        : new Map<string, number>();
      for (const node of chain) {
        const interval = node.bounds.revalidateAfterDays;
        if (
          interval !== null &&
          at >
            Math.max(node.revalidatedAt ?? node.issuedAt, recovered.get(node.mandateId) ?? 0.0) +
              interval * 86400
        ) {
          err = `${label(node, mandate)} requires revalidation — cannot dispatch`;
          cause = "REVALIDATION";
          break;
        }
      }
    }
    if (err === null && opts.registry !== undefined) {
      for (const node of chain) {
        try {
          if (opts.registry.isRevoked(node.mandateId)) {
            err = `${label(node, mandate)} revoked (registry) — cannot dispatch`;
            cause = "REVOKED_REGISTRY";
            break;
          }
        } catch (exc) {
          err = `revocation registry unavailable (${(exc as Error).name})`;
          cause = "REGISTRY";
          break;
        }
      }
    }
  }

  let out = tx!;
  if (err !== null) {
    // A rejected claim is security evidence: a binding mismatch is exactly
    // the T6 substitution signal. Normative cause: <OP>:<CAUSE>.
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee,
      amount: isMinorAmount(amount) ? amount : null,
      allowed: false,
      check: `CLAIM:${cause}`,
      timestamp: at,
      detail: err,
      txId,
      event: "REJECTED",
      currency: cur ?? "",
      status: "",
    });
  } else {
    out = replaceTx(tx!, { status: CLAIMED });
    ledger.putTx(out);
    // The claim record commits to the stored destination identity (proven
    // equal to the dispatch instruction by the binding validation above),
    // so the claim and the decision carry the identical commitment and an
    // auditor can verify their consistency.
    let claimDestCommitment = "";
    if (
      out.destinationNamespace !== null &&
      out.destinationAccount !== null &&
      log.commitmentKey !== undefined
    ) {
      claimDestCommitment = destinationCommitment(
        log.commitmentKey, mandate.mandateId, txId, out.payee,
        out.destinationNamespace, out.destinationAccount,
      );
    }
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: out.payee,
      amount: out.authorizedAmount,
      allowed: true,
      check: out.check,
      timestamp: at,
      detail: `${txId} claimed for dispatch`,
      txId,
      event: "CLAIM",
      currency: out.currency ?? "",
      status: CLAIMED,
      destinationCommitment: claimDestCommitment,
    });
  }
  if (err !== null) throw new LifecycleError(err);
  return out;
}

/**
 * Mark an AUTHORIZED or CLAIMED transaction as SETTLED (funds moved).
 *
 * Idempotent: settling an already-settled transaction returns it unchanged.
 * Throws LifecycleError for unknown, denied or voided transactions.
 */
export function settle(mandate: Mandate, txId: string, opts: LifecycleOptions = {}): TxRecord {
  return transition(mandate, txId, SETTLED, opts);
}

export interface VoidOptions extends LifecycleOptions {
  /** Authoritative reference proving the rail did not execute (required to void a CLAIMED tx). */
  cancellation?: string;
  verifyCancellation?: (cancellation: string | undefined, tx: TxRecord) => boolean;
}

/**
 * Release an AUTHORIZED or CLAIMED transaction that will never settle.
 *
 * Its reserved amount is returned to every mandate in the chain; the
 * velocity slot is retained — velocity counts authorizations issued (MMF §5.1).
 *
 * Voiding a CLAIMED transaction requires a `cancellation` reference: a
 * non-empty identifier of the authoritative confirmation that the rail did
 * not and cannot subsequently execute the instruction (MMF §5.4). An
 * uncertain in-flight outcome MUST stay CLAIMED.
 *
 * Idempotent for already-voided transactions. A SETTLED transaction cannot
 * be voided: refunds are a rail concern (MMF §8).
 */
export function void_(mandate: Mandate, txId: string, opts: VoidOptions = {}): TxRecord {
  return transition(mandate, txId, VOIDED, opts);
}
export { void_ as void };

function transition(
  mandate: Mandate,
  txId: string,
  target: string,
  opts: VoidOptions,
): TxRecord {
  const at = opts.at ?? (opts.clock ?? now)();
  const log = opts.evidenceLog ?? DEFAULT_LOG;
  assertScalars("tx_id", txId);
  assertScalars("cancellation", opts.cancellation);
  assertScalars("mandate_id", mandate.mandateId);
  assertScalars("agent", mandate.agent);
  const [chain, chainError] = mandate.resolveChain();
  if (chainError !== null) throw new LifecycleError(chainError);
  const ledger = opts.store ?? mandate.state;

  const tx = ledger.getTx(txId);
  // a transaction of another mandate is UNKNOWN_TX: its stored fields must
  // never be copied into this mandate's evidence (MMF §5.6)
  const own = tx !== undefined && tx.mandateId === mandate.mandateId ? tx : undefined;
  let err: string | null = null;
  let cause: string | null = null;
  const op = target === SETTLED ? "SETTLE" : "VOID";

  if (tx === undefined || tx.mandateId !== mandate.mandateId) {
    err = `unknown transaction ${txId} for mandate ${mandate.mandateId}`;
    cause = "UNKNOWN_TX";
  } else if (tx.status === target) {
    return tx; // idempotent repeat: unchanged, no evidence
  } else if (target === SETTLED && tx.status !== CLAIMED) {
    // Settle records that the rail executed — only reachable via the claim
    // slot. An AUTHORIZED transaction was never dispatched, so it cannot
    // settle; it can only be claimed or voided.
    err = `cannot settle ${txId}: status is ${tx.status}, not CLAIMED`;
    cause = "STATUS";
  } else if (target === VOIDED && tx.status !== AUTHORIZED && tx.status !== CLAIMED) {
    err = `cannot void ${txId}: status is ${tx.status}`;
    cause = "STATUS";
  } else if (target === VOIDED && tx.status === CLAIMED && !opts.cancellation) {
    err =
      `cannot void claimed transaction ${txId} without authoritative ` +
      "confirmation the rail did not execute — an uncertain in-flight " +
      "outcome stays CLAIMED";
    cause = "CANCELLATION";
  } else if (target === VOIDED && tx.status === CLAIMED && opts.verifyCancellation !== undefined) {
    // Optional validation by the trusted component named in MMF §5.4: the
    // reference must bind to THIS transaction's rail instruction. A verifier
    // fault is a failed validation — fail closed.
    let bound: boolean;
    try {
      bound = Boolean(opts.verifyCancellation(opts.cancellation, tx));
    } catch {
      bound = false;
    }
    if (!bound) {
      err =
        `cancellation reference for ${txId} failed validation — the ` +
        "reservation stays held while the in-flight outcome is unconfirmed";
      cause = "CANCELLATION";
    }
  }

  let out = tx!;
  if (err !== null) {
    // Rejected transitions are security evidence too (R6).
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: own?.payee ?? "",
      amount: own?.amount ?? null,
      allowed: false,
      check: `${op}:${cause}`,
      timestamp: at,
      detail: err,
      txId,
      event: "REJECTED",
      currency: own?.currency ?? "",
      status: "",
    });
  } else {
    if (target === VOIDED) {
      for (const node of chain) (opts.store ?? node.state).release(node.mandateId, txId);
    }
    const t = tx!;
    out = new TxRecord(
      t.txId, t.mandateId, t.payee, t.amount, t.currency, t.allowed, t.check, target,
      t.clamped, t.requestedAmount, t.effectiveAmount, t.effectiveCap,
    );
    ledger.putTx(out);
    if (target === SETTLED) {
      // Resolved reservations age out of the budget window like any
      // completed spend; unresolved ones keep consuming budget.
      for (const node of chain) (opts.store ?? node.state).resolve(node.mandateId, txId);
    }
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: t.payee,
      amount: t.authorizedAmount,
      allowed: true,
      check: t.check,
      timestamp: at,
      detail: `${txId} ${target.toLowerCase()}`,
      txId,
      event: target === SETTLED ? "SETTLE" : "VOID",
      reference: opts.cancellation ?? "",
      currency: t.currency ?? "",
      status: target,
    });
  }
  if (err !== null) throw new LifecycleError(err);
  return out;
}

function replaceTx(tx: TxRecord, patch: Partial<TxRecord>): TxRecord {
  const out = new TxRecord(
    tx.txId, tx.mandateId, tx.payee, tx.amount, tx.currency, tx.allowed, tx.check, tx.status,
    tx.clamped, tx.requestedAmount, tx.effectiveAmount, tx.effectiveCap,
    tx.decidedAt, tx.refundedAmount, tx.disputeState,
    tx.merchantCategory, tx.merchantGeo, tx.actionKind,
    tx.destinationNamespace, tx.destinationAccount, tx.identityVersion,
    tx.credentialFormat, tx.chainDigest,
  );
  return Object.assign(out, patch);
}

/**
 * The migration and continuity dimension of an authorization, shared by
 * claim() and the replay path: `[cause, why]` when the authorization is not
 * currently executable, null when it is.
 *
 * A pre-v0.6 row carries unknown provenance, and unknown is never
 * dispatchable: a corrected credential presented now cannot retroactively
 * legitimize a decision made under the vulnerable format. A row whose
 * authority chain no longer matches cannot dispatch either, even when the
 * mutated authority was honestly re-signed, because the authorization was
 * granted under different authority (MMF v0.6 migration rules).
 */
function provenanceBlock(tx: TxRecord, chain: Mandate[]): [string, string] | null {
  if (tx.credentialFormat === null || tx.chainDigest === null) {
    return ["MIGRATION_REQUIRED", "authorization predates credential provenance recording"];
  }
  if (tx.credentialFormat !== "" && tx.credentialFormat !== CREDENTIAL_FORMAT) {
    return ["MIGRATION_REQUIRED", "authorization carries an unsupported credential format"];
  }
  if (chainDigest(chain) !== tx.chainDigest) {
    return ["AUTHORITY_CONTINUITY", "authority chain no longer matches the authorization"];
  }
  return null;
}

/**
 * Principal acceptance of a PENDING_CONFIRM transaction (MMF confirm draft).
 *
 * Transitions the parked decision to AUTHORIZED; its reservation was held
 * since the decision, so confirmation grants dispatch authority without
 * re-evaluating bounds — the envelope was proven at decision time. A
 * confirmation arriving after `confirmTtlSeconds` finds the transaction
 * already voided and throws LifecycleError.
 */
export function confirm(
  mandate: Mandate,
  txId: string,
  opts: LifecycleOptions = {},
): TxRecord {
  return confirmTransition(mandate, txId, AUTHORIZED, opts);
}

/**
 * Principal refusal of a PENDING_CONFIRM transaction (MMF confirm draft).
 *
 * Releases the reservation on every chain node and marks the transaction
 * DENIED — the tx_id stays consumed, so a rejected instruction cannot be
 * resurrected by replaying the original request.
 */
export function reject(
  mandate: Mandate,
  txId: string,
  opts: LifecycleOptions = {},
): TxRecord {
  return confirmTransition(mandate, txId, DENIED, opts);
}

function confirmTransition(
  mandate: Mandate,
  txId: string,
  target: string,
  opts: LifecycleOptions,
): TxRecord {
  const at = opts.at ?? (opts.clock ?? now)();
  const log = opts.evidenceLog ?? DEFAULT_LOG;
  assertScalars("tx_id", txId);
  assertScalars("mandate_id", mandate.mandateId);
  assertScalars("agent", mandate.agent);
  const [chain, chainError] = mandate.resolveChain();
  if (chainError !== null) throw new LifecycleError(chainError);
  const ledger = opts.store ?? mandate.state;
  const op = target === AUTHORIZED ? "CONFIRM" : "REJECT";

  let tx = ledger.getTx(txId);
  let err: string | null = null;
  let cause: string | null = null;
  if (tx === undefined || tx.mandateId !== mandate.mandateId) {
    err = `unknown transaction ${txId} for mandate ${mandate.mandateId}`;
    cause = "UNKNOWN_TX";
  } else if (tx.status === PENDING_CONFIRM && confirmExpired(mandate, tx, at)) {
    voidPending(mandate, chain, ledger, log, tx, at);
    err =
      `cannot ${op.toLowerCase()} ${txId}: confirmation window expired ` +
      "— transaction auto-voided";
    cause = "EXPIRED";
  } else if (tx.status !== PENDING_CONFIRM) {
    err = `cannot ${op.toLowerCase()} ${txId}: status is ${tx.status}, not PENDING_CONFIRM`;
    cause = "STATUS";
  } else if (
    target === AUTHORIZED &&
    (tx.credentialFormat === null || tx.chainDigest === null ||
      (tx.credentialFormat !== "" && tx.credentialFormat !== CREDENTIAL_FORMAT) ||
      chainDigest(chain) !== tx.chainDigest)
  ) {
    // A legacy or discontinuous parked record cannot become authorized
    // through confirmation either: the migration rules apply to every path
    // that grants dispatch authority, not only claim(). Rejecting (target
    // DENIED) stays available regardless: abandoning an authorization is
    // always safe.
    err =
      `cannot confirm ${txId}: authorization predates credential ` +
      "provenance recording or its authority chain has changed; " +
      "fresh evaluation required";
    cause = "MIGRATION_REQUIRED";
  } else if (
    target === AUTHORIZED &&
    chain.some((node) =>
      (node.bounds.merchantCategories.length && tx!.merchantCategory === null) ||
      (node.bounds.geoScope.length && tx!.merchantGeo === null) ||
      (node.bounds.actionKinds.length && tx!.actionKind === null) ||
      (node.bounds.allowedDestinations.length &&
        (tx!.destinationNamespace === null || tx!.destinationAccount === null)))
  ) {
    // Confirmation grants dispatch authority without re-evaluation, which
    // is coherent only because the parked envelope was fully proven at
    // decision time. A record missing context the chain requires was never
    // proven: confirming it would grant dispatch authority over a
    // restriction that was never established.
    err =
      `cannot confirm ${txId}: the record lacks scope context the chain ` +
      "requires — the restriction was never established. Re-present the " +
      "request with complete context for a fresh evaluation";
    cause = "SCOPE_INCOMPLETE";
  }

  let out = tx!;
  if (err !== null) {
    const own = tx !== undefined && tx.mandateId === mandate.mandateId ? tx : undefined;
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: own?.payee ?? "",
      amount: own?.amount ?? null,
      allowed: false,
      check: `${op}:${cause}`,
      timestamp: at,
      detail: err,
      txId,
      event: "REJECTED",
      currency: own?.currency ?? "",
      status: "",
    });
  } else {
    if (target === DENIED) {
      for (const node of chain) (opts.store ?? node.state).release(node.mandateId, tx!.txId);
    }
    // A rejection voids the authorization itself: the stored decision
    // flips to not-allowed so replays can never echo a live grant.
    out = replaceTx(tx!, { status: target, allowed: target === AUTHORIZED });
    ledger.putTx(out);
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: out.payee,
      amount: out.authorizedAmount,
      allowed: target === AUTHORIZED,
      check: target === AUTHORIZED ? out.check : "CONFIRM:REJECTED",
      timestamp: at,
      detail:
        target === AUTHORIZED
          ? `${txId} confirmed by principal`
          : `${txId} rejected by principal — reservation released`,
      txId,
      event: target === AUTHORIZED ? "CONFIRM" : "REJECTED",
      currency: out.currency ?? "",
      status: target,
    });
  }
  if (err !== null) throw new LifecycleError(err);
  return out;
}

/**
 * Reconstruct and fully authenticate the signed instruction embedded in a
 * REVALIDATED evidence record. The existence of the artifact commitment is
 * not the verification of it: the embedded artifact must match the record's
 * hashed reference and artifactDigest, and its signature must verify against
 * the verifier-pinned principal key, before anything it says may influence an
 * authority decision. Throws LifecycleError on any failure —
 * unauthenticatable evidence is never silently treated as absent, because
 * the rewind protection would then silently depend on the attacker not
 * corrupting the store.
 */
function authenticateEvidenceArtifact(
  rec: { detail: string; reference: string; mandateId: string; artifactDigest?: string },
  key: string,
): RevalidationInstruction {
  const instr = instructionFromJson(rec.detail);
  if (instr === null) {
    throw new LifecycleError("unauthenticatable revalidation evidence: unparseable artifact");
  }
  if (
    instr.revalidationId !==
      revalidationIdFor(instr.mandateId, instr.principal, instr.revalidatedAt, instr.instructionExpiresAt) ||
    rec.reference !== instr.revalidationId
  ) {
    throw new LifecycleError("unauthenticatable revalidation evidence: id commitment mismatch");
  }
  if (instr.mandateId !== rec.mandateId) {
    throw new LifecycleError(
      "unauthenticatable revalidation evidence: instruction is for a " +
        "different mandate than the record carrying it",
    );
  }
  if (artifactDigestFor(instr) !== (rec.artifactDigest ?? "")) {
    throw new LifecycleError("unauthenticatable revalidation evidence: artifact commitment mismatch");
  }
  if (!verifyRevalidationSignature(instr, key)) {
    throw new LifecycleError("unauthenticatable revalidation evidence: invalid signature");
  }
  return instr;
}

/**
 * Newest authenticated principal signal per mandate in the authority chain
 * being evaluated, from the evidence chain — the durable part of
 * revalidation state. Records for mandates outside the chain are not theirs
 * to judge: a shared log holds many principals' evidence, and authenticating
 * a stranger's valid record against this key would reject genuine evidence
 * and break isolation. Empty when no key is pinned, because no signed
 * revalidation could ever have been applied.
 */
function recoveredSignals(
  chain: Mandate[],
  log: EvidenceLog,
  key: string,
): Map<string, number> {
  const signals = new Map<string, number>();
  if (!key) return signals;
  const principals = new Map(chain.map((node) => [node.mandateId, node.principal]));
  for (const rec of log.records) {
    if (rec.event !== "REVALIDATED" || !principals.has(rec.mandateId)) continue;
    const instr = authenticateEvidenceArtifact(rec, key);
    if (instr.principal !== principals.get(rec.mandateId)) {
      throw new LifecycleError(
        "unauthenticatable revalidation evidence: instruction is from " +
          "a different principal than the mandate it renews",
      );
    }
    signals.set(
      rec.mandateId,
      Math.max(signals.get(rec.mandateId) ?? 0.0, instr.revalidatedAt),
    );
  }
  return signals;
}

/**
 * Apply a principal-signed revalidation instruction (draft §2.3.1).
 *
 * Revalidation extends effective spending authority, so the renewal is an
 * artifact signed by the principal, not a bare call. Seven checks run in the
 * spec'd order; any failure raises `LifecycleError` with the stable reason
 * string the draft names, and nothing is recorded — a rejected revalidation
 * leaves no evidence because it changed no state.
 *
 * The signal is mandate-local state like `revoked`: persistence across
 * restarts comes from the evidence chain, not the flag.
 *
 * Atomicity note: the Python gate serializes the state-dependent checks,
 * the evidence append and the state update under the mandate lock because
 * threads can preempt between them. Every statement of this function is
 * synchronous JavaScript, so no other gate operation can interleave within
 * it — the linearisation the lock provides is structural here.
 */
export function revalidate(
  mandate: Mandate,
  instruction: RevalidationInstruction | null = null,
  opts: {
    expectedPublicKey?: string;
    evidenceLog?: EvidenceLog;
    at?: number;
    clock?: () => number;
  } = {},
): void {
  const at = opts.at ?? (opts.clock ?? now)();
  if (
    mandate.bounds.revalidateAfterDays === null &&
    mandate.bounds.decayHalflifeDays === null
  ) {
    throw new LifecycleError(
      `mandate ${mandate.mandateId} declares neither ` +
        "revalidate_after_days nor decay_halflife_days",
    );
  }
  if (instruction === null) {
    throw new LifecycleError(
      "revalidation requires a principal-signed instruction (draft 2.3.1)",
    );
  }
  const expectedPublicKey = opts.expectedPublicKey ?? "";

  // 1. mandate live
  if (mandate.revoked) throw new LifecycleError("mandate revoked");
  if (at > mandate.expiresAt) {
    throw new LifecycleError("mandate expired");
  }
  // 2. signature, against the verifier-pinned key only
  if (!verifyRevalidationSignature(instruction, expectedPublicKey)) {
    throw new LifecycleError("invalid revalidation signature");
  }
  // 3. binding — to this mandate, to this principal, and internally: the
  // content-addressed id must be the digest of the content it names, or the
  // evidence chain would commit to an identifier that says nothing about what
  // was authorised.
  if (instruction.mandateId !== mandate.mandateId) {
    throw new LifecycleError("instruction is for a different mandate");
  }
  if (instruction.principal !== mandate.principal) {
    throw new LifecycleError("instruction is from a different principal");
  }
  if (
    instruction.revalidationId !==
    revalidationIdFor(
      instruction.mandateId,
      instruction.principal,
      instruction.revalidatedAt,
      instruction.instructionExpiresAt,
    )
  ) {
    throw new LifecycleError("revalidation id does not match instruction content");
  }
  // 4. no post-dating
  if (instruction.revalidatedAt > at) {
    throw new LifecycleError("revalidation post-dated");
  }
  // 5. freshness
  if (at > instruction.instructionExpiresAt) {
    throw new LifecycleError("revalidation instruction expired");
  }
  // One scan serves both state-dependent checks: the evidence chain is the
  // replay registry AND the durable record of past signals. The in-memory
  // revalidatedAt flag does not survive a restart; the chain does.
  // Monotonicity is therefore measured against the later of the flag and the
  // newest signal the chain carries — otherwise an older validly-signed
  // instruction could rewind the clock across a restart.
  const log = opts.evidenceLog ?? DEFAULT_LOG;
  let replayed = false;
  let chainSignal = 0.0;
  for (const rec of log.records) {
    if (rec.event !== "REVALIDATED" || rec.mandateId !== mandate.mandateId) continue;
    if (rec.reference === instruction.revalidationId) {
      replayed = true;
      continue;
    }
    // Every other record's timestamp counts only after the embedded
    // instruction is authenticated against its commitments and the pinned
    // key — corruption raises rather than silently vanishing.
    const instr = authenticateEvidenceArtifact(rec, expectedPublicKey);
    if (instr.principal !== mandate.principal) {
      throw new LifecycleError(
        "unauthenticatable revalidation evidence: instruction is " +
          "from a different principal than the mandate it renews",
      );
    }
    chainSignal = Math.max(chainSignal, instr.revalidatedAt);
  }
  // 6. monotonicity
  const currentSignal = Math.max(mandate.revalidatedAt ?? mandate.issuedAt, chainSignal);
  if (instruction.revalidatedAt <= currentSignal) {
    throw new LifecycleError("revalidation not newer than current signal");
  }
  // 7. uniqueness — the evidence chain is the replay registry. With
  // content-addressed ids this fires only on a digest collision (or a
  // non-conforming signer); exact re-application is already excluded by
  // monotonicity. It stays as the collision backstop.
  if (replayed) throw new LifecycleError("revalidation replayed");
  // Evidence before state: if the append fails, nothing is applied and no
  // authority is silently extended without its record. The reverse order
  // could leave the mandate renewed with no evidence of who authorised it —
  // the exact gap this design exists to close.
  log.append({
    mandateId: mandate.mandateId,
    agent: mandate.agent,
    payee: "",
    amount: null,
    allowed: true,
    check: "REVALIDATED",
    timestamp: at,
    detail: instructionJson(instruction),
    txId: "",
    event: "REVALIDATED",
    currency: "",
    status: "",
    reference: instruction.revalidationId,
    artifactDigest: artifactDigestFor(instruction),
  });
  mandate.revalidatedAt = instruction.revalidatedAt;
}

export interface PostSettlementOptions extends LifecycleOptions {
  /** REFUND only: the reversal amount in minor units. */
  amount?: number;
  /** Advisory reason (refund/dispute) or outcome (resolveDispute). */
  detail?: string;
  resolving?: boolean;
}

/**
 * Record a post-settlement reversal against a SETTLED transaction.
 *
 * Refunds are rail facts (MMF §8) but the evidence chain is incomplete
 * without them: a settled-and-refunded spend must audit differently from
 * one that stood. Cumulative refunds cannot exceed the authorized amount;
 * the transaction stays SETTLED (the reversal appends, it does not erase).
 */
export function refund(
  mandate: Mandate,
  txId: string,
  amount: number,
  reason = "",
  opts: LifecycleOptions = {},
): TxRecord {
  return postSettlement(mandate, txId, "REFUND", { ...opts, amount, detail: reason });
}

/** Open a dispute on a SETTLED or CLAIMED transaction (MMF confirm draft). */
export function dispute(
  mandate: Mandate,
  txId: string,
  reason = "",
  opts: LifecycleOptions = {},
): TxRecord {
  return postSettlement(mandate, txId, "DISPUTE", { ...opts, detail: reason });
}

/** Close an open dispute; `outcome` records how it was resolved. */
export function resolveDispute(
  mandate: Mandate,
  txId: string,
  outcome = "",
  opts: LifecycleOptions = {},
): TxRecord {
  return postSettlement(mandate, txId, "DISPUTE", {
    ...opts,
    detail: outcome,
    resolving: true,
  });
}

function postSettlement(
  mandate: Mandate,
  txId: string,
  op: string,
  opts: PostSettlementOptions,
): TxRecord {
  const at = opts.at ?? (opts.clock ?? now)();
  const log = opts.evidenceLog ?? DEFAULT_LOG;
  const amount = opts.amount ?? null;
  const detail = opts.detail ?? "";
  const resolving = opts.resolving ?? false;
  assertScalars("tx_id", txId);
  assertScalars("detail", detail);
  assertScalars("mandate_id", mandate.mandateId);
  assertScalars("agent", mandate.agent);
  const [chain, chainError] = mandate.resolveChain();
  if (chainError !== null) throw new LifecycleError(chainError);
  const ledger = opts.store ?? mandate.state;

  const tx = ledger.getTx(txId);
  const own = tx !== undefined && tx.mandateId === mandate.mandateId ? tx : undefined;
  let err: string | null = null;
  let cause: string | null = null;
  if (own === undefined) {
    err = `unknown transaction ${txId} for mandate ${mandate.mandateId}`;
    cause = "UNKNOWN_TX";
  } else if (op === "REFUND") {
    if (own.status !== SETTLED) {
      err = `cannot refund ${txId}: status is ${own.status}, not SETTLED`;
      cause = "STATUS";
    } else if (!isMinorAmount(amount)) {
      err = `refund amount ${amount} is not a positive integer in minor units`;
      cause = "AMOUNT";
    } else {
      const cap = own.authorizedAmount ?? 0;
      if (own.refundedAmount + amount > cap) {
        err =
          `refund ${amount} would exceed settled amount ${cap} ` +
          `(already refunded ${own.refundedAmount})`;
        cause = "AMOUNT";
      }
    }
  } else if (resolving) {
    if (own.disputeState !== "OPEN") {
      err = `cannot resolve dispute on ${txId}: no open dispute`;
      cause = "DISPUTE";
    }
  } else {
    if (own.status !== SETTLED && own.status !== CLAIMED) {
      err = `cannot dispute ${txId}: status is ${own.status}`;
      cause = "STATUS";
    } else if (own.disputeState !== "") {
      err = `cannot dispute ${txId}: dispute already ${own.disputeState.toLowerCase()}`;
      cause = "DISPUTE";
    }
  }

  let out = tx!;
  if (err !== null) {
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: own?.payee ?? "",
      amount: isMinorAmount(amount) ? amount : (own?.amount ?? null),
      allowed: false,
      check: `${op}:${cause}`,
      timestamp: at,
      detail: err,
      txId,
      event: "REJECTED",
      currency: own?.currency ?? "",
      status: "",
    });
  } else {
    if (op === "REFUND") {
      out = replaceTx(own!, { refundedAmount: own!.refundedAmount + (amount ?? 0) });
    } else {
      out = replaceTx(own!, { disputeState: resolving ? "RESOLVED" : "OPEN" });
    }
    ledger.putTx(out);
    const check =
      op === "REFUND" ? "REFUND" : resolving ? "DISPUTE:RESOLVED" : "DISPUTE:OPEN";
    log.append({
      mandateId: mandate.mandateId,
      agent: mandate.agent,
      payee: out.payee,
      amount: op === "REFUND" ? amount : out.authorizedAmount,
      allowed: true,
      check,
      timestamp: at,
      detail: detail || `${txId} ${check.toLowerCase().replace(":", " ")}`,
      txId,
      event: op,
      currency: out.currency ?? "",
      status: out.status,
    });
  }
  if (err !== null) throw new LifecycleError(err);
  return out;
}
