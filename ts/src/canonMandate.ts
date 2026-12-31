/**
 * MMF v0.6 canonical mandate encoding and the field classification registry
 * (spec section 4): every Mandate and Bounds field classified exactly once as
 * identity, authority, policy, lifecycle, runtime or container. The registry
 * is load-bearing machinery, not documentation: reflective tests enumerate
 * the model fields and fail on any unclassified one, the canonical
 * constructor consumes exactly the signed classes in canonical order, and
 * mutation coverage is generated from this table. Adding a model field
 * without touching this file fails CI. That is the point.
 *
 * Entry field names are the language-neutral snake_case registry keys, never
 * the camelCase implementation properties: canonical bytes are identical in
 * every conforming implementation by construction.
 */

import {
  canonicalBytes,
  entry,
  msCeil,
  vBool,
  vCollection,
  vInt,
  vNull,
  vString,
  vTuple,
} from "./canon";
import { ValueError } from "./errors";
import type { Mandate } from "./models";

export const IDENTITY = "identity"; // binds the credential to this mandate instance
export const AUTHORITY = "authority"; // widens or redirects what may be done
export const POLICY = "policy"; // shapes evaluation without widening authority
export const LIFECYCLE = "lifecycle"; // mutable state transitions; never signed
export const RUNTIME = "runtime"; // operational state; never signed
export const CONTAINER = "container"; // recurses into the nested registry

export const SIGNED_CLASSES: readonly string[] = [IDENTITY, AUTHORITY, POLICY];

export interface FieldSpec {
  cls: string;
  kind?: string; // encoding kind, required for signed fields
  path?: string; // property path on Mandate, camelCase implementation names
}

/**
 * Classification of every Mandate and Bounds field. Mirrors the Python
 * registry key for key: a field added on either side without a mirrored
 * classification here fails the cross-language registry test.
 */
export const FIELD_REGISTRY: Record<string, FieldSpec> = {
  // Mandate-level identity
  principal: { cls: IDENTITY, kind: "string", path: "principal" },
  agent: { cls: IDENTITY, kind: "string", path: "agent" },
  mandate_id: { cls: IDENTITY, kind: "string", path: "mandateId" },
  issued_at: { cls: IDENTITY, kind: "timestamp_ms", path: "issuedAt" },
  parent_mandate_id: { cls: IDENTITY, kind: "string?", path: "parentMandateId" },
  // Mandate-level unsigned
  bounds: { cls: CONTAINER, path: "bounds" },
  revoked: { cls: LIFECYCLE, path: "revoked" },
  revalidated_at: { cls: LIFECYCLE, path: "revalidatedAt" },
  state: { cls: RUNTIME, path: "state" },
  parent: { cls: RUNTIME, path: "parent" },
  // Bounds: hard authority dimensions
  max_amount: { cls: AUTHORITY, kind: "int", path: "bounds.maxAmount" },
  currency: { cls: AUTHORITY, kind: "string", path: "bounds.currency" },
  allowed_payees: { cls: AUTHORITY, kind: "strings", path: "bounds.allowedPayees" },
  expires_in_days: { cls: AUTHORITY, kind: "int", path: "bounds.expiresInDays" },
  velocity_limit: { cls: AUTHORITY, kind: "int", path: "bounds.velocityLimit" },
  total_budget: { cls: AUTHORITY, kind: "int?", path: "bounds.totalBudget" },
  budget_window_days: { cls: AUTHORITY, kind: "int", path: "bounds.budgetWindowDays" },
  merchant_categories: { cls: AUTHORITY, kind: "strings", path: "bounds.merchantCategories" },
  geo_scope: { cls: AUTHORITY, kind: "strings", path: "bounds.geoScope" },
  action_kinds: { cls: AUTHORITY, kind: "strings", path: "bounds.actionKinds" },
  allowed_destinations: { cls: AUTHORITY, kind: "destinations", path: "bounds.allowedDestinations" },
  // Bounds: policy shaping
  clamp: { cls: POLICY, kind: "bool", path: "bounds.clamp" },
  confirm_above: { cls: POLICY, kind: "int?", path: "bounds.confirmAbove" },
  confirm_new_payee: { cls: POLICY, kind: "bool", path: "bounds.confirmNewPayee" },
  confirm_ttl_seconds: { cls: POLICY, kind: "int", path: "bounds.confirmTtlSeconds" },
  decay_halflife_days: { cls: POLICY, kind: "int?", path: "bounds.decayHalflifeDays" },
  revalidate_after_days: { cls: POLICY, kind: "int?", path: "bounds.revalidateAfterDays" },
};

/**
 * The canonical field order. Fixed by the specification, append-only across
 * future versions, never sorted or derived at runtime.
 */
export const CANONICAL_ORDER: readonly string[] = [
  "principal",
  "agent",
  "mandate_id",
  "issued_at",
  "parent_mandate_id",
  "max_amount",
  "currency",
  "allowed_payees",
  "expires_in_days",
  "velocity_limit",
  "total_budget",
  "budget_window_days",
  "clamp",
  "merchant_categories",
  "geo_scope",
  "action_kinds",
  "allowed_destinations",
  "confirm_above",
  "confirm_new_payee",
  "confirm_ttl_seconds",
  "decay_halflife_days",
  "revalidate_after_days",
];

function timestampMs(seconds: number): number {
  // Canonical mandate timestamps are issuance-side values, so they ceiling:
  // moving a validity start later can only contract authority. Exact
  // conversion, never float arithmetic.
  return msCeil(seconds);
}

function encodeField(name: string, kind: string, value: unknown): Buffer {
  switch (kind) {
    case "string":
      return entry(name, ...vString(value));
    case "string?":
      return value === null || value === undefined
        ? entry(name, ...vNull())
        : entry(name, ...vString(value));
    case "int":
      return entry(name, ...vInt(value));
    case "int?":
      return value === null || value === undefined
        ? entry(name, ...vNull())
        : entry(name, ...vInt(value));
    case "bool":
      return entry(name, ...vBool(value));
    case "timestamp_ms":
      return entry(name, ...vInt(timestampMs(value as number)));
    case "strings":
      return entry(name, ...vCollection((value as string[]).map((v) => vString(v))));
    case "destinations": {
      const triples = (value as [string, string, string][]).map(([payee, namespace, account]) =>
        vTuple([
          ["payee", ...vString(payee)],
          ["namespace", ...vString(namespace)],
          ["account", ...vString(account)],
        ]),
      );
      return entry(name, ...vCollection(triples));
    }
    default:
      throw new ValueError(`unknown canonical kind ${kind} for field ${name}`);
  }
}

function resolvePath(mandate: Mandate, path: string): unknown {
  let value: unknown = mandate;
  for (const attr of path.split(".")) {
    value = (value as Record<string, unknown>)[attr];
  }
  return value;
}

/**
 * The complete canonical encoding of a mandate's signed field set, in
 * spec-fixed order. Complete means complete: every registry field of a
 * signed class is present, nulls and empties included, so two mandates
 * encode identically if and only if every signed field is equal.
 */
export function canonicalMandateBytes(mandate: Mandate): Buffer {
  const parts: Buffer[] = [];
  for (const name of CANONICAL_ORDER) {
    const spec = FIELD_REGISTRY[name];
    if (!SIGNED_CLASSES.includes(spec.cls)) {
      throw new ValueError(`canonical order contains unsigned field ${name}`);
    }
    parts.push(encodeField(name, spec.kind!, resolvePath(mandate, spec.path!)));
  }
  return canonicalBytes(parts);
}
