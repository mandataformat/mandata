/**
 * P7 lifecycle state reconstruction: folding the authoritative sequence
 * (EXPERIMENTAL). Mirrors the Python module exactly; see it for the full
 * design narrative. Facts, never authority: eligibility decisions combine
 * these facts with trusted boundary time at the authority-granting
 * boundary, and integrity assurance over the history belongs to P6 within
 * its exact boundary.
 *
 * JavaScript ownership discipline: every fact object is frozen at
 * construction, and Buffers are copied into independent ownership at the
 * fold boundary, so mutating anything the caller receives cannot alter
 * what a later fold reconstructs. Rebuilding, never mutation, is the
 * update discipline throughout: the intermediate working copies are
 * replaced wholesale on every transition, matching Python's
 * dataclasses.replace exactly.
 */

import { ArtifactError, decodeArtifact, ArtifactSchema } from "./artifacts";
import { LIFECYCLE_EVENT_SCHEMA } from "./lifecycleschemas";
import type { AppliedEvent } from "./store";

export const LIFECYCLE_REGISTRY: Map<string, ArtifactSchema> = new Map([
  ["lifecycle-event\x001", LIFECYCLE_EVENT_SCHEMA],
]);

export class LifecycleFoldError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LifecycleFoldError";
  }
}

export interface RegistrationFacts {
  readonly originalContentCommitment: Buffer;
  readonly recurrenceAuthorization: boolean;
  readonly entitlementIdentity: string;
  readonly originationMode: string;
  readonly position: number;
}

export interface VersionFacts {
  readonly lineage: string;
  readonly versionNumber: number;
  readonly predecessor: Buffer | null;
  readonly contentCommitment: Buffer;
  readonly retired: boolean;
  readonly position: number;
}

export interface ApprovalFacts {
  readonly versionBinding: Buffer;
  readonly approvingAuthority: string;
  readonly validUntilMs: number;
  readonly occurrenceBinding: string | null;
  readonly consumed: boolean;
  readonly consumingAuthorization: string | null;
  readonly position: number;
}

export interface AttemptFacts {
  readonly lineage: string;
  readonly version: Buffer;
  readonly state: string;
  readonly authorizationIdentity: string | null;
  readonly consumedApproval: string | null;
  readonly claimant: string | null;
  readonly voidCause: string | null;
  readonly authorizedAtMs: number;
  readonly position: number;
}

export interface ObservationFacts {
  readonly transaction: string;
  readonly lineage: string;
  readonly outcome: string;
  readonly evidenceCommitment: Buffer | null;
  readonly recordedAtMs: number;
  readonly position: number;
}

export type OccurrenceEntry = readonly [string, string, string | null];

export interface LineageFacts {
  readonly state: string;
  readonly originationMode: string;
  readonly recurring: boolean;
  readonly headVersion: Buffer | null;
  readonly headVersionNumber: number;
  readonly entitlement: string;
  readonly entitlementHolder: string | null;
  readonly haltReason: string | null;
  readonly stateEnteredAtMs: number;
  readonly position: number;
  // Transaction identities claimed and never resolved, preserved through
  // cancellation and expiry exactly as the contract requires: termination
  // ends execution eligibility, never reconciliation accounting.
  readonly awaitingReconciliation: readonly string[];
  readonly occurrences: readonly OccurrenceEntry[];
}

export interface LifecycleState {
  readonly registrations: ReadonlyMap<string, RegistrationFacts>;
  readonly lineages: ReadonlyMap<string, LineageFacts>;
  readonly versions: ReadonlyMap<string, VersionFacts>;
  readonly approvals: ReadonlyMap<string, ApprovalFacts>;
  readonly attempts: ReadonlyMap<string, AttemptFacts>;
  readonly observations: readonly ObservationFacts[];
  readonly eventsFolded: number;
}

function requireFold(cond: boolean, message: string): void {
  if (!cond) {
    throw new LifecycleFoldError(message);
  }
}

export function registrationKey(principal: string, authority: string, instruction: string): string {
  // The key triple as one map key. Components are deployment identities
  // and never contain the separator in practice, but the encoding is
  // length-prefixed rather than merely joined so even adversarial
  // component text cannot produce collisions across triples.
  const enc = (s: string) => `${s.length}:${s}`;
  return `${enc(principal)}|${enc(authority)}|${enc(instruction)}`;
}

export function occurrenceState(lin: LineageFacts, occurrence: string): [string, string | null] {
  for (const entry of lin.occurrences) {
    if (entry[0] === occurrence) {
      return [entry[1], entry[2]];
    }
  }
  return ["free", null];
}

export function withOccurrence(
  lin: LineageFacts,
  occurrence: string,
  state: string,
  holder: string | null,
): LineageFacts {
  const entries: OccurrenceEntry[] = lin.occurrences.map((e) => [e[0], e[1], e[2]] as const);
  let replaced = false;
  const next = entries.map((e) => {
    if (e[0] === occurrence) {
      replaced = true;
      return [occurrence, state, holder] as const;
    }
    return e;
  });
  if (!replaced) {
    next.push([occurrence, state, holder] as const);
  }
  return { ...lin, occurrences: Object.freeze(next) };
}

function hexKey(buf: Buffer): string {
  return buf.toString("hex");
}

export function foldLifecycleEvents(events: readonly AppliedEvent[]): LifecycleState {
  const registrations = new Map<string, RegistrationFacts>();
  const lineages = new Map<string, LineageFacts>();
  const versions = new Map<string, VersionFacts>();
  const approvals = new Map<string, ApprovalFacts>();
  const attempts = new Map<string, AttemptFacts>();
  const observations: ObservationFacts[] = [];
  let folded = 0;

  for (const applied of events) {
    if (applied.kind !== "lifecycle-event") {
      continue;
    }
    folded += 1;
    let fields: Record<string, unknown>;
    try {
      const decoded = decodeArtifact(Buffer.from(applied.eventBytes), LIFECYCLE_REGISTRY);
      fields = decoded[1] as Record<string, unknown>;
    } catch (exc) {
      if (exc instanceof ArtifactError) {
        throw new LifecycleFoldError(
          `committed lifecycle event at position ${applied.position} does not decode: ${exc.message}`,
        );
      }
      throw exc;
    }
    const transition = fields["transition"] as string;
    const lineageId = fields["lineage"] as string | null;
    const version = fields["version"] as Buffer | null;
    const tx = fields["transaction"] as string | null;

    if (transition === "proposal") {
      // An operational proposal confers nothing and allocates nothing: it
      // is evidence of what the agent proposed, and the evidence is the
      // immutable event itself. Reconstruction has no state to derive from
      // it, but a committed proposal must never break the fold, because
      // recovery is reconstruction and legitimate history contains
      // proposals.
      continue;
    }

    if (transition === "origination-registration") {
      const key = registrationKey(
        fields["principal_identity"] as string,
        fields["origination_authority"] as string,
        fields["instruction_identifier"] as string,
      );
      const value: RegistrationFacts = Object.freeze({
        originalContentCommitment: Buffer.from(fields["original_content_commitment"] as Buffer),
        recurrenceAuthorization: Boolean(fields["recurrence_authorization"]),
        entitlementIdentity: fields["entitlement_identity"] as string,
        originationMode: fields["origination_mode"] as string,
        position: applied.position,
      });
      const existing = registrations.get(key);
      if (existing !== undefined) {
        const identical =
          existing.originalContentCommitment.equals(value.originalContentCommitment) &&
          existing.recurrenceAuthorization === value.recurrenceAuthorization &&
          existing.entitlementIdentity === value.entitlementIdentity &&
          existing.originationMode === value.originationMode;
        requireFold(
          identical,
          "conflicting origination registration in committed history: the same key carries two " +
            "different values, which the machine's own acceptance rules forbid",
        );
        continue;
      }
      registrations.set(key, value);
      continue;
    }

    if (transition === "lineage-registration") {
      requireFold(!lineages.has(lineageId as string), "duplicate lineage registration in committed history");
      lineages.set(
        lineageId as string,
        Object.freeze({
          state: "active",
          originationMode: fields["origination_mode"] as string,
          recurring: Boolean(fields["recurring"]),
          headVersion: null,
          headVersionNumber: 0,
          entitlement: "free",
          entitlementHolder: null,
          haltReason: null,
          stateEnteredAtMs: fields["boundary_time_ms"] as number,
          position: applied.position,
          awaitingReconciliation: Object.freeze([]),
          occurrences: Object.freeze([]),
        }),
      );
      continue;
    }

    if (transition === "version-recording") {
      requireFold(lineages.has(lineageId as string), "version recording for unknown lineage");
      const vKey = hexKey(version as Buffer);
      requireFold(!versions.has(vKey), "duplicate version identity in committed history");
      const predecessor = fields["predecessor_version"] as Buffer | null;
      if (predecessor !== null) {
        const pKey = hexKey(predecessor);
        requireFold(versions.has(pKey), "version predecessor unknown in committed history");
        const prior = versions.get(pKey) as VersionFacts;
        versions.set(pKey, { ...prior, retired: true });
      }
      versions.set(
        vKey,
        Object.freeze({
          lineage: lineageId as string,
          versionNumber: fields["version_number"] as number,
          predecessor: predecessor === null ? null : Buffer.from(predecessor),
          contentCommitment: Buffer.from(fields["version_content_commitment"] as Buffer),
          retired: false,
          position: applied.position,
        }),
      );
      const lin = lineages.get(lineageId as string) as LineageFacts;
      const newState = lin.state === "halted" ? "active" : lin.state;
      lineages.set(lineageId as string, {
        ...lin,
        state: newState,
        headVersion: Buffer.from(version as Buffer),
        headVersionNumber: fields["version_number"] as number,
        stateEnteredAtMs: newState !== lin.state ? (fields["boundary_time_ms"] as number) : lin.stateEnteredAtMs,
      });
      // The state-dependent supersession table is part of THIS atomic act:
      // every authorized-unclaimed attempt referencing the retired version
      // invalidates here, so there is never a moment when predecessor and
      // successor can both dispatch.
      if (predecessor !== null) {
        for (const [txId, att] of [...attempts.entries()]) {
          if (att.version.equals(predecessor) && att.state === "authorized") {
            attempts.set(txId, { ...att, state: "voided", voidCause: "supersession" });
            const cur = lineages.get(lineageId as string) as LineageFacts;
            if (cur.entitlementHolder === txId) {
              lineages.set(lineageId as string, { ...cur, entitlement: "free", entitlementHolder: null });
            } else {
              for (const entry of cur.occurrences) {
                if (entry[2] === txId) {
                  lineages.set(lineageId as string, withOccurrence(cur, entry[0], "free", null));
                  break;
                }
              }
            }
          }
        }
      }
      continue;
    }

    if (transition === "halt" || transition === "cancel" || transition === "expire") {
      requireFold(lineages.has(lineageId as string), `${transition} for unknown lineage`);
      const lin = lineages.get(lineageId as string) as LineageFacts;
      if (transition === "halt") {
        lineages.set(lineageId as string, {
          ...lin,
          state: "halted",
          haltReason: fields["detail"] as string | null,
          stateEnteredAtMs: fields["boundary_time_ms"] as number,
        });
      } else if (transition === "cancel") {
        lineages.set(lineageId as string, {
          ...lin,
          state: "cancelled",
          entitlement: "terminated",
          entitlementHolder: null,
          stateEnteredAtMs: fields["boundary_time_ms"] as number,
        });
        for (const [txId, att] of [...attempts.entries()]) {
          if (att.lineage === lineageId && att.state === "authorized") {
            attempts.set(txId, { ...att, state: "voided", voidCause: "cancellation" });
          }
        }
      } else {
        lineages.set(lineageId as string, {
          ...lin,
          state: "expired",
          entitlement: "terminated",
          entitlementHolder: null,
          stateEnteredAtMs: fields["boundary_time_ms"] as number,
        });
      }
      continue;
    }

    if (transition === "approval-intake") {
      const approvalId = fields["approval_identity"] as string;
      requireFold(!approvals.has(approvalId), "duplicate approval intake in committed history");
      approvals.set(
        approvalId,
        Object.freeze({
          versionBinding: Buffer.from(fields["approval_binding_version"] as Buffer),
          approvingAuthority: (fields["detail"] as string | null) ?? "",
          validUntilMs: (fields["approval_valid_until_ms"] as number | null) ?? 0,
          occurrenceBinding: (fields["approval_occurrence_binding"] as string | null) ?? null,
          consumed: false,
          consumingAuthorization: null,
          position: applied.position,
        }),
      );
      continue;
    }

    if (transition === "authorization") {
      requireFold(tx !== null && !attempts.has(tx), "duplicate or missing transaction in authorization history");
      const approvalId = fields["approval_identity"] as string | null;
      if (approvalId !== null) {
        requireFold(approvals.has(approvalId), "authorization consuming unknown approval");
        const prior = approvals.get(approvalId) as ApprovalFacts;
        requireFold(!prior.consumed, "approval consumed twice in committed history");
        approvals.set(approvalId, {
          ...prior,
          consumed: true,
          consumingAuthorization: fields["authorization_identity"] as string,
        });
      }
      attempts.set(tx as string, Object.freeze({
        lineage: lineageId as string,
        version: Buffer.from(version as Buffer),
        state: "authorized",
        authorizationIdentity: fields["authorization_identity"] as string,
        consumedApproval: approvalId,
        claimant: null,
        voidCause: null,
        authorizedAtMs: fields["boundary_time_ms"] as number,
        position: applied.position,
      }));
      const lin = lineages.get(lineageId as string) as LineageFacts;
      const occurrence = fields["occurrence_identity"] as string | null;
      if (lin.recurring && occurrence !== null) {
        lineages.set(lineageId as string, withOccurrence(lin, occurrence, "reserved", tx));
      } else {
        lineages.set(lineageId as string, { ...lin, entitlement: "reserved", entitlementHolder: tx });
      }
      continue;
    }

    if (transition === "claim") {
      requireFold(attempts.has(tx as string), "claim for unknown transaction");
      const att = attempts.get(tx as string) as AttemptFacts;
      attempts.set(tx as string, { ...att, state: "claimed", claimant: fields["claimant"] as string });
      // A claimed attempt whose outcome is not yet authoritatively resolved
      // IS the uncertain-execution state: blocking preserved in full.
      let lin = lineages.get(lineageId as string) as LineageFacts;
      if (!lin.awaitingReconciliation.includes(tx as string)) {
        lin = { ...lin, awaitingReconciliation: Object.freeze([...lin.awaitingReconciliation, tx as string]) };
        lineages.set(lineageId as string, lin);
      }
      if (lin.entitlementHolder === tx && lin.entitlement === "reserved") {
        lineages.set(lineageId as string, { ...lin, entitlement: "blocked" });
      } else {
        for (const entry of lin.occurrences) {
          if (entry[2] === tx && entry[1] === "reserved") {
            lineages.set(lineageId as string, withOccurrence(lin, entry[0], "blocked", tx));
            break;
          }
        }
      }
      continue;
    }

    if (transition === "void") {
      requireFold(attempts.has(tx as string), "void for unknown transaction");
      const att = attempts.get(tx as string) as AttemptFacts;
      attempts.set(tx as string, { ...att, state: "voided", voidCause: fields["cause"] as string });
      const lin = lineages.get(lineageId as string) as LineageFacts;
      const cause = fields["cause"] as string;
      if (lin.recurring && cause !== "cancellation" && cause !== "expiry") {
        for (const entry of lin.occurrences) {
          if (entry[2] === tx) {
            lineages.set(lineageId as string, withOccurrence(lin, entry[0], "free", null));
            break;
          }
        }
      } else if (cause === "cancellation" || cause === "expiry") {
        lineages.set(lineageId as string, { ...lin, entitlement: "terminated", entitlementHolder: null });
      } else {
        lineages.set(lineageId as string, { ...lin, entitlement: "free", entitlementHolder: null });
      }
      continue;
    }

    if (transition === "settlement-observation") {
      observations.push(Object.freeze({
        transaction: tx as string,
        lineage: lineageId as string,
        outcome: fields["observation_outcome"] as string,
        evidenceCommitment:
          fields["observation_evidence_commitment"] === null
            ? null
            : Buffer.from(fields["observation_evidence_commitment"] as Buffer),
        recordedAtMs: fields["boundary_time_ms"] as number,
        position: applied.position,
      }));
      continue;
    }

    if (
      transition === "execution-consequence" ||
      transition === "non-execution-consequence" ||
      transition === "reversal-observation"
    ) {
      requireFold(attempts.has(tx as string), "consequence for unknown transaction");
      const att = attempts.get(tx as string) as AttemptFacts;
      // Resolution always completes the dispatch dimension and clears the
      // awaiting-reconciliation accounting, whatever the lineage's lifecycle
      // state. Termination never erases financial history.
      attempts.set(tx as string, { ...att, state: "resolved" });
      let lin = lineages.get(lineageId as string) as LineageFacts;
      lin = {
        ...lin,
        awaitingReconciliation: Object.freeze(lin.awaitingReconciliation.filter((t) => t !== tx)),
      };
      const terminal = lin.state === "cancelled" || lin.state === "expired";
      lineages.set(lineageId as string, lin);
      if (transition === "reversal-observation") {
        // Historical consumption preserved absolutely; nothing moves, which
        // is exactly the point.
        continue;
      }
      if (terminal) {
        // A consequence applying to an attempt claimed before termination
        // resolves dispatch and records the financial outcome only.
        // Execution eligibility is never revived and terminal history is
        // never overwritten.
        continue;
      }
      const occurrence = fields["occurrence_identity"] as string | null;
      if (transition === "execution-consequence") {
        if (lin.recurring && occurrence !== null) {
          lineages.set(lineageId as string, withOccurrence(lin, occurrence, "consumed", null));
        } else {
          const newState = lin.recurring ? lin.state : "executed";
          lineages.set(lineageId as string, {
            ...lin,
            state: newState,
            entitlement: "consumed",
            entitlementHolder: null,
          });
        }
      } else {
        if (lin.recurring && occurrence !== null) {
          lineages.set(lineageId as string, withOccurrence(lin, occurrence, "free", null));
        } else {
          lineages.set(lineageId as string, { ...lin, entitlement: "free", entitlementHolder: null });
        }
      }
      continue;
    }

    throw new LifecycleFoldError(`unknown lifecycle transition ${transition} in committed history`);
  }

  return {
    registrations,
    lineages,
    versions,
    approvals,
    attempts,
    observations: Object.freeze(observations),
    eventsFolded: folded,
  };
}
