/**
 * P6 independent audit: historical authorization reconstruction (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Replay through the live application machinery: the same verification
 * pipeline, temporal semantics, ceremony rules and exceptions. Once any
 * event fails to commit to the replay store, downstream outcomes are
 * cascade artifacts, never evidence: they are incomplete with the
 * dependency named.
 */

import type { CheckpointStore } from "./checkpoints";
import type { ChainEventLike } from "./trustchain";
import { chainHead, sequenceIdentityFor } from "./trustchain";
import {
  applyRegistrationEvent,
  decodeEvent,
  initializeGenesis,
  type TrustedGenesisConfiguration,
} from "./registry";
import { applyAct } from "./revocation";
import { AuthoritativeStore } from "./store";

export const VERIFIED = "verified";
export const REFUTED = "refuted";
export const INCOMPLETE = "incomplete";
export const NO_POLICY = "no-policy-in-force";

export class AuditError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditError";
  }
}

const DETERMINATION_BY_REFUSAL: Record<string, number> = {
  control_proof_invalid: 1,
  continuity_proof_invalid: 1,
  genesis_proof_invalid: 1,
  act_signature_invalid: 1,
  act_signature_malformed: 1,
  class_role_violation: 2,
  key_already_registered: 2,
  version_violation: 2,
  identity_already_registered: 2,
  predecessor_violation: 2,
  class_mutation: 2,
  role_mutation: 2,
  actor_unregistered: 2,
  entity_unknown: 2,
  binding_unknown: 2,
  registrar_unauthorized: 2,
  actor_not_revoker: 2,
  continuity_predecessor_not_effective: 3,
  continuity_from_revoked_key: 3,
  actor_not_effective: 3,
  terminal_state_revoked: 3,
  invalid_transition: 3,
  registrar_profile_policy_violation: 4,
  actor_profile_policy_violation: 4,
  continuity_proof_required: 4,
  self_authorization: 4,
  succession_requires_revoked_predecessor: 4,
  genesis_requires_empty_store: 4,
  domain_violation: 4,
};

const DETERMINATION_NAMES: Record<number, string> = {
  1: "mathematical signature validity",
  2: "historical registration and role validity",
  3: "effectiveness at the original application time",
  4: "applicable historical policy and ceremony requirements",
  5: "sequence integrity against independently trusted anchors",
};

export interface Determination {
  outcome: string;
  detail: string;
}

export interface EventAudit {
  position: number;
  eventId: string;
  determinations: readonly Determination[];
  overall: string;
  detail: string;
}

export interface AuditReport {
  events: readonly EventAudit[];
  sequenceIntegrity: Determination;
  overall: string;
  detail: string;
}

function determination(number: number, outcome: string, detail: string): Determination {
  return { outcome, detail: `determination ${number} (${DETERMINATION_NAMES[number]}): ${detail}` };
}

/** The minimal event shape audit consumes: the exported applied events. */
export interface AuditableEvent extends ChainEventLike {
  kind: string;
  appliedAtMs: number;
  eventId: string;
  position: number;
}

export function auditSequence(
  events: readonly AuditableEvent[],
  trustDomain: string,
  policyResolver: ((position: number) => unknown) | null,
  genesisResolver: (() => TrustedGenesisConfiguration | null) | null,
  checkpoints: CheckpointStore | null = null,
): AuditReport {
  if (events.length === 0) {
    throw new AuditError("audit requires a non-empty sequence: there is nothing to reconstruct");
  }
  if (typeof trustDomain !== "string" || trustDomain.length === 0) {
    throw new AuditError("audit requires the claimed trust domain");
  }
  const seqId = sequenceIdentityFor(trustDomain, events[0].eventBytes);
  const sequenceIntegrity = evaluateSequenceIntegrity(events, trustDomain, seqId, checkpoints);

  const eventAudits: EventAudit[] = [];
  let store: AuthoritativeStore | null = null;
  let currentPolicy: unknown = Symbol("unset");
  let brokenAt: number | null = null;
  for (const event of events) {
    if (brokenAt !== null) {
      const dets = [1, 2, 3, 4].map((n) =>
        determination(n, INCOMPLETE, `reconstruction depends on unresolved position ${brokenAt}: cascade outcomes are not evidence`),
      );
      eventAudits.push({
        position: event.position,
        eventId: event.eventId,
        determinations: dets,
        overall: INCOMPLETE,
        detail: `depends on unresolved position ${brokenAt}`,
      });
      continue;
    }
    const [audit, newStore, newPolicy] = auditOne(event, events, store, trustDomain, policyResolver, genesisResolver, currentPolicy);
    store = newStore;
    currentPolicy = newPolicy;
    eventAudits.push(audit);
    if (audit.overall !== VERIFIED) {
      brokenAt = event.position;
    }
  }

  let overall = VERIFIED;
  const notes: string[] = [];
  for (const ea of eventAudits) {
    if (ea.overall === REFUTED) {
      overall = REFUTED;
      notes.push(`position ${ea.position} refuted: ${ea.detail}`);
    } else if (ea.overall === INCOMPLETE && overall !== REFUTED) {
      overall = INCOMPLETE;
      notes.push(`position ${ea.position} incomplete: ${ea.detail}`);
    }
  }
  if (sequenceIntegrity.outcome === REFUTED) {
    overall = REFUTED;
    notes.push(sequenceIntegrity.detail);
  } else if (sequenceIntegrity.outcome === INCOMPLETE && overall === VERIFIED) {
    overall = INCOMPLETE;
    notes.push(sequenceIntegrity.detail);
  }
  return {
    events: eventAudits,
    sequenceIntegrity,
    overall,
    detail: notes.length === 0 ? "reconstruction complete" : notes.slice(0, 4).join("; "),
  };
}

function evaluateSequenceIntegrity(
  events: readonly AuditableEvent[],
  trustDomain: string,
  seqId: Buffer,
  checkpoints: CheckpointStore | null,
): Determination {
  try {
    chainHead(events, trustDomain);
  } catch (e) {
    return determination(5, REFUTED, `the sequence is not a valid dense total chain: ${(e as Error).message}`);
  }
  if (checkpoints === null) {
    return determination(5, INCOMPLETE, "no independently trusted checkpoints available: consistency unestablished");
  }
  const maxPos = checkpoints.maxPosition(seqId);
  if (maxPos === 0) {
    return determination(5, INCOMPLETE, "no independently retained reference for this sequence: absence, not consistency");
  }
  if (maxPos > events.length) {
    return determination(5, INCOMPLETE, "the independently retained reference extends beyond the presented sequence: withholding or truncation cannot be distinguished here");
  }
  const retained = checkpoints.retained(seqId);
  const reference = retained.find((entry) => entry.commitment.position === maxPos);
  if (!reference) {
    return determination(5, INCOMPLETE, "no checkpoint at the maximum position");
  }
  const presented = chainHead(events.slice(0, maxPos), trustDomain);
  if (!presented.equals(reference.commitment.chain_head)) {
    return determination(5, REFUTED, "the presented sequence diverges from the independently retained commitment");
  }
  return determination(5, VERIFIED, "the presented sequence recomputes to the independently retained commitment");
}

function replayEvent(
  store: AuthoritativeStore,
  event: AuditableEvent,
  genesisResolver: (() => TrustedGenesisConfiguration | null) | null,
): { committed: boolean; reason: string | null } {
  const nowMs = event.appliedAtMs;
  const proofs = event.proofs ?? {};
  try {
    if (event.kind === "effectiveness-act") {
      const result = applyAct(store, event.eventBytes, proofs.act_authorization as Buffer, nowMs);
      return { committed: result.committed, reason: result.committed ? null : result.reason };
    }
    if (event.kind === "registration-event") {
      const [ef] = decodeEvent(event.eventBytes);
      if (ef.genesis_config_hash !== null && ef.genesis_config_hash !== undefined) {
        const config = genesisResolver !== null ? genesisResolver() : null;
        if (config === null) {
          return { committed: false, reason: "genesis_configuration_unavailable" };
        }
        const result = initializeGenesis(
          store,
          config,
          event.eventBytes,
          proofs.control as Buffer,
          proofs.genesis_authorization as Buffer,
          nowMs,
        );
        return { committed: result.committed, reason: result.committed ? null : result.reason };
      }
      const result = applyRegistrationEvent(
        store,
        event.eventBytes,
        proofs.control as Buffer,
        proofs.registrar_authorization as Buffer,
        (proofs.continuity as Buffer | null) ?? null,
        nowMs,
      );
      return { committed: result.committed, reason: result.committed ? null : result.reason };
    }
  } catch (e) {
    return { committed: false, reason: `boundary_failure:${(e as Error).name}` };
  }
  return { committed: false, reason: "unknown_event_kind" };
}

function auditOne(
  event: AuditableEvent,
  events: readonly AuditableEvent[],
  store: AuthoritativeStore | null,
  trustDomain: string,
  policyResolver: ((position: number) => unknown) | null,
  genesisResolver: (() => TrustedGenesisConfiguration | null) | null,
  currentPolicy: unknown,
): [EventAudit, AuthoritativeStore | null, unknown] {
  const proofs = event.proofs ?? {};
  const incompleteAll = (firstDetail: string, rest: string): [EventAudit, AuthoritativeStore | null, unknown] => [
    {
      position: event.position,
      eventId: event.eventId,
      determinations: [
        determination(1, INCOMPLETE, firstDetail),
        determination(2, INCOMPLETE, rest),
        determination(3, INCOMPLETE, rest),
        determination(4, INCOMPLETE, rest),
      ],
      overall: INCOMPLETE,
      detail: firstDetail,
    },
    store,
    currentPolicy,
  ];

  const required: Record<string, string[]> = {
    "registration-event": ["control"],
    "effectiveness-act": ["act_authorization"],
  };
  const roles = required[event.kind];
  if (!roles) {
    return incompleteAll(`unknown event kind ${event.kind}: no pipeline exists to reconstruct it`, "not established: reconstruction cannot be attempted");
  }
  const missing = roles.filter((role) => !proofs[role]);
  if (missing.length > 0) {
    return incompleteAll(`proof material unavailable: ${missing.join(", ")}`, "not established: reconstruction cannot be attempted");
  }

  const policy = policyResolver !== null ? policyResolver(event.position) : null;
  let replayStore = store;
  let replayPolicy = currentPolicy;
  if (replayStore === null || policy !== currentPolicy) {
    replayStore = new AuthoritativeStore(policy === NO_POLICY ? null : (policy as never));
    replayPolicy = policy;
    for (const prior of events.slice(0, event.position - 1)) {
      replayEvent(replayStore, prior, genesisResolver);
    }
  }

  if (policyResolver === null || policy === null) {
    const dets = [
      determination(1, INCOMPLETE, "not independently established: the policy composition cannot be reconstructed"),
      determination(2, INCOMPLETE, "not independently established: the policy composition cannot be reconstructed"),
      determination(3, INCOMPLETE, "not independently established: the policy composition cannot be reconstructed"),
      determination(4, INCOMPLETE, "historical configuration unavailable: the policy in force cannot be recovered"),
    ];
    return [
      { position: event.position, eventId: event.eventId, determinations: dets, overall: INCOMPLETE, detail: "historical policy unrecoverable" },
      replayStore,
      replayPolicy,
    ];
  }

  // pre-decode the event bytes so artifact failures in replay are proof material
  if (event.kind === "registration-event") {
    try {
      decodeEvent(event.eventBytes);
    } catch {
      const dets = [1, 2, 3, 4].map((n) =>
        determination(n, REFUTED, "the event bytes do not decode as their claimed artifact: the evidence is not even well-formed"),
      );
      return [
        { position: event.position, eventId: event.eventId, determinations: dets, overall: REFUTED, detail: "event bytes undecodable" },
        replayStore,
        replayPolicy,
      ];
    }
  }

  const { committed, reason } = replayEvent(replayStore, event, genesisResolver);
  const finish = (
    outcomes: [string, string, string, string],
    details: [string, string, string, string],
    overall: string,
    detail: string,
  ): [EventAudit, AuthoritativeStore | null, unknown] => [
    {
      position: event.position,
      eventId: event.eventId,
      determinations: [1, 2, 3, 4].map((n, i) => determination(n, outcomes[i], details[i])),
      overall,
      detail,
    },
    replayStore,
    replayPolicy,
  ];

  if (committed) {
    return finish(
      [VERIFIED, VERIFIED, VERIFIED, VERIFIED],
      [
        "the live pipeline reconstructs authorization wholesale",
        "the live pipeline reconstructs authorization wholesale",
        "the live pipeline reconstructs authorization wholesale",
        "the live pipeline reconstructs authorization wholesale",
      ],
      VERIFIED,
      "reconstruction verified",
    );
  }

  const refusal = reason ?? "unknown";
  if (refusal === "genesis_configuration_unavailable") {
    return finish(
      [INCOMPLETE, INCOMPLETE, INCOMPLETE, INCOMPLETE],
      [
        "the trusted genesis configuration cannot be recovered: bootstrap ceremony reconstruction impossible",
        "the trusted genesis configuration cannot be recovered: bootstrap ceremony reconstruction impossible",
        "the trusted genesis configuration cannot be recovered: bootstrap ceremony reconstruction impossible",
        "the trusted genesis configuration cannot be recovered: bootstrap ceremony reconstruction impossible",
      ],
      INCOMPLETE,
      "genesis configuration unavailable",
    );
  }
  if (refusal === "position_conflict" || refusal === "event_conflict" || refusal === "clock_rollback") {
    return finish(
      [REFUTED, REFUTED, REFUTED, REFUTED],
      [1, 2, 3, 4].map(() => `the recorded sequence is structurally impossible to replay: ${refusal}`) as [string, string, string, string],
      REFUTED,
      `structural replay failure: ${refusal}`,
    );
  }
  if (refusal === "boundary_failure:ArtifactError") {
    return finish(
      [REFUTED, INCOMPLETE, INCOMPLETE, INCOMPLETE],
      [
        "proof material fails to decode as a valid signed payload",
        "not independently established: the pipeline refuses at determination 1",
        "not independently established: the pipeline refuses at determination 1",
        "not independently established: the pipeline refuses at determination 1",
      ],
      REFUTED,
      "proof material undecodable",
    );
  }
  const failing = DETERMINATION_BY_REFUSAL[refusal];
  if (failing === undefined) {
    return finish(
      [REFUTED, REFUTED, REFUTED, REFUTED],
      [1, 2, 3, 4].map(() => `authorization refused under faithful replay: ${refusal}`) as [string, string, string, string],
      REFUTED,
      `unmapped refusal ${refusal}`,
    );
  }
  const outcomes = [1, 2, 3, 4].map((n) => (n === failing ? REFUTED : INCOMPLETE)) as [string, string, string, string];
  const details = [1, 2, 3, 4].map((n) =>
    n === failing ? `refused under faithful replay: ${refusal}` : `not independently established: the pipeline refuses at determination ${failing}`,
  ) as [string, string, string, string];
  return finish(outcomes, details, REFUTED, `refused: ${refusal}`);
}
