/**
 * Shared read-only folding of the authoritative event sequence
 * (EXPERIMENTAL). Mirrors the Python module exactly.
 *
 * Integrity boundary: folding reconstructs what the store previously
 * ACCEPTED. It does not independently authenticate that history and
 * cannot establish its integrity. The integrity assurance for retained
 * history belongs to the P6 anchoring mechanism, which is why P4/P5
 * retain the detached authorization proofs and application time of
 * every event.
 */

import { ArtifactError, decodeArtifact } from "./artifacts";
import { ACT_SCHEMA, EVENT_SCHEMA, registryArtifactRegistry } from "./registryschemas";
import { validateTimeMs } from "./store";
import type { AppliedEvent } from "./store";

export interface RegistrationFacts {
  identity: string;
  trustDomain: string;
  externalReference: string | null;
  identityClass: string;
  role: string;
  signatureProfile: string;
  ed25519PublicKey: Buffer;
  mldsa87PublicKey: Buffer | null;
  custodyClaim: string;
  keyVersion: number;
  validFromMs: number;
  validUntilMs: number;
  predecessor: string;
  predecessorRelationship: string;
  position: number;
  eventType: string;
  retired: boolean;
}

export interface TrustFold {
  position: number;
  domain: string | null;
  registrations: Map<string, RegistrationFacts>;
  identityRevoked: Map<string, number>;
  identitySuspended: Map<string, number>;
  bindingRevoked: Map<string, number>;
}

export function bindingKey(identity: string, keyVersion: number): string {
  return key(identity, keyVersion);
}

function key(identity: string, keyVersion: number): string {
  return `${identity}\x00${keyVersion}`;
}

export function foldRegistration(fold: TrustFold, identity: string, keyVersion: number): RegistrationFacts | undefined {
  return fold.registrations.get(key(identity, keyVersion));
}

export function latestVersion(fold: TrustFold, identity: string): number | null {
  let latest: number | null = null;
  for (const reg of fold.registrations.values()) {
    if (reg.identity === identity && (latest === null || reg.keyVersion > latest)) {
      latest = reg.keyVersion;
    }
  }
  return latest;
}

export function foldEvents(events: readonly AppliedEvent[]): TrustFold {
  const registrations = new Map<string, RegistrationFacts>();
  const identityRevoked = new Map<string, number>();
  const suspensionActs = new Map<string, number>();
  const bindingRevoked = new Map<string, number>();
  let domain: string | null = null;
  const reg = registryArtifactRegistry();

  for (const event of events) {
    let schema: unknown, fields: Record<string, unknown>;
    try {
      [schema, fields] = decodeArtifact(event.eventBytes, reg) as [unknown, Record<string, unknown>];
    } catch {
      throw new ArtifactError("authoritative history contains undecodable event: corruption");
    }
    const f = fields;
    if (domain === null) {
      domain = f.trust_domain as string;
    }

    if (schema === EVENT_SCHEMA) {
      const [, rf] = decodeArtifact(f.registration as Buffer, reg) as [unknown, Record<string, unknown>];
      const facts: RegistrationFacts = {
        identity: rf.identity as string,
        trustDomain: rf.trust_domain as string,
        externalReference: rf.external_reference as string | null,
        identityClass: rf.identity_class as string,
        role: rf.role as string,
        signatureProfile: rf.signature_profile as string,
        ed25519PublicKey: Buffer.from(rf.ed25519_public_key as Buffer),
        mldsa87PublicKey: rf.mldsa87_public_key === null ? null : Buffer.from(rf.mldsa87_public_key as Buffer),
        custodyClaim: rf.custody_claim as string,
        keyVersion: rf.key_version as number,
        validFromMs: rf.valid_from_ms as number,
        validUntilMs: rf.valid_until_ms as number,
        predecessor: rf.predecessor as string,
        predecessorRelationship: rf.predecessor_relationship as string,
        position: event.position,
        eventType: f.event_type as string,
        retired: false,
      };
      registrations.set(key(facts.identity, facts.keyVersion), facts);
      if ((f.event_type === "rotation" || f.event_type === "replacement") && f.retires_predecessor === true) {
        const predKey = key(facts.identity, facts.keyVersion - 1);
        const pred = registrations.get(predKey);
        if (pred !== undefined) {
          registrations.set(predKey, { ...pred, retired: true });
        }
      }
    } else if (schema === ACT_SCHEMA) {
      const act = f.act as string;
      const target = f.identity as string;
      const kv = f.key_version as number | null;
      if (act === "key-revocation") {
        bindingRevoked.set(key(target, kv as number), event.position);
      } else if (act === "identity-suspension") {
        suspensionActs.set(target, event.position);
      } else if (act === "reinstatement") {
        suspensionActs.delete(target);
      } else if (act === "identity-revocation") {
        identityRevoked.set(target, event.position);
        suspensionActs.delete(target);
      }
    }
  }

  return {
    position: events.length > 0 ? events[events.length - 1].position : 0,
    domain,
    registrations,
    identityRevoked,
    identitySuspended: suspensionActs,
    bindingRevoked,
  };
}

export function effectiveness(fold: TrustFold, identity: string, keyVersion: number, evalTimeMs: number): string {
  // The evaluation time is validated inside the shared function so every
  // consumer inherits the strict rules: historical queries, transactional
  // evaluation and in-transaction authorization checks all reject
  // non-integers, fractions, negative values and times beyond the
  // exact-integer range rather than producing a confident wrong answer.
  validateTimeMs(evalTimeMs);
  const reg = foldRegistration(fold, identity, keyVersion);
  if (reg === undefined) return "unregistered";
  if (fold.identityRevoked.has(identity)) return "revoked";
  if (fold.bindingRevoked.has(key(identity, keyVersion))) return "revoked";
  if (fold.identitySuspended.has(identity)) return "suspended";
  if (reg.retired) return "retired";
  if (evalTimeMs < reg.validFromMs) return "not_yet_valid";
  if (evalTimeMs >= reg.validUntilMs) return "expired";
  return "active";
}
