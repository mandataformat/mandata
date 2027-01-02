/** P8 freshness golden-vector verification (EXPERIMENTAL): the
 * cross-language mirror. This suite re-drives the real TypeScript
 * service against the inputs recorded in spec/vectors/experimental-freshness.json
 * and requires every committed event byte sequence, every applied time
 * and every state digest to reproduce byte-identically against the
 * Python-generated reference. Divergence in either direction is two
 * machines sharing a specification's vocabulary, which the parity
 * contract forbids.
 *
 * The nonce seam mirrors the Python generator exactly: the vector file
 * records one fixed nonce per minting as an INPUT, and the harness
 * replaces only randomness, never challenge construction, by injecting
 * the recorded nonce. */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

import { FreshnessService } from "../src/experimental/freshness";
import { foldFreshnessEvents, type FreshnessState } from "../src/experimental/freshnessfold";
import { AuthoritativeStore } from "../src/experimental/store";

interface VectorStep {
  op: string;
  event_id: string;
  now_ms: number;
  artifact_identity?: string;
  content_seed?: string;
  context?: string | null;
  verifier?: string;
  purpose?: string;
  valid_for_ms?: number;
  nonce_index?: number;
  expected_verifier?: string;
  expected_purpose?: string;
  scope?: string;
  signal?: number;
  evidence_identity?: string;
  opening_ms?: number;
  closing_ms?: number;
}

interface VectorRecord {
  event_id: string;
  position: number;
  event_bytes_hex: string;
  applied_at_ms: number;
  state_digest: string;
}

interface VectorFile {
  format: string;
  trust_domain: string;
  nonces_hex: string[];
  steps: VectorStep[];
  records: VectorRecord[];
}

const VECTORS: VectorFile = JSON.parse(
  readFileSync(join(__dirname, "../../../spec/vectors/experimental-freshness.json"), "utf8"),
) as VectorFile;

const ARTIFACT_PREFIX = Buffer.from("freshness-vector-artifact:", "utf8");

function artifact(seed: string): Buffer {
  return Buffer.concat([ARTIFACT_PREFIX, Buffer.from(seed, "utf8")]);
}

/** The pass-through composition, identical to the Python generator's:
 * authentication is owned by the signature layer and pinned in its own
 * corpus; what these vectors pin is registry semantics over authenticated
 * inputs. */
function vectorVerifier(artifactBytes: Buffer, _proofs: Record<string, Buffer | null>): true | string {
  if (artifactBytes.subarray(0, ARTIFACT_PREFIX.length).equals(ARTIFACT_PREFIX)) {
    return true;
  }
  return "artifact outside the vector trust shape";
}

/** Canonical JSON serialization matching Python's
 * json.dumps(sort_keys=True, separators=(",", ":")) exactly: object keys
 * sorted recursively, arrays in order, no whitespace. This serialization
 * is the equivalence instrument of the state digest, and any divergence
 * in it diverges every digest. */
function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return "{" + keys.map((key) => JSON.stringify(key) + ":" + canonicalJson(record[key])).join(",") + "}";
}

function stateDigest(state: FreshnessState): string {
  const registrations = [...state.registrations.entries()]
    .map(([identity, facts]): [string, unknown] => [
      identity,
      {
        content_binding: facts.contentBinding.toString("hex"),
        context_binding: facts.contextBinding,
        position: facts.position,
      },
    ])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const consumptions = [...state.consumptions.entries()]
    .map(([identity, facts]): [string, unknown] => [
      identity,
      {
        content_binding: facts.contentBinding.toString("hex"),
        context_binding: facts.contextBinding,
        position: facts.position,
      },
    ])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const conflicts = [...state.conflicts.entries()]
    .map(([identity, facts]): [string, unknown] => [
      identity,
      {
        conflicting_content_binding: facts.conflictingContentBinding.toString("hex"),
        position: facts.position,
        consumption_preceded: facts.consumptionPreceded,
      },
    ])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const marks = [...state.marks.entries()]
    .map(([scope, signal]): [string, unknown] => [scope, signal])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const challenges = [...state.challenges.entries()]
    .map(([identity, facts]): [string, unknown] => [
      identity,
      {
        verifier_identity: facts.verifierIdentity,
        purpose: facts.purpose,
        opening_ms: facts.openingMs,
        closing_ms: facts.closingMs,
        content_binding: facts.contentBinding.toString("hex"),
        minted_position: facts.mintedPosition,
        consumed_position: facts.consumedPosition,
        consumed_context_binding: facts.consumedContextBinding,
      },
    ])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const evidence = [...state.evidence.entries()]
    .map(([identity, facts]): [string, unknown] => [
      identity,
      {
        content_binding: facts.contentBinding.toString("hex"),
        opening_ms: facts.openingMs,
        closing_ms: facts.closingMs,
        position: facts.position,
      },
    ])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const canonical = {
    registrations,
    consumptions,
    conflicts,
    marks,
    challenges,
    evidence,
  };
  return createHash("sha256").update(Buffer.from(canonicalJson(canonical), "utf8")).digest("hex");
}

function executeScenario(steps: VectorStep[]): VectorRecord[] {
  const store = new AuthoritativeStore();
  const service = new FreshnessService(store, {
    trustDomain: VECTORS.trust_domain,
    artifactVerifier: vectorVerifier,
  });

  const minted = new Map<number, Buffer>();
  const nonces = VECTORS.nonces_hex.map((hex) => Buffer.from(hex, "hex"));

  const records: VectorRecord[] = [];
  for (const step of steps) {
    const now = step.now_ms;
    let outcome;
    if (step.op === "register") {
      outcome = service.registerArtifact({
        eventId: step.event_id,
        artifactIdentity: step.artifact_identity as string,
        artifactBytes: artifact(step.content_seed as string),
        contextBinding: step.context ?? undefined,
        nowMs: now,
      });
    } else if (step.op === "consume") {
      outcome = service.consumeArtifact({
        eventId: step.event_id,
        artifactIdentity: step.artifact_identity as string,
        artifactBytes: artifact(step.content_seed as string),
        contextBinding: step.context as string,
        nowMs: now,
      });
    } else if (step.op === "mint") {
      const nonceIndex = step.nonce_index as number;
      const [mintOutcome, artifactBytes] = service.mintChallenge({
        eventId: step.event_id,
        verifierIdentity: step.verifier as string,
        purpose: step.purpose as string,
        validForMs: step.valid_for_ms as number,
        nowMs: now,
        randomness: (size: number): Buffer => {
          const nonce = nonces[nonceIndex];
          assert.equal(nonce.length, size);
          return Buffer.from(nonce);
        },
      });
      outcome = mintOutcome;
      if (artifactBytes !== null) {
        minted.set(nonceIndex, artifactBytes);
      }
    } else if (step.op === "consume-challenge") {
      outcome = service.consumeChallenge({
        eventId: step.event_id,
        challengeBytes: minted.get(step.nonce_index as number) as Buffer,
        expectedVerifier: step.expected_verifier as string,
        expectedPurpose: step.expected_purpose as string,
        contextBinding: step.context as string,
        nowMs: now,
      });
    } else if (step.op === "admit-evidence") {
      outcome = service.admitEvidence({
        eventId: step.event_id,
        evidenceIdentity: step.evidence_identity as string,
        evidenceBytes: artifact(step.content_seed as string),
        openingMs: step.opening_ms as number,
        closingMs: step.closing_ms as number,
        nowMs: now,
      }).outcome;
    } else if (step.op === "mark") {
      outcome = service.advanceMark({
        eventId: step.event_id,
        markScope: step.scope as string,
        orderingSignal: step.signal as number,
        artifactBytes: artifact(step.content_seed as string),
        nowMs: now,
        permissibility: () => null,
      });
    } else {
      throw new Error(`unknown scenario op ${step.op}`);
    }

    // Positive-path precision mirroring the Python executor: every step
    // commits an event, but conflict steps report conflict-refused
    // because the committed event is evidence, never an authority effect.
    if (!outcome.committed && outcome.disposition !== "conflict-refused") {
      throw new Error(`scenario step ${step.event_id} (${step.op}) did not commit: ${outcome.refusal}`);
    }

    const events = store.eventsTo();
    const applied = events[events.length - 1];
    const state = foldFreshnessEvents(events);
    records.push({
      event_id: step.event_id,
      position: applied.position,
      event_bytes_hex: applied.eventBytes.toString("hex"),
      applied_at_ms: applied.appliedAtMs,
      state_digest: stateDigest(state),
    });
  }
  return records;
}

describe("experimental freshness golden vectors", () => {
  test("format and inputs are pinned", () => {
    assert.equal(VECTORS.format, "experimental-freshness-vectors-v1");
    assert.equal(VECTORS.trust_domain, "freshness-vector-domain");
    assert.equal(VECTORS.steps.length, 18);
    assert.equal(VECTORS.records.length, 18);
  });

  test("every event and digest reproduces byte-identically", () => {
    const records = executeScenario(VECTORS.steps);
    assert.equal(records.length, VECTORS.records.length);
    for (let i = 0; i < records.length; i += 1) {
      const expected = VECTORS.records[i];
      const actual = records[i];
      assert.equal(actual.event_id, expected.event_id);
      assert.equal(actual.position, expected.position);
      assert.equal(
        actual.event_bytes_hex,
        expected.event_bytes_hex,
        `canonical event bytes diverge at ${expected.event_id}: the two implementations do not share one canonical serialization`,
      );
      assert.equal(actual.applied_at_ms, expected.applied_at_ms);
      assert.equal(
        actual.state_digest,
        expected.state_digest,
        `state history diverges at ${expected.event_id}: the two implementations do not reconstruct one registry`,
      );
    }
  });
});
