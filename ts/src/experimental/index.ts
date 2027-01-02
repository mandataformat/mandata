/**
 * EXPERIMENTAL — the stage-1 shared trust and cryptographic foundation.
 * Nothing here is production behavior; importing the production package
 * never loads this namespace, mirroring the mandata.pq precedent. See the
 * Python experimental package docstring for the governing rule.
 */
export * from "./artifacts";
export {
  CommitmentError,
  CommitmentOpening,
  createCommitment,
  encodeContext,
  recomputeCommitment,
  verifyDispatchCommitment,
  CONTEXT_REQUIREMENTS,
  DISPATCH_CONTEXT_SCHEMA,
  FACTOR_BYTES,
  PREIMAGE_SCHEMA,
} from "./commitments";
export type { VerifyDecision } from "./commitments";
// NOTE: createWithFactor and the conformance module are deliberately absent
// here: deterministic factor construction is test tooling, never public API.
export {
  PROFILE_ED25519,
  PROFILE_HYBRID,
  PROFILES as SIGNATURE_PROFILES,
  PQ_CONTEXT as SIGNATURE_PQ_CONTEXT,
  ARTIFACT_SCHEMA as SIGNATURE_ARTIFACT_SCHEMA,
  PREIMAGE_SCHEMA as SIGNATURE_PREIMAGE_SCHEMA,
  hasMldsa as signatureHasMldsa,
  signPayload,
  verifyPayload,
} from "./signatures";
export type { SignParams, VerifyParams, VerifyDecision as SignatureVerifyDecision } from "./signatures";
export { AuthoritativeStore, StoreError, eventIdFor, validateTimeMs, MAX_TIME_MS } from "./store";
export type { AppliedEvent, TransactResult } from "./store";
export {
  REGISTRATION_SCHEMA,
  EVENT_SCHEMA,
  ACT_SCHEMA,
  ACTS,
  ROLES,
  CLASS_ROLE_MATRIX,
} from "./registryschemas";
export {
  RegistryError,
  PURPOSE_CONTROL,
  PURPOSE_AUTHORIZATION,
  PURPOSE_CONTINUITY,
  encodeRegistration,
  encodeEvent,
  inspectHints,
  resolveKeyset,
  verifyRegisteredSignature,
  applyRegistrationEvent,
  initializeGenesis,
  makeGenesisConfiguration,
  validateEventSemantics,
} from "./registry";
export type { VerifiedBinding, TrustedGenesisConfiguration } from "./registry";
export {
  RevocationError,
  PURPOSE_REVOCATION,
  PURPOSE_SELF_REVOCATION,
  encodeAct,
  applyAct,
  observeEffectiveness,
  assessFreshness,
  validateActSemantics,
  TrustedFreshnessPolicy,
  REQUIREMENT_CLASSES,
  eventStateAt,
  effectivenessAt,
  evaluateInTransaction,
} from "./revocation";
export type { Observation } from "./revocation";
export { foldEvents, effectiveness, bindingKey } from "./trustfold";
export {
  CHALLENGE_NONCE_BYTES,
  FreshnessError,
  FreshnessService,
  evaluateIssuance,
  evaluateWindow,
  strictlyExceeds,
  validateWindow,
} from "./freshness";
export { foldFreshnessEvents } from "./freshnessfold";
export { CHALLENGE_ARTIFACT_SCHEMA, FRESHNESS_EVENT_SCHEMA } from "./freshnessschemas";
