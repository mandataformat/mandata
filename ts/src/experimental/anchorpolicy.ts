/**
 * Trusted anchoring policies (EXPERIMENTAL).
 * Mirrors the Python module exactly; see it for the contract narrative.
 *
 * Cadence and witness policies: constructed once, validated at
 * construction, deeply immutable, never decision-time inputs. The format
 * prescribes no numerical thresholds.
 */

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

function strictNonNegative(value: unknown, name: string): void {
  if (!Number.isInteger(value)) {
    throw new PolicyError(`${name} must be an integer`);
  }
  if ((value as number) < 0) {
    throw new PolicyError(`${name} must be non-negative`);
  }
}

/** Validated and frozen at construction. See the witness policy for the
 * threat-model honesty note: mechanical enforcement against accidental
 * mutation and ordinary misuse, never a claim about in-process subversion. */
export class TrustedCadencePolicy {
  private readonly maxEvents: number;
  private readonly maxMs: number;

  constructor(maxUnanchoredEvents: number, maxUnanchoredMs: number) {
    strictNonNegative(maxUnanchoredEvents, "maxUnanchoredEvents");
    strictNonNegative(maxUnanchoredMs, "maxUnanchoredMs");
    if (maxUnanchoredEvents === 0 && maxUnanchoredMs === 0) {
      throw new PolicyError("a cadence policy with both limits zero forbids all operation: configuration error");
    }
    this.maxEvents = maxUnanchoredEvents;
    this.maxMs = maxUnanchoredMs;
    // Mechanical immutability, not naming convention: the object itself
    // refuses every subsequent write.
    Object.freeze(this);
  }

  get maxUnanchoredEvents(): number {
    return this.maxEvents;
  }

  get maxUnanchoredMs(): number {
    return this.maxMs;
  }
}

/**
 * Validated and frozen at construction. The witness lookup is a frozen
 * plain object, not a Map: Object.freeze cannot seal Map interiors, so the
 * storage shape itself is the mechanism. Key material is copied in at
 * construction and copied out at access, so no mutable buffer is ever
 * shared with callers.
 *
 * Threat-model honesty: this protects configuration against accidental
 * mutation and ordinary programmatic misuse within the trusted process.
 * It is not, and does not claim to be, protection against arbitrary code
 * execution inside that process: JavaScript object internals are never a
 * boundary against deliberate in-process subversion.
 */
export class TrustedWitnessPolicy {
  private readonly witnesses: Readonly<Record<string, Buffer>>;
  private readonly quorum: number;
  private readonly assumptions: readonly string[];

  constructor(witnesses: Readonly<Record<string, Buffer>>, requiredCount: number, independenceAssumptions: readonly string[]) {
    const entries = Object.entries(witnesses ?? {});
    const keyOwners = new Map<string, string>();
    const captured: Record<string, Buffer> = {};
    for (const [identity, key] of entries) {
      if (typeof identity !== "string" || identity.length === 0) {
        throw new PolicyError("witness identities must be non-empty strings");
      }
      if (!Buffer.isBuffer(key) || key.length !== 32) {
        throw new PolicyError("witness verify keys must be 32-byte ed25519 keys");
      }
      const keyHex = key.toString("hex");
      const existing = keyOwners.get(keyHex);
      if (existing !== undefined) {
        throw new PolicyError(
          `witness identities '${existing}' and '${identity}' share one verify key: ` +
            "distinct identifiers over one key are one cryptographic authority wearing two " +
            "names, and counting them toward quorum separately would manufacture independence " +
            "that does not exist. Organisational independence beyond key separation remains a " +
            "documented deployment assumption; key separation is enforced here, mechanically",
        );
      }
      keyOwners.set(keyHex, identity);
      // Copies at construction: caller buffers are shared storage, and
      // trusted configuration never shares storage with callers.
      captured[identity] = Buffer.from(key);
    }
    if (!Number.isInteger(requiredCount) || requiredCount < 0) {
      throw new PolicyError("required count must be a non-negative integer");
    }
    if (entries.length > 0) {
      if (requiredCount < 1) {
        throw new PolicyError("a non-empty witness policy requires a quorum of at least one");
      }
      if (requiredCount > entries.length) {
        throw new PolicyError("the quorum cannot exceed the configured witnesses");
      }
    } else if (requiredCount !== 0) {
      throw new PolicyError("an empty witness policy cannot demand a quorum");
    }
    const assumptions = [...(independenceAssumptions ?? [])];
    for (const assumption of assumptions) {
      if (typeof assumption !== "string" || assumption.length === 0) {
        throw new PolicyError("independence assumptions must be non-empty strings");
      }
    }
    if (entries.length > 0 && assumptions.length === 0) {
      throw new PolicyError(
        "a non-empty witness policy requires explicit independence assumptions: " +
          "witnesses without stated independence are assertion without argument",
      );
    }
    this.quorum = requiredCount;
    this.assumptions = assumptions;
    // The lookup is frozen before the object itself: after this line neither
    // the membership nor any binding can be replaced through the object.
    this.witnesses = Object.freeze(captured);
    Object.freeze(this.assumptions);
    Object.freeze(this);
  }

  verifyKey(witnessIdentity: string): Buffer | null {
    const key = this.witnesses[witnessIdentity];
    // Copies out as well as in: verification shares nothing mutable.
    return key === undefined ? null : Buffer.from(key);
  }

  get requiredCount(): number {
    return this.quorum;
  }

  get witnessCount(): number {
    return Object.keys(this.witnesses).length;
  }

  get independenceAssumptions(): readonly string[] {
    return [...this.assumptions];
  }
}
