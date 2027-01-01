/**
 * The trusted deployment configuration boundary for cryptographic profile
 * requirements on authority-exercising roles (EXPERIMENTAL). Mirrors the
 * Python module exactly; see it for the full contract narrative.
 *
 * The policy binds to the authoritative store at store construction and is
 * never a decision-time input to any application path. Self-revocation is
 * the documented exception: it exercises no authority over others.
 */

import { PROFILES, ROLES } from "./registryschemas";

export class RoleProfilePolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RoleProfilePolicyError";
  }
}

export class TrustedRoleProfilePolicy {
  private readonly requirements: Readonly<Record<string, string>>;

  constructor(requirements: Record<string, string>) {
    const captured: Record<string, string> = {};
    for (const [role, profile] of Object.entries(requirements)) {
      if (!ROLES.includes(role)) {
        throw new RoleProfilePolicyError("role profile requirements must name known roles");
      }
      if (!PROFILES.includes(profile)) {
        throw new RoleProfilePolicyError("role profile requirements must be closed-vocabulary profiles");
      }
      captured[role] = profile;
    }
    this.requirements = Object.freeze(captured);
    Object.freeze(this);
  }

  // The exact profile the deployment requires of this role, or undefined
  // where the deployment imposes no requirement.
  requiredProfile(role: string): string | undefined {
    return this.requirements[role];
  }
}
