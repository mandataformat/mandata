"""The trusted deployment configuration boundary for cryptographic profile
requirements on authority-exercising roles (EXPERIMENTAL).

Registrations record binding facts independently of operational policy: a
registered key's profile establishes its binding, and whether that binding
satisfies deployment policy is a separate question answered where authority
is exercised. Registrar and revoker actions exercise authority over other
identities, so their authorization paths enforce whatever requirement the
deployment imposes through this object: the acting key's registered profile
must equal the required profile exactly, in either direction, or the action
refuses. Roles without an entry carry no requirement, and a deployment
imposing nothing binds no policy (or an explicitly empty one) at store
construction, which is how classical and mixed deployments remain supported.

Ownership discipline: deployment configuration constructs exactly one
instance, validates it at construction and binds it to the authoritative
store when the store itself is constructed. The policy is never a
decision-time input: application paths read it from the store they operate
on, so substituting, widening or narrowing a requirement per-call is not
possible through any interface the ceremony driver or presenter can reach.
The only way to operate under a different policy is to operate on a
different store, and constructing the store is the deployment's trust
decision. Construction input is deployment configuration, never
request-scoped data.

Self-revocation is the documented exception: a key signing its own
revocation exercises no authority over others, so this policy does not
constrain it, and delaying compromise response is the more expensive
failure.
"""

from __future__ import annotations

from types import MappingProxyType

from .registryschemas import PROFILES, ROLES


class RoleProfilePolicyError(ValueError):
    """Deployment misconfiguration of the role profile policy."""


class TrustedRoleProfilePolicy:
    """Validated and frozen at construction; see the module docstring for
    the ownership contract."""

    def __init__(self, requirements) -> None:
        unknown = [r for r in requirements if r not in ROLES]
        if unknown:
            raise RoleProfilePolicyError("role profile requirements must name known roles")
        captured = {}
        for role, profile in requirements.items():
            if profile not in PROFILES:
                raise RoleProfilePolicyError("role profile requirements must be closed-vocabulary profiles")
            captured[role] = profile
        self._requirements = MappingProxyType(captured)

    def required_profile(self, role: str):
        """The exact profile the deployment requires of this role, or None
        where the deployment imposes no requirement."""
        return self._requirements.get(role)
