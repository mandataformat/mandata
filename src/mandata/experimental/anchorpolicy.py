"""Trusted anchoring policies (EXPERIMENTAL).

The cadence and witness policies are trusted deployment configuration with
the same ownership discipline as the freshness and role-profile policies:
constructed once, validated at construction, deeply immutable, bound where
enforcement happens, never a decision-time input, never caller-substitutable.
The format prescribes no numerical thresholds: the exposure budget is a
deployment risk decision.

Cadence. Two limits, either sufficient to require anchoring: a maximum count
of unanchored committed events and a maximum unanchored elapsed time.
Cadence bounds the exposure tolerated by authority-bearing operations; it
does not cap registry mutation, which continues regardless of medium state.

Witnesses. Independent consistency assurance exists only when a deployment
configures which witnesses are trusted, what verification requirements apply
and what independence assumptions underpin them. Witness-shaped bytes from
untrusted or insufficient witnesses produce the insufficient row of the
assurance table, never the independent-consistency row. The independence
assumptions are explicit text, not decoration: they are the statement of why
these witnesses are not colluding with each other, the medium or the store
operator, and audit consumes them as claims, never as proofs.
"""

from __future__ import annotations

from types import MappingProxyType


class PolicyError(ValueError):
    """Policy construction violations: trusted configuration is validated
    once, strictly, at construction, and invalid configuration never exists
    as a half-valid object."""


def _strict_non_negative(value, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"{name} must be an integer")
    if value < 0:
        raise PolicyError(f"{name} must be non-negative")


class ImmutablePolicy:
    """Mechanical immutability for trusted policy objects. Once construction
    completes, every attribute write and delete refuses: the freeze is
    enforced by the object itself through __setattr__/__delattr__ overrides
    and __slots__, never by the naming convention of private fields, because
    a convention is a request and trusted configuration requires a mechanism.
    Properties expose exactly what construction validated; nothing else can
    be written, added, replaced or removed afterward.

    Threat-model honesty: this protects configuration against accidental
    mutation and ordinary programmatic misuse within the trusted process.
    It is not, and does not claim to be, protection against arbitrary code
    execution inside that process: Python object internals are never a
    boundary against deliberate in-process subversion."""

    __slots__ = ("_immutable",)

    def _freeze(self) -> None:
        object.__setattr__(self, "_immutable", True)

    def __setattr__(self, name, value):
        if getattr(self, "_immutable", False):
            raise PolicyError("trusted policy objects are immutable after construction")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        if getattr(self, "_immutable", False):
            raise PolicyError("trusted policy objects are immutable after construction")
        object.__delattr__(self, name)


class TrustedCadencePolicy(ImmutablePolicy):
    """Validated and frozen at construction; see the module docstring.

    Zero is a meaningful strictest posture for either dimension. Both zero
    together is not a posture but a vacuous configuration forbidding all
    operation, so it fails at construction rather than at first use."""

    __slots__ = ("_max_unanchored_events", "_max_unanchored_ms")

    def __init__(self, max_unanchored_events: int, max_unanchored_ms: int) -> None:
        _strict_non_negative(max_unanchored_events, "max_unanchored_events")
        _strict_non_negative(max_unanchored_ms, "max_unanchored_ms")
        if max_unanchored_events == 0 and max_unanchored_ms == 0:
            raise PolicyError("a cadence policy with both limits zero forbids all operation: configuration error")
        self._max_unanchored_events = max_unanchored_events
        self._max_unanchored_ms = max_unanchored_ms
        self._freeze()

    @property
    def max_unanchored_events(self) -> int:
        return self._max_unanchored_events

    @property
    def max_unanchored_ms(self) -> int:
        return self._max_unanchored_ms

    def __eq__(self, other) -> bool:
        return (
            isinstance(other, TrustedCadencePolicy)
            and self._max_unanchored_events == other._max_unanchored_events
            and self._max_unanchored_ms == other._max_unanchored_ms
        )

    def __hash__(self) -> int:
        return hash((TrustedCadencePolicy, self._max_unanchored_events, self._max_unanchored_ms))


class TrustedWitnessPolicy(ImmutablePolicy):
    """Validated and frozen at construction; see the module docstring.

    witnesses maps witness identity to ed25519 verify key bytes. The empty
    policy is the honest default: no witnesses trusted, independent
    consistency never established, nothing claimed. A non-empty policy
    requires a satisfiable quorum and explicit independence assumptions,
    because witnesses without stated independence are assertion without
    argument."""

    __slots__ = ("_independence_assumptions", "_required_count", "_witnesses")

    def __init__(self, witnesses, required_count: int, independence_assumptions) -> None:
        if not hasattr(witnesses, "items"):
            raise PolicyError("witnesses must be a mapping of witness identity to verify key bytes")
        captured = {}
        key_owners = {}
        for identity, key in witnesses.items():
            if not isinstance(identity, str) or not identity:
                raise PolicyError("witness identities must be non-empty strings")
            if not isinstance(key, bytes) or len(key) != 32:
                raise PolicyError("witness verify keys must be 32-byte ed25519 keys")
            key_bytes = bytes(key)
            if key_bytes in key_owners:
                raise PolicyError(
                    f"witness identities {key_owners[key_bytes]!r} and {identity!r} share one verify key: "
                    "distinct identifiers over one key are one cryptographic authority wearing two "
                    "names, and counting them toward quorum separately would manufacture independence "
                    "that does not exist. Organisational independence beyond key separation remains a "
                    "documented deployment assumption; key separation is enforced here, mechanically"
                )
            key_owners[key_bytes] = identity
            captured[identity] = key_bytes
        if isinstance(required_count, bool) or not isinstance(required_count, int) or required_count < 0:
            raise PolicyError("required count must be a non-negative integer")
        if captured:
            if required_count < 1:
                raise PolicyError("a non-empty witness policy requires a quorum of at least one")
            if required_count > len(captured):
                raise PolicyError("the quorum cannot exceed the configured witnesses")
        elif required_count != 0:
            raise PolicyError("an empty witness policy cannot demand a quorum")
        assumptions = tuple(independence_assumptions)
        for assumption in assumptions:
            if not isinstance(assumption, str) or not assumption:
                raise PolicyError("independence assumptions must be non-empty strings")
        if captured and not assumptions:
            raise PolicyError(
                "a non-empty witness policy requires explicit independence assumptions: "
                "witnesses without stated independence are assertion without argument"
            )
        self._witnesses = MappingProxyType(captured)
        self._required_count = required_count
        self._independence_assumptions = assumptions
        self._freeze()

    def verify_key(self, witness_identity: str):
        """The configured verify key for a witness, or None for identities
        the deployment does not trust. Unknown witnesses are simply absent:
        their material contributes nothing regardless of content."""
        return self._witnesses.get(witness_identity)

    @property
    def required_count(self) -> int:
        return self._required_count

    @property
    def witness_count(self) -> int:
        return len(self._witnesses)

    @property
    def independence_assumptions(self) -> tuple:
        return self._independence_assumptions
