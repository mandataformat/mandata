"""Core mandate model: principal -> agent -> credential -> transaction -> evidence."""

from __future__ import annotations

import hashlib
import math
import re
import threading
import time
import uuid
from dataclasses import dataclass, field

from .money import is_minor_amount

# Normative check identifiers (MMF §5), in precedence order. TX_CONFLICT is
# the pre-evaluation idempotency rule (MMF §5.3) and INVALID_CHAIN the
# preliminary structural check (MMF §5.1); neither is one of the ten checks.
CHECKS = (
    "TX_CONFLICT",
    "INVALID_CHAIN",
    "CREDENTIAL",
    "REVOKED_REGISTRY",
    "REVOKED",
    "EXPIRED",
    "REVALIDATION_REQUIRED",
    "NON_POSITIVE",
    "CAP_EXCEEDED",
    "CURRENCY",
    "PAYEE",
    "CATEGORY",
    "GEO",
    "SCOPE_UNVERIFIED",
    "VELOCITY",
    "BUDGET",
    "WITHIN",
    "CONFIRM",
)

# Evidence events (MMF §5.4): a gate decision, an idempotent replay of one,
# the settlement-lifecycle transitions of an authorization, the
# principal-confirmation and revalidation signals, and the post-settlement
# reversal events (refund/dispute) that complete the audit trail.
EVENTS = (
    "DECISION",
    "REPLAY",
    "CLAIM",
    "REJECTED",
    "SETTLE",
    "VOID",
    "CONFIRM",
    "REVALIDATED",
    "REFUND",
    "DISPUTE",
    # P6 draft: trust-sequence anchor records, appended when experimental
    # evidence anchoring integrates into the production chain. Additive:
    # the type never appears in disabled-experimental operation, and no
    # v0.6.0 record type, field, hash or verification semantics changes.
    "TRUST-ANCHOR",
)


def lp_field(value: str) -> str:
    """One length-prefixed canonical field: ``<utf-8 byte length>:<utf-8>``.

    Self-delimiting, so any field value (including ``|``) is unambiguous —
    MMF §5.6's canonical form for evidence, credentials and mandate hashing.
    The value's exact Unicode scalar sequence is preserved — no NFC or other
    normalization — so an evidence record is a faithful byte representation
    of the request the gate evaluated, matching §5.3's exact request equality.

    A value that is not a Unicode scalar sequence — a non-string, or a
    string containing unpaired surrogates such as a JSON ``\\uD800`` escape
    can produce — has no well-formed UTF-8 encoding and cannot be
    canonicalized. It is rejected rather than recorded (MMF §5.6).
    """
    if not isinstance(value, str):
        raise TypeError(f"canonical field must be a string, got {value!r}")
    try:
        n = len(value.encode("utf-8"))
    except UnicodeEncodeError as e:
        raise ValueError(f"canonical field is not a Unicode scalar sequence: {value!r}") from e
    return f"{n}:{value}"


def lp_fields(*values: str) -> str:
    """Length-prefixed fields joined by ``|`` bytes."""
    return "|".join(lp_field(v) for v in values)


def canonical_number(x: float) -> str:
    """Language-neutral decimal rendering used in every MMF hash (MMF §5.2).

    Shortest round-trip decimal, no exponent, no trailing zeros:
    100.0 -> "100", 49.990 -> "49.99", 1e-7 -> "0.0000001".

    Pure string manipulation over Python's shortest-round-trip repr — the
    same algorithm as the TypeScript implementation — so the output depends
    only on the input value. (An earlier version routed through
    ``Decimal.normalize()``, which rounds to the *ambient* decimal-context
    precision: an application that changed ``decimal.getcontext().prec`` for
    its own arithmetic silently altered every hash Mandata produced.)

    The canonical domain is the set of IEEE-754 double values. Integer
    inputs render only when exactly representable as a double — anything
    larger has no cross-implementation meaning, since JavaScript cannot hold
    it distinctly at all.
    """
    if isinstance(x, bool):
        raise TypeError(f"non-canonicalizable number: {x!r}")
    if isinstance(x, int):
        try:
            if float(x) != x:
                raise ValueError(f"non-canonicalizable number: {x!r}")
        except OverflowError as exc:
            raise ValueError(f"non-canonicalizable number: {x!r}") from exc
    if not math.isfinite(float(x)):
        raise ValueError(f"non-canonicalizable number: {x!r}")
    # ints fall through to the same shortest-round-trip rendering as floats:
    # the canonical form is a property of the binary64 VALUE, not of which
    # Python type the caller happened to pass — str(x) would render the
    # exact integer digits where repr renders the shortest round-trip ones,
    # and the two diverge above 2^53 (1000000000000000128 vs ...100)
    s = repr(float(x))
    if "e" in s or "E" in s:
        s = _expand_exponent(s)
    # shortest round-trip digits never carry fractional trailing zeros in the
    # mantissa, but integral floats render as "100.0" — strip the fraction's
    # trailing zeros and a bare trailing point
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def _expand_exponent(s: str) -> str:
    """Expand scientific notation positionally: '1e-07' -> '0.0000001',
    '1e+21' -> '1000000000000000000000'. Mirrors expandExponent in
    ts/src/canonical.ts line for line."""
    m = re.fullmatch(r"(-?)(\d+)(?:\.(\d+))?[eE]([+-]?\d+)", s)
    sign, intpart, fracpart, exponent = m.groups()
    digits = intpart + (fracpart or "")
    point = len(intpart) + int(exponent)
    if point <= 0:
        out = "0." + "0" * (-point) + digits
    elif point >= len(digits):
        out = digits + "0" * (point - len(digits))
    else:
        out = digits[:point] + "." + digits[point:]
    return sign + out


def _is_finite_number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


@dataclass(frozen=True)
class Bounds:
    """The permitted envelope an agent must transact within.

    Amounts (``max_amount``, ``total_budget``) are integers in the minor unit
    of ``currency`` — pence for GBP, cents for USD (see ``mandata.money``).
    Malformed bounds are rejected at construction (fail-safe defaults): a
    mandate that cannot be evaluated is never created.
    """

    max_amount: int
    currency: str = "GBP"
    allowed_payees: tuple[str, ...] | list[str] = ()
    expires_in_days: int = 30
    velocity_limit: int = 0  # max transactions per trailing 24h; 0 = unlimited
    total_budget: int | None = None  # cumulative spend cap over window, minor units
    budget_window_days: int = 30  # window for total_budget
    # MMF v0.5 draft: when true, an over-cap request is authorized at the
    # effective cap (check CAP_EXCEEDED, allowed=true) instead of denied.
    # Only the leaf's value is read by the gate; ancestors' are ignored.
    clamp: bool = False
    # MMF intent scope (draft): restrict the merchant envelope beyond the
    # payee allowlist. ``merchant_categories`` carries rail merchant
    # category codes (ISO 18245 MCCs or rail-native equivalents);
    # ``geo_scope`` carries ISO 3166-1 alpha-2 countries or alpha-2 plus
    # subdivision ("US", "US-OR"). A request whose rail context does not
    # supply the declared dimension is out of scope — the gate fails
    # closed (SCOPE_UNVERIFIED). Scope restrictions are hard authority
    # boundaries: an unbound confirmation cannot establish the missing
    # context, so there is no confirmation substitute. (An earlier draft
    # parked unscoped requests for confirmation; that path let a
    # restriction progress to dispatch without ever being established
    # and was removed. Context-collecting clarification is #81/#89
    # design work.)
    merchant_categories: tuple[str, ...] | list[str] = ()
    geo_scope: tuple[str, ...] | list[str] = ()
    # MMF operation-kind scope (draft): restrict which kinds of operation
    # the mandate authorizes within the rail's namespace ("transfer",
    # "buy_airtime", "pay_bill", "purchase"; rail-native labels). Motivating
    # measurement: in the Yola intent-failure benchmark replay, wrong
    # airtime purchases proposed against transfer instructions satisfied
    # every payee/amount dimension the gate can see. Non-empty ⇒ the
    # request must carry a matching ``action_kind`` context; absent
    # context fails closed (SCOPE_UNVERIFIED).
    action_kinds: tuple[str, ...] | list[str] = ()
    # MMF destination-account scope (draft): restrict which destination
    # accounts the mandate authorizes, bound to the payee they belong to.
    # Each entry is a structured triple ``(payee, namespace, account)``:
    # payee is the mandate-namespace payee identity, namespace is an opaque
    # rail-defined string uniquely qualifying the account space (network
    # and institution, e.g. a rail-assigned network/institution code), and
    # account is the stable account identifier within that namespace —
    # never a display alias. The triple structure is deliberate: no
    # concatenated canonical string exists anywhere in the mechanism, so
    # there is no delimiter for payee or account text to collide with.
    # Binding is payee-aware: an entry authorizing account A for payee X
    # authorizes nothing for payee Y, and a different account belonging to
    # the same payee is a substitution, denied like any other. Empty =>
    # destinations unrestricted (existing behaviour preserved); non-empty
    # => the request must carry matching destination context or fail
    # closed. What this cannot establish: when two accounts are both
    # legitimately authorized, which one the customer intended. That
    # remains an intent-binding problem.
    allowed_destinations: tuple[tuple[str, str, str], ...] | list = ()
    # MMF confirm scope (draft): a transaction that passes every hard bound
    # parks as PENDING_CONFIRM instead of AUTHORIZED when it crosses a soft
    # threshold. ``confirm_above`` triggers on the effective amount;
    # ``confirm_new_payee`` on a payee the mandate has never authorized to.
    # Reservations ARE held while pending and released by reject() or the
    # TTL auto-void. Leaf governs, like clamp. Confirmation is coherent
    # here because the parked transaction is fully scoped: the envelope
    # was proven at decision time, which is what the confirmation-step
    # assumption ("no re-evaluation") relies on. There is deliberately no
    # unscoped-parking flag: parking a transaction whose scope context is
    # missing cannot be resolved by confirmation, because confirm() does
    # not collect or bind the missing context — the restriction would
    # progress to dispatch without ever being established. Missing scope
    # context denies; completing it means a fresh evaluation carrying the
    # context under proper request identity.
    confirm_above: int | None = None
    confirm_new_payee: bool = False
    # Seconds a PENDING_CONFIRM transaction waits for the principal before
    # auto-voiding; the slot consumes an authorization either way.
    confirm_ttl_seconds: int = 86400
    # MMF confidence decay (draft): ``confirm_above`` halves once per
    # halflife period elapsed since the last principal signal — standing
    # authority asks more as it ages instead of authorizing yesterday's
    # preferences. Requires confirm_above; revalidate() resets the clock.
    decay_halflife_days: int | None = None
    # MMF revalidation (draft): mandate stays within expiry but requires a
    # fresh principal signal (``revalidate()``) every N days — stale
    # standing authority stops authorizing (REVALIDATION_REQUIRED) until
    # renewed. Evaluated on every chain node.
    revalidate_after_days: int | None = None

    def __post_init__(self) -> None:
        errors = []
        if not is_minor_amount(self.max_amount):
            errors.append("max_amount must be an integer > 0 in minor units")
        if not isinstance(self.currency, str) or not self.currency:
            errors.append("currency must be a non-empty string")
        # Collection-typed authority fields must be genuine sequences:
        # iteration-based validation alone passes empty strings, empty
        # mappings and other malformed containers vacuously, silently
        # reading a malformed restriction as no restriction at all.
        if not isinstance(self.allowed_payees, (tuple, list)) or not all(
            isinstance(p, str) and p for p in self.allowed_payees
        ):
            errors.append("allowed_payees must be a list of non-empty strings")
        if not isinstance(self.expires_in_days, int) or self.expires_in_days < 1:
            errors.append("expires_in_days must be an integer >= 1")
        if not isinstance(self.velocity_limit, int) or self.velocity_limit < 0:
            errors.append("velocity_limit must be an integer >= 0")
        if self.total_budget is not None and not is_minor_amount(self.total_budget):
            errors.append("total_budget must be null or an integer > 0 in minor units")
        if not isinstance(self.budget_window_days, int) or self.budget_window_days < 1:
            errors.append("budget_window_days must be an integer >= 1")
        if not isinstance(self.clamp, bool):
            errors.append("clamp must be a boolean")
        for name in ("merchant_categories", "geo_scope", "action_kinds"):
            seq = getattr(self, name)
            if not isinstance(seq, (tuple, list)) or not all(
                isinstance(v, str) and v for v in seq
            ):
                errors.append(f"{name} must be a list of non-empty strings")
        if not isinstance(self.allowed_destinations, (tuple, list)):
            errors.append(
                "allowed_destinations must be a list of (payee, namespace, account) triples"
            )
        else:
            for entry in self.allowed_destinations:
                if (
                    not isinstance(entry, (tuple, list))
                    or len(entry) != 3
                    or not all(isinstance(v, str) and v for v in entry)
                ):
                    errors.append(
                        "allowed_destinations entries must be (payee, namespace, account) "
                        "triples of non-empty strings"
                    )
                    break
        if self.confirm_above is not None and not is_minor_amount(self.confirm_above):
            errors.append("confirm_above must be null or an integer > 0 in minor units")
        if not isinstance(self.confirm_new_payee, bool):
            errors.append("confirm_new_payee must be a boolean")
        if (
            not isinstance(self.confirm_ttl_seconds, int)
            or self.confirm_ttl_seconds < 1
        ):
            errors.append("confirm_ttl_seconds must be an integer >= 1")
        if self.decay_halflife_days is not None and (
            not isinstance(self.decay_halflife_days, int)
            or self.decay_halflife_days < 1
            or self.confirm_above is None
        ):
            errors.append(
                "decay_halflife_days must be null or an integer >= 1 "
                "with confirm_above set"
            )
        if self.revalidate_after_days is not None and (
            not isinstance(self.revalidate_after_days, int)
            or self.revalidate_after_days < 1
            or self.revalidate_after_days > self.expires_in_days
        ):
            errors.append(
                "revalidate_after_days must be null or an integer in "
                "[1, expires_in_days]"
            )
        if errors:
            raise ValueError("invalid bounds: " + "; ".join(errors))


@dataclass
class Mandate:
    """A principal's grant of bounded spending authority to an agent."""

    principal: str
    agent: str
    bounds: Bounds
    mandate_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    # Newly generated issuance timestamps are integer-native milliseconds
    # (expressed in seconds for the float-seconds object model): normalization
    # is then the identity in both directions, so a credential is usable from
    # its issuance millisecond. Caller-supplied fractional timestamps are
    # normalized per the MMF v0.6 boundary rules instead.
    issued_at: float = field(default_factory=lambda: math.floor(time.time() * 1000) / 1000)
    revoked: bool = False
    # Timestamp of the latest principal revalidation signal (revalidate());
    # falls back to issued_at when never renewed. Only meaningful when
    # bounds.revalidate_after_days is set.
    revalidated_at: float | None = None
    parent_mandate_id: str | None = None
    _state: object = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    # Resolved parent (set by delegate()); the gate evaluates the whole chain.
    _parent: Mandate | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._state is None:
            from .state import InMemoryStore

            self._state = InMemoryStore()

    @property
    def expires_at(self) -> float:
        return self.issued_at + self.bounds.expires_in_days * 86400

    def expires_at_ms(self) -> int:
        """The expiry boundary in canonical integer milliseconds: floored
        from exact issuance-plus-window arithmetic, the identical value the
        credential layer signs. One boundary definition across signing,
        verification and enforcement (MMF v0.6 timestamp rule)."""
        from mandata.canon import expiry_ms_from
        return expiry_ms_from(self.issued_at, self.bounds.expires_in_days)

    def is_expired(self, at: float | None = None) -> bool:
        """Exclusive expiry boundary with a floored verification clock:
        expired when floor(now_ms) >= expiry_ms. Flooring the clock can never
        accept beyond the floored expiry, and the exclusive boundary matches
        the credential validity window exactly."""
        from mandata.canon import ms_floor
        now = time.time() if at is None else at
        return ms_floor(now) >= self.expires_at_ms()

    def chain(self) -> list[Mandate]:
        """This mandate followed by its resolved ancestors (leaf -> root).

        Stops at a cycle or an unresolvable parent; the gate detects both
        via ``resolve_chain`` and denies with ``INVALID_CHAIN``.
        """
        out, node, seen = [], self, set()
        while node is not None and id(node) not in seen:
            seen.add(id(node))
            out.append(node)
            node = node._parent
        return out

    def resolve_chain(self) -> tuple[list[Mandate], str | None]:
        """Return (resolvable prefix, structural error or None).

        The error is set when an ancestor link cannot be resolved
        (``parent_mandate_id`` set but no parent bound), when the resolved
        parent's identity differs from the declared ``parent_mandate_id``,
        when a parent object is attached with no declared parent identity,
        or the chain is cyclic — all deny with ``INVALID_CHAIN`` (MMF §5.1).
        """
        out, node, seen = [], self, set()
        while node is not None:
            if id(node) in seen:
                return out, "cyclic delegation chain"
            seen.add(id(node))
            out.append(node)
            if node._parent is not None:
                # The resolved object must BE the declared parent. v0.6 signs
                # parent_mandate_id into the credential, so enforcement has to
                # verify the object hierarchy actually embodies that identity:
                # a substituted ancestor would let evaluation run under the
                # wrong revocation status, budget state and restrictions.
                if not node.parent_mandate_id:
                    return out, "attached parent without declared parent identity"
                if node._parent.mandate_id != node.parent_mandate_id:
                    return out, (
                        f"resolved parent identity {node._parent.mandate_id} does not "
                        f"match declared parent {node.parent_mandate_id}"
                    )
            elif node.parent_mandate_id:
                return out, f"parent mandate {node.parent_mandate_id} unresolvable"
            node = node._parent
        return out, None

    def revoke(self) -> None:
        # Synchronised on the same lock as every state-dependent enforcement
        # check, so revocation and revalidation serialise in a total order:
        # whichever enters its critical section first linearises first.
        with self._lock:
            self.revoked = True

    def record(self, at: float, amount: int, tx_id: str | None = None) -> None:
        self._state.record(self.mandate_id, at, amount, tx_id or uuid.uuid4().hex)

    def spend_in_window(self, at: float) -> tuple[int, int]:
        since = at - self.bounds.budget_window_days * 86400
        return self._state.spend(self.mandate_id, since)


@dataclass(frozen=True)
class Decision:
    """The outcome of a mandate gate check.

    ``check`` is the normative MMF check identifier; ``reason`` is advisory,
    human-readable text. ``payee``/``amount``/``currency`` are exactly what
    the gate evaluated; adapters MUST settle only an instruction that
    ``binds()`` to them (MMF §5.5). ``replayed`` is true when the decision
    was returned from the idempotency ledger rather than evaluated;
    ``status`` is the transaction's lifecycle state (AUTHORIZED, SETTLED,
    VOIDED, DENIED or PENDING_CONFIRM) at the time of the call.

    ``dispatchable`` distinguishes currently executable authority from
    historical fact: a replayed decision reports what was originally
    authorized, but a pre-v0.6 or chain-mismatched authorization is
    historical-only and this flag is False. Callers never need to remember
    the migration rules themselves; claim() enforces the same boundary
    independently (MMF v0.6 migration rules).

    MMF v0.5 draft (clamp): ``amount`` is the **effective** amount — the
    amount authorized and reserved. When ``clamped`` is true the gate reduced
    an over-cap request to ``effective_cap``; ``requested_amount``,
    ``effective_amount`` and ``effective_cap`` are then all set, and
    ``check`` names the bound that adjusted the amount (``CAP_EXCEEDED``) —
    it is not a denial.
    """

    allowed: bool
    reason: str
    evidence: EvidenceRecord
    check: str = "WITHIN"
    tx_id: str = ""
    payee: str = ""
    amount: int | None = None
    currency: str | None = None
    replayed: bool = False
    status: str = ""
    dispatchable: bool = False
    clamped: bool = False
    requested_amount: int | None = None
    effective_amount: int | None = None
    effective_cap: int | None = None

    def binds(self, payee: str, amount: int, currency: str | None = None) -> bool:
        """True iff a settlement instruction matches what the gate approved
        and the authorization is still open (not yet settled or voided), so a
        retried request can never be settled twice."""
        return (
            self.allowed
            and self.status == "AUTHORIZED"
            and payee == self.payee
            and amount == self.amount
            and (currency is None or self.currency is None or currency == self.currency)
        )


@dataclass(frozen=True)
class EvidenceRecord:
    """An auditable record of a gate decision or lifecycle event.

    The canonical fields are covered by the hash; ``detail`` (advisory text)
    is not, so implementations may word it differently and still produce
    identical chains. ``signature`` is the gate's Ed25519 signature over the
    hash (authenticity, MMF §5.2); it is not part of the hash itself.
    """

    mandate_id: str
    agent: str
    payee: str
    amount: int | None
    allowed: bool
    check: str
    timestamp: float
    prev_hash: str
    detail: str = ""
    reference: str = ""
    tx_id: str = ""
    event: str = "DECISION"
    currency: str = ""
    status: str = ""
    signature: str = ""
    # MMF v0.5 draft: set on a clamped DECISION/REPLAY record. ``amount`` is
    # then the effective amount; the two below recover the request and the
    # cap applied. All three stay unset on every other record.
    clamped: bool = False
    requested_amount: int | None = None
    effective_cap: int | None = None
    # Intent/confirm draft: set on a REVALIDATED record — the full SHA-256
    # commitment to the complete canonical signed instruction. Hashed into
    # the record, so the chain commits byte-for-byte to the artifact as
    # presented; "" on every other record, which serialise identically.
    artifact_digest: str = ""
    # Destination-account draft: set on DECISION/REPLAY/CLAIM records for
    # requests carrying complete destination context when the log holds a
    # commitment key — the keyed HMAC commitment to the canonical
    # destination identity, bound to this record's mandate and transaction
    # identity. Hashed into the record like artifact_digest, so the chain
    # itself commits to the destination: removal or substitution of the
    # commitment invalidates the record hash, which is the whole point.
    # "" on every other record, which serialise identically.
    destination_commitment: str = ""
    # P6 draft: set on TRUST-ANCHOR records — the SHA-256 digest of the
    # trust-sequence anchor artifact bytes this record binds into the
    # production chain, giving one audit surface. Tagged in the canonical
    # form exactly like the other optional digests, so records without it
    # serialise byte-identically to v0.6.0.
    anchor_digest: str = ""

    def __post_init__(self) -> None:
        # Digest-valued canonical fields must be well-formed lowercase hex
        # SHA-256 digests when present. Beyond catching corruption early, the
        # format constraint is part of the canonical-ambiguity defense: the
        # optional-field positions are only unambiguous because tagged and
        # untagged appends cannot be length-crafted into one another.
        for value, name in (
            (self.artifact_digest, "artifact_digest"),
            (self.destination_commitment, "destination_commitment"),
            (self.anchor_digest, "anchor_digest"),
        ):
            if value and (
                len(value) != 64
                or not all(c in "0123456789abcdef" for c in value)
            ):
                raise ValueError(f"{name} must be a lowercase hex SHA-256 digest")
        # Permitted combinations: each digest binds a specific record purpose.
        # A REVALIDATED record is not a payment decision and carries no
        # destination; a decision-shaped record carries no revalidation
        # artifact. The exclusivity is a schema invariant, not a coincidence.
        if self.artifact_digest and self.event != "REVALIDATED":
            raise ValueError("artifact_digest is only valid on REVALIDATED records")
        if self.destination_commitment and self.event not in ("DECISION", "REPLAY", "CLAIM"):
            raise ValueError(
                "destination_commitment is only valid on DECISION, REPLAY or CLAIM records"
            )
        if self.artifact_digest and self.destination_commitment:
            raise ValueError("a record cannot carry both artifact and destination digests")
        # P6: the anchor reference is the whole content of its record type.
        if self.anchor_digest and self.event != "TRUST-ANCHOR":
            raise ValueError("anchor_digest is only valid on TRUST-ANCHOR records")
        if self.event == "TRUST-ANCHOR" and not self.anchor_digest:
            raise ValueError("a TRUST-ANCHOR record without its anchor reference is meaningless")
        if self.anchor_digest and (self.artifact_digest or self.destination_commitment):
            raise ValueError("a record cannot carry both anchor and other digests")

    @property
    def reason(self) -> str:
        """Backward-compatible alias: advisory detail, falling back to the check ID."""
        return self.detail or self.check

    def canonical_payload(self) -> str:
        """MMF §5.6 canonical serialization (v3) — identical bytes in every
        implementation.

        Each field is ``<UTF-8 byte length>:<UTF-8 bytes>`` and fields are
        joined by single ``|`` bytes (which are never parsed — the length
        makes the format self-delimiting, so a field value may legally
        contain ``|`` or any other byte). A malformed or adversarial input
        can therefore always be recorded instead of rejected for
        delimiter-sensitivity.
        """
        # Field order is normative. TIMESTAMP is the integer Unix-millisecond
        # value nearest the record timestamp (round-half-up on the IEEE-754
        # value — identical in every conforming language). REFERENCE carries
        # normative provenance such as a cancellation reference; "" when
        # absent. The advisory ``detail`` string is deliberately NOT hashed:
        # denial-reason prose is implementation-specific, while the payload
        # must be byte-identical across implementations.
        fields = [
            self.event,
            self.tx_id,
            self.mandate_id,
            self.agent,
            self.payee,
            str(self.amount) if is_minor_amount(self.amount) else "invalid",
            self.currency,
            "true" if self.allowed else "false",
            self.check,
            self.status,
            self.reference or "",
            str(math.floor(self.timestamp * 1000 + 0.5)),
        ]
        # MMF v0.5 draft: a clamped record inserts exactly three fields —
        # "true", requested_amount, effective_cap — immediately before
        # prev_hash. Records with clamped false serialize exactly as v0.3.24,
        # so every existing record hash stays byte-identical.
        if self.clamped:
            fields += ["true", str(self.requested_amount), str(self.effective_cap)]
        # Optional digest fields carry their field identity into the canonical
        # form. Length-prefixing prevents delimiter collisions but not
        # ambiguity between optional fields: two same-position digests would
        # otherwise serialize identically whichever field supplied them, so a
        # record could lose one commitment while keeping its hash. The domain
        # tag makes the two positions structurally distinct — a tagged append
        # is two fields, an untagged value can never collide with it because
        # length-prefixes make the field count self-evident in the bytes.
        # Both tags append only when their field is present, so records
        # without either digest serialize exactly as before.
        if self.artifact_digest:
            fields += ["MMF-ARTIFACT-DIGEST-v1", self.artifact_digest]
        if self.destination_commitment:
            fields += ["MMF-DEST-COMMIT-v1", self.destination_commitment]
        if self.anchor_digest:
            fields += ["MMF-TRUST-ANCHOR-v1", self.anchor_digest]
        fields.append(self.prev_hash)
        return lp_fields(*fields)

    @property
    def hash(self) -> str:
        return hashlib.sha256(self.canonical_payload().encode("utf-8")).hexdigest()
