"""P6 assurance evaluation (EXPERIMENTAL).

Two distinct machines live here, matching the contract's two separations.

The assurance rows: what a validated anchor artifact actually establishes.
Externally retained commitment (existence and anchored-prefix integrity),
verified structure under medium trust assumptions, independent consistency
under the deployment's witness policy, or insufficient evidence. The rows
are never flattened: witness-shaped bytes from untrusted witnesses are the
insufficient row, and the mere presence of witness material is nothing.

The assurance evaluation: whether validated, retained anchoring assurance
is sufficient for a decision being made now, as a pure function of retained
state, the commit state being decided on and trusted time. It performs no
network interaction, reads no files and consul nothing external, because
it exists to be called INSIDE authoritative transactions: the decision
consumes validated state, never live external interaction, exactly like
every other trusted input in the architecture.
"""

from __future__ import annotations

import dataclasses

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ..canon import canonical_bytes, entry, v_bytes, v_string
from .anchorpolicy import TrustedCadencePolicy, TrustedWitnessPolicy
from .store import validate_time_ms

WITNESS_SEPARATOR = "MMF-WITNESS-COSIGN-v1"

# Assurance rows, machine-readable.
ROW_INDEPENDENT = "independent-consistency"
ROW_STRUCTURE = "verified-structure"
ROW_EXISTENCE = "existence"
ROW_INSUFFICIENT = "insufficient"


"""Time-provenance tiers for freshness assurance. An authentic anchor does
not necessarily establish authenticated freshness: the recording time's
provenance decides what the freshness property may claim. The tier is a
required input to evaluation, never a default, because documentation alone
does not substitute for the distinction in the decision outcome."""

TIME_MEDIUM_AUTHENTICATED = "medium-authenticated"
TIME_VERIFIER_TRUSTED = "verifier-trusted"
TIME_OPERATOR_UNAUTHENTICATED = "operator-unauthenticated"
TIME_ABSENT = "absent"

TIME_PROVENANCES = frozenset(
    (TIME_MEDIUM_AUTHENTICATED, TIME_VERIFIER_TRUSTED, TIME_OPERATOR_UNAUTHENTICATED, TIME_ABSENT)
)
# Freshness arithmetic is permitted only for integrity-protected time.
_FRESHNESS_PERMITTED = frozenset((TIME_MEDIUM_AUTHENTICATED, TIME_VERIFIER_TRUSTED))


class AssuranceError(ValueError):
    """Malformed witness material or evaluation inputs."""


def witness_preimage(witness_identity: str, commitment: bytes) -> bytes:
    """The canonical domain-separated form a witness cosigns: the witness's
    own identity is inside the signed bytes, so a cosignature can never be
    transplanted across witnesses, and the commitment binding means never
    across anchors either."""
    return canonical_bytes(
        [
            entry("separator", *v_string(WITNESS_SEPARATOR)),
            entry("witness_identity", *v_string(witness_identity)),
            entry("commitment", *v_bytes(commitment)),
        ]
    )


def encode_witness_material(cosignatures: dict) -> bytes:
    """Canonical witness material: count-prefixed concatenation of full
    entries sorted byte-wise over the encoded form, the same discipline as
    the chain's proof encoding. Each entry names its witness under the
    signature bytes."""
    items = []
    for identity, signature in cosignatures.items():
        if not isinstance(identity, str) or not identity:
            raise AssuranceError("witness identities must be non-empty strings")
        if not isinstance(signature, bytes) or not signature:
            raise AssuranceError("witness signatures must be non-empty bytes")
        items.append(entry(identity, *v_bytes(signature)))
    items.sort()
    return str(len(items)).encode("ascii") + b":" + b"".join(items)


def parse_witness_material(material: bytes) -> dict:
    """Strict parse inverse to encode_witness_material. Malformed structure,
    truncation, duplicates or non-canonical ordering fail outright: witness
    material is adversarial input at exactly the boundary where assurance
    claims are decided."""
    if not isinstance(material, bytes) or not material:
        raise AssuranceError("witness material must be non-empty bytes")
    try:
        colon = material.index(b":")
        count = int(material[:colon])
    except (ValueError, IndexError) as exc:
        raise AssuranceError("witness material count prefix malformed") from exc
    entries = []
    pos = colon + 1
    for _ in range(count):
        try:
            c1 = material.index(b":", pos)
            name_len = int(material[pos:c1])
            name = material[c1 + 1 : c1 + 1 + name_len].decode()
            p2 = c1 + 1 + name_len
            c2 = material.index(b":", p2)
            tag_len = int(material[p2:c2])
            tag = material[c2 + 1 : c2 + 1 + tag_len]
            p3 = c2 + 1 + tag_len
            c3 = material.index(b":", p3)
            val_len = int(material[p3:c3])
            value = material[c3 + 1 : c3 + 1 + val_len]
            pos = c3 + 1 + val_len
        except (ValueError, IndexError) as exc:
            raise AssuranceError("witness material structure malformed") from exc
        entries.append((name, tag, value))
    if pos != len(material):
        raise AssuranceError("trailing bytes after witness material")
    out = {}
    encoded_forms = []
    for name, tag, value in entries:
        if tag != b"y":
            raise AssuranceError("witness entries must be byte values")
        if name in out:
            raise AssuranceError("duplicate witness entries are meaningless in a cosignature set")
        encoded = entry(name, b"y", value)
        encoded_forms.append(encoded)
        out[name] = bytes(value)
    if encoded_forms != sorted(encoded_forms):
        raise AssuranceError("witness material must be in canonical sorted order")
    if len(out) != count:
        raise AssuranceError("witness count mismatch")
    return out


@dataclasses.dataclass(frozen=True)
class WitnessEvaluation:
    quorum_satisfied: bool
    valid_trusted: tuple  # witness identities with valid trusted cosignatures
    invalid_trusted: tuple  # trusted witnesses whose signatures failed
    unknown: tuple  # witnesses the deployment does not trust; contributes nothing
    detail: str


def evaluate_witnesses(material: bytes | None, commitment: bytes, policy: TrustedWitnessPolicy) -> WitnessEvaluation:
    """Evaluate witness material against the deployment's witness policy.

    The presence of witness-shaped bytes establishes nothing: only valid
    cosignatures from configured witnesses count toward the quorum, unknown
    witnesses are noted and contribute zero, and invalid signatures from
    TRUSTED witnesses are noted distinctly because they are evidence of
    either corruption or active interference rather than mere absence."""
    if not isinstance(policy, TrustedWitnessPolicy):
        raise AssuranceError("witness evaluation requires the trusted deployment policy object")
    if policy.required_count == 0:
        return WitnessEvaluation(False, (), (), (), "the empty witness policy establishes nothing, honestly")
    if material is None:
        return WitnessEvaluation(False, (), (), (), "no witness material present")
    try:
        cosignatures = parse_witness_material(material)
    except AssuranceError as exc:
        return WitnessEvaluation(False, (), (), (), f"witness material malformed: {exc}")
    valid, invalid, unknown = [], [], []
    counted_keys = set()
    for identity, signature in cosignatures.items():
        key = policy.verify_key(identity)
        if key is None:
            unknown.append(identity)
            continue
        try:
            VerifyKey(key).verify(witness_preimage(identity, commitment), bytes(signature))
        except (BadSignatureError, ValueError, TypeError):
            invalid.append(identity)
            continue
        # Quorum counts distinct cryptographic authorities, not distinct
        # identifiers. Construction enforces key uniqueness mechanically, and
        # this deduplication is defence in depth for policy objects assembled
        # outside this implementation: one key never counts twice toward
        # quorum however many identities are wrapped around it.
        if bytes(key) in counted_keys:
            invalid.append(identity)
            continue
        counted_keys.add(bytes(key))
        valid.append(identity)
    satisfied = len(valid) >= policy.required_count
    detail = (
        f"{len(valid)} valid trusted cosignatures against a quorum of {policy.required_count}"
        if satisfied
        else f"insufficient: {len(valid)} valid trusted cosignatures against a quorum of {policy.required_count}"
    )
    return WitnessEvaluation(satisfied, tuple(sorted(valid)), tuple(sorted(invalid)), tuple(sorted(unknown)), detail)


@dataclasses.dataclass(frozen=True)
class AssuranceReport:
    """The four-row assurance table for one validated anchor. Rows are
    independent booleans plus the strongest established row as outcome;
    nothing is ever rounded up."""

    existence: bool
    verified_structure: bool
    independent_consistency: bool
    outcome: str
    detail: str


def assess_anchor_assurance(medium_proof_valid: bool, witness_evaluation: WitnessEvaluation | None, medium_structure_valid: bool = False) -> AssuranceReport:
    """Map validation facts onto the assurance rows.

    medium_proof_valid: the medium's timestamped commitment validates.
    medium_structure_valid: consistency evidence from the medium alone
    validates (the reference medium offers none; transparency integrations
    may). witness_evaluation: the policy evaluation, required for the
    independent row. Independent consistency requires existence: witness
    cosignatures over a commitment the medium never authenticated are
    witnesses to nothing."""
    existence = bool(medium_proof_valid)
    structure = existence and bool(medium_structure_valid)
    independent = existence and witness_evaluation is not None and witness_evaluation.quorum_satisfied
    if independent:
        outcome, detail = ROW_INDEPENDENT, "independent consistency assurance established under the witness policy"
    elif structure:
        outcome, detail = ROW_STRUCTURE, "verified structure under medium trust assumptions"
    elif existence:
        outcome, detail = ROW_EXISTENCE, "existence and anchored-prefix integrity"
    else:
        outcome, detail = ROW_INSUFFICIENT, "required assurance unavailable"
    return AssuranceReport(existence, structure, independent, outcome, detail)


@dataclasses.dataclass(frozen=True)
class AssuranceEvaluation:
    """The four independent properties of verification outcomes, never
    flattened. sufficient is true only when all four hold; consumers
    binding authority to anchoring assurance consume sufficiency, while
    diagnostics consume the properties."""

    availability: bool
    freshness: bool
    authenticity: bool
    consistency: bool
    sufficient: bool
    detail: str


def evaluate_assurance(
    max_anchored_position,
    anchor_recorded_ms,
    current_head: int,
    now_ms: int,
    policy: TrustedCadencePolicy,
    validation_ok: bool,
    consistency_ok: bool,
    time_provenance: str,
) -> AssuranceEvaluation:
    """Pure evaluation of retained assurance inside authoritative decisions.

    max_anchored_position: the highest position covered by a validated,
    retained anchor, or None when nothing validated is retained.
    anchor_recorded_ms: trusted verifier-side time the latest such anchor
    was validated and recorded. The time dimension measures verifier-side
    assurance currency, stated honestly: it is the deployment's own view of
    how stale its evidence is, because the deployment cannot know the
    operator's unanchored commit times better than its own observations.
    The count dimension is exact: current_head minus max_anchored_position
    is precisely the number of committed events no anchor covers.

    No network, no clock reads, no external state: strict integer trusted
    time comes in as a parameter, exactly as the store's own discipline."""
    validate_time_ms(now_ms)
    if time_provenance not in TIME_PROVENANCES:
        raise AssuranceError(
            "time provenance must be declared explicitly as one of the four tiers: "
            "the freshness property may never claim more than the recording time's provenance establishes"
        )
    if not isinstance(policy, TrustedCadencePolicy):
        raise AssuranceError("assurance evaluation requires the trusted cadence policy object")
    if isinstance(current_head, bool) or not isinstance(current_head, int) or current_head < 0:
        raise AssuranceError("current head must be a non-negative integer")
    if max_anchored_position is None:
        return AssuranceEvaluation(False, False, False, False, False, "no validated anchor is retained: assurance absent")
    if isinstance(max_anchored_position, bool) or not isinstance(max_anchored_position, int) or max_anchored_position < 1:
        raise AssuranceError("max anchored position must be a positive integer")
    if isinstance(anchor_recorded_ms, bool) or not isinstance(anchor_recorded_ms, int) or anchor_recorded_ms < 0:
        raise AssuranceError("anchor recording time must be a non-negative integer millisecond value")
    if max_anchored_position > current_head:
        # Anchored beyond the commit state means the states being compared
        # are inconsistent: that is not freshness failure but input confusion,
        # and it fails closed as insufficient rather than computing nonsense.
        return AssuranceEvaluation(True, False, bool(validation_ok), bool(consistency_ok), False, "anchored position exceeds the commit state: inconsistent inputs fail closed")
    availability = True
    authenticity = bool(validation_ok)
    consistency = bool(consistency_ok)
    unanchored_count = current_head - max_anchored_position
    unanchored_ms = now_ms - anchor_recorded_ms
    if unanchored_ms < 0:
        # A recording time in the future of the evaluation clock is
        # inconsistent input, and negative elapsed time would otherwise
        # satisfy every freshness bound trivially: this is exactly how a
        # forged or corrupted timestamp manufactures freshness. Refused
        # closed, and said plainly.
        return AssuranceEvaluation(
            True, False, bool(validation_ok), bool(consistency_ok), False,
            f"anchor recording time {anchor_recorded_ms}ms is future-dated relative to evaluation time {now_ms}ms: inconsistent, freshness refused",
        )
    if time_provenance not in _FRESHNESS_PERMITTED:
        # Unauthenticated or absent recording time: integrity verification
        # stands on its own, but freshness is unestablished as a matter of
        # evidence, not of arithmetic. Where the deployment's policy requires
        # freshness, insufficient time provenance must produce insufficient
        # assurance: the property reads false because it is unestablished,
        # and the detail says exactly why rather than borrowing the count or
        # elapsed-time vocabulary of a measurement that was never meaningfully
        # taken.
        return AssuranceEvaluation(
            availability,
            False,
            authenticity,
            consistency,
            False,
            f"time provenance {time_provenance!r} is insufficient: freshness unestablished "
            "(integrity verification unaffected)",
        )
    freshness = unanchored_count <= policy.max_unanchored_events and unanchored_ms <= policy.max_unanchored_ms
    sufficient = availability and freshness and authenticity and consistency
    detail = (
        f"unanchored count {unanchored_count} against limit {policy.max_unanchored_events}, "
        f"unanchored elapsed {unanchored_ms}ms against limit {policy.max_unanchored_ms}ms"
    )
    return AssuranceEvaluation(availability, freshness, authenticity, consistency, sufficient, detail)
