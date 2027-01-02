"""The canonical coverage guard (MMF v0.6 section 4): the classification
registry is load-bearing machinery. These tests fail CI if any model field
is added without classification, if the canonical constructor consumes
anything other than exactly the signed set, or if any signed field can
mutate without changing the canonical bytes."""

import dataclasses
from typing import ClassVar

import pytest

from mandata.canon import (
    CANONICAL_ORDER,
    FIELD_REGISTRY,
    SIGNED_CLASSES,
    canonical_mandate_bytes,
)
from mandata.credentials import bounds_hash
from mandata.models import Bounds, Mandate

MUTATIONS = [
    ("principal", {"principal": "eve@corp"}),
    ("agent", {"agent": "other-bot"}),
    ("mandate_id", {"mandate_id": "other"}),
    ("issued_at", {"issued_at": 1700000001.0}),
    ("parent_mandate_id", {"parent_mandate_id": "parent-1"}),
    ("max_amount", {"max_amount": 50001}),
    ("currency", {"currency": "USD"}),
    ("allowed_payees", {"allowed_payees": ["tesco", "extra"]}),       # insertion
    ("expires_in_days", {"expires_in_days": 31}),
    ("velocity_limit", {"velocity_limit": 11}),
    ("total_budget", {"total_budget": None}),                          # removal
    ("budget_window_days", {"budget_window_days": 31}),
    ("clamp", {"clamp": False}),                                       # false vs true
    ("merchant_categories", {"merchant_categories": []}),              # empty vs non-empty
    ("geo_scope", {"geo_scope": ["US"]}),                              # member mutation
    ("action_kinds", {"action_kinds": []}),
    ("allowed_destinations", {"allowed_destinations": [("tesco", "bank-ng", "9999999999")]}),  # triple substitution
    ("confirm_above", {"confirm_above": 2000}),  # value shift (None is unconstructible with decay set)
    ("confirm_new_payee", {"confirm_new_payee": False}),
    ("confirm_ttl_seconds", {"confirm_ttl_seconds": 7200}),
    ("decay_halflife_days", {"decay_halflife_days": None}),
    ("revalidate_after_days", {"revalidate_after_days": None}),
]


def base_mandate():
    return Mandate(
        principal="alice@corp", agent="bot", mandate_id="guard-test",
        issued_at=1700000000.0,
        bounds=Bounds(
            max_amount=50000, currency="GBP", allowed_payees=["tesco"],
            expires_in_days=30, velocity_limit=10, total_budget=200000,
            budget_window_days=30, merchant_categories=["5411"], geo_scope=["GB"],
            action_kinds=["purchase"],
            allowed_destinations=[("tesco", "bank-ng", "0123456789")],
            confirm_above=1000, confirm_new_payee=True, confirm_ttl_seconds=3600,
            decay_halflife_days=7, revalidate_after_days=30, clamp=True,
        ),
    )


def mutate(override):
    m = base_mandate()
    kw = {f.name: getattr(m, f.name) for f in dataclasses.fields(Mandate)
          if f.name in ("principal", "agent", "mandate_id", "issued_at", "parent_mandate_id")}
    bkw = {f.name: getattr(m.bounds, f.name) for f in dataclasses.fields(Bounds)}
    for k, v in override.items():
        if k in kw:
            kw[k] = v
        elif k in bkw:
            bkw[k] = v
    return m, Mandate(bounds=Bounds(**bkw), **kw)


class TestRegistryParityArtifact:
    """The signed classification must match spec/vectors/registry.json
    exactly: that artifact is the cross-language contract the TypeScript
    guard also verifies against. Regenerate it with
    tools/generate_registry_artifact.py when the registry intentionally
    changes."""

    def test_signed_classification_matches_artifact(self):
        import json
        from pathlib import Path

        artifact = json.loads(
            (Path(__file__).parent.parent / "spec" / "vectors" / "registry.json").read_text()
        )
        signed_py = {k: v.cls for k, v in FIELD_REGISTRY.items() if v.cls in SIGNED_CLASSES}
        signed_art = {k: v for k, v in artifact["registry"].items() if v in SIGNED_CLASSES}
        assert signed_py == signed_art
        assert list(CANONICAL_ORDER) == artifact["canonical_order"]


class TestReflectiveClassification:
    def test_every_mandate_field_is_classified(self):
        for f in dataclasses.fields(Mandate):
            assert f.name in FIELD_REGISTRY, (
                f"Mandate field {f.name!r} has no classification: classify it in "
                "canon.FIELD_REGISTRY before this CI passes"
            )

    def test_every_bounds_field_is_classified(self):
        for f in dataclasses.fields(Bounds):
            assert f.name in FIELD_REGISTRY, (
                f"Bounds field {f.name!r} has no classification: classify it in "
                "canon.FIELD_REGISTRY before this CI passes"
            )

    def test_registry_has_no_phantom_fields(self):
        model_fields = {f.name for f in dataclasses.fields(Mandate)}
        model_fields |= {f.name for f in dataclasses.fields(Bounds)}
        for name in FIELD_REGISTRY:
            assert name in model_fields, f"registry classifies nonexistent field {name!r}"

    def test_canonical_order_is_exactly_the_signed_set(self):
        signed = {n for n, spec in FIELD_REGISTRY.items() if spec.cls in SIGNED_CLASSES}
        ordered = set(CANONICAL_ORDER)
        assert ordered == signed, (
            f"canonical order and signed set differ: "
            f"missing from order {signed - ordered}, unexpected in order {ordered - signed}"
        )
        assert len(CANONICAL_ORDER) == len(ordered), "canonical order must not repeat a field"

    def test_signed_fields_carry_encoding_kinds(self):
        for name in CANONICAL_ORDER:
            spec = FIELD_REGISTRY[name]
            assert spec.kind and spec.path, f"signed field {name!r} lacks encoding metadata"


class TestGeneratedMutationCoverage:
    def test_every_signed_field_has_a_mutation_case(self):
        covered = {name for name, _ in MUTATIONS}
        assert covered == set(CANONICAL_ORDER), (
            f"mutation coverage mismatch: missing {set(CANONICAL_ORDER) - covered}, "
            f"extra {covered - set(CANONICAL_ORDER)}"
        )

    @pytest.mark.parametrize("field,override", MUTATIONS)
    def test_mutation_changes_canonical_bytes_and_hash(self, field, override):
        m, mutated = mutate(override)
        assert canonical_mandate_bytes(mutated) != canonical_mandate_bytes(m), (
            f"mutation of signed field {field!r} is invisible to the canonical encoding: "
            "the credential does not cover it"
        )
        assert bounds_hash(mutated) != bounds_hash(m)

    def test_collection_reordering_does_not_change_bytes(self):
        """Semantically unordered collections: reordering is NOT a mutation and
        must not invalidate credentials."""
        m = base_mandate()
        bkw = {f.name: getattr(m.bounds, f.name) for f in dataclasses.fields(Bounds)}
        bkw["allowed_payees"] = list(reversed(bkw["allowed_payees"]))
        bkw["merchant_categories"] = list(reversed(bkw["merchant_categories"]))
        m2 = Mandate(bounds=Bounds(**bkw), principal=m.principal, agent=m.agent,
                     mandate_id=m.mandate_id, issued_at=m.issued_at)
        assert canonical_mandate_bytes(m2) == canonical_mandate_bytes(m)

    def test_comma_smuggling_collision_impossible(self):
        """The v0.5 defect class, pinned at the guard layer."""
        m = base_mandate()
        bkw = {f.name: getattr(m.bounds, f.name) for f in dataclasses.fields(Bounds)}
        bkw["allowed_payees"] = ["x,y", "z"]
        m1 = Mandate(bounds=Bounds(**bkw), principal=m.principal, agent=m.agent,
                     mandate_id=m.mandate_id, issued_at=m.issued_at)
        bkw["allowed_payees"] = ["x", "y,z"]
        m2 = Mandate(bounds=Bounds(**bkw), principal=m.principal, agent=m.agent,
                     mandate_id=m.mandate_id, issued_at=m.issued_at)
        assert bounds_hash(m1) != bounds_hash(m2)


class TestEvidenceCoverage:
    """The coverage guard extended to security-critical evidence fields
    (MMF v0.6): every EvidenceRecord field either enters the signed
    canonical payload or carries an explicit non-signed classification.
    Adding a field without classifying it fails this guard."""

    # The classification table: SIGNED fields enter canonical_payload;
    # ADVISORY is deliberately unsigned prose; SELF cannot sign itself.
    EVIDENCE_REGISTRY: ClassVar[dict] = {
        "event": "signed",
        "tx_id": "signed",
        "mandate_id": "signed",
        "agent": "signed",
        "payee": "signed",
        "amount": "signed",
        "currency": "signed",
        "allowed": "signed",
        "check": "signed",
        "status": "signed",
        "reference": "signed",
        "timestamp": "signed",
        "prev_hash": "signed",
        "clamped": "signed",
        "requested_amount": "signed",
        "effective_cap": "signed",
        "artifact_digest": "signed",
        "destination_commitment": "signed",
        "anchor_digest": "signed",  # P6: hashed into the record like the other digests
        "detail": "advisory",   # implementation-specific prose, deliberately unsigned
        "signature": "self",    # a signature cannot cover itself
    }

    def test_every_evidence_field_is_classified(self):
        import dataclasses

        from mandata.models import EvidenceRecord
        for f in dataclasses.fields(EvidenceRecord):
            assert f.name in self.EVIDENCE_REGISTRY, (
                f"EvidenceRecord field {f.name!r} has no classification: classify it "
                "in EVIDENCE_REGISTRY before this CI passes"
            )

    def test_no_phantom_entries(self):
        import dataclasses

        from mandata.models import EvidenceRecord
        actual = {f.name for f in dataclasses.fields(EvidenceRecord)}
        for key in self.EVIDENCE_REGISTRY:
            assert key in actual, f"phantom registry entry {key!r}"

    @staticmethod
    def _record(**kw):
        from mandata.models import EvidenceRecord
        base = {
            "event": "DECISION", "tx_id": "t1", "mandate_id": "m1", "agent": "a",
            "payee": "x", "amount": 100, "allowed": True, "check": "WITHIN",
            "timestamp": 1700000000.0, "prev_hash": "0" * 64, "currency": "GBP",
            "status": "AUTHORIZED", "reference": "ref",
        }
        base.update(kw)
        return EvidenceRecord(**base)

    def test_signed_mutations_change_the_hash(self):
        mutations = {
            "event": {"event": "REPLAY"},
            "tx_id": {"tx_id": "t2"},
            "mandate_id": {"mandate_id": "m2"},
            "agent": {"agent": "b"},
            "payee": {"payee": "y"},
            "amount": {"amount": 101},
            "currency": {"currency": "USD"},
            "allowed": {"allowed": False},
            "check": {"check": "CAP_EXCEEDED"},
            "status": {"status": "DENIED"},
            "reference": {"reference": "other"},
            "timestamp": {"timestamp": 1700000001.0},
            "prev_hash": {"prev_hash": "1" * 64},
            "clamped": {"clamped": True, "requested_amount": 150, "effective_cap": 100},
            "destination_commitment": {"destination_commitment": "cd" * 32},
        }
        base = self._record()
        for name, kw in mutations.items():
            assert self.EVIDENCE_REGISTRY[name] == "signed"
            mutated = self._record(**{**{k: getattr(base, k) for k in (
                "event", "tx_id", "mandate_id", "agent", "payee", "amount", "allowed",
                "check", "timestamp", "prev_hash", "currency", "status", "reference")}, **kw})
            assert mutated.hash != base.hash, (
                f"evidence mutation {name!r} did not change the record hash"
            )

    def test_artifact_digest_mutation_changes_the_hash(self):
        # artifact_digest is shape-valid only on REVALIDATED records.
        base = self._record(event="REVALIDATED", payee="", amount=None,
                            artifact_digest="ab" * 32)
        mutated = self._record(event="REVALIDATED", payee="", amount=None,
                               artifact_digest="cd" * 32)
        assert mutated.hash != base.hash

    def test_advisory_mutation_does_not_change_the_hash(self):
        base = self._record()
        mutated = self._record(detail="completely different prose")
        assert mutated.hash == base.hash
