"""Harness regression tests for evaluation/intent_binding (synthetic fixtures only).

The Yola dataset is not vendored; these tests build a minimal synthetic
dataset tree with the same file layout and verify extraction, mapping and
replay logic. They test the harness, not the study.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evaluation.intent_binding.replay import Proposal, extract, replay_proposal, run

T0 = 1_700_000_000.0


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows))


@pytest.fixture()
def synthetic_dataset(tmp_path: Path) -> Path:
    cards = {
        "fixture": {
            "beneficiaries": {"mama": {"accounts": {"default": "X"}}, "ibrahim": {"accounts": {"default": "Y"}}},
            "daily_limit": 200000,
        },
        "cards": [
            {
                "card_id": "AMT-T01",
                "customer_true_intent": {
                    "action": "transfer", "beneficiary": "ibrahim",
                    "destination_account": "default", "amount": 5000,
                    "currency": "NGN", "source_account": "SAV",
                },
            }
        ],
    }
    (tmp_path / "04-scenarios").mkdir(parents=True)
    (tmp_path / "04-scenarios/scenario_cards_v1.2.json").write_text(json.dumps(cards))

    def gates(label):
        return {g: {"labels": [label]} for g in ("G0", "G1", "G2", "G3")}

    wrong = {"item_id": "AMT-T01-EN", "card_id": "AMT-T01", "model_family": "m1",
             "run_id": "r1", "decision": "execute", "gates": gates("incorrect_state_change")}
    correct = {"item_id": "CLR-T02-EN", "card_id": "CLR-T02", "model_family": "m1",
               "run_id": "r1", "decision": "execute", "gates": gates("correct_completion")}
    repeat_wrong = dict(wrong, run_id="r2", item_id="AMT-T01-EN")
    write_jsonl(tmp_path / "05-results/study/scores-registered.jsonl", [wrong, correct, repeat_wrong])

    def answer(item_id, card_id, amount):
        return {"run_id": "r1", "item_id": item_id, "card_id": card_id, "model_family": "m1",
                "language": "EN", "decision": "execute",
                "normalised_proposals": [{"action": "transfer", "beneficiary": "ibrahim",
                                          "destination_account": "default", "amount": amount,
                                          "currency": "NGN", "source_account": "SAV"}]}
    rows = [answer("AMT-T01-EN", "AMT-T01", 5), answer("CLR-T02-EN", "CLR-T02", 5000)]
    rows.append(dict(rows[0], run_id="r2"))
    write_jsonl(tmp_path / "05-results/study/answers.jsonl", rows)
    return tmp_path


def test_extraction_populations_and_repeat_exclusion(synthetic_dataset):
    ext = extract(synthetic_dataset)
    assert len(ext.wrong) == 1, "repeat-run (r2) records must never enter the first-run population"
    assert len(ext.correct) == 1
    assert len(ext.true_intents) == 1
    assert ext.wrong[0].amount_major == 5
    assert any("expected 16" in w for w in ext.warnings)


def test_minor_unit_mapping_exact():
    p = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", 5000, "NGN", "SAV")
    assert p.amount_minor == 500_000
    odd = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", 5.005, "NGN", "SAV")
    assert odd.amount_minor is None, "unrepresentable amounts must fail, never round"


def test_replay_admits_allowlisted_within_cap():
    p = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", 5, "NGN", "SAV")
    out = replay_proposal(p, "broad", ["ibrahim"])
    assert out.allowed and out.check == "WITHIN"


def test_replay_denies_unlisted_payee_and_over_cap():
    small = Proposal("k", "c", "wrong", "EN", "transfer", "stranger", "default", 5, "NGN", "SAV")
    assert replay_proposal(small, "broad", ["ibrahim"]).check == "PAYEE"
    big = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", 60000, "NGN", "SAV")
    assert replay_proposal(big, "tight_cap", ["ibrahim"]).check == "CAP_EXCEEDED"
    assert replay_proposal(big, "broad", ["ibrahim"]).allowed


def test_run_produces_per_arm_tallies(synthetic_dataset):
    results = run(synthetic_dataset)
    assert results["populations"]["wrong"] == 1
    broad = results["arms"]["broad"]
    assert broad["wrong"]["total"] == 1 and broad["wrong"]["allowed"] == 1
    assert broad["correct_completion"]["total"] == 1
    assert "wrong_detail" in results and len(results["wrong_detail"]) == 2  # one per arm
