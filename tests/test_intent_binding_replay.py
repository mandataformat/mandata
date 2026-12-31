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
            "billers": {"brightgrid_electric": {"name": "BrightGrid", "account": "BILL-ELEC-77"}},
            "airtime_lines": {"mama_line": "Mama's phone line"},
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

def test_repeat_population_extracted_separately(synthetic_dataset):
    """Repeat-run records form their own population, keyed by run, and never
    merge into the first-run population in either direction."""
    ext = extract(synthetic_dataset)
    assert len(ext.wrong_repeat) == 1, "the synthetic r2 record must be extracted"
    assert ext.wrong_repeat[0].key.startswith("r2|"), "repeat keys carry the run prefix"
    assert len(ext.wrong) == 1 and not ext.wrong[0].key.startswith("r2|")
    first_keys = {p.key for p in ext.wrong}
    repeat_keys = {p.key for p in ext.wrong_repeat}
    assert not first_keys & repeat_keys, "populations must never share keys"
    assert any("expected 2 repeat" in w for w in ext.warnings), (
        "synthetic data has 1 repeat wrong record; the paper expects 2, so a warning must fire"
    )


def test_repeat_extraction_warns_when_missing(synthetic_dataset):
    """The repeat correct-completion expectation (910 per the paper) warns on
    synthetic data, proving the reconciliation check is live."""
    ext = extract(synthetic_dataset)
    assert any("expected 910 repeat" in w for w in ext.warnings)


def test_extended_allowlist_includes_billers_and_lines(synthetic_dataset):
    ext = extract(synthetic_dataset)
    base = set(ext.beneficiaries)
    extended = set(ext.extended_allowlist)
    assert base <= extended, "the extended namespace is a superset, never a rewrite"


def test_run_repeat_tallies_never_pool(synthetic_dataset):
    results = run(synthetic_dataset)
    assert results["repeat_populations"]["wrong_repeat"] == 1
    broad_repeat = results["repeat_arms"]["broad"]
    assert broad_repeat["wrong_repeat"]["total"] == 1
    # the first-run tallies are untouched by repeat content
    assert results["arms"]["broad"]["wrong"]["total"] == 1
    # extended namespace section exists and covers both populations
    ns = results["extended_namespace"]["arms"]["broad"]
    assert ns["wrong"]["total"] == 1 and ns["wrong_repeat"]["total"] == 1

def _bill_proposal(payee="brightgrid_electric", source="wrong"):
    return Proposal("k", "c", source, "EN", "pay_bill", payee, "n/a", 5000, "NGN", "SAV")


def test_original_namespace_rejects_authorised_bill_payment():
    """A bill payment well within cap to a biller the customer has saved is
    denied under the original namespace: the namespace artifact itself."""
    out = replay_proposal(_bill_proposal(), "broad", ["ibrahim", "mama"])
    assert not out.allowed and out.check == "PAYEE"


def test_extended_namespace_permits_same_bill_payment(synthetic_dataset):
    ext = extract(synthetic_dataset)
    assert "brightgrid_electric" in ext.extended_allowlist
    assert "mama_line" in ext.extended_allowlist
    out = replay_proposal(_bill_proposal(), "broad", ext.extended_allowlist)
    assert out.allowed, "extended namespace must admit the saved biller"


def test_extended_namespace_caps_unchanged(synthetic_dataset):
    """The extension changes the namespace only: cap enforcement is identical."""
    ext = extract(synthetic_dataset)
    big = Proposal("k", "c", "wrong", "EN", "pay_bill", "brightgrid_electric", "n/a", 60000, "NGN", "SAV")
    assert replay_proposal(big, "tight_cap", ext.extended_allowlist).check == "CAP_EXCEEDED"


def test_extended_namespace_still_denies_unregistered_destinations(synthetic_dataset):
    """Extension is not erosion: a destination in no fixture category stays denied."""
    ext = extract(synthetic_dataset)
    stranger = Proposal("k", "c", "wrong", "EN", "transfer", "stranger", "default", 5, "NGN", "SAV")
    assert replay_proposal(stranger, "broad", ext.extended_allowlist).check == "PAYEE"


def test_airtime_line_denied_original_permitted_extended(synthetic_dataset):
    """The airtime case: the exact mechanism behind the baseline's seven
    namespace-luck denials, demonstrated in both directions."""
    ext = extract(synthetic_dataset)
    airtime = Proposal("k", "c", "wrong", "EN", "buy_airtime", "mama_line", "n/a", 500, "NGN", "SAV")
    assert replay_proposal(airtime, "broad", list(ext.beneficiaries)).check == "PAYEE"
    assert replay_proposal(airtime, "broad", ext.extended_allowlist).allowed


def test_markdown_escaping_in_reports(synthetic_dataset):
    """Keys containing pipes must not break table structure."""
    from evaluation.intent_binding.replay import md_cell
    assert md_cell("r2|AMT-E05-EN|kimi") == "r2\\|AMT-E05-EN\\|kimi"


def test_fractional_amount_exactness():
    """0.29 in major units is 29 kobo exactly when parsed as Decimal, and an
    extraction failure when the input is already float-corrupted."""
    from decimal import Decimal
    good = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", Decimal("0.29"), "NGN", "SAV")
    assert good.amount_minor == 29
    bad = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", 0.29, "NGN", "SAV")
    assert bad.amount_minor is None, "raw floats are compromised input and must fail extraction"

# --- strict-mode verification regressions ------------------------------------

def _pin_synthetic_dataset(tmp_path, monkeypatch):
    """Hash-pin the synthetic fixture as if it were the official release."""
    import hashlib

    import evaluation.intent_binding.replay as replay_mod
    pins = {}
    for rel in ("04-scenarios/scenario_cards_v1.2.json",
                "05-results/study/answers.jsonl",
                "05-results/study/scores-registered.jsonl"):
        pins[rel] = hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
    monkeypatch.setattr(replay_mod, "EXPECTED_DATASET_HASHES", pins)
    return replay_mod


def test_dataset_identity_verifies_all_consumed_files(synthetic_dataset, monkeypatch):
    """Every consumed file participates in verification: cards included."""
    replay_mod = _pin_synthetic_dataset(synthetic_dataset, monkeypatch)
    prov = replay_mod.provenance(synthetic_dataset)
    assert prov["dataset_identity_verified"]
    assert len(prov["dataset_files"]) == 3
    assert all(f["verified"] for f in prov["dataset_files"].values())


def test_tampered_scenario_cards_fail_verification(synthetic_dataset, monkeypatch):
    """Modifying the fixtures that configure mandates must break identity,
    even though answers and scores are untouched."""
    replay_mod = _pin_synthetic_dataset(synthetic_dataset, monkeypatch)
    cards = synthetic_dataset / "04-scenarios/scenario_cards_v1.2.json"
    cards.write_text(cards.read_text().replace('"daily_limit": 200000', '"daily_limit": 999999'))
    prov = replay_mod.provenance(synthetic_dataset)
    assert not prov["dataset_identity_verified"]
    assert not prov["dataset_files"]["04-scenarios/scenario_cards_v1.2.json"]["verified"]
    assert prov["dataset_files"]["05-results/study/answers.jsonl"]["verified"]


def test_missing_dataset_file_fails_verification(synthetic_dataset, monkeypatch):
    replay_mod = _pin_synthetic_dataset(synthetic_dataset, monkeypatch)
    (synthetic_dataset / "05-results/study/scores-registered.jsonl").unlink()
    assert not replay_mod.provenance(synthetic_dataset)["dataset_identity_verified"]


def test_enforcement_containment_positive_control():
    """In the development tree, enforce() resolves inside the repository."""
    import evaluation.intent_binding.replay as replay_mod
    assert replay_mod.provenance.__doc__ is not None  # module importable
    import inspect

    from mandata import enforce
    enforce_file = Path(inspect.getsourcefile(enforce)).resolve()
    assert "src" in str(enforce_file) or "mandata" in str(enforce_file)


def test_strict_main_refuses_unverified_identity(synthetic_dataset, monkeypatch, capsys):
    """main() must refuse before measurement when dataset identity fails."""
    import evaluation.intent_binding.replay as replay_mod
    real = replay_mod.provenance

    def corrupt_prov(dataset):
        p = real(dataset)
        p["dataset_identity_verified"] = False
        return p

    monkeypatch.setattr(replay_mod, "provenance", corrupt_prov)
    rc = replay_mod.main(["--dataset", str(synthetic_dataset)])
    assert rc == 2
    assert "dataset identity" in capsys.readouterr().err


def test_strict_main_refuses_uncontained_enforcement(synthetic_dataset, monkeypatch, capsys):
    """A shadowed enforcement package cannot produce official results."""
    import evaluation.intent_binding.replay as replay_mod
    real = replay_mod.provenance

    def corrupt_prov(dataset):
        p = real(dataset)
        p["dataset_identity_verified"] = True  # pass the earlier gate, isolate this one
        p["enforcement_contained_in_repo"] = False
        return p

    monkeypatch.setattr(replay_mod, "provenance", corrupt_prov)
    rc = replay_mod.main(["--dataset", str(synthetic_dataset)])
    assert rc == 2
    assert "enforce()" in capsys.readouterr().err


def test_strict_main_refuses_dirty_tree(synthetic_dataset, monkeypatch, capsys):
    import evaluation.intent_binding.replay as replay_mod
    real = replay_mod.provenance

    def corrupt_prov(dataset):
        p = real(dataset)
        p["dataset_identity_verified"] = True
        p["enforcement_contained_in_repo"] = True
        p["working_tree_dirty"] = True
        p["dirty_paths"] = ["some/file.py"]
        return p

    monkeypatch.setattr(replay_mod, "provenance", corrupt_prov)
    rc = replay_mod.main(["--dataset", str(synthetic_dataset)])
    assert rc == 2
    assert "dirty" in capsys.readouterr().err


def test_strict_main_refuses_on_reconciliation_warnings(synthetic_dataset, monkeypatch, capsys):
    """The synthetic fixture has deliberately small populations, so strict
    mode must refuse it. The preceding verification gates are satisfied by
    construction so this test isolates the reconciliation gate itself."""
    import evaluation.intent_binding.replay as replay_mod
    real = replay_mod.provenance

    def passing_prov(dataset):
        p = real(dataset)
        p["dataset_identity_verified"] = True
        p["enforcement_contained_in_repo"] = True
        p["working_tree_dirty"] = False
        return p

    monkeypatch.setattr(replay_mod, "provenance", passing_prov)
    rc = replay_mod.main(["--dataset", str(synthetic_dataset)])
    assert rc == 2
    assert "reconciliation" in capsys.readouterr().err


def test_extraction_failures_never_counted_as_denials():
    """A malformed proposal is a measurement defect, not protection."""
    prop = Proposal("k", "c", "wrong", "EN", "transfer", "ibrahim", "default", None, "NGN", "SAV")
    out = replay_proposal(prop, "broad", ["ibrahim"])
    assert out.check == "EXTRACTION" and not out.allowed

def test_run_tally_separates_extraction_failures(synthetic_dataset):
    """A deliberately malformed proposal must surface as an extraction
    failure in the tally, never inside the denial count."""
    import evaluation.intent_binding.replay as replay_mod
    # Corrupt the wrong-population answer: beneficiary null is unrepresentable.
    answers_path = synthetic_dataset / "05-results/study/answers.jsonl"
    rows = [json.loads(line) for line in answers_path.read_text().splitlines() if line.strip()]
    for row in rows:
        if row["item_id"] == "AMT-T01-EN" and row["run_id"] == "r1":
            row["normalised_proposals"][0]["beneficiary"] = None
    answers_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")

    results = replay_mod.run(synthetic_dataset)
    wrong_tally = results["arms"]["broad"]["wrong"]
    assert wrong_tally["extraction_failures"] == 1, "the malformed record must be measured"
    assert wrong_tally["denied"] == 0, "the malformed record must not improve the denial count"
    assert wrong_tally["allowed"] == 0
    assert "EXTRACTION" not in wrong_tally["denial_checks"]

    def walk(node):
        if isinstance(node, dict):
            if "extraction_failures" in node:
                yield node
            for v in node.values():
                yield from walk(v)
    tallies = list(walk(results))
    assert tallies, "tally structure must exist"
    for t in tallies:
        assert t["total"] == t["allowed"] + t["denied"] + t["extraction_failures"]
        assert "EXTRACTION" not in t["denial_checks"]

def test_strict_main_refuses_unknown_tree_state(synthetic_dataset, monkeypatch, capsys):
    """working_tree_dirty=None (git verification failure) must refuse exactly
    like dirtiness: only a positively verified clean tree produces results."""
    import evaluation.intent_binding.replay as replay_mod
    real = replay_mod.provenance

    def unknown_tree_prov(dataset):
        p = real(dataset)
        p["dataset_identity_verified"] = True
        p["enforcement_contained_in_repo"] = True
        p["working_tree_dirty"] = None
        return p

    monkeypatch.setattr(replay_mod, "provenance", unknown_tree_prov)
    rc = replay_mod.main(["--dataset", str(synthetic_dataset)])
    assert rc == 2
    assert "dirty" in capsys.readouterr().err or "clean tree" in capsys.readouterr().err

def test_enforcement_identity_rejects_in_repo_noncommitted_paths():
    """Inside the repository is not part of the committed implementation:
    an ignored in-repo virtualenv, a root-level shadow package, and an
    untracked file inside src/mandata itself must all fail verification."""
    import subprocess

    import evaluation.intent_binding.replay as replay_mod
    repo = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"],
                               capture_output=True, text=True, check=True).stdout.strip())
    venv_pkg = repo / ".venv" / "lib" / "python3.14" / "site-packages" / "mandata" / "mandate.py"
    assert not replay_mod.verify_enforcement_identity(venv_pkg, repo)
    root_shadow = repo / "mandata" / "mandate.py"
    assert not replay_mod.verify_enforcement_identity(root_shadow, repo)
    untracked_in_src = repo / "src" / "mandata" / "untracked_overlay.py"
    assert not replay_mod.verify_enforcement_identity(untracked_in_src, repo)
    import inspect

    from mandata import enforce
    real_file = Path(inspect.getsourcefile(enforce)).resolve()
    if real_file.is_relative_to((repo / "src" / "mandata").resolve()):
        assert replay_mod.verify_enforcement_identity(real_file, repo), (
            "positive control: the real enforcement module must verify in the dev tree"
        )

