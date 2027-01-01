"""The contamination guard must catch what it exists to catch (issue #104).

A clean run proves nothing if the detectors are inert, so these tests build
synthetic repositories containing each violation shape and require the guard
to fail, alongside requiring it to pass on both a clean synthetic tree and
the real repository.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "tools"))
import check_dataset_contamination as guard


def make_repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "README.md").write_text("clean file\n")
    subprocess.run(["git", "add", "README.md"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=tmp_path, check=True, capture_output=True)
    return tmp_path


def commit_file(repo: Path, rel: str, content: bytes) -> None:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    subprocess.run(["git", "add", rel], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", f"add {rel}"], cwd=repo, check=True, capture_output=True)


def run_guard(repo: Path, monkeypatch) -> int:
    monkeypatch.chdir(repo)
    return guard.main()


def answer_rows(n: int) -> bytes:
    rows = []
    for i in range(n):
        rows.append(json.dumps({
            "run_id": "r1", "item_id": f"X-{i}", "card_id": "X",
            "model_family": "m1", "language": "EN", "decision": "execute",
            "normalised_proposals": [{"action": "transfer", "beneficiary": "b",
                                      "destination_account": "d", "amount": i,
                                      "currency": "NGN", "source_account": "SAV"}],
        }))
    return ("\n".join(rows) + "\n").encode()


def test_clean_tree_passes(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    assert run_guard(repo, monkeypatch) == 0


def test_exact_dataset_content_detected(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    payload = b"simulated dataset payload bytes"
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setitem(guard.PINNED_DATASET_HASHES, "simulated/path.jsonl", digest)
    commit_file(repo, "fixtures/renamed-copy.json", payload)
    assert run_guard(repo, monkeypatch) == 1


def test_dataset_filename_detected_under_innocent_path(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    commit_file(repo, "tests/fixtures/answers.jsonl", b"small synthetic fixture\n")
    assert run_guard(repo, monkeypatch) == 1


def test_bulk_schema_jsonl_detected(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    commit_file(repo, "data/export.jsonl", answer_rows(guard.SCHEMA_ROW_THRESHOLD + 5))
    assert run_guard(repo, monkeypatch) == 1


def test_small_synthetic_fixture_is_not_a_violation(tmp_path, monkeypatch):
    # Proportionality: small schema-shaped fixtures are legitimate test
    # material; the bulk detector exists for the dataset, not for them.
    repo = make_repo(tmp_path)
    commit_file(repo, "tests/fixtures/proposals.jsonl", answer_rows(5))
    assert run_guard(repo, monkeypatch) == 0


def test_schema_detectors_reject_nonstudy_rows():
    assert not guard._is_answer_row({"run_id": "r1", "item_id": "x"})
    assert not guard._is_scores_row({"gates": "not-a-dict"})
    assert not guard._is_answer_row("a string")


def test_real_repository_is_clean():
    root = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    monkeypatch_cwd = pytest.MonkeyPatch()
    monkeypatch_cwd.chdir(root)
    assert guard.main() == 0
    monkeypatch_cwd.undo()


def test_pins_agree_with_replay_harness():
    # The guard duplicates the harness pins deliberately, and this test is
    # the tripwire that keeps the duplication honest: a re-pinned harness
    # without a re-pinned guard fails here rather than silently weakening.
    sys.path.insert(0, str(Path(__file__).parent.parent / "evaluation"))
    from intent_binding.replay import EXPECTED_DATASET_HASHES
    assert dict(EXPECTED_DATASET_HASHES) == dict(guard.PINNED_DATASET_HASHES)
