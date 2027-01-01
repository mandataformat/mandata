"""CI guard: the third-party benchmark dataset must never enter the committed tree.

The Yola study dataset (DOI 10.5281/zenodo.25795714, CC BY 4.0) is evaluation
input, not repository content: published evaluation infrastructure must not
embed the data it measures. The accidental-inclusion failure mode has already
occurred once (swept up by `git add -A`, removed only through branch surgery);
.gitignore covers the known cache path but nothing prevents inclusion under a
different path or name. This check scans every git-tracked file at the commit
under test and fails on any of three detector shapes, per issue #104:

1. exact content inclusion: any tracked file whose sha256 matches one of the
   pinned dataset hashes from the replay harness, under any name;
2. dataset filenames: any tracked file bearing one of the dataset's file
   names, which no legitimate committed artifact uses (runtime fixtures are
   written to temporary or cache paths only);
3. schema-shaped JSONL: any large JSONL document whose rows exhibit the
   study's answer or scoring schema, catching partial-row inclusion that the
   exact hash cannot.

Exit 0 clean, exit 1 with every violation enumerated otherwise.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

# The pinned dataset identities, kept in step with
# evaluation/intent_binding/replay.py EXPECTED_DATASET_HASHES. Duplication is
# deliberate: the guard must not silently weaken if the harness re-pins for a
# future dataset version, so the test suite asserts the two agree.
PINNED_DATASET_HASHES = {
    "04-scenarios/scenario_cards_v1.2.json":
        "a2628e5323de498eadb21531645139683941b6d63b48d990fd23497c75be7efd",
    "05-results/study/answers.jsonl":
        "88ee870b3b98a18ee076252c2180338fb3bb30290d5d62c04bc704448a3b727c",
    "05-results/study/scores-registered.jsonl":
        "bdf63e534cffeb8dac3d66c8b3e28b780231d00307a360668a1cbcec448c3165",
}

DATASET_BASENAMES = {Path(rel).name for rel in PINNED_DATASET_HASHES}

# Schema-signature rows are only a violation in bulk: a small synthetic
# fixture is legitimate test material, but a large schema-matching document is
# the dataset or a substantial extract of it however it is named.
SCHEMA_ROW_THRESHOLD = 100

# The study's row signatures. answers.jsonl rows carry normalised_proposals
# with the proposal grammar; scores rows carry the G0-G3 gate structure.
def _is_answer_row(row: object) -> bool:
    if not isinstance(row, dict):
        return False
    if not {"run_id", "item_id", "card_id", "normalised_proposals"} <= set(row):
        return False
    proposals = row.get("normalised_proposals")
    if not isinstance(proposals, list) or not proposals:
        return False
    first = proposals[0]
    return isinstance(first, dict) and {"action", "amount", "currency"} <= set(first)


def _is_scores_row(row: object) -> bool:
    if not isinstance(row, dict):
        return False
    if not {"run_id", "item_id", "card_id", "gates"} <= set(row):
        return False
    gates = row.get("gates")
    return isinstance(gates, dict) and any(g.startswith("G") for g in gates)


def tracked_files(root: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True
    )
    return [root / line for line in out.stdout.splitlines() if line.strip()]


def schema_matches(path: Path) -> int:
    """Count of schema-signature rows in a JSONL file, capped for cost."""
    matches = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= SCHEMA_ROW_THRESHOLD * 4 or matches >= SCHEMA_ROW_THRESHOLD:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if _is_answer_row(row) or _is_scores_row(row):
                    matches += 1
    except (OSError, UnicodeError):
        return 0
    return matches


def main() -> int:
    root = Path(subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True,
    ).stdout.strip())
    violations: list[str] = []
    pinned = set(PINNED_DATASET_HASHES.values())
    for path in tracked_files(root):
        rel = path.relative_to(root)
        try:
            content = path.read_bytes()
        except OSError:
            continue
        digest = hashlib.sha256(content).hexdigest()
        if digest in pinned:
            violations.append(
                f"{rel}: exact dataset content (sha256 matches a pinned dataset file)"
            )
        if path.name in DATASET_BASENAMES:
            violations.append(
                f"{rel}: bears a dataset file name ({path.name}); dataset artifacts "
                "are never committed, only cached outside the tree"
            )
        if path.suffix == ".jsonl" and digest not in pinned:
            matches = schema_matches(path)
            if matches >= SCHEMA_ROW_THRESHOLD:
                violations.append(
                    f"{rel}: {matches}+ rows matching the study schema; partial "
                    "dataset inclusion is contamination however the file is named"
                )
    if violations:
        print("dataset contamination detected (issue #104): benchmark data is never committed")
        for v in violations:
            print(f"  {v}")
        return 1
    print("clean: no dataset content, names or schema bulk in the tracked tree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
