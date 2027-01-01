"""Review-attestation gate for protected baseline paths.

In a solo-maintainer repository GitHub cannot require approvals (the PR
author cannot approve their own pull request), so explicit review is
attested instead: a pull request touching the frozen regression baseline,
its runners, its checker, the CI workflow or this guard itself fails CI
unless it carries the label `baseline-change-approved`, which the reviewer
applies only after reading the diff with the scrutiny question from
baseline/v0.6.0/README.md in mind. Non-pull-request events pass vacuously:
branch protection already forces the pull-request path.
"""
import json
import os
import subprocess
import sys

PROTECTED_PREFIXES = ("baseline/",)
PROTECTED_FILES = {
    "tools/baseline_capture.py",
    "tools/baseline_check.py",
    "tools/baseline_fixture_gen.py",
    "tools/baseline_run.js",
    "tools/baseline_run.py",
    "tools/baseline_change_guard.py",
    ".github/workflows/verify.yml",
    ".github/CODEOWNERS",
}
REQUIRED_LABEL = "baseline-change-approved"


def main() -> int:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if event_name != "pull_request":
        print("not a pull request event; review attestation not required")
        return 0
    with open(os.environ["GITHUB_EVENT_PATH"]) as fh:
        event = json.load(fh)
    base = event["pull_request"]["base"]["sha"]
    head = event["pull_request"]["head"]["sha"]
    proc = subprocess.run(  # noqa: PLW1510 - returncode is checked immediately below
        ["git", "diff", "--name-only", f"{base}...{head}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        print("could not compute the PR diff; failing closed")
        return 1
    changed = set(proc.stdout.split())
    touched = sorted(
        f for f in changed
        if f in PROTECTED_FILES or f.startswith(PROTECTED_PREFIXES)
    )
    if not touched:
        print("no protected baseline paths touched")
        return 0
    labels = {lbl["name"] for lbl in event["pull_request"].get("labels", [])}
    print("protected paths touched:")
    for f in touched:
        print(f"  {f}")
    if REQUIRED_LABEL in labels:
        print(f"label {REQUIRED_LABEL!r} present: review attested")
        return 0
    print(
        f"BLOCKED: protected baseline paths are modified but the PR does not carry "
        f"the {REQUIRED_LABEL!r} label. A reviewer must read the diff and apply the "
        f"label explicitly. Expected results must never be regenerated to make a "
        f"failing build pass."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
