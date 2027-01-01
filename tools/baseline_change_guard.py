"""Review-attestation gate for protected baseline paths.

In a solo-maintainer repository GitHub cannot require approvals (the PR
author cannot approve their own pull request), so explicit review is
attested instead. This is a maintainer review attestation mechanism, not
an independently enforced two-person approval control: the attestation is
a comment the maintainer causes to be posted after reading the diff, and
the guard verifies only that the attestation exists and is bound to the
exact content under review.

The mechanism:

- A pull request touching the frozen regression baseline, its runners,
  its checker, the verify workflow, CODEOWNERS or this guard fails CI
  unless the pull request carries a comment of the exact form
  `baseline-review-attestation: <full 40-char head SHA>` authored by an
  account with owner, member or collaborator association.
- The attestation binds the exact reviewed head commit. Any subsequent
  commit changes the head SHA and invalidates every prior attestation,
  so approval can never drift onto unreviewed content. Reverting to a
  previously attested state revalidates the old attestation, which is
  correct: the attestation binds content, and identical content is what
  was reviewed.
- Renames and deletions of protected files count as touching them, in
  both directions (renaming a protected file away and renaming one into
  place), because a protection that only watches content edits is
  defeated by moving files.
- The comment record is the durable audit trail: author, timestamp and
  the exact reviewed commit are preserved in the pull request itself.

Self-reference limitation, stated honestly: a pull request modifying this
guard runs the modified guard in CI, so a change that weakens the guard
logic is policed only by the review it itself requires. The control for
that path is the reviewer reading such diffs with particular care, which
the baseline README mandates. Non-pull-request events pass vacuously:
branch protection already forces the pull-request path.
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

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
ATTESTATION_RE = re.compile(r"^baseline-review-attestation:\s*([0-9a-f]{40})\b", re.MULTILINE)
AUTHORIZED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}


def protected_touched(changed_entries):
    def is_protected(path):
        return path in PROTECTED_FILES or path.startswith(PROTECTED_PREFIXES)

    hits = []
    for status, paths in changed_entries:
        for p in paths:
            if is_protected(p):
                hits.append((status, p))
    return hits


def parse_name_status(text):
    entries = []
    for line in text.strip().splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status, paths = parts[0], parts[1:]
        entries.append((status, paths))
    return entries


def fetch_comments(repo, number, token):
    comments = []
    page = 1
    while True:
        url = f"https://api.github.com/repos/{repo}/issues/{number}/comments?per_page=100&page={page}"
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        with urllib.request.urlopen(req) as resp:
            batch = json.loads(resp.read())
        if not batch:
            return comments
        comments.extend(batch)
        if len(batch) < 100:
            return comments
        page += 1


def main() -> int:
    if os.environ.get("GITHUB_EVENT_NAME", "") != "pull_request":
        print("not a pull request event; review attestation not required")
        return 0
    with open(os.environ["GITHUB_EVENT_PATH"]) as fh:
        event = json.load(fh)
    pr = event["pull_request"]
    base, head, number = pr["base"]["sha"], pr["head"]["sha"], pr["number"]
    proc = subprocess.run(  # noqa: PLW1510 - returncode is checked immediately below
        ["git", "diff", "--name-status", "-M", f"{base}...{head}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        print("could not compute the PR diff; failing closed")
        return 1
    hits = protected_touched(parse_name_status(proc.stdout))
    if not hits:
        print("no protected baseline paths touched")
        return 0
    print("protected paths touched:")
    for status, path in sorted(hits):
        print(f"  {status} {path}")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("no GITHUB_TOKEN available to verify attestation; failing closed")
        return 1
    repo = event["repository"]["full_name"]
    try:
        comments = fetch_comments(repo, number, token)
    except Exception as exc:  # noqa: BLE001 - any API failure must fail closed
        print(f"could not retrieve attestation comments ({exc}); failing closed")
        return 1
    valid = []
    for c in comments:
        m = ATTESTATION_RE.search(c.get("body") or "")
        if m and c.get("author_association") in AUTHORIZED_ASSOCIATIONS:
            valid.append((m.group(1), c.get("user", {}).get("login"), c.get("created_at")))
    for sha, author, when in valid:
        print(f"attestation found: head {sha[:12]} by {author} at {when}")
    if any(sha == head for sha, _, _ in valid):
        print(f"attestation matches current head {head[:12]}: review attested")
        return 0
    print(
        "BLOCKED: protected baseline paths are modified but no attestation comment "
        f"names the current head {head}. After reviewing the diff, the maintainer "
        "posts a comment of the form:\n\n"
        f"    baseline-review-attestation: {head}\n\n"
        "Any further commit invalidates the attestation and requires re-review. "
        "Expected results must never be regenerated to make a failing build pass."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
