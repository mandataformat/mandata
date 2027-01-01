"""Review-attestation gate for protected baseline paths.

In a solo-maintainer repository GitHub cannot require approvals (the PR
author cannot approve their own pull request), so explicit review is
attested instead. This is a maintainer review attestation mechanism, not
an independently enforced two-person approval control.

Mechanism:

- A pull request touching protected paths fails CI unless it carries a
  comment whose entire body, stripped of surrounding whitespace, is
  exactly:

      baseline-review-attestation base=<40 lowercase hex> head=<40 lowercase hex>

  Full-string validation: embedded attestations, quoted examples,
  additional text, unexpected fields and partial identifiers all fail.
  The comment must be authored by a GitHub account whose numeric user id
  is in REVIEWER_IDS and whose author_association is owner, member or
  collaborator. The id allowlist is the authorization mechanism; the
  association is an additional condition, not a substitute for it.
- The attestation binds the exact reviewed diff: the base revision and
  the head revision it names must equal the pull request's current base
  and head. The repository and pull request are bound by the comment's
  placement. Any commit to the branch invalidates the attestation, as
  does any advance of the base branch. A new revert commit is a new
  commit and requires fresh review like any other; only resetting the
  branch to the literally identical commit object reuses an attestation,
  and that reuse is sound because the commit object is what was reviewed.
- Renames and deletions count as touching protected paths in both
  directions. Git output is parsed NUL-delimited, so filenames with
  spaces, newlines or unusual encodings cannot confuse the parser.

Operational procedure, because commenting does not trigger pull_request
workflows: review the exact candidate; post the attestation; rerun the
required checks; verify the passing run's head SHA is the approved
candidate; merge. Withdrawal: editing or deleting the attestation
comment invalidates it for all future runs. Already-green runs are
point-in-time artifacts of their own head SHA and do not revalidate;
merging must therefore happen against a green run whose head is the
approved candidate while the attestation is still present. The comment
is an editable, deletable attestation artifact, not an immutable audit
record; its value is binding review intent to exact content at a point
in time, not permanence.

Self-reference limitation, retained per review decision: a pull request
modifying this guard runs the modified guard in CI, so a green check
produced by a modified guard is not independent evidence that the guard
remains effective. The control is mandatory reviewer scrutiny of any
diff touching this file. The documented future direction is verification
anchored at a trusted base revision or in a separately controlled
required workflow, which must never execute untrusted pull-request code
with privileged credentials.

Non-pull-request events pass vacuously: branch protection already forces
the pull-request path.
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
    "tests/test_baseline_change_guard.py",
}
REVIEWER_IDS = {88972430}  # ashedrack: the designated baseline reviewer
REQUIRED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
ATTESTATION_RE = re.compile(
    r"^baseline-review-attestation base=([0-9a-f]{40}) head=([0-9a-f]{40})$"
)


def is_protected(path):
    return path in PROTECTED_FILES or path.startswith(PROTECTED_PREFIXES)


VALID_STATUS_RE = re.compile(r"^[ACDMRTUXB][0-9]*$")


def parse_name_status_z(raw):
    """Parse NUL-delimited --name-status -z -M output, strictly.

    Layout: entries are sequences of NUL-terminated fields. A rename or
    copy status (Rnnn/Cnnn) is followed by two paths, every other status
    by one. Filenames may contain any byte sequence except NUL, which is
    exactly why the NUL-delimited form is required. Anything malformed
    is rejected rather than repaired: unknown status codes, empty or
    missing paths, missing terminal NUL and wrong field counts all raise,
    because a parser that guesses is a parser that can be confused into
    silence.
    """
    if raw == "":
        return []
    if not raw.endswith("\0"):
        raise ValueError("output does not end with a NUL terminator")
    fields = raw.split("\0")
    fields.pop()  # the terminal empty field after the final NUL
    entries = []
    i = 0
    while i < len(fields):
        status = fields[i]
        if not VALID_STATUS_RE.match(status):
            raise ValueError(f"invalid status code at field {i}: {status!r}")
        arity = 2 if status[0] in ("R", "C") else 1
        paths = fields[i + 1 : i + 1 + arity]
        if len(paths) != arity:
            raise ValueError(f"truncated entry at field {i}")
        if any(p == "" for p in paths):
            raise ValueError(f"empty path in entry at field {i}")
        entries.append((status, paths))
        i += 1 + arity
    return entries


def parse_attestation(body):
    """Return (base, head) if the body is exactly one standalone attestation."""
    m = ATTESTATION_RE.match((body or "").strip())
    return (m.group(1), m.group(2)) if m else None


def fetch_json(url, token):
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def fetch_comments(repo, number, token):
    comments = []
    page = 1
    while True:
        url = f"https://api.github.com/repos/{repo}/issues/{number}/comments?per_page=100&page={page}"
        batch = fetch_json(url, token)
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
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("no GITHUB_TOKEN available to verify pull request state; failing closed")
        return 1
    repo = event["repository"]["full_name"]
    # The event payload is a snapshot from the original trigger. A rerun reuses it
    # even if the pull request has moved since, so the current state must be
    # queried live and any mismatch refuses: the attestation, the diff and the
    # merge decision must all describe the same candidate.
    try:
        live = fetch_json(f"https://api.github.com/repos/{repo}/pulls/{number}", token)
    except Exception as exc:  # noqa: BLE001 - any API failure must fail closed
        print(f"could not query current pull request state ({exc}); failing closed")
        return 1
    live_base = live.get("base", {}).get("sha", "")
    live_head = live.get("head", {}).get("sha", "")
    if live_base != base or live_head != head:
        print(
            "BLOCKED: the event snapshot does not match the pull request's current "
            "state. This run is working from stale inputs.\n"
            f"  event: base {base[:12]} head {head[:12]}\n"
            f"  live:  base {live_base[:12]} head {live_head[:12]}\n"
            "A rerun reuses the original event; trigger a fresh run against the "
            "current candidate instead."
        )
        return 1
    proc = subprocess.run(  # noqa: PLW1510 - returncode is checked immediately below
        ["git", "diff", "--name-status", "-z", "-M", f"{base}...{head}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        print("could not compute the PR diff; failing closed")
        return 1
    try:
        entries = parse_name_status_z(proc.stdout)
    except ValueError as exc:
        print(f"could not parse the diff output ({exc}); failing closed")
        return 1
    hits = sorted({(s, p) for s, paths in entries for p in paths if is_protected(p)})
    if not hits:
        print("no protected baseline paths touched")
        return 0
    print("protected paths touched:")
    for status, path in hits:
        print(f"  {status} {path}")
    try:
        comments = fetch_comments(repo, number, token)
    except Exception as exc:  # noqa: BLE001 - any API failure must fail closed
        print(f"could not retrieve attestation comments ({exc}); failing closed")
        return 1
    attestations = []
    for c in comments:
        parsed = parse_attestation(c.get("body"))
        if not parsed:
            continue
        user = c.get("user") or {}
        if user.get("id") not in REVIEWER_IDS:
            print(f"attestation-format comment by unauthorized id {user.get('id')}: rejected")
            continue
        if c.get("author_association") not in REQUIRED_ASSOCIATIONS:
            print(f"attestation by id {user.get('id')} with insufficient association: rejected")
            continue
        attestations.append((parsed[0], parsed[1], user.get("login"), c.get("created_at")))
    for abase, ahead, login, when in attestations:
        print(f"attestation: base {abase[:12]} head {ahead[:12]} by {login} at {when}")
    if any(abase == base and ahead == head for abase, ahead, _, _ in attestations):
        print(f"attestation matches current base {base[:12]} and head {head[:12]}: review attested")
        return 0
    print(
        "BLOCKED: protected baseline paths are modified but no valid attestation "
        f"covers the current diff. After reviewing, the maintainer posts a comment "
        "whose entire body is exactly:\n\n"
        f"    baseline-review-attestation base={base} head={head}\n\n"
        "Then rerun the required checks and verify the passing run's head is the "
        "approved candidate before merging. Any further commit or base advance "
        "invalidates the attestation and requires re-review. Expected results "
        "must never be regenerated to make a failing build pass."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
