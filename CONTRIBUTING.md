# Contributing to Mandata

Thanks for your interest in contributing. Mandata is young — the best way in is a
`good first issue`, or the roadmap item that matches your skills.

## The completion rule (standing)

An implementation issue is not complete until its corresponding change has been merged into the target branch, the merge candidate's required checks have passed, and any claimed release status has been verified against published artifacts. Use GitHub's closing references (`Closes #N`) in the pull request body so implementation issues close through the merge rather than through premature manual closure. Work pushed to a branch without an open pull request is not done work, whatever its local verification state: this failure mode has occurred in practice (fixes for #94/#96 completed on a branch, issues closed, never merged, rediscovered months later by independent testing).

## Ways to contribute

- **Code** — pick an issue, open a PR
- **Spec & docs** — the mandate model is still being formalized; review, critique, extend
- **Protocol adapters** — AP2 / x402 / card-network integrations
- **Language ports** — TypeScript implementation is on the roadmap
- **Threat models** — attack scenarios the enforcement layer must survive

## Setup

```bash
git clone https://github.com/mandataformat/mandata.git
cd mandata

# macOS / Linux                        # Windows (PowerShell)
python3 -m venv .venv                  # py -m venv .venv
source .venv/bin/activate              # .venv\Scripts\Activate.ps1
# (Debian/Ubuntu: sudo apt install python3-venv first)

pip install -e ".[dev]"
pytest
```

## Conventions

- **Conventional Commits** — `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`
- **Branching** — fork → feature branch → PR against `main`
- **Style** — ruff-enforced (line length 100); `ruff check . && ruff format .` before pushing
- **Tests** — pytest; new behavior needs new tests
- **One thing per PR** — small, reviewable changes merge faster

## PR process

1. Open an issue first for anything beyond a small fix — align before building
2. Fill in the PR template (what + why + how tested)
3. CI must be green; a maintainer reviews within a few days
4. Squash-merge on approval

## Code of Conduct

Participation means agreeing to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Questions

Open a discussion or an issue — no question is too basic.
