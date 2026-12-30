"""Version-surface consistency guard.

Defect class: v0.4.29 published with mandata.__version__ == "0.4.28" -
a conformance harness pinning the implementation by importing the package
recorded the previous release while running the new code. Found by
independent external review (Clearance, retest of 3210e8bb). A version
string that can drift from the release manifest will eventually do so;
this guard makes the disagreement a test failure instead.
"""

import json
import re
from pathlib import Path

import mandata

ROOT = Path(__file__).resolve().parent.parent


def pyproject_version():
    text = (ROOT / "pyproject.toml").read_text()
    m = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
    assert m, "no version field in pyproject.toml"
    return m.group(1)


def test_imported_version_matches_pyproject():
    assert mandata.__version__ == pyproject_version(), (
        f"mandata.__version__ is {mandata.__version__} but pyproject.toml "
        f"declares {pyproject_version()} - a harness importing the package "
        f"would record the wrong release"
    )


def test_typescript_package_version_matches():
    pkg = json.loads((ROOT / "ts" / "package.json").read_text())
    assert pkg["version"] == pyproject_version(), (
        f"ts/package.json is {pkg['version']} but pyproject.toml declares "
        f"{pyproject_version()} - the two reference implementations publish "
        f"in lockstep and must not drift"
    )


def test_changelog_covers_current_version():
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert f"## [{pyproject_version()}]" in changelog, (
        f"CHANGELOG.md has no entry for {pyproject_version()}"
    )
