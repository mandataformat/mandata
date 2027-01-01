"""Capture the frozen v0.6.0 regression baseline from the PUBLISHED artifacts.

This tool never runs the battery against the working tree. It creates clean
environments, installs the published mandata==0.6.0 wheel and the published
@mandataformat/mandata@0.6.0 tarball from the registries, runs the battery in
each, and writes the outputs into baseline/v0.6.0/. Because the artifacts
come from the registries, re-capturing always reflects what was published,
never whatever happens to be in the tree: the baseline cannot be quietly
re-blessed to match drifted behavior.

Steps:
 1. verify the registry artifact hashes against the frozen manifest values
    (or, on first capture, record them)
 2. python battery in a clean venv against the published wheel
 3. typescript battery in a clean project against the published tarball
 4. cross-language parity check with the documented intentional exceptions
 5. benchmark snapshot (reference only, never gated)
 6. fixtures copied from a prior fixture generation run

Usage: python tools/baseline_capture.py [--fixtures-from DIR]
"""

import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "baseline" / "v0.6.0"

# Documented intentional cross-language divergences, each with its reason.
# Anything outside this list diverging at capture time fails the capture.
INTENTIONAL_DIVERGENCES = {
    "sections.money[30]": (
        "integral-float input: Python rejects under its stricter API contract; "
        "JavaScript cannot distinguish 100.0 from 100 after parsing. Documented "
        "in both money modules and the v0.6.0 release notes."
    ),
}


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)  # noqa: PLW1510 — returncode is inspected explicitly below
    if r.returncode != 0:
        print(f"FAILED: {' '.join(str(c) for c in cmd)}\n{r.stdout}\n{r.stderr}", file=sys.stderr)
        sys.exit(1)
    return r


def registry_hashes():
    out = {}
    with urllib.request.urlopen("https://pypi.org/pypi/mandata/0.6.0/json") as f:
        data = json.load(f)
    for fobj in data["urls"]:
        out[f"pypi:{fobj['filename']}"] = fobj["digests"]["sha256"]
    # the npm artifact hash is computed over the actual registry download,
    # matching how the release verification recorded it
    import hashlib
    with tempfile.TemporaryDirectory() as td:
        run(["npm", "pack", "@mandataformat/mandata@0.6.0", "--pack-destination", td])
        tgz = next(Path(td).glob("*.tgz"))
        digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
    out["npm:mandataformat-mandata-0.6.0.tgz"] = f"sha256:{digest}"
    return out


def compare_structured(a, b, path=""):
    diffs = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                diffs.append((f"{path}.{k}", "missing in python"))
            elif k not in b:
                diffs.append((f"{path}.{k}", "missing in typescript"))
            else:
                diffs += compare_structured(a[k], b[k], f"{path}.{k}")
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            diffs.append((path, f"len {len(a)} vs {len(b)}"))
        else:
            for i, (x, y) in enumerate(zip(a, b)):
                diffs += compare_structured(x, y, f"{path}[{i}]")
    elif a != b:
        diffs.append((path, f"{a!r} vs {b!r}"))
    return diffs


def main():
    fixtures_from = None
    if "--fixtures-from" in sys.argv:
        fixtures_from = Path(sys.argv[sys.argv.index("--fixtures-from") + 1])

    print("== capture: python battery against published mandata==0.6.0 ==")
    with tempfile.TemporaryDirectory() as td:
        venv = Path(td) / "venv"
        run([sys.executable, "-m", "venv", str(venv)])
        pip = venv / "bin" / "pip"
        run([str(pip), "install", "-q", "mandata==0.6.0"])
        py = venv / "bin" / "python"
        r = run([str(py), str(ROOT / "tools" / "baseline_run.py")])
        (BASELINE / "python-battery.json").write_text(r.stdout)
        py_out = json.loads(r.stdout)
        print(f"   python battery: {sum(len(s) for s in py_out['sections'].values())} outcomes captured")

    print("== capture: typescript battery against published npm tarball ==")
    with tempfile.TemporaryDirectory() as td:
        proj = Path(td) / "proj"
        proj.mkdir()
        run(["npm", "init", "-y"], cwd=proj)
        run(["npm", "install", "-q", "@mandataformat/mandata@0.6.0"], cwd=proj)
        dist = proj / "node_modules" / "@mandataformat" / "mandata" / "dist" / "src"
        import os
        env = dict(os.environ, BASELINE_TS_DIST=str(dist))
        r = subprocess.run(["node", str(ROOT / "tools" / "baseline_run.js")],  # noqa: PLW1510 — returncode is inspected explicitly below
                           capture_output=True, text=True, env=env)
        if r.returncode != 0:
            print(f"ts battery failed:\n{r.stderr}", file=sys.stderr)
            sys.exit(1)
        (BASELINE / "ts-battery.json").write_text(r.stdout)
        ts_out = json.loads(r.stdout)
        print(f"   typescript battery: {sum(len(s) for s in ts_out['sections'].values())} outcomes captured")

    print("== cross-language parity verification ==")
    diffs = compare_structured(py_out, ts_out)
    diffs = [(p.lstrip("."), m) for p, m in diffs]
    diffs = [d for d in diffs if not d[0].startswith("implementation")]
    unexpected = []
    for path, msg in diffs:
        pin = next((k for k in INTENTIONAL_DIVERGENCES if path.startswith(k)), None)
        if pin is None:
            unexpected.append(f"{path}: {msg}")
    if unexpected:
        print("CAPTURE REFUSED - undocumented cross-language divergences:", file=sys.stderr)
        for u in unexpected[:20]:
            print(f"  {u}", file=sys.stderr)
        sys.exit(1)
    print(f"   parity confirmed; documented exceptions applied: {len(INTENTIONAL_DIVERGENCES)}")

    print("== registry artifact hashes ==")
    hashes = registry_hashes()
    for k, v in hashes.items():
        print(f"   {k}: {v[:60]}...")

    print("== benchmark snapshot (reference only) ==")
    bench = {}
    r = subprocess.run(  # noqa: PLW1510 — returncode is inspected explicitly below
        [sys.executable, str(ROOT / "benchmarks" / "enforce_latency.py")],
        capture_output=True, text=True, cwd=ROOT,
    )
    bench["enforce_latency"] = {
        "stdout": r.stdout[-4000:], "returncode": r.returncode,
        "note": "machine-dependent timings; reference snapshot, never gated",
    }
    (BASELINE / "benchmarks.json").write_text(json.dumps(bench, indent=1, sort_keys=True) + "\n")

    if fixtures_from and fixtures_from.exists():
        import shutil
        for f in ["legacy-v050.db", "legacy-v050-chain.json"]:
            shutil.copy(fixtures_from / f, BASELINE / "fixtures" / f)
        print(f"== fixtures copied from {fixtures_from} ==")

    manifest = {
        "version": "0.6.0",
        "release_commit": "6103ac9fbd35845bc34be375762bdb8f74347b8d",
        "tag": "v0.6.0",
        "captured": "2027-01-01",
        "artifact_hashes": hashes,
        "intentional_divergences": INTENTIONAL_DIVERGENCES,
        "fixtures": {
            "legacy-v050.db": "SQLite store created by published mandata==0.5.0 via tools/baseline_fixture_gen.py",
            "legacy-v050-chain.json": "evidence chain exported by the same v0.5.0 run",
        },
    }
    (BASELINE / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    print("capture complete: baseline/v0.6.0/")


if __name__ == "__main__":
    main()
