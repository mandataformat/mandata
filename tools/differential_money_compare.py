"""Comparator and divergence classifier for the money differential (issue #103).

Byte-identity is the requirement, but a raw diff is useless for diagnosis:
this tool aligns the two outcome files by case id, groups divergences by
shape, and prints a class summary before the per-case detail. Exit 1 when any
divergence exists; the summary is the engineering output.
"""

from __future__ import annotations

import json
import sys
from collections import Counter


def load(path: str) -> dict:
    out = {}
    with open(path, encoding="ascii") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rec = json.loads(line)
                out[rec["id"]] = rec
    return out


def classify(case: dict, py: dict, ts: dict) -> str:
    pytm = py["ops"]["to_minor"]
    tstm = ts["ops"]["to_minor"]
    if pytm["outcome"] != tstm["outcome"]:
        winner = "python-accepts" if pytm["outcome"] == "ok" else "ts-accepts"
        return f"acceptance-divergence/{winner}"
    if pytm["outcome"] == "error" and pytm.get("kind") != tstm.get("kind"):
        return f"error-kind/{pytm.get('kind')}-vs-{tstm.get('kind')}"
    if pytm["outcome"] == "ok" and pytm.get("value") != tstm.get("value"):
        return "value-divergence"
    if py["ops"]["roundtrip"] != ts["ops"]["roundtrip"]:
        return "roundtrip-divergence"
    if py["ops"].get("is_minor") != ts["ops"].get("is_minor"):
        return "is-minor-divergence"
    return "other"


def main() -> int:
    cases_path, py_path, ts_path = sys.argv[1], sys.argv[2], sys.argv[3]
    cases = {}
    with open(cases_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                c = json.loads(line)
                cases[c["id"]] = c
    py, ts = load(py_path), load(ts_path)
    if set(py) != set(ts):
        print(f"case-id sets differ: {len(py)} python vs {len(ts)} ts")
        return 1
    divergent = []
    classes: Counter = Counter()
    for cid in sorted(py):
        if py[cid] != ts[cid]:
            cls = classify(cases.get(cid, {}), py[cid], ts[cid])
            classes[cls] += 1
            divergent.append((cid, cls))
    if not divergent:
        print(f"identical: {len(py)} cases, zero divergence")
        return 0
    print(f"DIVERGENT: {len(divergent)} of {len(py)} cases in {len(classes)} classes")
    for cls, count in classes.most_common():
        print(f"  {cls}: {count}")
    print()
    shown = 0
    seen_classes = set()
    for cid, cls in divergent:
        if cls in seen_classes and len(seen_classes) == len(classes) and shown >= 30:
            break
        if shown < 30 or cls not in seen_classes:
            seen_classes.add(cls)
            shown += 1
            case = cases.get(cid, {})
            inp = case.get("input", case.get("int_input"))
            print(f"{cid} [{cls}] input={inp!r} currency={case.get('currency')}")
            print(f"  python: {json.dumps(py[cid]['ops'], sort_keys=True)[:180]}")
            print(f"  ts:     {json.dumps(ts[cid]['ops'], sort_keys=True)[:180]}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
