"""Python leg of the cross-language money differential (issue #103).

Reads generator JSONL cases, evaluates every operation the TS leg evaluates,
and writes canonical outcome lines. The two outcome files must be
byte-identical; any divergence is a cross-language correctness defect in a
security-relevant conversion path.

Outcome line shape (keys sorted, compact separators, ASCII):
  {"id": ..., "ops": {"is_minor": ..., "roundtrip": ..., "to_minor": ...}}
"""

from __future__ import annotations

import json
import sys

sys.path.insert(0, "src")
from mandata.money import from_minor, is_minor_amount, to_minor


def evaluate(case: dict) -> dict:
    ops: dict = {}
    value = case.get("input", case.get("int_input"))
    currency = case["currency"]
    try:
        minor = to_minor(value, currency)
        ops["to_minor"] = {"outcome": "ok", "value": minor}
        try:
            ops["roundtrip"] = {"outcome": "ok", "value": from_minor(minor, currency)}
        except Exception as exc:  # noqa: BLE001 — unexpected kinds are themselves findings
            ops["roundtrip"] = {"outcome": "error", "kind": type(exc).__name__}
    except Exception as exc:  # noqa: BLE001 — unexpected kinds are themselves findings
        ops["to_minor"] = {"outcome": "error", "kind": type(exc).__name__}
        ops["roundtrip"] = {"outcome": "skipped"}
    if "int_input" in case:
        ops["is_minor"] = {"outcome": "ok", "value": is_minor_amount(case["int_input"])}
    return {"id": case["id"], "ops": ops}


def main() -> int:
    src, out_path = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as fh, open(out_path, "w", encoding="ascii") as out:
        for line in fh:
            case = json.loads(line)
            record = evaluate(case)
            out.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
