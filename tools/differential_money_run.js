/**
 * TypeScript leg of the cross-language money differential (issue #103),
 * run against the compiled gate in ts/dist. Mirrors
 * tools/differential_money_run.py byte-for-byte: same input JSONL, same
 * outcome lines. Any divergence is a cross-language correctness defect in
 * a security-relevant conversion path.
 */

const { readFileSync, writeFileSync } = require("node:fs");

const { fromMinor, isMinorAmount, toMinor } = require("../ts/dist/src/money.js");

function canonicalize(v) {
  if (Array.isArray(v)) return v.map(canonicalize);
  if (typeof v === "object" && v !== null) {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = canonicalize(v[k]);
    return out;
  }
  return v;
}

function evaluate(case_) {
  const ops = {};
  const value = "input" in case_ ? case_.input : case_.int_input;
  try {
    const minor = toMinor(value, case_.currency);
    ops.to_minor = { outcome: "ok", value: minor };
    try {
      ops.roundtrip = { outcome: "ok", value: fromMinor(minor, case_.currency) };
    } catch (exc) {
      ops.roundtrip = { outcome: "error", kind: exc.name };
    }
  } catch (exc) {
    ops.to_minor = { outcome: "error", kind: exc.name };
    ops.roundtrip = { outcome: "skipped" };
  }
  if ("int_input" in case_) {
    ops.is_minor = { outcome: "ok", value: isMinorAmount(case_.int_input) };
  }
  return JSON.stringify(canonicalize({ id: case_.id, ops }));
}

function main() {
  const [src, outPath] = process.argv.slice(2);
  const lines = [];
  for (const line of readFileSync(src, "utf8").split("\n")) {
    if (!line.trim()) continue;
    lines.push(evaluate(JSON.parse(line)));
  }
  writeFileSync(outPath, lines.join("\n") + "\n", "ascii");
  return 0;
}

process.exit(main());
