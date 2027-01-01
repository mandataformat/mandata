"""Generator for cross-language money-conversion differential cases (issue #103).

The shared vector corpus pins known cases, but the Python and TypeScript
converters are independent arithmetic over the same grammar. This generator
explores the input space the vectors do not: the full shape space of decimal
strings, plus boundary magnitudes, hostile Unicode and malformed input.
Fixed seeds make every run reproducible; CI runs a fixed seed plus a
time-budgeted random component so the explored space grows over time.

Output: JSONL cases, one per line:
  {"id": "c00001", "input": "49.99", "currency": "GBP"}
  {"id": "i00001", "int_input": 9007199254740991}
"""

from __future__ import annotations

import argparse
import json
import random
import sys

MAX_AMOUNT = 2**53 - 1
CURRENCIES = ["GBP", "JPY", "BHD", "CLF", "USD", "KRW"]

# Fixed adversarial corpus: every entry is a shape the grammar must decide
# identically in both languages, chosen because it stresses a specific
# parser or arithmetic edge. Unicode entries are deliberate: Python's
# Decimal and JavaScript regex digit classes differ on non-ASCII digits.
FIXED_STRINGS = [
    # canonical happy paths
    "0", "1", "49.99", "100", "0.01", "999999999999999",
    # leading/trailing dots and degenerate forms
    ".5", "5.", ".", "", "0.", ".0", "0.0", "00.00",
    # signs
    "+5", "-5", "-0", "-0.00", "+0", "--5", "++5", "+-5",
    # scientific notation in both directions
    "1e2", "1E2", "1e-2", "1.5e3", "2.5E-3", "0e0", "1e0",
    "0e1000000", "1e100", "1e-100", "0.000001e6", "9e15", "9e16",
    # zeros with hostile exponents (the hang shape from #92 hardening)
    "0e999999999", "0E-999999999", "0.0e100000",
    # whitespace
    " 5", "5 ", "\t5\n", "  49.99  ", "  ",
    # precision boundaries per exponent
    "0.001", "0.0001", "0.00001", "1.005", "2.675",
    # long digit strings
    "1" * 60, "0." + "1" * 50, "9" * 30, "123456789012345678901234567890",
    # grammar attacks
    "1_000", "10_00.5", "1__0", "_1", "1_",
    "NaN", "nan", "Infinity", "-Infinity", "inf",
    "abc", "1.2.3", "1e", "e5", "0x10", "1,000", "1..0", "..5",
    # non-ASCII digits and Unicode trickery
    "١٢٣", "١٢٣.٤٥", "१२३", "１２３", "𝟙𝟚𝟛",
    "1٣", "١.5", "\u00a05", "5\u00a0",
    # magnitude boundaries against MAX_AMOUNT scaling per exponent
    "90071992547409.91", "90071992547409.92", "9007199254.740991",
    "9007199254740991", "9007199254740992", "90071992547409920",
    # decimal comma and other locale shapes
    "49,99", "1.000.000", "१२.५",
    # resource-exhaustion adversaries: non-zero hostile exponents and
    # inputs straddling the grammar length bound. Conversion must decide
    # these in bounded work; correctness is exactness, not endurance.
    "1e1000000", "1e-1000000", "5e999999999999999999", "5e-999999999999999999",
    "0." + "0" * 499 + "1e499",
    "1" + "0" * 499 + "e-490",
    "0." + "0" * 400 + "5" + "e400",
    "9" * 999, "9" * 1000, "9" * 1001, "0." + "9" * 998,
    "1" * 999 + ".5", "0" * 999 + "1", "0" * 1200 + "1",
    "1e" + "9" * 50, "0e" + "9" * 50, "2.5e" + "1" * 60,
]

FIXED_INTS = [
    0, 1, -1, MAX_AMOUNT, MAX_AMOUNT + 1, MAX_AMOUNT - 1,
    -MAX_AMOUNT, 2**53, 2**53 + 2, 2**31, 100, 9999,
]


def random_string(rng: random.Random) -> str:
    """One random input across the grammar's shape space, weighted toward
    shapes most likely to diverge: plausible-but-hostile over pure noise."""
    shape = rng.randrange(10)
    digits = "0123456789"
    if shape == 0:  # plain decimal, random lengths
        whole = "".join(rng.choice(digits) for _ in range(rng.randrange(1, 20)))
        frac = "".join(rng.choice(digits) for _ in range(rng.randrange(0, 8)))
        return whole + ("." + frac if frac or rng.random() < 0.2 else "")
    if shape == 1:  # scientific with random exponent magnitude
        mantissa = str(rng.randrange(0, 1000)) + ("." + str(rng.randrange(0, 100)) if rng.random() < 0.5 else "")
        return f"{mantissa}e{rng.choice(['', '+', '-'])}{rng.randrange(0, 300)}"
    if shape == 2:  # leading or trailing dot
        return rng.choice([".", ""]) + "".join(rng.choice(digits) for _ in range(rng.randrange(0, 6))) + rng.choice([".", ""])
    if shape == 3:  # signs and whitespace
        base = str(rng.randrange(0, 10000))
        return rng.choice(["+", "-", " ", ""]) + rng.choice(["", " ", "\t"]) + base + rng.choice(["", " "])
    if shape == 4:  # boundary magnitudes near the safe-integer ceiling
        base = MAX_AMOUNT // (10 ** rng.randrange(0, 6)) + rng.randrange(-2, 3)
        return str(base) + ("." + str(rng.randrange(0, 1000)).zfill(3) if rng.random() < 0.6 else "")
    if shape == 5:  # zeros with hostile exponents
        return "0" + ("." + "0" * rng.randrange(0, 4)) + rng.choice(["e", "E"]) + rng.choice(["", "-", "+"]) + str(rng.randrange(0, 10 ** rng.randrange(1, 8)))
    if shape == 6:  # separators and grouping attacks
        base = "".join(rng.choice(digits) for _ in range(rng.randrange(2, 8)))
        sep = rng.choice(["_", ",", " ", "٬"])
        pos = rng.randrange(1, len(base))
        return base[:pos] + sep + base[pos:]
    if shape == 7:  # non-ASCII digit substitution
        base = str(rng.randrange(0, 100000))
        unicode_digits = "٠١٢٣٤٥٦٧٨٩"
        return "".join(unicode_digits[int(c)] if rng.random() < 0.5 else c for c in base)
    if shape == 8:  # long digit strings, sometimes straddling the length bound
        return "".join(rng.choice(digits) for _ in range(rng.randrange(15, 70) if rng.random() < 0.7 else rng.randrange(950, 1100)))
    # noise with decimal-ish alphabet
    alphabet = "0123456789.eE+-_ \t"
    return "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 14)))


# Raw input-type conformance (issue #97, review finding): unsupported runtime
# types must reject identically in both implementations, never coerce into
# valid monetary strings. JSON arrays become list/Array, objects become
# dict/object, null becomes None/null, booleans stay booleans.
FIXED_TYPE_VIOLATIONS = [
    [1], ["1.25"], [1, 2], [], {"amount": "1"}, {"a": 1}, None, True, False,
    1.5, 0.1, -0.5,
    # Integer-valued floats are deliberately absent: JavaScript cannot
    # represent the int/float distinction (5 and 5.0 are the same value), so
    # that corner of the input space is not shared and comparing it would pin
    # a JSON-decoding artifact rather than conversion semantics. Fractional
    # floats reject identically in both, which is the shared surface.
]

# Supported native numeric types must convert deliberately, identically.
FIXED_NATIVE_NUMBERS = [5, 0, 100, -3]


def generate(seed: int, random_count: int) -> list[dict]:
    cases: list[dict] = []
    n = 0
    for s in FIXED_STRINGS:
        for cur in CURRENCIES:
            n += 1
            cases.append({"id": f"c{n:05d}", "input": s, "currency": cur})
    for v in FIXED_TYPE_VIOLATIONS + FIXED_NATIVE_NUMBERS:
        for cur in CURRENCIES:
            n += 1
            cases.append({"id": f"t{n:05d}", "input": v, "currency": cur})
    for v in FIXED_INTS:
        n += 1
        cases.append({"id": f"i{n:05d}", "int_input": v, "currency": "GBP"})
    rng = random.Random(seed)
    for _ in range(random_count):
        n += 1
        cases.append({
            "id": f"r{n:05d}",
            "input": random_string(rng),
            "currency": rng.choice(CURRENCIES),
        })
    return cases


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--random-count", type=int, default=2000)
    ap.add_argument("--out", default="-")
    args = ap.parse_args()
    if args.out == "-":
        for case in generate(args.seed, args.random_count):
            sys.stdout.write(json.dumps(case, ensure_ascii=False) + "\n")
    else:
        with open(args.out, "w") as out:
            for case in generate(args.seed, args.random_count):
                out.write(json.dumps(case, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
