"""Amounts as integers in minor units (MMF-v0.3 §3.1).

The gate compares and sums integers only: no binary floating point ever
reaches an authorization decision. Conversion from decimal major-unit
values happens at the edge (adapters), here, and refuses — never rounds —
values with more precision than the currency's minor unit.

The input-type contract is explicit runtime validation, not coercion:
canonical decimal strings, integers and Decimal are accepted subject to
exactness and range checks; floats (including integral-valued floats),
booleans, arrays, mappings and null are rejected. The TypeScript port
accepts string, integer-valued number and bigint, because JavaScript
cannot distinguish 100.0 from 100 after parsing: that is a limitation of
the runtime representation, and the converse caveat matters for security.
A fractional JSON number can round to an integer during JavaScript
parsing, so Number.isInteger() can never prove the original wire value
was an exact integer. For untrusted monetary input, integrations should
pass the canonical decimal string from the rail, or validate the original
numeric representation through lossless parsing, rather than trusting a
parsed number's type or integrality.
"""

from __future__ import annotations

import re
from decimal import Decimal

# ISO 4217 minor-unit exponents that differ from the default of 2.
_EXPONENTS: dict[str, int] = {
    **dict.fromkeys(
        [
            "BIF",
            "CLP",
            "DJF",
            "GNF",
            "ISK",
            "JPY",
            "KMF",
            "KRW",
            "PYG",
            "RWF",
            "UGX",
            "UYI",
            "VND",
            "VUV",
            "XAF",
            "XOF",
            "XPF",
        ],
        0,
    ),
    **dict.fromkeys(["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"], 3),
    "CLF": 4,
    "UYW": 4,
}
DEFAULT_EXPONENT = 2
# Largest amount every implementation can represent exactly (IEEE-754 double
# safe-integer limit), so a JavaScript gate and a Python gate never disagree.
MAX_AMOUNT = 2**53 - 1


def register_currency(code: str, exponent: int) -> None:
    """Declare the minor-unit exponent of a non-ISO currency (e.g. ``USDC`` = 6)."""
    if not isinstance(exponent, int) or isinstance(exponent, bool) or not 0 <= exponent <= 18:
        raise ValueError("exponent must be an integer in [0, 18]")
    _EXPONENTS[code.upper()] = exponent


def exponent(currency: str) -> int:
    """Number of decimal places in one major unit of ``currency``."""
    if not isinstance(currency, str) or not currency:
        raise ValueError(f"currency must be a non-empty string, got {currency!r}")
    return _EXPONENTS.get(currency.upper(), DEFAULT_EXPONENT)


def is_minor_amount(x) -> bool:
    """True for a valid wire amount: an integer (not bool) in [1, 2^53 - 1]."""
    return isinstance(x, int) and not isinstance(x, bool) and 0 < x <= MAX_AMOUNT


# The canonical conversion grammar. One grammar at the security boundary in
# both implementations: ASCII digits, optional sign, optional single decimal
# point (either side may be empty but not both), optional scientific exponent.
# Everything else — numeral systems of other scripts, locale separators,
# underscores, surrounding whitespace — is upstream normalisation, deliberately
# outside the boundary: Python's Decimal parser accepts several of those, which
# is exactly why parsing cannot be delegated to it. Whitespace is rejected
# rather than stripped, because stripping is silent normalisation and because
# Python and JavaScript disagree about which characters are whitespace.
# [0-9] rather than \d: Python's \d matches Unicode digits, so Arabic-Indic
# and other numeral systems would pass the grammar while the TypeScript gate
# (where \d is ASCII-only) refuses them. ASCII digits only, everywhere.
_DEC_RE = re.compile(r"^([+-]?)(?:([0-9]+)(?:\.([0-9]*))?|\.([0-9]+))(?:[eE]([+-]?[0-9]+))?$")

# Longest accepted text representation. Legitimate amounts need at most a few
# dozen characters; the bound keeps every downstream integer construction
# small (and far below Python's configurable int-conversion digit limit),
# whatever exponent or digit count an adversarial input carries.
MAX_INPUT_LENGTH = 1000


def _digits_and_exponent(value: str | int | Decimal) -> tuple[bool, str, int]:
    """Reduce input to (negative, significant digit string, base-10 exponent)
    such that value = ±int(digits) × 10^exponent, exactly.

    No Decimal arithmetic is ever performed: every Decimal operation honours
    the process-wide arithmetic context, so a conversion built on them can be
    corrupted by unrelated application code changing context precision.
    """
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"non-finite amount: {value!r}")
        sign, digits, exp = value.as_tuple()
        return sign == 1, "".join(map(str, digits)) or "0", int(exp)
    if isinstance(value, int) and not isinstance(value, bool):
        return value < 0, str(abs(value)), 0
    if not isinstance(value, str):
        raise TypeError(
            f"amounts must be decimal strings, ints or Decimal, got {type(value).__name__}"
        )
    text = value
    if len(text) > MAX_INPUT_LENGTH:
        raise ValueError(f"amount representation exceeds {MAX_INPUT_LENGTH} characters")
    # fullmatch rather than match: Python's $ also matches immediately before
    # a trailing newline, so "1\n" would otherwise satisfy the grammar.
    m = _DEC_RE.fullmatch(text)
    if m is None:
        raise ValueError(f"not a decimal amount: {value!r}")
    int_part = m.group(2) or "0"
    frac_part = m.group(3) if m.group(3) is not None else (m.group(4) or "")
    sci = int(m.group(5)) if m.group(5) else 0
    return m.group(1) == "-", int_part + frac_part, sci - len(frac_part)


def to_minor(value: str | int | Decimal, currency: str) -> int:
    """Convert a major-unit decimal (``"49.99"``) to minor units (``4999``).

    Floats are refused: pass the original decimal string from the rail.
    Values with more decimals than the currency allows raise ValueError
    rather than being rounded, so a conversion can never change an amount.
    Conversion is exact digit arithmetic, independent of the process decimal
    context, and bounded: magnitude is checked before any large power of ten
    is constructed.
    """
    if isinstance(value, (float, bool)):
        raise TypeError("pass amounts as decimal strings, ints or Decimal — never float")
    neg, digits, exp = _digits_and_exponent(value)
    shift = exponent(currency) + exp
    # Pure digit-string arithmetic, mirroring ts/src/money.ts: no integer
    # conversion happens until the result magnitude is known to fit, so the
    # process integer-conversion limit (configurable since Python 3.11) can
    # never influence an outcome, exactly as the decimal context cannot.
    significant = digits.lstrip("0") or "0"
    if significant == "0":
        # Zero times any magnitude is zero, and computing the power of ten
        # first would turn a trivial input into unbounded work.
        return 0
    if shift < 0:
        # Exactness requires enough trailing zeros to divide by 10^-shift.
        # When -shift exceeds the digit count the division cannot be exact
        # for a nonzero value, so refuse without constructing anything.
        trailing = len(significant) - len(significant.rstrip("0"))
        if -shift > len(digits) or trailing < -shift:
            raise ValueError(f"{value!r} has more precision than {currency} allows")
        result_digits = significant[: max(len(significant) + shift, 0)] or "0"
    else:
        # A nonzero result gains shift orders of magnitude; anything large
        # enough to overflow refuses before the digits are even assembled.
        if shift + len(significant) > 17:
            raise ValueError(f"{value!r} exceeds the maximum representable amount")
        result_digits = significant + "0" * shift
    # Magnitude is validated before conversion: results longer than the
    # ceiling's digit count certainly overflow, so int() only ever converts
    # short strings, immune to any process integer-conversion limit.
    if len(result_digits) > len(str(MAX_AMOUNT)):
        raise ValueError(f"{value!r} exceeds the maximum representable amount")
    result = int(result_digits)
    if neg:
        result = -result
    if abs(result) > MAX_AMOUNT:
        # Beyond the shared safe-integer ceiling a JavaScript gate cannot
        # represent the value exactly, so conversion must refuse rather than
        # let two implementations disagree about the amount.
        raise ValueError(f"{value!r} exceeds the maximum representable amount")
    return result


def from_minor(amount: int, currency: str) -> str:
    """Render minor units as a major-unit decimal string (``4999`` -> ``"49.99"``).

    Pure string arithmetic, for the same reason as conversion: rendering must
    be exact regardless of the process decimal context, since evidence output
    is part of what assessors verify.
    """
    e = exponent(currency)
    neg = amount < 0
    digits = str(abs(amount)).rjust(e + 1, "0")
    head = digits[: len(digits) - e] or "0"
    tail = ("." + digits[len(digits) - e:]) if e else ""
    return ("-" if neg else "") + head + tail
