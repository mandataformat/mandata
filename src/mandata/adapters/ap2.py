"""AP2 adapter — map Google AP2 mandate/cart structures onto Mandata, with payee binding.

AP2 amounts are W3C Payment Request ``PaymentCurrencyAmount`` values:
decimal major-unit strings. They are converted to integer minor units with
``mandata.money.to_minor``, which refuses (never rounds) excess precision.

Payee binding (MMF §5.5): ``enforce_cart`` evaluates the merchant and total
taken from the merchant-signed CartMandate, and ``bind_payment_mandate``
refuses a PaymentMandate whose merchant or total differs from the approval.
The adapter trusts the cart's merchant identifier; verifying the merchant
authorization signature is the AP2 layer's responsibility.
"""

from __future__ import annotations

from ..enforce import LifecycleError, claim, enforce
from ..models import Bounds, Decision, Mandate
from ..money import to_minor
from .x402 import PayeeBindingError


def _minor(value, currency: str):
    """Decimal major units -> minor units; invalid input passes through so the
    gate denies it as NON_POSITIVE."""
    if value is None:
        return None
    try:
        return to_minor(value if isinstance(value, str) else str(value), currency)
    except (TypeError, ValueError):
        return value


def _resolve_authority(details: dict, name: str, *keys: str) -> list:
    """Resolve aliased authority declarations, refusing contradictory ones.

    Every present non-None alias is validated in its raw form, whether or not
    it is the one ultimately used — validating only the winner would let a
    malformed value hide behind a well-formed alias. A single declaration is
    accepted; multiple declarations are accepted when they denote the same
    authority (the same set of entries, since order and duplication do not
    change what an allowlist permits). Contradictory declarations are
    rejected outright: in Mandata an empty allowlist means UNRESTRICTED, so
    silently preferring one declaration over another can widen authority,
    and a resolver that must never widen authority has no safe tie-break
    beyond equality itself.
    """
    present = [(k, details[k]) for k in keys if k in details and details[k] is not None]
    validated = [
        (k, _authority_collection(v, f"{name} (key {k!r})")) for k, v in present
    ]
    if not validated:
        return []
    winner_key, winner = validated[0]
    for key, value in validated[1:]:
        if set(value) != set(winner):
            raise ValueError(
                f"conflicting {name} declarations: keys {winner_key!r} and {key!r} "
                "supply different authority; supply one declaration or equivalent ones"
            )
    return winner


# Authority-bearing keys the adapter cannot honor. Silent acceptance would
# manufacture unrestricted authority out of a restriction the caller believed
# they had declared, so presence of any of these is a construction error.
_UNSUPPORTED_AUTHORITY_KEYS = ("allowed_destinations", "destinations")


def _reject_unsupported_authority(details: dict) -> None:
    for key in _UNSUPPORTED_AUTHORITY_KEYS:
        if key in details and details[key] is not None:
            raise ValueError(
                f"the AP2 adapter does not support {key!r}: it has no faithful "
                "mapping onto AP2 intent shapes, and silently dropping it would "
                "produce unrestricted destination authority. Construct Bounds "
                "directly for destination-restricted mandates."
            )


def _authority_collection(value, name: str) -> list:
    """Validate an authority-bearing collection BEFORE conversion.

    The naive ``list(value or [])`` pattern is a validation bypass twice
    over: the ``or`` chain normalizes empty dicts and empty strings away
    before anyone inspects their type (reading a malformed restriction as no
    restriction), and ``list()`` on a non-empty string becomes a list of its
    characters — so ``"US"`` would become ``["U", "S"]``, a restriction that
    looks valid and means nothing the caller intended. Authority fields fail
    loudly instead: only genuine sequences of non-empty strings pass;
    anything else is a construction error.
    """
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise TypeError(
            f"{name} must be a list of non-empty strings, got {type(value).__name__}"
        )
    if not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{name} entries must be non-empty strings")
    return list(value)


def from_intent_mandate(intent: dict, principal: str, agent: str) -> Mandate:
    """Build a Mandate from an AP2 IntentMandate-style dict.

    Handles common shapes: ``mandate_details.bounds`` or flattened fields;
    ``payees``/``allowed_merchants`` map to the allowlist. Amounts are decimal
    major units (``"500.00"``).
    """
    details = intent.get("mandate_details") or intent
    _reject_unsupported_authority(details)
    currency = (details.get("currency") or "USD").upper()
    amount = details.get("max_amount") or details.get("amount_cap") or details.get("maxAmount")
    payees = _resolve_authority(details, "payees", "payees", "allowed_merchants", "merchants")
    days = details.get("expires_in_days") or details.get("validity_days") or 30
    bounds = Bounds(
        max_amount=_minor(amount, currency),
        currency=currency,
        allowed_payees=payees,
        expires_in_days=int(days),
        velocity_limit=int(details.get("velocity_limit") or 0),
        total_budget=_minor(details.get("total_budget"), currency),
        merchant_categories=_resolve_authority(
            details, "merchant_categories", "merchant_categories", "mccs"
        ),
        geo_scope=_resolve_authority(details, "geo_scope", "geo_scope", "countries"),
        action_kinds=_resolve_authority(details, "action_kinds", "action_kinds", "actions"),
        confirm_above=_minor(details.get("confirm_above"), currency),
        confirm_new_payee=bool(details.get("confirm_new_payee") or False),
        decay_halflife_days=(
            int(details["decay_halflife_days"])
            if details.get("decay_halflife_days") is not None
            else None
        ),
        revalidate_after_days=(
            int(details["revalidate_after_days"])
            if details.get("revalidate_after_days") is not None
            else None
        ),
    )
    return Mandate(principal=principal, agent=agent, bounds=bounds)


def _cart_terms(cart: dict) -> tuple[str, object, str, str | None, str | None]:
    contents = cart.get("contents") or cart
    total = ((contents.get("payment_request") or {}).get("details") or {}).get("total") or {}
    amount = total.get("amount") or {}
    currency = str(amount.get("currency") or "USD").upper()
    payee = str(contents.get("merchant_name") or contents.get("merchant") or "")
    # Merchant context for intent-scope bounds (MMF confirm draft): AP2 carts
    # may carry the rail's merchant category and location; when present they
    # are what lets a geo- or category-scoped mandate evaluate at all.
    category = contents.get("merchant_category") or contents.get("mcc")
    geo = (
        contents.get("merchant_geo")
        or contents.get("merchant_country")
        or contents.get("country")
    )
    return payee, _minor(amount.get("value"), currency), currency, category, geo


def enforce_cart(mandate: Mandate, cart: dict, tx_id: str | None = None, **kwargs) -> Decision:
    """Gate an AP2 CartMandate using the merchant and total it states.

    ``tx_id`` defaults to the cart id (``contents.id``), the natural
    idempotency key for an AP2 checkout. A stable ``tx_id`` is required
    (MMF §3): without one, retries cannot be recognized.
    """
    payee, amount, currency, category, geo = _cart_terms(cart)
    contents = cart.get("contents") or cart
    key = tx_id or contents.get("id")
    if not key:
        raise ValueError("enforce_cart requires a tx_id (pass tx_id= or a cart with contents.id)")
    return enforce(
        mandate,
        payee=payee,
        amount=amount,
        currency=currency,
        tx_id=key,
        merchant_category=category,
        merchant_geo=geo,
        **kwargs,
    )


def bind_payment_mandate(
    decision: Decision,
    payment_mandate: dict,
    mandate: Mandate | None = None,
    **claim_kwargs,
) -> None:
    """Raise PayeeBindingError unless the PaymentMandate pays exactly what the
    gate approved (``payment_details_total`` and ``merchant_agent``).

    When ``mandate`` is given, the authorization is also *claimed* for
    dispatch (MMF §5.4): the instruction binds and the single dispatch slot is
    taken atomically, so two workers can never both release the payment.
    """
    contents = payment_mandate.get("payment_mandate_contents") or payment_mandate
    total = (contents.get("payment_details_total") or {}).get("amount") or {}
    currency = str(total.get("currency") or "USD").upper()
    payee = str(contents.get("merchant_agent") or contents.get("merchant_name") or "")
    amount = _minor(total.get("value"), currency)
    if not decision.binds(payee, amount, currency):
        raise PayeeBindingError(
            f"payment mandate to {payee!r} for {amount!r} {currency} does not bind to "
            f"approved decision {decision.tx_id} ({decision.payee!r}, {decision.amount!r})"
        )
    if mandate is not None:
        try:
            claim(mandate, decision.tx_id, payee, amount, currency, **claim_kwargs)
        except LifecycleError as exc:
            raise PayeeBindingError(str(exc)) from exc
